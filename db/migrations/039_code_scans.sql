-- NX-5: code security scans of a selected repository at one commit (ADR-113).
--
-- A scan is a durable job: queued, then running under a lease a worker holds
-- and renews, then one terminal state. A lease that lapses returns the scan to
-- the queue (a crashed worker) until its attempts are spent. Each scan names
-- the authority and the epoch it was admitted under; every later step is held
-- to both, so a revoked or fenced authority stops the work and its findings
-- are never published. Findings and coverage carry the workspace, the asset,
-- the commit, the engine and its ruleset; no source text is stored.
-- Additive: no earlier table changes. The native asset store is the only writer.

CREATE TABLE nv_code_scans (
  scan_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  authority_id uuid NOT NULL,
  authority_epoch bigint NOT NULL CHECK (authority_epoch >= 1),
  requested_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{8,128}$'),
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  engine text NOT NULL CHECK (engine = 'uranus'),
  engine_version text NOT NULL CHECK (engine_version ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
  ruleset text NOT NULL CHECK (ruleset ~ '^[A-Za-z0-9:._-]{1,128}$'),
  state text NOT NULL CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled', 'fenced')),
  reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{0,63}$'),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts integer NOT NULL CHECK (max_attempts BETWEEN 1 AND 5),
  lease_owner text CHECK (lease_owner ~ '^[A-Za-z0-9._:-]{1,64}$'),
  lease_digest text CHECK (lease_digest ~ '^[0-9a-f]{64}$'),
  lease_expires_at timestamptz,
  cancel_requested boolean NOT NULL DEFAULT false,
  budget_files integer NOT NULL CHECK (budget_files BETWEEN 1 AND 100000),
  budget_bytes bigint NOT NULL CHECK (budget_bytes BETWEEN 1 AND 1073741824),
  budget_seconds integer NOT NULL CHECK (budget_seconds BETWEEN 1 AND 3600),
  -- What the broker served, counted by the broker: the budget holds whatever
  -- the worker does. A file counts once, its listed size against the bytes.
  files_served integer NOT NULL DEFAULT 0 CHECK (files_served BETWEEN 0 AND budget_files),
  bytes_served bigint NOT NULL DEFAULT 0 CHECK (bytes_served BETWEEN 0 AND budget_bytes),
  -- When the broker recorded the commit's tree (nv_code_scan_files), and
  -- whether GitHub truncated it.
  listed_at timestamptz,
  tree_truncated boolean,
  -- The Uranus ruleset the claiming worker declared (ENGINE.ruleset); the
  -- publication must name the same one, and every finding carries it.
  ruleset_digest text CHECK (ruleset_digest ~ '^[0-9a-f]{64}$'),
  requested_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz,
  coverage jsonb CHECK (coverage IS NULL OR jsonb_typeof(coverage) = 'object'),
  finding_count integer CHECK (finding_count >= 0),
  UNIQUE (workspace_id, idempotency_key),
  UNIQUE (scan_id, workspace_id),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE,
  CHECK ((state = 'running') = (lease_digest IS NOT NULL AND lease_expires_at IS NOT NULL AND lease_owner IS NOT NULL)),
  CHECK ((state IN ('succeeded', 'failed', 'cancelled', 'fenced')) = (finished_at IS NOT NULL)),
  CHECK ((state = 'succeeded') = (coverage IS NOT NULL AND finding_count IS NOT NULL))
);
-- Plain CREATE INDEX on purpose: the runner applies each migration in one
-- transaction, where CONCURRENTLY cannot run, and these tables are created
-- empty above, so no write waits on the lock.
-- One live scan per asset: a second request while one is queued or running is the same scan.
CREATE UNIQUE INDEX nv_code_scans_live_idx ON nv_code_scans(asset_id) WHERE state IN ('queued', 'running');
CREATE INDEX nv_code_scans_queue_idx ON nv_code_scans(requested_at) WHERE state IN ('queued', 'running');
CREATE INDEX nv_code_scans_asset_idx ON nv_code_scans(workspace_id, asset_id, requested_at DESC);

-- The commit's tree as the broker read it from GitHub, once per scan: the
-- only blobs it will serve, and the paths a finding may name. A symbolic
-- link, a submodule or another entry is kept with its kind and never served.
CREATE TABLE nv_code_scan_files (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  path text NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
  kind text NOT NULL CHECK (kind IN ('blob', 'symlink', 'submodule', 'unsupported_entry')),
  blob_sha text CHECK (blob_sha ~ '^[0-9a-f]{40}$'),
  size bigint CHECK (size >= 0),
  served boolean NOT NULL DEFAULT false,
  -- Asked for, and refused as larger than one read may be: never served, so
  -- a coverage that says it read everything is refused while one stands.
  withheld boolean NOT NULL DEFAULT false,
  PRIMARY KEY (scan_id, path),
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE,
  CHECK ((kind = 'blob') = (blob_sha IS NOT NULL AND size IS NOT NULL)),
  CHECK (kind = 'blob' OR NOT (served OR withheld)),
  CHECK (NOT (served AND withheld))
);
CREATE INDEX nv_code_scan_files_blob_idx ON nv_code_scan_files(scan_id, blob_sha) WHERE kind = 'blob';

CREATE TABLE nv_code_scan_findings (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  finding_id text NOT NULL CHECK (finding_id ~ '^[A-Za-z0-9_-]{1,128}$'),
  asset_id uuid NOT NULL,
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  engine_version text NOT NULL,
  ruleset text NOT NULL,
  rule_id text NOT NULL CHECK (rule_id ~ '^[A-Za-z0-9._:/-]{1,128}$'),
  category text NOT NULL CHECK (length(category) BETWEEN 1 AND 64),
  severity text NOT NULL CHECK (severity IN ('critical', 'serious', 'warning')),
  verdict text NOT NULL CHECK (length(verdict) BETWEEN 1 AND 64),
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
  why text NOT NULL CHECK (length(why) <= 4000),
  fix text NOT NULL CHECK (length(fix) <= 4000),
  path text CHECK (length(path) BETWEEN 1 AND 4096),
  line integer CHECK (line >= 1),
  PRIMARY KEY (scan_id, finding_id),
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);

ALTER TABLE nv_code_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_code_scan_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_code_scan_files ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scans_scope ON nv_code_scans USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_code_scan_findings_scope ON nv_code_scan_findings USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_code_scan_files_scope ON nv_code_scan_files USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
