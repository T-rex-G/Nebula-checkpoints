-- NX-6: what a workspace's owner decided about a finding of one of its assets.
--
-- A finding keeps its identity from scan to scan: Uranus's fingerprint
-- (`finding_id`), which does not move with the commit. A decision is made
-- about that identity on one asset, so it stands for every later scan that
-- finds the same thing, until another decision replaces it. Decisions are
-- only ever added: the latest is the finding's disposition, and the rest are
-- its history. An accepted risk carries the day it lapses; past it, the
-- finding reads as open again with nothing written.
--
-- The native asset store is the only writer, under its own role, and only
-- for an active owner of the workspace, whose standing it holds while it
-- writes (040). No source text and no finding text is kept here: the reason
-- is the owner's own words.
--
-- Additive: one table, its index and its policy. No row, grant or earlier
-- object changes, and no index on an earlier table: the findings of an
-- asset are reached through its scans (039) by their primary key. The
-- store's role is given INSERT and SELECT on the new table by the operator,
-- as on the others (ADR-111 §4).

CREATE TABLE nv_code_finding_decisions (
  decision_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  finding_id text NOT NULL CHECK (finding_id ~ '^[A-Za-z0-9_-]{1,128}$'),
  disposition text NOT NULL CHECK (disposition IN ('open', 'accepted_risk', 'false_positive')),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
  expires_at timestamptz,
  decided_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  decided_at timestamptz NOT NULL DEFAULT now(),
  idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{8,128}$'),
  UNIQUE (workspace_id, idempotency_key),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE,
  -- An accepted risk lapses on a day after it was accepted; nothing else lapses.
  CHECK ((disposition = 'accepted_risk') = (expires_at IS NOT NULL)),
  CHECK (expires_at IS NULL OR expires_at > decided_at)
);
-- Plain CREATE INDEX, as in 039: the runner applies a migration in one
-- transaction (BEGIN ... COMMIT), where CONCURRENTLY cannot run, and the
-- table is created empty just above, so no write waits on the build.
CREATE INDEX nv_code_finding_decisions_finding_idx ON nv_code_finding_decisions(workspace_id, asset_id, finding_id, decided_at DESC);

ALTER TABLE nv_code_finding_decisions ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_finding_decisions_scope ON nv_code_finding_decisions
  USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
