-- NX-7 (ADR-127): an earlier result is asked about again when something it
-- rested on changes.
--
-- A check says what it came to once. What may be said of it later depends on
-- things that change: the runtime it ran on, the source it read, the rules and
-- the policy it was held to, what is known of its dependencies, the access to
-- the repository. These tables keep the two apart: what was claimed, on what
-- evidence, and what it rested on, which nothing changes; and whether it still
-- stands, with every reason and every change of that kept.
--
-- Additive: nine tables, their indexes and policies, three columns of the audit,
-- one of the feed, and an index of the pushes. No earlier object changes, and of
-- the rows only where a repository's branch was last found, from its last scan.

-- 1. A qualification record: what the owner of a repository says was checked of
-- one build of it, and what the build was made of. It is taken whole, as it was
-- handed in, and never changed; the same document twice is one record. It is
-- its author's word: nothing here says that it is true.
CREATE TABLE nv_assurance_records (
  record_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  revision text NOT NULL CHECK (revision ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  -- The build's own digest, where there is one build.
  artifact text CHECK (artifact ~ '^sha256:[0-9a-f]{64}$'),
  policy_id text NOT NULL CHECK (policy_id ~ '^[a-z][a-z0-9.-]{0,63}$'),
  policy_version integer NOT NULL CHECK (policy_version BETWEEN 1 AND 1000000),
  -- The record's own word on when the checks were made.
  observed_at timestamptz NOT NULL,
  submitted_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  submitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  document text NOT NULL CHECK (octet_length(document) BETWEEN 2 AND 65536),
  UNIQUE (asset_id, digest),
  UNIQUE (record_id, asset_id, workspace_id),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_assurance_records_asset_idx ON nv_assurance_records(asset_id, observed_at DESC);

-- 2. What the build was made of, as four questions that are never one: what is
-- declared (a manifest or a pin says so), what that was resolved to (an image's
-- digest, a lockfile's version), what is installed in what was built, and what
-- was seen deployed. No version means that nobody observed it, and `found_in`
-- says where it was read, or why it was not.
CREATE TABLE nv_assurance_components (
  record_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  layer text NOT NULL CHECK (layer IN ('declared', 'resolved', 'installed', 'deployed')),
  -- An ecosystem that advisories are written for, or a kind of its own: an image, a toolchain, a tree of sources.
  kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9-]{0,31}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
  version text CHECK (length(version) BETWEEN 1 AND 160),
  found_in text NOT NULL CHECK (length(found_in) BETWEEN 1 AND 200),
  -- One part however a record spells it, as the inventories have their packages (`name_key`): no letter case,
  -- and for PyPI its separators are one.
  part text NOT NULL GENERATED ALWAYS AS (
    CASE WHEN kind = 'pypi' THEN regexp_replace(lower(name COLLATE "C"), '[-_.]+', '-', 'g') ELSE lower(name COLLATE "C") END) STORED,
  PRIMARY KEY (record_id, layer, kind, name),
  UNIQUE (record_id, layer, kind, part),
  FOREIGN KEY (record_id, asset_id, workspace_id) REFERENCES nv_assurance_records(record_id, asset_id, workspace_id) ON DELETE CASCADE
);
-- The newest version of one part, whichever record saw it, and one part after
-- the other.
CREATE INDEX nv_assurance_components_part_idx ON nv_assurance_components(asset_id, kind, part, layer);

-- 3. A claim: one thing that was checked, what it came to, and by what. Its
-- evidence is a record above or a scan of this service, and never both. `key`
-- names the check from one time to the next: the newest of one key is the one
-- that is asked about, and an older one is kept as it was, with what became of
-- it. What it came to is written once.
CREATE TABLE nv_assurance_claims (
  claim_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  key text NOT NULL CHECK (key ~ '^[a-z][a-z0-9.-]{0,63}$'),
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  -- How far it looked, in its own words.
  scope text NOT NULL CHECK (length(scope) BETWEEN 1 AND 500),
  outcome text NOT NULL CHECK (outcome IN ('pass', 'fail', 'unknown')),
  record_id uuid,
  scan_id uuid,
  revision text NOT NULL CHECK (revision ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  engine text NOT NULL CHECK (length(engine) BETWEEN 1 AND 80),
  engine_version text CHECK (length(engine_version) BETWEEN 1 AND 80),
  engine_digest text CHECK (engine_digest ~ '^[0-9a-f]{64}$'),
  observed_at timestamptz NOT NULL,
  fresh_until timestamptz NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK ((record_id IS NULL) <> (scan_id IS NULL)),
  CHECK (fresh_until > observed_at),
  UNIQUE (record_id, key),
  UNIQUE (scan_id, key),
  UNIQUE (claim_id, asset_id, workspace_id),
  FOREIGN KEY (record_id, asset_id, workspace_id) REFERENCES nv_assurance_records(record_id, asset_id, workspace_id) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE,
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_assurance_claims_asset_idx ON nv_assurance_claims(asset_id, key, observed_at DESC, claim_id);

-- 4. What a claim of a record rests on: components of that record, and nothing
-- else. A change of any other leaves it as it is.
CREATE TABLE nv_assurance_needs (
  claim_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  record_id uuid NOT NULL,
  layer text NOT NULL,
  kind text NOT NULL,
  name text NOT NULL,
  PRIMARY KEY (claim_id, layer, kind, name),
  FOREIGN KEY (claim_id) REFERENCES nv_assurance_claims(claim_id) ON DELETE CASCADE,
  FOREIGN KEY (record_id, layer, kind, name) REFERENCES nv_assurance_components(record_id, layer, kind, name) ON DELETE CASCADE
);
CREATE INDEX nv_assurance_needs_part_idx ON nv_assurance_needs(record_id, layer, kind, name);

-- 5. Whether a claim stands, as it was last decided, with every reason, the
-- gravest first. One that a newer claim of its key took the place of keeps the
-- reasons it had, names the newer, and is asked about no more.
CREATE TABLE nv_assurance_standings (
  claim_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  state text NOT NULL CHECK (state IN ('current', 'stale', 'requalifying', 'unknown', 'replaced')),
  because jsonb NOT NULL CHECK (jsonb_typeof(because) = 'array' AND octet_length(because::text) <= 65536),
  replaced_by uuid REFERENCES nv_assurance_claims(claim_id) ON DELETE SET NULL,
  seq integer NOT NULL CHECK (seq >= 1),
  since timestamptz NOT NULL,
  FOREIGN KEY (claim_id, asset_id, workspace_id) REFERENCES nv_assurance_claims(claim_id, asset_id, workspace_id) ON DELETE CASCADE,
  CHECK (state = 'replaced' OR replaced_by IS NULL)
);
CREATE INDEX nv_assurance_standings_asset_idx ON nv_assurance_standings(workspace_id, asset_id);
CREATE INDEX nv_assurance_standings_newer_idx ON nv_assurance_standings(replaced_by) WHERE replaced_by IS NOT NULL;

-- 6. Each change of that, numbered for its claim, with the reasons it had then.
-- It is added to and never changed: the last of a claim's is its standing.
CREATE TABLE nv_assurance_changes (
  claim_id uuid NOT NULL,
  seq integer NOT NULL CHECK (seq >= 1),
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  at timestamptz NOT NULL DEFAULT clock_timestamp(),
  state text NOT NULL CHECK (state IN ('current', 'stale', 'requalifying', 'unknown', 'replaced')),
  because jsonb NOT NULL CHECK (jsonb_typeof(because) = 'array' AND octet_length(because::text) <= 65536),
  replaced_by uuid REFERENCES nv_assurance_claims(claim_id) ON DELETE SET NULL,
  PRIMARY KEY (claim_id, seq),
  FOREIGN KEY (claim_id, asset_id, workspace_id) REFERENCES nv_assurance_claims(claim_id, asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_assurance_changes_asset_idx ON nv_assurance_changes(workspace_id, asset_id, at DESC);
CREATE INDEX nv_assurance_changes_newer_idx ON nv_assurance_changes(replaced_by) WHERE replaced_by IS NOT NULL;

-- 7. What an asset's claims were last asked about with: every fact outside them
-- that can change the answer, as one text. Where it is the same, and no claim
-- has aged since, the answer is too, and nobody asks. Where it is another, the
-- answer is of before: nobody is told that a claim stands until it was asked
-- about again. `aged_at` is when the first of its claims stops being fresh.
-- `judged` names the feed's judgement of the asset that was there, and
-- `waits_since` since when it is not of the latest inventory and feed: a feed
-- that goes on changing starts no wait anew. `withheld` is whether what
-- would be said of its packages is the word of a feed or an inventory that
-- another has followed. Until those are compared nothing is written of them,
-- and what was written before is not told as what is so.
CREATE TABLE nv_assurance_reviews (
  asset_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  facts text NOT NULL CHECK (length(facts) <= 2000),
  aged_at timestamptz,
  judged text NOT NULL CHECK (length(judged) <= 80),
  waits_since timestamptz,
  withheld boolean NOT NULL DEFAULT false,
  reviewed_at timestamptz NOT NULL,
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);

-- 8. A policy that a workspace's records were made under, and that its owner
-- takes back: what was made under that version is to be made again. It is not
-- undone: another version is.
CREATE TABLE nv_assurance_revocations (
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  policy_id text NOT NULL CHECK (policy_id ~ '^[a-z][a-z0-9.-]{0,63}$'),
  policy_version integer NOT NULL CHECK (policy_version BETWEEN 1 AND 1000000),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
  revoked_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (workspace_id, policy_id, policy_version)
);

-- 9. The rules this deployment holds its own scans to, as the plane that
-- started last says them: the engine's version, and the digest of its rules,
-- or none where that plane takes a scan by any. It is one row for every plane,
-- so that two of them never answer against each other. The plane that said it
-- (`said_by`) goes on saying it; where it has not for minutes it is gone, and
-- another that runs says it instead.
CREATE TABLE nv_assurance_rules (
  rules boolean PRIMARY KEY DEFAULT true CHECK (rules),
  engine_version text NOT NULL CHECK (length(engine_version) BETWEEN 1 AND 80),
  ruleset_digest text CHECK (ruleset_digest ~ '^[0-9a-f]{64}$'),
  said_by text NOT NULL CHECK (length(said_by) BETWEEN 1 AND 80),
  said_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- When the feed's file was last found as it should be, or older than what was
-- taken, by any plane. `checked_at` and `problem` are the last look's alone, and
-- of two planes one may miss the file: that is no silence of the feed.
ALTER TABLE nv_advisory_feed ADD COLUMN read_at timestamptz;

-- A review that changed something is recorded as every other change is, with how
-- many results that stood do no more, how many passes stand again, and of how
-- many something else is said now, those two among them.
ALTER TABLE nv_asset_audit
  ADD COLUMN claims_recalled integer CHECK (claims_recalled >= 0),
  ADD COLUMN claims_restored integer CHECK (claims_restored >= 0),
  ADD COLUMN claims_changed integer CHECK (claims_changed >= 1);

-- Where a branch is, is what GitHub last said of it, as of when it was asked
-- (053): from this version on whoever asks, a request for a scan among them.
-- Until then such a request kept its answer in its scan alone, so that is where
-- the answer of the latest one is taken from. A push that was received since
-- leaves it open, whatever became of the push, and those are found by their
-- repository.
UPDATE nv_asset_repositories r
   SET head_branch = r.default_branch, head_sha = last.commit_sha, head_checked_at = last.requested_at
  FROM (SELECT DISTINCT ON (asset_id) asset_id, commit_sha, requested_at FROM nv_code_scans ORDER BY asset_id, requested_at DESC, scan_id) last
 WHERE last.asset_id = r.asset_id AND (r.head_checked_at IS NULL OR r.head_checked_at < last.requested_at);
CREATE INDEX nv_asset_events_asset_idx ON nv_asset_events(asset_id, received_at);

-- The rules are the deployment's and nobody's in particular. Who may read the
-- rest is asked once per statement, as 054 has it; who may write it is asked
-- for each row.
ALTER TABLE nv_assurance_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_components ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_needs ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_standings ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_changes ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_assurance_revocations ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_assurance_records_scope ON nv_assurance_records
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_components_scope ON nv_assurance_components
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_claims_scope ON nv_assurance_claims
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_needs_scope ON nv_assurance_needs
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_standings_scope ON nv_assurance_standings
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_changes_scope ON nv_assurance_changes
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_reviews_scope ON nv_assurance_reviews
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_assurance_revocations_scope ON nv_assurance_revocations
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));

-- The native writer's role holds SELECT and INSERT on the records, components,
-- claims, needs, changes and revocations, and UPDATE besides on the standings,
-- the reviews and the rules alone (role-grants.ts): what was claimed, and what
-- became of it, is added to and never rewritten. Run its statements after this file and
-- before the plane starts, or the plane refuses to. The runtime role holds
-- nothing on them.
--
-- It is not undone by hand: a plane starts only on the record of migrations it
-- was built for. The way back is a backup taken before this file
-- (docs/operations/runbooks/06-failed-deploy-rollback.md).
