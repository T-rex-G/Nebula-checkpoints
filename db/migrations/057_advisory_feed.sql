-- NX-7 (ADR-125): what is known of a dependency is judged again when it
-- changes, and not only when the code does.
--
-- An operator names one local file of advisories in the OSV schema. The plane
-- keeps what it says, and judges the inventory each selected repository's
-- latest scan published against it: when the file changes, and when a scan
-- brings another inventory. Nothing is asked of anyone, so nothing of a
-- repository leaves the deployment and no consent is needed.
--
-- Additive: five tables, their indexes and policies, an index on the scans and
-- two columns on the audit. No row or earlier object changes.

-- 1. The feed: one row, or none before a deployment first names a file. `seq`
-- counts the states of it that were taken; a judgement names the one it was
-- made against. A file that cannot be read, or is refused, changes nothing but
-- `checked_at` and `problem`: what was last taken stays, with its date.
CREATE TABLE nv_advisory_feed (
  feed boolean PRIMARY KEY DEFAULT true CHECK (feed),
  seq bigint NOT NULL DEFAULT 0 CHECK (seq >= 0),
  name text CHECK (name ~ '^[!-~]([ -~]{0,78}[!-~])?$'),
  -- The feed's own word on when it was made. An older file never replaces a newer.
  as_of timestamptz,
  digest text CHECK (digest ~ '^[0-9a-f]{64}$'),
  taken_at timestamptz,
  checked_at timestamptz NOT NULL DEFAULT now(),
  problem text CHECK (problem ~ '^[a-z][a-z0-9_]{0,63}$'),
  CHECK (seq > 0 OR (name IS NULL AND as_of IS NULL AND digest IS NULL AND taken_at IS NULL)),
  CHECK (seq = 0 OR (name IS NOT NULL AND as_of IS NOT NULL AND digest IS NOT NULL AND taken_at IS NOT NULL))
);

-- 2. Each advisory as the feed last had it: the record's own text, its digest,
-- and the instants its database gives. It is replaced only by one its database
-- changed later, and ends only by that database's word (`withdrawn`). An
-- advisory a later file leaves out stays: a file cut short must not read as
-- every weakness mended.
CREATE TABLE nv_advisories (
  advisory_id text PRIMARY KEY CHECK (advisory_id ~ '^[A-Za-z][A-Za-z0-9._-]{2,63}$'),
  revision text NOT NULL CHECK (revision ~ '^[0-9a-f]{64}$'),
  modified timestamptz NOT NULL,
  withdrawn timestamptz,
  severity text CHECK (severity IN ('critical', 'high', 'moderate', 'low')),
  summary text NOT NULL CHECK (length(summary) <= 300),
  aliases text[] NOT NULL CHECK (cardinality(aliases) <= 64),
  record text NOT NULL CHECK (octet_length(record) BETWEEN 2 AND 262144),
  taken_seq bigint NOT NULL CHECK (taken_seq >= 1)
);
-- The packages each names, by the key two spellings of one name share.
CREATE TABLE nv_advisory_packages (
  ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
  advisory_id text NOT NULL REFERENCES nv_advisories(advisory_id) ON DELETE CASCADE,
  PRIMARY KEY (ecosystem, name, advisory_id)
);
CREATE INDEX nv_advisory_packages_advisory_idx ON nv_advisory_packages(advisory_id);

-- 3. What each repository was last judged by: which scan's inventory, and which
-- state of the feed. `whole` is whether every manifest and lockfile of the
-- repository is in that inventory, as its scan says; where not, what it leaves
-- out is judged on as it was last known. `found` counts what names it, `kept` how
-- many of those are rows below: the gravest.
CREATE TABLE nv_asset_advisory_judgements (
  asset_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  scan_id uuid NOT NULL,
  seq bigint NOT NULL CHECK (seq >= 1),
  as_of timestamptz NOT NULL,
  whole boolean NOT NULL,
  components integer NOT NULL CHECK (components >= 0),
  found integer NOT NULL CHECK (found >= 0),
  kept integer NOT NULL CHECK (kept BETWEEN 0 AND found),
  judged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);

-- 4. Each advisory that names a version a repository states, from when it was
-- first judged so until it no longer is. `affected` is a version its lockfile
-- or an exact requirement states, in the order of its ecosystem. `possible` is
-- what cannot be known here, and `uncertain` says why: only a range is
-- declared, or a version is written in a form whose order is not known.
-- `brought` is what changed when it was first judged so: a scan brought another
-- inventory, or only the advisories changed and the code did not. A judgement
-- that changes ends one row and begins another, so what was thought when stays
-- readable. Why it ended: the advisory was `withdrawn`, or `corrected` and says
-- so no longer; the repository has it another way (`restated`: installed now
-- where a range was declared, or the reverse), or no longer (`not_declared`); or
-- more was found than is kept, and graver (`not_kept`).
CREATE TABLE nv_asset_advisories (
  judgement_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  advisory_id text NOT NULL REFERENCES nv_advisories(advisory_id) ON DELETE RESTRICT,
  revision text NOT NULL CHECK (revision ~ '^[0-9a-f]{64}$'),
  ecosystem text NOT NULL,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 256),
  version text NOT NULL CHECK (length(version) BETWEEN 1 AND 128),
  source text NOT NULL CHECK (source IN ('lock', 'pin', 'range')),
  direct boolean NOT NULL,
  dev boolean NOT NULL,
  path text NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
  state text NOT NULL CHECK (state IN ('affected', 'possible')),
  uncertain text CHECK (uncertain IN ('declared', 'unread')),
  fixed text CHECK (length(fixed) BETWEEN 1 AND 128),
  brought text NOT NULL CHECK (brought IN ('inventory', 'advisory')),
  -- The scan whose inventory last listed that version.
  scan_id uuid NOT NULL,
  since timestamptz NOT NULL DEFAULT clock_timestamp(),
  ended_at timestamptz,
  ended_reason text CHECK (ended_reason IN ('withdrawn', 'corrected', 'restated', 'not_declared', 'not_kept')),
  CHECK ((state = 'possible') = (uncertain IS NOT NULL)),
  CHECK ((ended_at IS NULL) = (ended_reason IS NULL)),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);
-- Plain CREATE INDEX, as in 039: the runner applies a migration in one
-- transaction, where CONCURRENTLY cannot run.
CREATE UNIQUE INDEX nv_asset_advisories_open_idx ON nv_asset_advisories(asset_id, advisory_id, ecosystem, name, version) WHERE ended_at IS NULL;
CREATE INDEX nv_asset_advisories_asset_idx ON nv_asset_advisories(workspace_id, asset_id, ended_at DESC);
CREATE INDEX nv_asset_advisories_advisory_idx ON nv_asset_advisories(advisory_id);
-- An asset's latest result, which is asked for every few seconds of every
-- repository there is: whether its inventory was judged.
CREATE INDEX nv_code_scans_result_idx ON nv_code_scans(workspace_id, asset_id, finished_at DESC, scan_id) WHERE state = 'succeeded';

-- 5. A judgement that changed something is recorded as every other change is,
-- with how many began and how many ended.
ALTER TABLE nv_asset_audit
  ADD COLUMN advisories_begun integer CHECK (advisories_begun >= 0),
  ADD COLUMN advisories_ended integer CHECK (advisories_ended >= 0);

-- The feed is public knowledge and nobody's in particular; what it says of a
-- repository is its workspace's. Who may read is asked once per statement, as
-- 054 has it; who may write is asked for each row.
ALTER TABLE nv_asset_advisory_judgements ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_asset_advisories ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_advisory_judgements_scope ON nv_asset_advisory_judgements
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_asset_advisories_scope ON nv_asset_advisories
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));

-- The native writer's role holds SELECT, INSERT and UPDATE on the feed, the
-- advisories, the judgements and what they found, and SELECT, INSERT and DELETE
-- on the packages (role-grants.ts): run its statements after this file and
-- before the plane starts, or the plane refuses to. The runtime role holds
-- nothing on them.
--
-- It is not undone by hand: a plane starts only on the record of migrations it
-- was built for. The way back is a backup taken before this file
-- (docs/operations/runbooks/06-failed-deploy-rollback.md).
