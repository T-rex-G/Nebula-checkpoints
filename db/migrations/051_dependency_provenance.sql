-- NX-6 completion (mission A3 and A4): what a dependency lookup may name, and
-- which lookup a kept advisory came from.
--
-- 044 took the package names and versions of a lookup from the worker, held
-- only to a grammar and to the owner's consent: a worker could have asked a
-- third party about any text of that shape. The plane now reads each manifest
-- and lockfile itself as it releases it (native/crates/nv-manifests), and a
-- question is charged only for names and versions one of them states.
--
-- 1. What each manifest released to an attempt states: `names` as written
-- (`npm/lodash`), `versions` under one key for every spelling of a name
-- (`npm/lodash@4.17.20`). Written once the file's release to the attempt has
-- committed and before the worker is given its text, for a path the scan's
-- own tree lists; read when the attempt asks; removed once the scan no longer
-- runs or another attempt has begun, by the next claim (lookups.rs, sweep).
-- Its inventory (044) is what a scan keeps.
CREATE TABLE nv_code_scan_manifests (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  attempt integer NOT NULL CHECK (attempt >= 1),
  path text NOT NULL,
  blob_sha text NOT NULL CHECK (blob_sha ~ '^[0-9a-f]{40}$'),
  names text[] NOT NULL CHECK (cardinality(names) <= 40000),
  versions text[] NOT NULL CHECK (cardinality(versions) <= 40000),
  PRIMARY KEY (scan_id, attempt, path),
  FOREIGN KEY (scan_id, path) REFERENCES nv_code_scan_files(scan_id, path) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);
ALTER TABLE nv_code_scan_manifests ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_manifests_scope ON nv_code_scan_manifests
  USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));

-- 2. The lookups an advisory kept with a finding was bound to: the OSV query
-- whose answer named the id, and the OSV record that named the CVE. Both are
-- the same scan's, and hold when the source answered and its answer's
-- SHA-256. None for an advisory kept before.
ALTER TABLE nv_code_scan_lookups
  ADD CONSTRAINT nv_code_scan_lookups_scan_key UNIQUE (lookup_id, scan_id, workspace_id);
ALTER TABLE nv_code_scan_finding_advisories
  ADD COLUMN query_lookup_id uuid,
  ADD COLUMN record_lookup_id uuid,
  ADD FOREIGN KEY (query_lookup_id, scan_id, workspace_id)
    REFERENCES nv_code_scan_lookups(lookup_id, scan_id, workspace_id) ON DELETE CASCADE,
  ADD FOREIGN KEY (record_lookup_id, scan_id, workspace_id)
    REFERENCES nv_code_scan_lookups(lookup_id, scan_id, workspace_id) ON DELETE CASCADE,
  ADD CHECK (record_lookup_id IS NULL OR query_lookup_id IS NOT NULL);

-- 3. The cache's stale answers, whatever the workspace: 044 removed them only
-- as the same workspace asked the same source again, so one that asked no
-- more kept its last answers for ever. The next claim now removes them.
CREATE INDEX nv_dependency_lookup_cache_expiry_idx ON nv_dependency_lookup_cache(expires_at);

-- No grant changes for the runtime role, which holds nothing here (ADR-112).
-- The store's role needs SELECT, INSERT and DELETE on nv_code_scan_manifests.
-- To undo: drop the table, the columns, the key and the index; nothing else
-- refers to them.
