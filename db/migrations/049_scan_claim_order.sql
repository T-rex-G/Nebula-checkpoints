-- NX-6: what the claim of a scan orders workspaces by, indexed (ADR-113 §2).
--
-- A worker is given a scan of the workspace whose scans hold the fewest live
-- leases, and between equals the one whose scan was started longest ago or
-- never, then the oldest request. A deployment with one worker holds no lease
-- when it claims, so only the second keeps one workspace's backlog from
-- holding off another's. Both are read once per waiting scan: without an
-- index each read passes over every scan of the queue or of the workspace,
-- and past the store's statement timeout no scan is claimed at all.
--
-- Additive: two partial indexes. No row, grant, policy or earlier object
-- changes. Plain CREATE INDEX, as in 039: the runner applies a migration in
-- one transaction, where CONCURRENTLY cannot run, and with the plane stopped,
-- so nothing writes the table meanwhile. To undo: drop the two indexes.

CREATE INDEX nv_code_scans_running_idx ON nv_code_scans(workspace_id) WHERE state = 'running';
CREATE INDEX nv_code_scans_started_idx ON nv_code_scans(workspace_id, started_at) WHERE started_at IS NOT NULL;
