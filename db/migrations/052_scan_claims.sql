-- NX-6 completion (mission A6): a scan's turns, and the time it is charged.
--
-- 1. When its latest attempt was given to a worker. 049 ordered workspaces by
-- when a scan of theirs was last started, which a retry does not change: a
-- workspace whose workers died had all its retries served before another
-- workspace's first scan. The claim now orders by this.
--
-- 2. The seconds its earlier attempts held a lease for. A scan's time budget
-- is one for all its attempts (ADR-113), and was counted from the first
-- claim: time with no worker at all, an outage or an upgrade with the plane
-- stopped, was charged as work, and the retry the page had promised began
-- with nothing left. Only time under a lease is charged now.
--
-- For the rows that exist, the latest attempt is taken to be the first: a
-- scan that lapsed before this is charged as it was before.
ALTER TABLE nv_code_scans
  ADD COLUMN claimed_at timestamptz,
  ADD COLUMN seconds_used integer NOT NULL DEFAULT 0 CHECK (seconds_used >= 0);
UPDATE nv_code_scans SET claimed_at = started_at WHERE started_at IS NOT NULL;
ALTER TABLE nv_code_scans
  ADD CONSTRAINT nv_code_scans_claimed CHECK ((claimed_at IS NULL) = (started_at IS NULL));

-- Nothing orders by the first start any more.
DROP INDEX nv_code_scans_started_idx;
CREATE INDEX nv_code_scans_claimed_idx ON nv_code_scans(workspace_id, claimed_at) WHERE claimed_at IS NOT NULL;

-- No grant changes: the store's role holds nv_code_scans already.
-- To undo: drop the constraint, the two columns and the index, and create
-- 049's nv_code_scans_started_idx again; nothing else refers to them.
