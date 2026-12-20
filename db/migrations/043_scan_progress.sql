-- NX-6: where a scan is, and where an attempt that did not succeed stopped.
--
-- A scan's state said queued, running or how it ended, and nothing more: not
-- how far a running scan had got, not when it last moved on, not at which
-- step an attempt that lapsed or a scan that ended had stopped. The store now
-- keeps that beside the state, written in the transaction of the step that
-- moves it, the same one that renews the lease:
--
-- - stage: queued (admitted), claimed (a worker took it), listing (the
--   broker recorded or answered the commit's tree), reading (the broker
--   reserved or released a blob), analysing, scanning, publishing (as the
--   worker says with its heartbeat), finished (any terminal state);
--   stage_at: when it was entered.
-- - progress_done, progress_total: how many of how many the worker says it has
--   done in that stage, both or neither, done no more than total, each at
--   most 1,000,000 (the control plane's PROGRESS_COUNT_MAX). A stage entered
--   anew starts with none; counts said replace those kept.
-- - last_progress_at: when the scan last moved on: a broker step, or a
--   heartbeat that said where it was. A bare renewal is not progress.
-- - failed_stage: the stage the latest attempt that did not succeed had
--   reached: set when its lease lapsed (whether the scan is then claimed
--   again or its attempts are spent) and when the scan ends other than in
--   success. A later attempt that succeeds leaves it: it says what the
--   earlier one did.
--
-- Each of those moments is also an asset audit row (stage 'scan'): an
-- attempt started, a lease that lapsed, attempts spent, a cancellation, with
-- the stage the scan had reached in the new column nv_asset_audit.scan_stage.
--
-- Additive: new columns, nullable or with a default, and their checks; the
-- rows that exist are given the stage their state implies before the check
-- that ties the two is validated. No grant, policy or earlier object changes,
-- and no index: the audit's keyset read pages on nv_asset_audit_workspace_idx
-- (workspace_id, at) from 038, ties within one instant put in order by
-- audit_id. Nothing here needs a role to hold more than it holds (ADR-111
-- §4): a table's new columns are covered by its grants. To undo: drop the
-- two constraints and the seven columns; nothing else refers to them.

ALTER TABLE nv_code_scans
  ADD COLUMN stage text NOT NULL DEFAULT 'queued'
    CHECK (stage IN ('queued', 'claimed', 'listing', 'reading', 'analysing', 'scanning', 'publishing', 'finished')),
  ADD COLUMN stage_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN progress_done integer CHECK (progress_done BETWEEN 0 AND 1000000),
  ADD COLUMN progress_total integer CHECK (progress_total BETWEEN 0 AND 1000000),
  ADD COLUMN last_progress_at timestamptz,
  ADD COLUMN failed_stage text
    CHECK (failed_stage IN ('queued', 'claimed', 'listing', 'reading', 'analysing', 'scanning', 'publishing', 'finished')),
  ADD CONSTRAINT nv_code_scans_progress_counted
    CHECK ((progress_done IS NULL) = (progress_total IS NULL) AND (progress_done IS NULL OR progress_done <= progress_total)),
  -- Added unvalidated: the rows that exist are given their stage below, then it is validated.
  ADD CONSTRAINT nv_code_scans_finished_stage
    CHECK ((state IN ('succeeded', 'failed', 'cancelled', 'fenced')) = (stage = 'finished')) NOT VALID;

-- What a row written before this said of itself: a terminal state is
-- finished when it finished, a running scan was claimed when it started.
-- Where an earlier terminal scan stopped was not recorded, so failed_stage
-- stays empty for it rather than guessed.
UPDATE nv_code_scans
   SET stage = CASE WHEN state IN ('succeeded', 'failed', 'cancelled', 'fenced') THEN 'finished'
                    WHEN state = 'running' THEN 'claimed'
                    ELSE 'queued' END,
       stage_at = COALESCE(finished_at, started_at, requested_at);

ALTER TABLE nv_code_scans VALIDATE CONSTRAINT nv_code_scans_finished_stage;

ALTER TABLE nv_asset_audit
  ADD COLUMN scan_stage text
    CHECK (scan_stage IN ('queued', 'claimed', 'listing', 'reading', 'analysing', 'scanning', 'publishing', 'finished'));
