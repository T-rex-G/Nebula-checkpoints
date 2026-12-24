-- NX-6: the attempt that asked each dependency lookup, and charges left asking.
--
-- A lookup (044) was charged to its scan, not to the attempt that asked it:
-- after a lapse and a claim again, what the first attempt asked could not be
-- told from what the second asked. The new column
-- nv_code_scan_lookups.attempt holds the scan's attempt count at the charge,
-- written by the native asset store in the charge's own transaction. Rows
-- charged before leave it null, an attempt no one can name.
--
-- A charge whose answer was never recorded (the plane stopped, its runtime
-- went, or the record itself failed) stayed 'asking' for ever. The native
-- store now ends such a charge 'unavailable', not from the cache, once it is
-- older than any request can run, a bounded batch at a time, and records it
-- in the asset audit (reason 'lookup_stranded'). The partial index on
-- asked_at over 'asking' rows keeps that sweep off answered lookups.
--
-- Expand-only: one nullable column, its check, and one index. No row, grant,
-- policy or earlier object changes; the table's grants cover a new column
-- (ADR-111 §4). To undo: drop the index and the column; nothing else refers
-- to them.

ALTER TABLE nv_code_scan_lookups
  ADD COLUMN attempt integer CHECK (attempt >= 1);
CREATE INDEX nv_code_scan_lookups_asking_idx ON nv_code_scan_lookups(asked_at) WHERE status = 'asking';
