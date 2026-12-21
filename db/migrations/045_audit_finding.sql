-- NX-6: the finding a triage decision concerns, in the asset audit.
--
-- A triage row in nv_asset_audit (stage 'triage', written by the native
-- asset store in the decision's own transaction) named the asset and the
-- disposition, but not the finding: the activity could say "accepted a risk"
-- and not which. The new column nv_asset_audit.finding_id holds the finding's
-- id, under the check nv_code_finding_decisions.finding_id has (042). Rows
-- of any other stage leave it null, and so do triage rows written before.
--
-- Expand-only: one nullable column and its check. No row, grant, policy,
-- index or earlier object changes; the table's grants cover a new column
-- (ADR-111 §4), and the audit's keyset read still pages on
-- nv_asset_audit_workspace_idx (038). To undo: drop the column; nothing
-- else refers to it.

ALTER TABLE nv_asset_audit
  ADD COLUMN finding_id text CHECK (finding_id ~ '^[A-Za-z0-9_-]{1,128}$');
