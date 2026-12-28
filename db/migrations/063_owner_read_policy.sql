-- 063_owner_read_policy: who may read the record of the activity, the decisions
-- about findings and the inventories of packages, asked once per statement and
-- not once per row.
--
-- The rule is the one 038 set through nv_asset_scope: the store's own system
-- scope, or a member of the workspace the row belongs to. That function pins
-- its search path, so PostgreSQL runs it for every row it looks at. 054 took it
-- out of the reads of scans and findings. These tables were read a page at a
-- time then. The figures over time and the activity by day go through all that
-- a workspace recorded in up to 92 days.
--
-- Measured with 50 repositories of 60 results each, 26,000 records in 90 days,
-- as time on a processor: the activity by day 340 ms before and 19 ms after, a
-- search in the activity 506 and 54, the figures over time of one repository 77
-- and 16. With 176,000 records the first two passed the store's 2 second limit,
-- and take 0.1 and 0.23 seconds under this policy.
--
-- The repositories, their grants and connections keep the function. Asked once
-- there, the database chose another way through them for pages that were there
-- before, and read the rows of other workspaces.
--
-- Whoever could read a row can, and nobody else. What may be written is
-- unchanged: the check stays the function. No index and no table is added. To
-- undo: the same three statements with the check's words as the policy.
ALTER POLICY nv_asset_audit_scope ON nv_asset_audit
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system') OR workspace_id IS NULL
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (workspace_id IS NULL OR nv_asset_scope(workspace_id));
ALTER POLICY nv_code_finding_decisions_scope ON nv_code_finding_decisions
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
ALTER POLICY nv_code_scan_inventories_scope ON nv_code_scan_inventories
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
