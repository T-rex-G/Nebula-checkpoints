-- 054_scan_read_policy: who may read a scan and its findings, asked once per
-- statement and not once per row.
--
-- The rule is the one 039 set through nv_asset_scope (038): the store's own
-- system scope, or a member of the workspace the row belongs to. That function
-- pins its search path, so PostgreSQL runs it for every row it looks at, at
-- about ten microseconds each. A workspace's findings are read against the
-- history of its scans: 600,000 stored findings took 7 seconds to read, past
-- the store's 2 second limit, and take half a second under this policy.
-- 036 reads a workspace's own membership the same way.
--
-- What may be written is unchanged: the check stays the function.
ALTER POLICY nv_code_scans_scope ON nv_code_scans
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
ALTER POLICY nv_code_scan_findings_scope ON nv_code_scan_findings
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
