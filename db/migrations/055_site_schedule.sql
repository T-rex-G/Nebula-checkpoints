-- NX-6 completion (mission C3 and C4): monitoring that runs on its own, a
-- proof that is renewed while it is still published, and stopping any of it.
--
-- A policy says whether what it allows is also read on a schedule. False for
-- every policy from before: nobody who approved one was asked. An observation
-- says which it was, so an owner can tell what they asked for from what was
-- read for them. `requested_by` (050) then names who approved the policy: a
-- scheduled read stands on their standing as an owner, as one they ask for does.
--
-- A proof lasts seven days (048). For a scheduled site its own challenge is
-- looked for again before it ends, and the proof's dates move together, so
-- 048's check still holds. `proven_at` is when that challenge first proved it:
-- no challenge does for more than ninety days. `renewal_tried_at` spaces the
-- looks, whatever they found. nv-authority's site.rs holds the same bounds.
--
-- A suspension stops reads of one name, of one workspace's sites, or of all,
-- from the next one on, with no restart. The operator writes and lifts it as
-- the tables' owner; the store's role may only read it (SELECT), and no other
-- role holds it. A workspace is told that reads are suspended, never why, nor
-- whether others are.
--
-- To undo: drop the table, the columns, the constraint and the indexes;
-- nothing else refers to them.

ALTER TABLE nv_asset_site_policies ADD COLUMN scheduled boolean NOT NULL DEFAULT false;
ALTER TABLE nv_asset_site_observations ADD COLUMN scheduled boolean NOT NULL DEFAULT false;

ALTER TABLE nv_asset_sites
  ADD COLUMN proven_at timestamptz,
  ADD COLUMN renewal_tried_at timestamptz;
UPDATE nv_asset_sites SET proven_at = verified_at WHERE verified_at IS NOT NULL;
ALTER TABLE nv_asset_sites
  ADD CONSTRAINT nv_asset_sites_proven_check CHECK (
    (proven_at IS NULL) = (verified_at IS NULL)
    AND (proven_at IS NULL OR (proven_at <= verified_at AND verified_until <= proven_at + interval '90 days')));

-- Plain CREATE INDEX, as in 048: the runner applies a migration in one
-- transaction, where CONCURRENTLY cannot run, and these tables are small.
-- What the schedule looks through, and what the deployment's own bounds count:
-- a name whoever registered it, and the last day's reads.
CREATE INDEX nv_asset_site_policies_scheduled_idx ON nv_asset_site_policies(expires_at)
  WHERE scheduled AND revoked_at IS NULL;
CREATE INDEX nv_asset_sites_any_name_idx ON nv_asset_sites(target);
CREATE INDEX nv_asset_site_observations_day_idx ON nv_asset_site_observations(admitted_at);
CREATE INDEX nv_asset_site_challenges_day_idx ON nv_asset_site_challenges(last_read_at)
  WHERE last_read_at IS NOT NULL;

CREATE TABLE nv_asset_site_suspensions (
  suspension_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  -- Neither names all sites; both, one name in one workspace.
  workspace_id uuid REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  target text CHECK (target = lower(target) AND length(target) BETWEEN 4 AND 253),
  -- Why, for the operator's own record.
  reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 500),
  created_at timestamptz NOT NULL DEFAULT now(),
  lifted_at timestamptz CHECK (lifted_at >= created_at)
);
CREATE INDEX nv_asset_site_suspensions_live_idx ON nv_asset_site_suspensions(target, workspace_id) WHERE lifted_at IS NULL;

ALTER TABLE nv_asset_site_suspensions ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_site_suspensions_scope ON nv_asset_site_suspensions
  USING (workspace_id IS NULL OR nv_asset_scope(workspace_id))
  WITH CHECK (workspace_id IS NULL OR nv_asset_scope(workspace_id));

-- Who may read a site's observations and challenges, asked once per statement
-- and not once per row, as 054 does for scans and for its reason: the bounds
-- above count a day of them at every read. What may be written is unchanged.
ALTER POLICY nv_asset_site_observations_scope ON nv_asset_site_observations
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
ALTER POLICY nv_asset_site_challenges_scope ON nv_asset_site_challenges
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
