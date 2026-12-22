-- NX-6 completion (mission A1, A2 and A4): who a site's reads are made for,
-- and how many are made, held by the database.
--
-- 048 counted a read of a challenge once its answer was recorded, so reads
-- that ran at the same moment, and reads whose record failed, were made and
-- not counted. A read is now reserved before it is made: `reads` moves and
-- `last_read_at` is set in a transaction that commits before the network is
-- used, and `answered_reads` follows when that read's answer is recorded. A
-- reservation nobody answered stays counted. While `answered_reads < reads`
-- and the last one is recent, a read of that name is under way and no other
-- is made. nv-authority's site.rs holds the bounds; the last read's time is
-- what they are counted over, across challenges and registrations of a name.
--
-- An observation says who asked for it, so its result is kept and shown only
-- while that principal is still the workspace's owner. The column has no
-- foreign key on purpose: the admission takes the principal's standing lock
-- (040) after it, and a key would make the insert wait on the principal's row
-- while a suspension that holds that row waits for the standing lock. The
-- store writes only a principal whose standing it holds.
--
-- An observation's policy is of the same site and workspace: 048 tied it by
-- the policy's id alone, which referential checks accept across workspaces.
--
-- An audit row about one observation names it (as 045 did for a finding).
-- Without a foreign key: the audit outlives what it speaks of.
--
-- Rows from before: a challenge's reads were each answered, and when is not
-- known; an observation asked for by nobody named is never recorded late.
-- No grant changes for the runtime role, which holds nothing here (ADR-112).
-- The store's role needs DELETE on nv_asset_sites, nv_asset_site_challenges
-- and nv_asset_site_observations as well, for what is past its retention
-- (sites.rs, HISTORY_DAYS). To undo: put 048's key back, then drop the
-- columns, the constraint and the indexes; nothing else refers to them.

ALTER TABLE nv_asset_site_challenges
  ADD COLUMN last_read_at timestamptz,
  ADD COLUMN answered_reads integer NOT NULL DEFAULT 0;
UPDATE nv_asset_site_challenges SET answered_reads = reads WHERE reads > 0;
ALTER TABLE nv_asset_site_challenges
  ADD CONSTRAINT nv_asset_site_challenges_answered_check CHECK (answered_reads BETWEEN 0 AND reads);
-- The reads of one workspace in the last day: at most its daily bound of rows.
CREATE INDEX nv_asset_site_challenges_read_idx ON nv_asset_site_challenges(workspace_id, last_read_at)
  WHERE last_read_at IS NOT NULL;

-- A name's sites, the removed ones included: what its bounds are counted over.
CREATE INDEX nv_asset_sites_name_idx ON nv_asset_sites(workspace_id, target);

ALTER TABLE nv_asset_site_policies
  ADD CONSTRAINT nv_asset_site_policies_site_key UNIQUE (policy_id, asset_id, workspace_id);
ALTER TABLE nv_asset_site_observations
  ADD COLUMN requested_by uuid,
  DROP CONSTRAINT nv_asset_site_observations_policy_id_fkey,
  ADD CONSTRAINT nv_asset_site_observations_policy_fkey
    FOREIGN KEY (policy_id, asset_id, workspace_id)
    REFERENCES nv_asset_site_policies(policy_id, asset_id, workspace_id) ON DELETE CASCADE;

-- A workspace's observations under way: at most what may be at once, and any
-- that nothing recorded, until its site's next admission ends it.
CREATE INDEX nv_asset_site_observations_admitted_idx ON nv_asset_site_observations(workspace_id, admitted_at)
  WHERE state = 'admitted';

ALTER TABLE nv_asset_audit ADD COLUMN observation_id uuid;
