-- NX-6 continuation (mission §6): a workspace's domains and sites, the proof
-- that it controls one, and the passive monitoring its owner authorises.
--
-- A site asset is a domain or a host, registered by an owner of the
-- workspace with no provider connection. Its target is the exact canonical
-- name (lowercase LDH ASCII, at least two labels, no IP literal, port,
-- userinfo or trailing dot: nv-authority's site.rs decides; the check below
-- only holds the shape). A domain asset covers that name and nothing else:
-- no subdomain, redirect target, CDN, address or other host.
--
-- Control is proven by a challenge the plane issues: unpredictable (32 random
-- bytes, of which only the SHA-256 is kept), bound to the workspace, the
-- asset, its exact target, the principal who asked, the method and the
-- purpose, single use and open for at most 72 hours. It is used up by the
-- read that proves it, by its expiry, by its replacement, or by its twentieth
-- read: a read that proves nothing before that leaves it open, because a
-- record takes time to be seen. A DNS TXT record fits a domain or a host; an
-- HTTPS well-known file fits a host only. A proof is
-- good for seven days (nv-authority's proof age): past `verified_until` the
-- site reads as expired, and monitoring is admitted only while it is
-- verified. Control is not permission for active testing: nothing here can
-- authorise more than the passive observation classes below.
--
-- Monitoring is authorised by a policy: the classes it may observe (a
-- certificate's validity, the DNS email policy, the security headers), the
-- least interval between two observations of a class, a daily budget and an
-- expiry. At most one live policy per site. The site's `epoch` moves on every
-- revocation, removal and new verification; an observation is admitted
-- under the epoch it reads and recorded only if the epoch has not moved, so a
-- revocation stops admission at once and refuses any result still in flight.
--
-- Additive: four tables, their indexes and policies. No row, grant or earlier
-- object changes. Lifecycle decisions are rows of nv_asset_audit (038), whose
-- stage and reason are free names, with stage 'site'. The native asset store
-- is the only writer, under its own role, given by the operator (ADR-111 §4):
-- SELECT, INSERT and UPDATE on the four tables. The runtime role holds
-- nothing on them (ADR-112; role-grants.ts names none of them). No page
-- body, certificate or record text is kept beyond the bounded result of an
-- observation. To undo: drop the four tables; nothing else refers to them.

-- 1. The site itself.
CREATE TABLE nv_asset_sites (
  asset_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('domain', 'host')),
  target text NOT NULL CHECK (length(target) BETWEEN 4 AND 253
    AND target ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
  state text NOT NULL CHECK (state IN ('pending', 'verified', 'removed')),
  verified_method text CHECK (verified_method IN ('dns_txt', 'https_well_known')),
  verified_at timestamptz,
  verified_until timestamptz,
  epoch integer NOT NULL DEFAULT 1 CHECK (epoch >= 1),
  registered_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  registered_at timestamptz NOT NULL DEFAULT now(),
  removed_at timestamptz,
  UNIQUE (asset_id, workspace_id),
  -- A verified site says how and until when; a pending one keeps neither.
  CHECK ((state = 'verified') = (verified_at IS NOT NULL)),
  CHECK ((verified_at IS NULL) = (verified_until IS NULL) AND (verified_at IS NULL) = (verified_method IS NULL)),
  CHECK (verified_until IS NULL OR (verified_until > verified_at AND verified_until <= verified_at + interval '7 days')),
  -- A host may be proven either way; a domain only by DNS.
  CHECK (verified_method IS DISTINCT FROM 'https_well_known' OR kind = 'host'),
  CHECK ((state = 'removed') = (removed_at IS NOT NULL))
);
-- Plain CREATE INDEX, as in 039: the runner applies a migration in one
-- transaction, where CONCURRENTLY cannot run, and the tables are new.
-- One live site per target in a workspace.
CREATE UNIQUE INDEX nv_asset_sites_target_idx ON nv_asset_sites(workspace_id, target) WHERE state <> 'removed';

-- 2. The challenges issued for it.
CREATE TABLE nv_asset_site_challenges (
  challenge_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  -- The exact target the challenge was issued for: a site whose target
  -- differs is not the one it proves.
  target text NOT NULL,
  method text NOT NULL CHECK (method IN ('dns_txt', 'https_well_known')),
  purpose text NOT NULL CHECK (purpose = 'control'),
  token_digest text NOT NULL UNIQUE CHECK (token_digest ~ '^[0-9a-f]{64}$'),
  issued_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  -- How many times it was read; nv-authority's MAX_CHALLENGE_READS at most.
  reads integer NOT NULL DEFAULT 0 CHECK (reads BETWEEN 0 AND 20),
  -- Consumed once: by the verification that ended it, or by its replacement.
  consumed_at timestamptz,
  outcome text CHECK (outcome IN ('verified', 'absent', 'mismatch', 'unavailable', 'expired', 'superseded')),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_sites(asset_id, workspace_id) ON DELETE CASCADE,
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '72 hours'),
  CHECK ((consumed_at IS NULL) = (outcome IS NULL))
);
-- At most one open challenge per site.
CREATE UNIQUE INDEX nv_asset_site_challenges_open_idx ON nv_asset_site_challenges(asset_id) WHERE consumed_at IS NULL;
CREATE INDEX nv_asset_site_challenges_asset_idx ON nv_asset_site_challenges(workspace_id, asset_id, issued_at DESC);

-- 3. The monitoring policy an owner approved.
CREATE TABLE nv_asset_site_policies (
  policy_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  classes text[] NOT NULL CHECK (cardinality(classes) BETWEEN 1 AND 3
    AND classes <@ ARRAY['tls_certificate', 'dns_email_policy', 'security_headers']::text[]),
  interval_seconds integer NOT NULL CHECK (interval_seconds BETWEEN 3600 AND 604800),
  daily_budget integer NOT NULL CHECK (daily_budget BETWEEN 1 AND 24),
  approved_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  approved_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_by uuid REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_sites(asset_id, workspace_id) ON DELETE CASCADE,
  CHECK (expires_at > approved_at AND expires_at <= approved_at + interval '90 days'),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
-- At most one live policy per site.
CREATE UNIQUE INDEX nv_asset_site_policies_live_idx ON nv_asset_site_policies(asset_id) WHERE revoked_at IS NULL;

-- 4. The observations admitted under a policy.
CREATE TABLE nv_asset_site_observations (
  observation_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  policy_id uuid NOT NULL REFERENCES nv_asset_site_policies(policy_id) ON DELETE CASCADE,
  class text NOT NULL CHECK (class IN ('tls_certificate', 'dns_email_policy', 'security_headers')),
  -- The site's epoch when it was admitted: a result recorded after it moved is refused.
  epoch integer NOT NULL CHECK (epoch >= 1),
  -- A ticket is used once: the plane holds the token, the store its SHA-256.
  ticket_digest text NOT NULL UNIQUE CHECK (ticket_digest ~ '^[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('admitted', 'recorded', 'unavailable', 'stale')),
  admitted_at timestamptz NOT NULL DEFAULT now(),
  observed_at timestamptz,
  result jsonb CHECK (result IS NULL OR (jsonb_typeof(result) = 'object' AND octet_length(result::text) <= 16384)),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_sites(asset_id, workspace_id) ON DELETE CASCADE,
  CHECK ((state = 'recorded') = (result IS NOT NULL)),
  CHECK ((state = 'admitted') = (observed_at IS NULL))
);
CREATE INDEX nv_asset_site_observations_asset_idx ON nv_asset_site_observations(workspace_id, asset_id, class, admitted_at DESC);

-- Row security, as on every asset table (038): a principal's transaction
-- sees and writes only its workspaces' rows; the plane's own steps say so.
ALTER TABLE nv_asset_sites ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_sites_scope ON nv_asset_sites
  USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_site_challenges ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_site_challenges_scope ON nv_asset_site_challenges
  USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_site_policies ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_site_policies_scope ON nv_asset_site_policies
  USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_site_observations ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_site_observations_scope ON nv_asset_site_observations
  USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
