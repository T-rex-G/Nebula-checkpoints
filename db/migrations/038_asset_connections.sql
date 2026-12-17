-- NX-4: authorised connected assets (ADR-112).
--
-- A workspace connects a provider installation, the provider's repositories
-- behind it become assets, and an asset the workspace selects carries one live
-- authority (asset.rs version 2) over it. Everything here is additive: no
-- earlier table changes. The native asset store is the only writer, under a
-- role of its own (role.rs, ASSET_WRITER); the server's runtime role holds
-- nothing on these tables (role-grants.ts).
--
-- Provider identities are the provider's stable numeric ids. A repository's
-- name is shown, never trusted: a rename or a transfer keeps or ends the id's
-- access, never moves an authority to another repository.

-- The issuers the deployment trusts, from its own configuration (never from a
-- request): one GitHub App, by its numeric id.
CREATE TABLE nv_asset_issuers (
  issuer_id text PRIMARY KEY CHECK (issuer_id ~ '^github-app:[1-9][0-9]{0,18}$'),
  provider text NOT NULL CHECK (provider IN ('github')),
  method text NOT NULL CHECK (method IN ('provider-installation')),
  app_id bigint NOT NULL CHECK (app_id > 0),
  app_slug text NOT NULL CHECK (app_slug ~ '^[a-z0-9][a-z0-9-]{0,99}$'),
  state text NOT NULL CHECK (state IN ('trusted', 'retired')),
  registered_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (provider, app_id),
  CHECK (issuer_id = 'github-app:' || app_id::text)
);

-- A provider installation bound to one workspace. While it is not revoked no
-- other workspace may bind the same installation.
CREATE TABLE nv_asset_connections (
  connection_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  issuer_id text NOT NULL REFERENCES nv_asset_issuers(issuer_id),
  installation_id bigint NOT NULL CHECK (installation_id > 0),
  account_id bigint NOT NULL CHECK (account_id > 0),
  account_login text NOT NULL CHECK (account_login ~ '^[A-Za-z0-9][A-Za-z0-9-]{0,98}$'),
  account_kind text NOT NULL CHECK (account_kind IN ('user', 'organization')),
  repository_selection text NOT NULL CHECK (repository_selection IN ('selected', 'all')),
  permissions jsonb NOT NULL CHECK (jsonb_typeof(permissions) = 'object'),
  state text NOT NULL CHECK (state IN ('pending', 'verified', 'stale', 'revoked', 'failed')),
  reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{0,63}$'),
  -- Moves whenever what the connection grants could have changed: in-flight
  -- work that was admitted under an earlier epoch is fenced.
  epoch bigint NOT NULL CHECK (epoch >= 1),
  -- Moves on every write to the connection. A verification asks GitHub
  -- outside any transaction, so it records only if the revision it read is
  -- still the connection's: a disconnect or an event in between wins.
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  proof_version integer NOT NULL CHECK (proof_version >= 0),
  verified_at timestamptz,
  verified_provider_user bigint CHECK (verified_provider_user > 0),
  connected_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (connection_id, workspace_id),
  CHECK (state <> 'verified' OR verified_at IS NOT NULL)
);
CREATE UNIQUE INDEX nv_asset_connections_installation_idx ON nv_asset_connections(issuer_id, installation_id) WHERE state <> 'revoked';
CREATE INDEX nv_asset_connections_workspace_idx ON nv_asset_connections(workspace_id);

-- Every verification the provider answered: what it said, when, and why it
-- was asked. Append only.
CREATE TABLE nv_asset_proofs (
  proof_id uuid PRIMARY KEY,
  connection_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  method text NOT NULL CHECK (method IN ('provider-installation')),
  issuer_id text NOT NULL REFERENCES nv_asset_issuers(issuer_id),
  source text NOT NULL CHECK (source IN ('connect', 'verify', 'admission')),
  installation_id bigint NOT NULL,
  account_id bigint NOT NULL,
  repository_selection text NOT NULL,
  permissions jsonb NOT NULL,
  outcome text NOT NULL CHECK (outcome ~ '^[a-z][a-z0-9_]{0,63}$'),
  verified_at timestamptz NOT NULL,
  UNIQUE (connection_id, version),
  FOREIGN KEY (connection_id, workspace_id) REFERENCES nv_asset_connections(connection_id, workspace_id) ON DELETE CASCADE
);

-- A repository the installation lists. `presence` follows the provider; it is
-- never deleted, so an authority's history keeps its subject.
CREATE TABLE nv_asset_repositories (
  asset_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  connection_id uuid NOT NULL,
  provider_repository_id bigint NOT NULL CHECK (provider_repository_id > 0),
  full_name text NOT NULL CHECK (full_name ~ '^[A-Za-z0-9][A-Za-z0-9-]{0,98}/[A-Za-z0-9._-]{1,100}$'),
  default_branch text NOT NULL CHECK (length(default_branch) BETWEEN 1 AND 255),
  private boolean NOT NULL,
  presence text NOT NULL CHECK (presence IN ('listed', 'removed')),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (connection_id, provider_repository_id),
  UNIQUE (asset_id, workspace_id),
  FOREIGN KEY (connection_id, workspace_id) REFERENCES nv_asset_connections(connection_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_asset_repositories_workspace_idx ON nv_asset_repositories(workspace_id);

-- An authority over one repository, as asset.rs version 2 reads it. At most
-- one is verified per asset; a refreshed proof re-issues it (issued_at moves
-- to at least the proof's time) and a changed grant moves its epoch.
CREATE TABLE nv_asset_grants (
  authority_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  version integer NOT NULL CHECK (version = 2),
  canonical_target text NOT NULL CHECK (canonical_target ~ '^github:repository:[1-9][0-9]{0,18}$'),
  basis text NOT NULL CHECK (basis IN ('provider-access')),
  proof_method text NOT NULL CHECK (proof_method IN ('provider-installation')),
  proof_issuer text NOT NULL REFERENCES nv_asset_issuers(issuer_id),
  proof_verified_at timestamptz NOT NULL,
  grantee_principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  grantee_role text NOT NULL CHECK (grantee_role IN ('owner')),
  purposes text[] NOT NULL CHECK (purposes <@ ARRAY['inventory', 'static-analysis']::text[] AND cardinality(purposes) >= 1),
  actions text[] NOT NULL CHECK (actions <@ ARRAY['read-metadata', 'read-content', 'run-analysis', 'publish']::text[] AND cardinality(actions) >= 1),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  epoch bigint NOT NULL CHECK (epoch >= 1),
  state text NOT NULL CHECK (state IN ('verified', 'revoked')),
  revoked_at timestamptz,
  revoked_reason text CHECK (revoked_reason ~ '^[a-z][a-z0-9_]{0,63}$'),
  CHECK (proof_verified_at <= issued_at AND issued_at < expires_at),
  CHECK ((state = 'revoked') = (revoked_at IS NOT NULL AND revoked_reason IS NOT NULL)),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX nv_asset_grants_live_idx ON nv_asset_grants(asset_id) WHERE state = 'verified';
CREATE INDEX nv_asset_grants_workspace_idx ON nv_asset_grants(workspace_id);

-- A connection flow's one-time state: a digest of the value the browser
-- carries, never the value. Bound to the session, principal and workspace
-- that started it; consumed once, atomically, before it expires.
CREATE TABLE nv_asset_connect_states (
  state_digest text PRIMARY KEY CHECK (state_digest ~ '^[0-9a-f]{64}$'),
  flow text NOT NULL CHECK (flow IN ('install', 'authorize')),
  issuer_id text NOT NULL REFERENCES nv_asset_issuers(issuer_id),
  principal_id uuid NOT NULL,
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  session_binding text NOT NULL CHECK (session_binding ~ '^[0-9a-f]{64}$'),
  installation_id bigint CHECK (installation_id > 0),
  -- The PKCE verifier of an authorize flow: useless without the code GitHub
  -- sends only to the callback, and cleared when the state is consumed.
  verifier text CHECK (verifier ~ '^[A-Za-z0-9_-]{43,128}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '15 minutes'),
  CHECK ((flow = 'authorize') = (installation_id IS NOT NULL)),
  CHECK (consumed_at IS NOT NULL OR flow = 'install' OR verifier IS NOT NULL),
  CHECK (consumed_at IS NULL OR verifier IS NULL)
);
CREATE INDEX nv_asset_connect_states_expiry_idx ON nv_asset_connect_states(expires_at);

-- Each webhook delivery, once: the provider's delivery id is the key, so a
-- redelivery is seen as one.
CREATE TABLE nv_asset_webhook_deliveries (
  delivery_id text PRIMARY KEY CHECK (delivery_id ~ '^[A-Za-z0-9-]{1,64}$'),
  issuer_id text NOT NULL REFERENCES nv_asset_issuers(issuer_id),
  event text NOT NULL CHECK (event ~ '^[a-z_]{1,64}$'),
  action text NOT NULL CHECK (action ~ '^[a-z_]{0,64}$'),
  installation_id bigint,
  payload_digest text NOT NULL CHECK (payload_digest ~ '^[0-9a-f]{64}$'),
  outcome text NOT NULL CHECK (outcome ~ '^[a-z][a-z0-9_]{0,63}$'),
  received_at timestamptz NOT NULL DEFAULT now()
);

-- What was decided, at which stage, why, and under which authority. No
-- credential, token, source or finding text is ever written here.
CREATE TABLE nv_asset_audit (
  audit_id uuid PRIMARY KEY,
  workspace_id uuid REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  at timestamptz NOT NULL DEFAULT now(),
  stage text NOT NULL CHECK (stage ~ '^[a-z][a-z0-9_]{0,63}$'),
  decision text NOT NULL CHECK (decision IN ('allow', 'deny', 'record')),
  reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{0,63}$'),
  correlation_id text NOT NULL CHECK (correlation_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
  actor_principal_id uuid,
  authority_id uuid,
  connection_id uuid,
  asset_id uuid,
  job_id uuid
);
CREATE INDEX nv_asset_audit_workspace_idx ON nv_asset_audit(workspace_id, at);

-- Row security, a second wall behind the store's own filters: a principal's
-- transaction sees and writes only its workspaces' rows; a provider event or
-- a worker's step, which acts for no principal, says so for its transaction.
-- The store's role sets both itself: this guards against a missed filter, not
-- against the role.
CREATE FUNCTION nv_asset_scope(workspace uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT current_setting('nv.asset_scope', true) = 'system'
      OR EXISTS (SELECT 1 FROM nv_account_workspace_members m
                  WHERE m.workspace_id = workspace AND m.principal_id = nv_request_principal())
$$;
DO $pin$
BEGIN
  EXECUTE format('ALTER FUNCTION %s SET search_path = %I, pg_temp', 'nv_asset_scope(uuid)'::regprocedure, current_schema());
END $pin$;

ALTER TABLE nv_asset_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_asset_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_asset_repositories ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_asset_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_asset_connect_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_asset_audit ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_connections_scope ON nv_asset_connections USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_asset_proofs_scope ON nv_asset_proofs USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_asset_repositories_scope ON nv_asset_repositories USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_asset_grants_scope ON nv_asset_grants USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_asset_connect_states_scope ON nv_asset_connect_states USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
CREATE POLICY nv_asset_audit_scope ON nv_asset_audit USING (workspace_id IS NULL OR nv_asset_scope(workspace_id)) WITH CHECK (workspace_id IS NULL OR nv_asset_scope(workspace_id));
