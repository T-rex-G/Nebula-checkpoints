-- 036: an account's own workspace, and the session an account signs in with.
--
-- An account is a principal of the directory (034) bound to an identity
-- provider's immutable subject. It has exactly one personal workspace, which
-- it owns and nobody else can read. Its session is a row here, found by the
-- digest of a random value the browser holds, and lives no longer than the
-- principal it was issued to stays active in the same session epoch.
--
-- Nothing here links accounts by a name or an address: the directory binds
-- the provider's subject, and a workspace hangs from the principal.

-- Which principal a request acts for, as the service says for one
-- transaction. Unset, it is nobody: a read made outside a request sees no
-- workspace at all.
CREATE FUNCTION nv_request_principal() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('nv.request_principal', true), '')::uuid
$$;

CREATE TABLE nv_account_workspaces (
  workspace_id uuid PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('personal')),
  owner_principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, owner_principal_id)
);
-- One personal workspace a principal, however many sign-ins race to make it.
CREATE UNIQUE INDEX nv_account_workspaces_personal_idx ON nv_account_workspaces(owner_principal_id) WHERE kind = 'personal';

-- Who may act in a workspace. A personal workspace has one member, its owner,
-- and the reference says so: a member of a workspace is the principal that
-- owns it. A workspace for several people is a later migration's, and loosens
-- this reference on purpose.
CREATE TABLE nv_account_workspace_members (
  workspace_id uuid NOT NULL,
  principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  role text NOT NULL CHECK (role IN ('owner')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, principal_id),
  FOREIGN KEY (workspace_id, principal_id) REFERENCES nv_account_workspaces(workspace_id, owner_principal_id) ON DELETE RESTRICT
);
CREATE INDEX nv_account_workspace_members_principal_idx ON nv_account_workspace_members(principal_id);

-- A workspace and its membership keep what they were made with. Ending one is
-- a decision, and a decision is the owner's role's (035).
CREATE FUNCTION nv_account_workspaces_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'NV_WORKSPACE_IMMUTABLE: % keeps what it was made with', TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END $$;
CREATE TRIGGER nv_account_workspaces_immutable BEFORE UPDATE ON nv_account_workspaces
  FOR EACH ROW EXECUTE FUNCTION nv_account_workspaces_immutable();
CREATE TRIGGER nv_account_workspace_members_immutable BEFORE UPDATE ON nv_account_workspace_members
  FOR EACH ROW EXECUTE FUNCTION nv_account_workspaces_immutable();
CREATE TRIGGER nv_account_workspaces_owner_only BEFORE DELETE ON nv_account_workspaces
  FOR EACH ROW EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_account_workspaces_owner_only_truncate BEFORE TRUNCATE ON nv_account_workspaces
  FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_account_workspace_members_owner_only BEFORE DELETE ON nv_account_workspace_members
  FOR EACH ROW EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_account_workspace_members_owner_only_truncate BEFORE TRUNCATE ON nv_account_workspace_members
  FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();

-- The second check on who reads a workspace. The service asks with the
-- request's principal in every query; a query that forgot to still reads only
-- that principal's workspaces, and one made for no principal reads none. It
-- binds the service's role and not the owner's, which is not subject to it,
-- and it is no defence against a service that names another principal: that
-- is the service itself, and is the application's to get right.
ALTER TABLE nv_account_workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE nv_account_workspace_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_account_workspaces_read ON nv_account_workspaces FOR SELECT
  USING (owner_principal_id = nv_request_principal()
         OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()));
CREATE POLICY nv_account_workspaces_create ON nv_account_workspaces FOR INSERT
  WITH CHECK (owner_principal_id = nv_request_principal());
CREATE POLICY nv_account_workspace_members_read ON nv_account_workspace_members FOR SELECT
  USING (principal_id = nv_request_principal());
CREATE POLICY nv_account_workspace_members_create ON nv_account_workspace_members FOR INSERT
  WITH CHECK (principal_id = nv_request_principal());

-- An account's session. The browser holds a random value and the row keeps
-- only its digest. The session names the principal, the epoch it was issued
-- in, the workspace it acts in, and the identity provider's own session it
-- was verified against. verified_until is when that provider session must be
-- shown alive again; expires_at is the latest the row is ever used.
CREATE TABLE nv_account_sessions (
  session_hash text PRIMARY KEY CHECK (session_hash ~ '^[0-9a-f]{64}$'),
  principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  session_epoch bigint NOT NULL CHECK (session_epoch >= 0),
  workspace_id uuid NOT NULL,
  provider text NOT NULL CHECK (provider ~ '^[a-z][a-z0-9-]{0,31}$'),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  provider_session text NOT NULL CHECK (length(provider_session) BETWEEN 1 AND 255),
  created_at timestamptz NOT NULL DEFAULT now(),
  verified_until timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  CHECK (verified_until <= expires_at AND expires_at > created_at),
  FOREIGN KEY (workspace_id, principal_id) REFERENCES nv_account_workspace_members(workspace_id, principal_id) ON DELETE CASCADE
);
CREATE INDEX nv_account_sessions_principal_idx ON nv_account_sessions(principal_id);
CREATE INDEX nv_account_sessions_expiry_idx ON nv_account_sessions(expires_at);

-- A session is written only for an active principal in its current epoch,
-- and keeps the principal, workspace and moment it was made. The principal's
-- row is share-locked while it is read, so a suspension at the same moment
-- is seen by one of the two: before, and this refuses; after, and the
-- suspension removes the row.
CREATE FUNCTION nv_account_sessions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE standing record;
BEGIN
  IF TG_OP = 'UPDATE' AND (NEW.session_hash, NEW.principal_id, NEW.session_epoch, NEW.workspace_id, NEW.provider, NEW.authority, NEW.created_at)
     IS DISTINCT FROM (OLD.session_hash, OLD.principal_id, OLD.session_epoch, OLD.workspace_id, OLD.provider, OLD.authority, OLD.created_at) THEN
    RAISE EXCEPTION 'NV_ACCOUNT_SESSION_IMMUTABLE: a session keeps its principal, epoch and workspace' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.expires_at > OLD.expires_at THEN
    RAISE EXCEPTION 'NV_ACCOUNT_SESSION_LIFETIME: a session''s end is never moved later' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  SELECT status, session_epoch INTO standing FROM nv_identity_principals WHERE principal_id = NEW.principal_id FOR SHARE;
  IF NOT FOUND OR standing.status <> 'active' OR standing.session_epoch <> NEW.session_epoch THEN
    RAISE EXCEPTION 'NV_ACCOUNT_SESSION_STANDING: a session belongs to an active principal in its current epoch' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER nv_account_sessions_guard BEFORE INSERT OR UPDATE ON nv_account_sessions
  FOR EACH ROW EXECUTE FUNCTION nv_account_sessions_guard();

-- A principal that stops being active, or is signed out everywhere, loses its
-- account sessions in the same transaction, as it loses its provider sessions
-- (034).
CREATE FUNCTION nv_account_sessions_end() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.session_epoch > OLD.session_epoch OR NEW.status <> 'active' THEN
    DELETE FROM nv_account_sessions WHERE principal_id = NEW.principal_id;
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER nv_account_sessions_end AFTER UPDATE ON nv_identity_principals
  FOR EACH ROW EXECUTE FUNCTION nv_account_sessions_end();

-- An identity provider's session token is exchanged once. Its digest is kept
-- until the token could no longer be accepted anyway.
ALTER TABLE nv_single_use_guards DROP CONSTRAINT nv_single_use_guards_guard_kind_check;
ALTER TABLE nv_single_use_guards ADD CONSTRAINT nv_single_use_guards_guard_kind_check
  CHECK (guard_kind IN ('step-up', 'github-app-state', 'restore-authorization', 'account-token'));

-- The functions above read the schema's own tables whatever the session's
-- search path says, as 035 made every earlier one do.
DO $pin$
DECLARE routine record;
BEGIN
  FOR routine IN
    SELECT p.oid::regprocedure AS signature
      FROM pg_proc p
     WHERE p.pronamespace = current_schema()::regnamespace AND p.proname LIKE 'nv\_%' AND p.prokind = 'f'
  LOOP
    EXECUTE format('ALTER FUNCTION %s SET search_path = %I, pg_temp', routine.signature, current_schema());
  END LOOP;
END $pin$;
