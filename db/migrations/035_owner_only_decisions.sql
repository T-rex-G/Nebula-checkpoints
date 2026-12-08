-- 035: what only the owner's role may do, held by the database.
--
-- A deployment may run its service as a role that owns nothing and only reads
-- and changes rows, and keep the role that owns the tables for migrations and
-- for an operator's decisions (ADR-101). Privileges on a table cannot tell a
-- sign-in's change of a row from a decision's, so the rules here do. Where one
-- role does both, as every deployment has until now, nothing changes: the
-- owner passes every rule below.

-- Whether the role acting is the one that owns the directory, or has its
-- privileges.
CREATE FUNCTION nv_role_owns_directory() RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT pg_has_role(current_user, c.relowner, 'USAGE') FROM pg_class c WHERE c.oid = 'nv_identity_scopes'::regclass
$$;

CREATE FUNCTION nv_owner_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF nv_role_owns_directory() THEN
    IF TG_LEVEL = 'STATEMENT' THEN RETURN NULL; END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'NV_OWNER_ONLY: % is changed by the role that owns it, not by the service''s', TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END $$;

-- The record of applied migrations is the migrator's. A service that could
-- write it could say a migration had run that had not.
CREATE TRIGGER nv_schema_migrations_owner_only BEFORE INSERT OR UPDATE OR DELETE ON nv_schema_migrations
  FOR EACH ROW EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_schema_migrations_owner_only_truncate BEFORE TRUNCATE ON nv_schema_migrations
  FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();

-- The evidence chain is appended to by the service and rewritten by nobody.
-- Only the removal of a retired scope's rows, an operator's decision made as
-- the owner, takes anything out of it.
CREATE TRIGGER nv_evidence_chain_owner_only BEFORE UPDATE OR DELETE ON nv_evidence_chain
  FOR EACH ROW EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_evidence_chain_owner_only_truncate BEFORE TRUNCATE ON nv_evidence_chain
  FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();

-- The key a provider's own ids derive for a connection, as the service works
-- it out (providerIdentityKey): the SHA-256 of the same canonical JSON, key
-- for key. Null for a connection of any other shape. The two are held equal
-- by test/runtime-role-postgres.test.js; neither may change alone.
CREATE FUNCTION nv_identity_derived_key(provider text, authority text, connection text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN connection ~ '^account:[1-9][0-9]{0,15}$' THEN
      encode(sha256(convert_to(format(
        '{"authority":%s,"domain":"nv-alpha-provider-identity/account/v1","provider":%s,"providerAccountId":%s}',
        to_json(authority)::text, to_json(provider)::text, split_part(connection, ':', 2)), 'UTF8')), 'hex')
    WHEN connection ~ '^app:[1-9][0-9]{0,15}:[1-9][0-9]{0,15}:[1-9][0-9]{0,15}$' THEN
      encode(sha256(convert_to(format(
        '{"authMethod":"github-app","authority":%s,"authorizedById":%s,"domain":"nv-provider-identity/github-app-connection/v1","installationAccountId":%s,"installationId":%s,"provider":%s}',
        to_json(authority)::text, split_part(connection, ':', 4), split_part(connection, ':', 3), split_part(connection, ':', 2),
        to_json(provider)::text), 'UTF8')), 'hex')
  END
$$;

-- A scope's connection is its subject's own, whoever writes the row: a
-- connection could otherwise name one account and be bound to another.
-- For the service's role the rest follows. It issues a scope to the principal
-- that signs in, and it takes a key the migration held where the account's
-- own provider id derives that key. Everything else about a scope is a
-- decision, and a decision is the owner's: holding, retiring, releasing a key
-- that no provider id derives, undoing an operator's hold.
CREATE FUNCTION nv_identity_scopes_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.state = 'owned' AND NOT (
       NEW.connection = 'account:' || NEW.subject
       OR (NEW.connection ~ '^app:[0-9]+:[0-9]+:[0-9]+$' AND split_part(NEW.connection, ':', 4) = NEW.subject)) THEN
    RAISE EXCEPTION 'NV_IDENTITY_CONNECTION: a scope''s connection is its own subject''s' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF nv_role_owns_directory() THEN RETURN NEW; END IF;
  IF NEW.state <> 'owned' OR NEW.basis <> 'provider-id'
     OR (TG_OP = 'UPDATE' AND (OLD.state <> 'held' OR OLD.basis <> 'migration')) THEN
    RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: a decision about a scope is made by the role that owns the directory'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NEW.scope_key IS DISTINCT FROM nv_identity_derived_key(NEW.provider, NEW.authority, NEW.connection) THEN
    IF TG_OP = 'UPDATE' THEN
      RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: held history is released by the service only where the account''s own provider id derives its key'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF EXISTS (SELECT 1 FROM nv_identity_scope_rows(NEW.scope_key) kept WHERE kept.row_count > 0) THEN
      RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: a scope the service issues has nothing kept under it'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER nv_identity_scopes_decision BEFORE INSERT OR UPDATE ON nv_identity_scopes
  FOR EACH ROW EXECUTE FUNCTION nv_identity_scopes_decision();

-- A principal's status and its session epoch change by decision only. The
-- service creates a principal and never changes one.
CREATE FUNCTION nv_identity_principals_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF nv_role_owns_directory() THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: a principal is suspended, restored, closed or signed out by the role that owns the directory'
    USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER nv_identity_principals_decision BEFORE UPDATE ON nv_identity_principals
  FOR EACH ROW EXECUTE FUNCTION nv_identity_principals_decision();

-- The record says who acted. The service writes as itself, so it cannot write
-- an operator's decision, or the migration's, into the record.
CREATE FUNCTION nv_identity_events_actor() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.actor = 'service' OR nv_role_owns_directory() THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: the service records what it did as the service'
    USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER nv_identity_events_actor BEFORE INSERT ON nv_identity_events
  FOR EACH ROW EXECUTE FUNCTION nv_identity_events_actor();

-- The removal of a retired scope's rows is run by the owner alone. The rule
-- is in the function and not in who may call it: a backup carries no
-- privileges, so a restore gives the call back to every role. The function is
-- 034's, with the rule at its head and nothing else changed.
CREATE OR REPLACE FUNCTION nv_identity_scope_purge(key text) RETURNS TABLE(table_name text, row_count bigint)
LANGUAGE plpgsql AS $$
DECLARE source record; removed bigint;
BEGIN
  IF NOT nv_role_owns_directory() THEN
    RAISE EXCEPTION 'NV_OWNER_ONLY: the rows of a retired scope are removed by the role that owns the directory'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  PERFORM 1 FROM nv_identity_scopes WHERE scope_key = key AND state = 'retired' FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NV_IDENTITY_PURGE_STATE: only the rows of a retired scope are removed' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  -- What is kept is counted before any of it is removed. A row that hangs
  -- from another goes with it, so a count taken as each table is emptied
  -- would say nothing was kept where everything was.
  RETURN QUERY SELECT counted.table_name, counted.row_count FROM nv_identity_scope_rows(key) counted
                WHERE counted.table_name NOT LIKE 'nv\_alpha\_%';
  FOR source IN
    SELECT c.oid::regclass AS relation, nv_identity_key_column(c.oid::regclass) AS field
      FROM pg_class c
     WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p')
       AND c.relname LIKE 'nv\_%' AND c.relname NOT LIKE 'nv\_identity\_%' AND c.relname NOT LIKE 'nv\_alpha\_%'
       AND nv_identity_key_column(c.oid::regclass) IS NOT NULL
     ORDER BY c.relname
  LOOP
    EXECUTE format('DELETE FROM %s WHERE %I = $1', source.relation, source.field) USING key;
  END LOOP;
  DELETE FROM nv_evidence_chain WHERE repo_key = 'safety:' || key OR repo_key LIKE '%:' || key;
  GET DIAGNOSTICS removed = ROW_COUNT;
  table_name := 'nv_evidence_chain'; row_count := removed;
  RETURN NEXT;
END $$;

-- Every function of the schema reads the schema's own tables, whatever the
-- session's search path says. A session that may create temporary tables
-- could otherwise put one of its own in front of a table a rule reads, and
-- the rule would read that.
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
