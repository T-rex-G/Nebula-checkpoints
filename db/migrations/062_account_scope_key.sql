-- NX-9 (ADR-130): the service issues a scope without reading the earlier
-- product's tables.
--
-- An account's first sign-in makes its scope, and the rule for that (035)
-- counted the rows kept under the new key in 26 tables of the earlier product,
-- as the role that signs it in. So the service held rights on tables that
-- nothing in it reads or writes, and without them nobody new could sign in.
--
-- The count answered one question: is this the key of a history that is not the
-- account's? For an account of today the key itself answers it. The database
-- works the key out from the provider's own ids, as it did for the accounts of
-- the earlier product, and no row of theirs is kept under a key of this kind.
--
-- Nothing is taken away: no row, table, column, index or trigger. Two functions
-- are replaced. The earlier product's tables stay as they are, for the owner of
-- the schema. An operator's decision goes on ending the earlier sessions that
-- carry a scope, and the removal of a retired scope's rows goes on removing
-- them from those tables (034, 035): both are made as the owner.

-- The key a provider's own ids derive for a connection, as the service works it
-- out: an account of today (accountScopeKey), and the two kinds the earlier
-- product had. Null for a connection of any other shape. The two sides are held
-- equal by test/runtime-role-postgres.test.js; neither may change alone.
CREATE OR REPLACE FUNCTION nv_identity_derived_key(provider text, authority text, connection text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN connection ~ '^account:user_[A-Za-z0-9]{1,64}$' THEN
      encode(sha256(convert_to(format(
        '{"authority":%s,"domain":"nv-account-scope/v1","provider":%s,"subject":%s}',
        to_json(authority)::text, to_json(provider)::text, to_json(split_part(connection, ':', 2))::text), 'UTF8')), 'hex')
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

-- 035's rule, with one thing changed: what the service may issue is said by the
-- key and by the directory, and no longer by a count of rows. It issues the key
-- that the account's own ids derive. Where that key is not the account's to use,
-- because an operator retired it or gave it to somebody else, it issues a new
-- one, which has no history. Any other key is refused, and so is one that the
-- directory knows already, by its primary key: 034 registered every key that
-- rows were kept under, but for those an invited tester was bound to.
CREATE OR REPLACE FUNCTION nv_identity_scopes_decision() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE derived text;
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
  derived := nv_identity_derived_key(NEW.provider, NEW.authority, NEW.connection);
  IF NEW.scope_key IS DISTINCT FROM derived THEN
    IF TG_OP = 'UPDATE' THEN
      RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: held history is released by the service only where the account''s own provider id derives its key'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM nv_identity_scopes own
                    WHERE own.scope_key = derived AND (own.state = 'retired' OR own.principal_id <> NEW.principal_id)) THEN
      RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: a scope the service issues is under the key the account''s own ids derive, or a new one where that key is not the account''s to use'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  RETURN NEW;
END $$;

-- A function that is replaced loses its search path. Each reads the schema's
-- own tables, whatever the session's path says (035).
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

-- The runtime role holds nothing on the earlier product's tables from here on
-- (role-grants.ts). Run its statements after this file: before it, they take
-- away what a first sign-in still reads. Until they have run, a server of this
-- release says that its role may do too much, and is not ready.
