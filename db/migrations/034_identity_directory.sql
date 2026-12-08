-- Who an account is, kept by the database rather than computed from a name.
--
-- A principal is the application's own subject. An external identity binds a
-- provider's immutable subject to one principal. A scope is the unit that owns
-- kept state: the 64-hex identity key every kept row already carries. A scope
-- is owned by one principal, held by nobody, or retired.
--
-- Nothing here reads a login to decide ownership. Every key that exists before
-- this migration is registered as held: the database cannot tell a key computed
-- from an immutable id from one computed from a name, and a history nobody can
-- be shown to own is not handed to anybody.
LOCK TABLE nv_sessions IN ACCESS EXCLUSIVE MODE;

CREATE TABLE nv_identity_principals (
  principal_id uuid PRIMARY KEY,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'closed')),
  session_epoch bigint NOT NULL DEFAULT 0 CHECK (session_epoch >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  status_changed_at timestamptz NOT NULL DEFAULT now()
);

-- The login is what the provider last called the subject. It is shown, and it
-- identifies nobody: the key is the subject the provider never reassigns.
CREATE TABLE nv_external_identities (
  provider text NOT NULL CHECK (provider ~ '^[a-z][a-z0-9-]{0,31}$'),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255)
    CHECK (provider <> 'github' OR subject ~ '^[1-9][0-9]{0,18}$'),
  principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  login text NOT NULL CHECK (length(login) BETWEEN 1 AND 255),
  linked_at timestamptz NOT NULL DEFAULT now(),
  seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (provider, authority, subject),
  UNIQUE (provider, authority, subject, principal_id)
);
CREATE INDEX nv_external_identities_principal_idx ON nv_external_identities(principal_id);

-- basis says how the scope came to its state: issued to or proven for a
-- provider id, decided by an operator, registered by this migration, or closed
-- with its principal. An owned scope names the provider subject it belongs to,
-- and that subject must be bound to the same principal.
CREATE TABLE nv_identity_scopes (
  scope_key text PRIMARY KEY CHECK (scope_key ~ '^[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('owned', 'held', 'retired')),
  origin text NOT NULL CHECK (origin IN ('issued', 'legacy')),
  basis text NOT NULL CHECK (basis IN ('provider-id', 'operator', 'migration', 'closure')),
  principal_id uuid REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  provider text,
  authority text,
  subject text,
  connection text CHECK (connection IS NULL OR length(connection) BETWEEN 1 AND 255),
  created_at timestamptz NOT NULL DEFAULT now(),
  state_changed_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((state = 'owned') = (principal_id IS NOT NULL)),
  CHECK ((state = 'owned') = (provider IS NOT NULL AND authority IS NOT NULL AND subject IS NOT NULL AND connection IS NOT NULL)),
  CHECK (state <> 'owned' OR basis IN ('provider-id', 'operator')),
  CHECK (state <> 'held' OR basis IN ('migration', 'operator')),
  CHECK (state <> 'retired' OR basis IN ('operator', 'closure')),
  FOREIGN KEY (provider, authority, subject, principal_id)
    REFERENCES nv_external_identities(provider, authority, subject, principal_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX nv_identity_scopes_connection_idx
  ON nv_identity_scopes(principal_id, provider, authority, connection) WHERE state = 'owned';
CREATE INDEX nv_identity_scopes_state_idx ON nv_identity_scopes(state, state_changed_at);

-- A principal that signed in under a name whose earlier history is held.
-- It is what an operator reads before deciding. It grants nothing.
CREATE TABLE nv_identity_scope_claims (
  scope_key text NOT NULL REFERENCES nv_identity_scopes(scope_key) ON DELETE RESTRICT,
  principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  basis text NOT NULL CHECK (basis IN ('login')),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  sightings integer NOT NULL DEFAULT 1 CHECK (sightings >= 1),
  PRIMARY KEY (scope_key, principal_id)
);

CREATE TABLE nv_identity_events (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  kind text NOT NULL CHECK (kind ~ '^[a-z][a-z-]*(\.[a-z-]+)+$'),
  actor text NOT NULL CHECK (length(actor) BETWEEN 1 AND 128),
  principal_id uuid,
  scope_key text CHECK (scope_key IS NULL OR scope_key ~ '^[0-9a-f]{64}$'),
  detail jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX nv_identity_events_principal_idx ON nv_identity_events(principal_id, seq) WHERE principal_id IS NOT NULL;
CREATE INDEX nv_identity_events_scope_idx ON nv_identity_events(scope_key, seq) WHERE scope_key IS NOT NULL;

CREATE FUNCTION nv_identity_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'NV_IDENTITY_IMMUTABLE: % on % is refused', TG_OP, TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END $$;

CREATE TRIGGER nv_identity_events_append_only BEFORE UPDATE OR DELETE ON nv_identity_events
  FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();
CREATE TRIGGER nv_identity_events_no_truncate BEFORE TRUNCATE ON nv_identity_events
  FOR EACH STATEMENT EXECUTE FUNCTION nv_identity_refuse();
CREATE TRIGGER nv_identity_principals_no_delete BEFORE DELETE ON nv_identity_principals
  FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();
CREATE TRIGGER nv_external_identities_no_delete BEFORE DELETE ON nv_external_identities
  FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();
CREATE TRIGGER nv_identity_scopes_no_delete BEFORE DELETE ON nv_identity_scopes
  FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();
CREATE TRIGGER nv_identity_scope_claims_no_delete BEFORE DELETE ON nv_identity_scope_claims
  FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();

-- A principal is active or suspended in turn, and closed once. Leaving active
-- starts a new session epoch, so a session issued before it is no longer current.
CREATE FUNCTION nv_identity_principals_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.principal_id <> OLD.principal_id OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'NV_IDENTITY_IMMUTABLE: a principal keeps its id' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.session_epoch < OLD.session_epoch THEN
    RAISE EXCEPTION 'NV_IDENTITY_EPOCH: a session epoch only advances' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.status <> OLD.status THEN
    IF OLD.status = 'closed' THEN
      RAISE EXCEPTION 'NV_IDENTITY_CLOSED: a closed principal stays closed' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    NEW.status_changed_at := now();
    IF OLD.status = 'active' THEN
      NEW.session_epoch := greatest(NEW.session_epoch, OLD.session_epoch + 1);
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER nv_identity_principals_guard BEFORE UPDATE ON nv_identity_principals
  FOR EACH ROW EXECUTE FUNCTION nv_identity_principals_guard();

-- What a principal can no longer use is taken from it in the same transaction:
-- the sessions that carry its scopes when it stops being active or its epoch
-- advances, an invitation's among them, and its scopes when it closes.
CREATE FUNCTION nv_identity_principals_enforce() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status = 'closed' AND OLD.status <> 'closed' THEN
    UPDATE nv_identity_scopes SET state = 'retired', basis = 'closure'
     WHERE principal_id = NEW.principal_id AND state = 'owned';
  END IF;
  IF NEW.session_epoch > OLD.session_epoch THEN
    DELETE FROM nv_sessions
     WHERE identity_keys && ARRAY(SELECT scope_key FROM nv_identity_scopes WHERE principal_id = NEW.principal_id AND state = 'owned');
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER nv_identity_principals_enforce AFTER UPDATE ON nv_identity_principals
  FOR EACH ROW EXECUTE FUNCTION nv_identity_principals_enforce();

CREATE FUNCTION nv_external_identities_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.provider, NEW.authority, NEW.subject, NEW.principal_id, NEW.linked_at)
     IS DISTINCT FROM (OLD.provider, OLD.authority, OLD.subject, OLD.principal_id, OLD.linked_at) THEN
    RAISE EXCEPTION 'NV_IDENTITY_IMMUTABLE: a provider subject stays with its principal' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER nv_external_identities_guard BEFORE UPDATE ON nv_external_identities
  FOR EACH ROW EXECUTE FUNCTION nv_external_identities_guard();

-- A scope starts owned or held. Held becomes owned or retired, owned becomes
-- held or retired, and retired is final. One owner never passes a scope
-- straight to another: it is held in between, which ends its sessions.
CREATE FUNCTION nv_identity_scopes_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.state = 'retired' THEN
      RAISE EXCEPTION 'NV_IDENTITY_SCOPE_STATE: a scope starts owned or held' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.scope_key <> OLD.scope_key OR NEW.origin <> OLD.origin OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'NV_IDENTITY_IMMUTABLE: a scope keeps its key and origin' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF OLD.state = 'retired' THEN
    RAISE EXCEPTION 'NV_IDENTITY_SCOPE_STATE: a retired scope stays retired' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF OLD.state = 'owned' AND NEW.state = 'owned' AND
     (NEW.principal_id, NEW.provider, NEW.authority, NEW.subject, NEW.connection)
     IS DISTINCT FROM (OLD.principal_id, OLD.provider, OLD.authority, OLD.subject, OLD.connection) THEN
    RAISE EXCEPTION 'NV_IDENTITY_SCOPE_STATE: an owned scope is held before it has another owner' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.state <> OLD.state THEN
    NEW.state_changed_at := now();
  END IF;
  IF NEW.state <> 'owned' THEN
    NEW.principal_id := NULL; NEW.provider := NULL; NEW.authority := NULL; NEW.subject := NULL; NEW.connection := NULL;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER nv_identity_scopes_guard BEFORE INSERT OR UPDATE ON nv_identity_scopes
  FOR EACH ROW EXECUTE FUNCTION nv_identity_scopes_guard();

CREATE FUNCTION nv_identity_scopes_enforce() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state = 'owned' AND NEW.state <> 'owned' THEN
    DELETE FROM nv_sessions WHERE identity_keys && ARRAY[OLD.scope_key];
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER nv_identity_scopes_enforce AFTER UPDATE ON nv_identity_scopes
  FOR EACH ROW EXECUTE FUNCTION nv_identity_scopes_enforce();

-- The principals a standard session was issued to. Only a release that asks
-- the directory can name them, so a session written by an earlier release,
-- which cannot, is refused whatever the state of the scope it carries.
ALTER TABLE nv_sessions ADD COLUMN principal_ids uuid[] NOT NULL DEFAULT '{}';

-- A standard session row carries only the keys of scopes that are owned by an
-- active principal the row names. An invitation session is its tester's,
-- through the alpha's own tables, and may carry keys the directory has never
-- seen or has only registered; it may not carry one a decision stands
-- against: a scope an operator holds, a retired scope, or the scope of a
-- principal that is not active. The rows are share-locked while they are
-- checked, so a scope or a principal changing at the same moment is seen by
-- one of the two.
CREATE FUNCTION nv_sessions_scope_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE usable text[];
BEGIN
  IF cardinality(NEW.identity_keys) = 0 THEN
    RETURN NEW;
  END IF;
  PERFORM 1 FROM nv_identity_scopes WHERE scope_key = ANY(NEW.identity_keys) FOR SHARE;
  PERFORM 1 FROM nv_identity_principals
    WHERE principal_id IN (SELECT principal_id FROM nv_identity_scopes WHERE scope_key = ANY(NEW.identity_keys))
      FOR SHARE;
  IF NEW.session_key_hash IS NOT NULL THEN
    IF EXISTS (
      SELECT 1 FROM nv_identity_scopes scope
        LEFT JOIN nv_identity_principals principal ON principal.principal_id = scope.principal_id
       WHERE scope.scope_key = ANY(NEW.identity_keys)
         AND (scope.state = 'retired'
              OR (scope.state = 'held' AND scope.basis <> 'migration')
              OR (scope.state = 'owned' AND principal.status <> 'active'))
    ) THEN
      RAISE EXCEPTION 'NV_SESSION_SCOPE_UNOWNED: a session may not carry a scope a decision stands against' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  SELECT coalesce(array_agg(scope.scope_key), '{}') INTO usable
    FROM nv_identity_scopes scope
    JOIN nv_identity_principals principal ON principal.principal_id = scope.principal_id
   WHERE scope.scope_key = ANY(NEW.identity_keys) AND scope.state = 'owned' AND principal.status = 'active'
     AND scope.principal_id = ANY(NEW.principal_ids);
  IF NOT (NEW.identity_keys <@ usable) THEN
    RAISE EXCEPTION 'NV_SESSION_SCOPE_UNOWNED: a session may carry only scopes owned by an active principal it names' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER nv_sessions_scope_guard BEFORE INSERT OR UPDATE OF identity_keys, session_key_hash, principal_ids ON nv_sessions
  FOR EACH ROW EXECUTE FUNCTION nv_sessions_scope_guard();

-- How many rows each table keeps under a key, for an operator deciding about a
-- scope. It reads counts, never the rows.
-- The column a table keeps its rows' key in. Nearly every table names it
-- identity_key. A decision about a finding, and the record of it, are kept
-- under the key of whoever made it, in a column of another name: their effect
-- is read by that key, and a tester's removal has always taken them with it.
CREATE FUNCTION nv_identity_key_column(target regclass) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT a.attname::text
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
   WHERE a.attrelid = target AND a.atttypid = 'text'::regtype AND NOT a.attisdropped
     AND (a.attname = 'identity_key'
          OR (c.relname = 'nv_code_audit_triage' AND a.attname = 'decided_by_key')
          OR (c.relname = 'nv_code_audit_triage_events' AND a.attname = 'actor_key'))
   ORDER BY a.attname = 'identity_key' DESC
   LIMIT 1
$$;

-- Whether a row of a table is kept under a key, written as a condition on the
-- alias given, with the key as $1. A table that carries the key answers by it.
-- A table that does not is kept under the key where its row hangs from a row
-- that is, by a reference that removes it with what it refers to. A table
-- neither is true of keeps nothing under any key, and the answer is null.
CREATE FUNCTION nv_identity_scope_condition(target regclass, alias text, depth integer DEFAULT 0) RETURNS text
LANGUAGE plpgsql STABLE AS $$
DECLARE reference record; parts text[] := '{}'; above text := 'p' || depth; pairs text; inner_condition text;
  own text := nv_identity_key_column(target);
BEGIN
  IF own IS NOT NULL THEN
    RETURN format('%I.%I = $1', alias, own);
  END IF;
  IF depth >= 8 THEN RETURN NULL; END IF;
  FOR reference IN
    SELECT c.confrelid::regclass AS upper_table, c.conkey, c.confkey
      FROM pg_constraint c
     WHERE c.contype = 'f' AND c.conrelid = target AND c.confdeltype = 'c' AND c.confrelid <> target
     ORDER BY c.conname
  LOOP
    inner_condition := nv_identity_scope_condition(reference.upper_table, above, depth + 1);
    CONTINUE WHEN inner_condition IS NULL;
    SELECT string_agg(format('%I.%I = %I.%I', above, upper_column.attname, alias, lower_column.attname), ' AND ' ORDER BY pair.place)
      INTO pairs
      FROM unnest(reference.conkey, reference.confkey) WITH ORDINALITY AS pair(lower_number, upper_number, place)
      JOIN pg_attribute lower_column ON lower_column.attrelid = target AND lower_column.attnum = pair.lower_number
      JOIN pg_attribute upper_column ON upper_column.attrelid = reference.upper_table AND upper_column.attnum = pair.upper_number;
    parts := parts || format('EXISTS (SELECT 1 FROM %s %I WHERE %s AND %s)', reference.upper_table, above, pairs, inner_condition);
  END LOOP;
  IF cardinality(parts) = 0 THEN RETURN NULL; END IF;
  RETURN '(' || array_to_string(parts, ' OR ') || ')';
END $$;

CREATE FUNCTION nv_identity_scope_rows(key text) RETURNS TABLE(table_name text, row_count bigint)
LANGUAGE plpgsql STABLE AS $$
DECLARE source record; kept text;
BEGIN
  FOR source IN
    SELECT c.oid::regclass AS relation, c.relname::text AS name
      FROM pg_class c
     WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p')
       AND c.relname LIKE 'nv\_%' AND c.relname NOT LIKE 'nv\_identity\_%'
     ORDER BY c.relname
  LOOP
    kept := nv_identity_scope_condition(source.relation, 'kept');
    CONTINUE WHEN kept IS NULL;
    RETURN QUERY EXECUTE format('SELECT %L::text, count(*) FROM %s kept WHERE %s', source.name, source.relation, kept) USING key;
  END LOOP;
END $$;

-- How many records name a key as the one who acted: a repository's governance
-- records, which are the repository's and are kept with it, not under the key.
CREATE FUNCTION nv_identity_scope_mentions(key text) RETURNS TABLE(table_name text, column_name text, row_count bigint)
LANGUAGE plpgsql STABLE AS $$
DECLARE source record;
BEGIN
  FOR source IN
    SELECT c.table_name::text AS name, c.column_name::text AS field
      FROM information_schema.columns c
     WHERE c.table_schema = current_schema() AND c.column_name LIKE '%\_identity\_key' AND c.data_type = 'text'
       AND c.table_name LIKE 'nv\_%' AND c.table_name NOT LIKE 'nv\_alpha\_%' AND c.table_name NOT LIKE 'nv\_identity\_%'
     ORDER BY c.table_name, c.column_name
  LOOP
    RETURN QUERY EXECUTE format('SELECT %L::text, %L::text, count(*) FROM %I WHERE %I = $1', source.name, source.field, source.name, source.field) USING key;
  END LOOP;
END $$;

-- The rows kept under a retired scope, removed: from every table that keeps
-- rows under the key, and the evidence chains kept for it. Only a retired
-- scope's rows are removed. A repository's records that name the key stay:
-- they are the repository's. The alpha's tables are the alpha's to clean. What
-- was removed is answered by table, for the record of the decision.
CREATE FUNCTION nv_identity_scope_purge(key text) RETURNS TABLE(table_name text, row_count bigint)
LANGUAGE plpgsql AS $$
DECLARE source record; removed bigint;
BEGIN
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

-- The keys a principal has acted under: the scopes it owns, the scopes it was
-- issued or given, and the scopes kept under a login it has signed in with.
CREATE VIEW nv_identity_actor_keys AS
  SELECT principal_id, scope_key FROM nv_identity_scopes WHERE principal_id IS NOT NULL
  UNION
  SELECT principal_id, scope_key FROM nv_identity_scope_claims
  UNION
  SELECT principal_id, scope_key FROM nv_identity_events
   WHERE kind IN ('scope.issued', 'scope.released') AND principal_id IS NOT NULL AND scope_key IS NOT NULL;

-- Whether two keys may be one person's. A rule that keeps a person from
-- deciding their own request asks this, so that a new key for the same person
-- does not undo it. A claim is enough to answer yes: it can only refuse.
-- Nothing is ever granted by this answer.
CREATE FUNCTION nv_identity_same_actor(one text, other text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT one = other OR EXISTS (
    SELECT 1 FROM nv_identity_actor_keys first
      JOIN nv_identity_actor_keys second ON second.principal_id = first.principal_id
     WHERE first.scope_key = one AND second.scope_key = other)
$$;

-- Whether records kept before the directory are held for the principal that
-- owns a scope: it has signed in under the login they were kept under, and no
-- operator has decided about them yet. Until one does, the safeguards those
-- records may hold are unknown, and are taken to be on.
CREATE FUNCTION nv_identity_records_held(key text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM nv_identity_scopes own
      JOIN nv_identity_scope_claims claim ON claim.principal_id = own.principal_id
      JOIN nv_identity_scopes held ON held.scope_key = claim.scope_key AND held.state = 'held'
     WHERE own.scope_key = key AND own.state = 'owned')
$$;

-- Every key already in use becomes a held scope, except one an invitation
-- tester is bound to, which the alpha's own tables own: a key rows are kept
-- under, and a key a repository's records name as the one who acted, since a
-- person's drafts, exports and exceptions are read by it. A decision about a
-- finding is kept under the key of whoever made it. The standard sessions
-- go: each carries an account no principal is bound to, and a session cannot
-- outlive the identity it was issued under.
DO $legacy$
DECLARE source record;
BEGIN
  FOR source IN
    SELECT c.table_name::text AS name, c.column_name::text AS field
      FROM information_schema.columns c
     WHERE c.table_schema = current_schema() AND c.data_type = 'text'
       AND (c.column_name = 'identity_key' OR c.column_name LIKE '%\_identity\_key'
            OR (c.table_name = 'nv_code_audit_triage' AND c.column_name = 'decided_by_key')
            OR (c.table_name = 'nv_code_audit_triage_events' AND c.column_name = 'actor_key'))
       AND c.table_name LIKE 'nv\_%' AND c.table_name NOT LIKE 'nv\_alpha\_%' AND c.table_name NOT LIKE 'nv\_identity\_%'
  LOOP
    EXECUTE format($register$
      INSERT INTO nv_identity_scopes(scope_key, state, origin, basis)
      SELECT DISTINCT kept.%2$I, 'held', 'legacy', 'migration'
        FROM %1$I kept
       WHERE kept.%2$I ~ '^[0-9a-f]{64}$'
         AND NOT EXISTS (SELECT 1 FROM nv_alpha_provider_bindings bound WHERE bound.identity_key = kept.%2$I)
      ON CONFLICT (scope_key) DO NOTHING
    $register$, source.name, source.field);
  END LOOP;
END $legacy$;

INSERT INTO nv_identity_scopes(scope_key, state, origin, basis)
SELECT DISTINCT carried.key, 'held', 'legacy', 'migration'
  FROM nv_sessions session CROSS JOIN LATERAL unnest(session.identity_keys) AS carried(key)
 WHERE session.session_key_hash IS NULL AND carried.key ~ '^[0-9a-f]{64}$'
   AND NOT EXISTS (SELECT 1 FROM nv_alpha_provider_bindings bound WHERE bound.identity_key = carried.key)
ON CONFLICT (scope_key) DO NOTHING;

INSERT INTO nv_identity_events(kind, actor, scope_key, detail)
SELECT 'scope.held', 'migration:034', scope_key, '{"basis":"migration"}'::jsonb
  FROM nv_identity_scopes ORDER BY scope_key;

WITH ended AS (DELETE FROM nv_sessions WHERE session_key_hash IS NULL RETURNING 1)
INSERT INTO nv_identity_events(kind, actor, detail)
SELECT 'sessions.revoked', 'migration:034', jsonb_build_object('basis', 'migration', 'sessions', count(*)) FROM ended;
