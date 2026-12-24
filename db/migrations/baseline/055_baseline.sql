-- A new database's schema in one file: what 001 to 055 make together.
--
-- The runner (apps/api/src/platform/persistence/migrations.ts) applies it only
-- where there is nothing yet, and records it as 055_baseline; 056 and what
-- follows it come next. A database that 001 began goes on with the files one
-- directory up and never meets this one.
--
-- test/migrations-baseline-postgres.test.js holds the two ways to one catalog.
-- Why a rule is as it is stands in the migration that made it. A table's unique
-- and foreign keys are made in the order those files make them: a row that
-- breaks two is refused by the name of the first. One row is left out: 034 records that it
-- ended the sessions of before it, and here are none.
-- Applied, this file is as unchangeable as any migration.

-- Functions come first, for tables and policies call them, and some name tables that are not there yet.
SET LOCAL check_function_bodies = off;

-- Governance.

CREATE FUNCTION nv_governance_reject_history_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Nebulaverse-X governance history is append-only';
END;
$$;

CREATE FUNCTION nv_governance_enqueue_lifecycle_event() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO nv_governance_event_outbox(source_kind,source_seq,source_id,scope_key,event_type,occurred_at)
  VALUES('lifecycle',NEW.seq,NEW.event_id,NEW.scope_key,NEW.event_type,NEW.created_at)
  ON CONFLICT DO NOTHING;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_governance_enqueue_policy_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO nv_governance_event_outbox(source_kind,source_seq,source_id,scope_key,event_type,occurred_at)
  VALUES('runtime-decision',NEW.seq,NEW.mutation_id,NEW.scope_key,'policy.decision.' || NEW.enforcement_outcome,NEW.created_at)
  ON CONFLICT DO NOTHING;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_governance_delivery_uuid(webhook uuid, event_number bigint) RETURNS uuid LANGUAGE sql IMMUTABLE AS $$
  SELECT (substr(value,1,8) || '-' || substr(value,9,4) || '-4' || substr(value,14,3) || '-8' || substr(value,18,3) || '-' || substr(value,21,12))::uuid
  FROM (SELECT md5(webhook::text || ':' || event_number::text) AS value) source;
$$;

CREATE FUNCTION nv_governance_enqueue_webhook_deliveries() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO nv_governance_webhook_deliveries(delivery_id,webhook_id,event_seq,status,attempt_count,next_attempt_at,created_at,updated_at)
  SELECT nv_governance_delivery_uuid(w.webhook_id,NEW.event_seq),w.webhook_id,NEW.event_seq,'pending',0,NEW.created_at,NEW.created_at,NEW.created_at
    FROM nv_governance_webhooks w
   WHERE w.scope_key=NEW.scope_key AND w.enabled=true AND w.deleted_at IS NULL
     AND w.event_types @> to_jsonb(ARRAY[NEW.event_type]::text[])
  ON CONFLICT DO NOTHING;
  RETURN NEW;
END;
$$;

-- The closed alpha: who came in, and what is kept or removed of them.

CREATE FUNCTION nv_alpha_provider_session_owner_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM nv_alpha_provider_session_ownership existing
     WHERE existing.session_key_hash=NEW.session_key_hash
       AND existing.tester_id<>NEW.tester_id
  ) THEN
    RAISE EXCEPTION 'Provider session belongs to another alpha tester';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_cohort_metadata_purge_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  boundary timestamptz;
BEGIN
  IF OLD.metadata_purged_at IS NOT NULL THEN
    IF NEW IS DISTINCT FROM OLD THEN
      RAISE EXCEPTION 'Purged alpha cohort metadata is immutable';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.metadata_purged_at IS NULL THEN
    RETURN NEW;
  END IF;

  SELECT purge_after INTO boundary
    FROM nv_alpha_cohort_retention
   WHERE cohort_key='public-alpha-17';
  IF boundary IS NULL
     OR current_timestamp<boundary
     OR NEW.metadata_purged_at<boundary THEN
    RAISE EXCEPTION 'Alpha cohort metadata cannot be purged before its boundary';
  END IF;

  IF TG_TABLE_NAME='nv_alpha_invites' THEN
    IF NEW.invite_id IS DISTINCT FROM OLD.invite_id
       OR NEW.secret_digest IS NOT NULL
       OR NEW.tester_label IS NOT NULL
       OR NEW.repository_scopes IS NOT NULL
       OR NEW.terms_version IS NOT NULL
       OR NEW.created_at IS NOT NULL
       OR NEW.expires_at IS NOT NULL
       OR NEW.redeemed_at IS NOT NULL
       OR NEW.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'Alpha invite metadata purge is incomplete';
    END IF;
  ELSIF TG_TABLE_NAME='nv_alpha_testers' THEN
    IF NEW.tester_id IS DISTINCT FROM OLD.tester_id
       OR NEW.invite_id IS DISTINCT FROM OLD.invite_id
       OR NEW.tester_label IS NOT NULL
       OR NEW.repository_scopes IS NOT NULL
       OR NEW.terms_version IS NOT NULL
       OR NEW.terms_accepted_at IS NOT NULL
       OR NEW.created_at IS NOT NULL
       OR NEW.revoked_at IS NOT NULL
       OR NEW.revocation_reason IS NOT NULL THEN
      RAISE EXCEPTION 'Alpha tester metadata purge is incomplete';
    END IF;
  ELSE
    RAISE EXCEPTION 'Alpha cohort metadata purge target is invalid';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_privacy_reject_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Nebulaverse-X alpha privacy evidence is immutable';
END;
$$;

CREATE FUNCTION nv_alpha_cleanup_manifest_require_task() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM nv_alpha_cleanup_tasks task
    WHERE task.manifest_id=NEW.manifest_id
      AND task.tester_id=NEW.tester_id
      AND task.identity_key=NEW.identity_key
      AND task.provider=NEW.provider
      AND task.resource_type=NEW.resource_type
      AND task.resource_key_hash=NEW.resource_key_hash
  ) THEN
    RAISE EXCEPTION 'Alpha cleanup manifest item requires one matching task';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_cleanup_tasks_monotonic_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Alpha cleanup tasks cannot be deleted';
  END IF;
  IF NEW.cleanup_id<>OLD.cleanup_id
     OR NEW.manifest_id<>OLD.manifest_id
     OR NEW.tester_id<>OLD.tester_id
     OR NEW.identity_key<>OLD.identity_key
     OR NEW.provider<>OLD.provider
     OR NEW.resource_type<>OLD.resource_type
     OR NEW.resource_key_hash<>OLD.resource_key_hash
     OR NEW.created_at<>OLD.created_at THEN
    RAISE EXCEPTION 'Alpha cleanup task identity is immutable';
  END IF;
  IF OLD.status='verified' AND (
       NEW.status<>'verified'
       OR NEW.reason_code<>OLD.reason_code
       OR NEW.verified_at<>OLD.verified_at
     ) THEN
    RAISE EXCEPTION 'Verified alpha cleanup cannot be changed';
  END IF;
  IF OLD.status='failed' AND NEW.status='pending' THEN
    RAISE EXCEPTION 'Failed alpha cleanup cannot return to pending';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_provider_bindings_monotonic_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Alpha provider bindings cannot be deleted';
  END IF;
  IF NEW.tester_id<>OLD.tester_id
     OR NEW.identity_key<>OLD.identity_key
     OR NEW.provider<>OLD.provider
     OR NEW.authority<>OLD.authority
     OR NEW.connected_at<>OLD.connected_at
     OR (OLD.disconnected_at IS NOT NULL
         AND NEW.disconnected_at IS DISTINCT FROM OLD.disconnected_at) THEN
    RAISE EXCEPTION 'Alpha provider binding lifecycle is monotonic';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_provider_session_ownership_monotonic_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Alpha provider session ownership cannot be deleted';
  END IF;
  IF NEW.session_key_hash<>OLD.session_key_hash
     OR NEW.tester_id<>OLD.tester_id
     OR NEW.identity_key<>OLD.identity_key
     OR NEW.provider<>OLD.provider
     OR NEW.claimed_at<>OLD.claimed_at
     OR (OLD.released_at IS NOT NULL
         AND NEW.released_at IS DISTINCT FROM OLD.released_at) THEN
    RAISE EXCEPTION 'Alpha provider session ownership is monotonic';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_provider_webhook_ownership_monotonic_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Alpha provider webhook ownership cannot be deleted';
  END IF;
  IF NEW.tester_id<>OLD.tester_id
     OR NEW.identity_key<>OLD.identity_key
     OR NEW.provider<>OLD.provider
     OR NEW.resource_key_hash<>OLD.resource_key_hash
     OR NEW.claimed_at<>OLD.claimed_at
     OR (OLD.released_at IS NOT NULL
         AND NEW.released_at IS DISTINCT FROM OLD.released_at) THEN
    RAISE EXCEPTION 'Alpha provider webhook ownership is monotonic';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_deletion_requests_monotonic_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'Alpha deletion requests cannot be deleted';
  END IF;
  IF NEW.request_id<>OLD.request_id
     OR NEW.tester_id<>OLD.tester_id
     OR NEW.requested_at<>OLD.requested_at
     OR OLD.status='complete'
     OR (OLD.status='requested' AND NEW.status<>'complete') THEN
    RAISE EXCEPTION 'Alpha deletion request lifecycle is monotonic';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_audit_purge_authorizations_must_clear() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM nv_alpha_audit_purge_authorizations purge_auth
     WHERE purge_auth.tester_id=NEW.tester_id
       AND purge_auth.record_kind=NEW.record_kind
       AND purge_auth.record_hash=NEW.record_hash
  ) THEN
    RAISE EXCEPTION 'Alpha audit purge authorization must be transaction-local';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION nv_alpha_governance_audit_purge_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' AND EXISTS (
    SELECT 1
      FROM nv_alpha_audit_purge_authorizations purge_auth
      JOIN nv_alpha_deletion_requests request
        ON request.tester_id=purge_auth.tester_id
       AND request.status='requested'
      JOIN nv_alpha_retained_integrity retained
        ON retained.tester_id_hash=purge_auth.tester_id_hash
       AND retained.record_kind=purge_auth.record_kind
       AND retained.record_hash=purge_auth.record_hash
       AND retained.previous_hash=purge_auth.previous_hash
       AND retained.payload_hash=purge_auth.payload_hash
     WHERE purge_auth.record_kind='governance-audit'
       AND purge_auth.identity_key=OLD.actor_identity_key
       AND purge_auth.record_hash=OLD.record_hash
       AND purge_auth.previous_hash=OLD.previous_hash
       AND purge_auth.payload_hash=OLD.details_hash
  ) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'Nebulaverse-X governance history is append-only';
END;
$$;

CREATE FUNCTION nv_alpha_governance_decision_purge_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE' AND EXISTS (
    SELECT 1
      FROM nv_alpha_audit_purge_authorizations purge_auth
      JOIN nv_alpha_deletion_requests request
        ON request.tester_id=purge_auth.tester_id
       AND request.status='requested'
      JOIN nv_alpha_retained_integrity retained
        ON retained.tester_id_hash=purge_auth.tester_id_hash
       AND retained.record_kind=purge_auth.record_kind
       AND retained.record_hash=purge_auth.record_hash
       AND retained.previous_hash=purge_auth.previous_hash
       AND retained.payload_hash=purge_auth.payload_hash
     WHERE purge_auth.record_kind='governance-decision'
       AND purge_auth.identity_key=OLD.actor_identity_key
       AND purge_auth.record_hash=OLD.record_hash
       AND purge_auth.previous_hash=OLD.previous_hash
       AND purge_auth.payload_hash=OLD.decision_hash
  ) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'Nebulaverse-X governance history is append-only';
END;
$$;

CREATE FUNCTION nv_alpha_governance_export_retention_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='DELETE'
     AND OLD.created_at<=current_timestamp - interval '30 days'
     AND EXISTS (
       SELECT 1 FROM nv_alpha_provider_bindings binding
        WHERE binding.identity_key=OLD.actor_identity_key
     ) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'Nebulaverse-X governance history is append-only';
END;
$$;

-- The identity directory: principals, their provider accounts, and the scopes that records are kept under.

CREATE FUNCTION nv_identity_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'NV_IDENTITY_IMMUTABLE: % on % is refused', TG_OP, TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END $$;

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

CREATE FUNCTION nv_external_identities_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.provider, NEW.authority, NEW.subject, NEW.principal_id, NEW.linked_at)
     IS DISTINCT FROM (OLD.provider, OLD.authority, OLD.subject, OLD.principal_id, OLD.linked_at) THEN
    RAISE EXCEPTION 'NV_IDENTITY_IMMUTABLE: a provider subject stays with its principal' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END $$;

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

CREATE FUNCTION nv_identity_scopes_enforce() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state = 'owned' AND NEW.state <> 'owned' THEN
    DELETE FROM nv_sessions WHERE identity_keys && ARRAY[OLD.scope_key];
  END IF;
  RETURN NULL;
END $$;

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

CREATE FUNCTION nv_identity_scope_condition(target regclass, alias text, depth integer DEFAULT 0) RETURNS text LANGUAGE plpgsql STABLE AS $_$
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
END $_$;

CREATE FUNCTION nv_identity_scope_rows(key text) RETURNS TABLE(table_name text, row_count bigint) LANGUAGE plpgsql STABLE AS $$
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

CREATE FUNCTION nv_identity_scope_mentions(key text) RETURNS TABLE(table_name text, column_name text, row_count bigint) LANGUAGE plpgsql STABLE AS $_$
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
END $_$;

CREATE FUNCTION nv_identity_scope_purge(key text) RETURNS TABLE(table_name text, row_count bigint) LANGUAGE plpgsql AS $_$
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
END $_$;

CREATE FUNCTION nv_identity_same_actor(one text, other text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT one = other OR EXISTS (
    SELECT 1 FROM nv_identity_actor_keys first
      JOIN nv_identity_actor_keys second ON second.principal_id = first.principal_id
     WHERE first.scope_key = one AND second.scope_key = other)
$$;

CREATE FUNCTION nv_identity_records_held(key text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM nv_identity_scopes own
      JOIN nv_identity_scope_claims claim ON claim.principal_id = own.principal_id
      JOIN nv_identity_scopes held ON held.scope_key = claim.scope_key AND held.state = 'held'
     WHERE own.scope_key = key AND own.state = 'owned')
$$;

-- What only the role that owns the directory may do.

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

CREATE FUNCTION nv_identity_derived_key(provider text, authority text, connection text) RETURNS text LANGUAGE sql IMMUTABLE AS $_$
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
$_$;

CREATE FUNCTION nv_identity_scopes_decision() RETURNS trigger LANGUAGE plpgsql AS $_$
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
END $_$;

CREATE FUNCTION nv_identity_principals_decision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF nv_role_owns_directory() THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: a principal is suspended, restored, closed or signed out by the role that owns the directory'
    USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE FUNCTION nv_identity_events_actor() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.actor = 'service' OR nv_role_owns_directory() THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'NV_IDENTITY_OPERATOR_ONLY: the service records what it did as the service'
    USING ERRCODE = 'insufficient_privilege';
END $$;

-- Workspaces and their sessions.

CREATE FUNCTION nv_request_principal() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('nv.request_principal', true), '')::uuid
$$;

CREATE FUNCTION nv_account_workspaces_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'NV_WORKSPACE_IMMUTABLE: % keeps what it was made with', TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END $$;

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

CREATE FUNCTION nv_account_sessions_end() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.session_epoch > OLD.session_epoch OR NEW.status <> 'active' THEN
    DELETE FROM nv_account_sessions WHERE principal_id = NEW.principal_id;
  END IF;
  RETURN NULL;
END $$;

CREATE FUNCTION nv_account_sessions_lineage_kept() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'NV_ACCOUNT_SESSION_LINEAGE: a session keeps the lineage it was written with' USING ERRCODE = 'integrity_constraint_violation';
END $$;

CREATE FUNCTION nv_asset_scope(workspace uuid) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT current_setting('nv.asset_scope', true) = 'system'
      OR EXISTS (SELECT 1 FROM nv_account_workspace_members m
                  WHERE m.workspace_id = workspace AND m.principal_id = nv_request_principal())
$$;

CREATE FUNCTION nv_principal_standing_lock() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('nv.principal-standing'), hashtext(OLD.principal_id::text));
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END $$;

-- The runner makes the record of migrations; who may change it is said here.

CREATE TRIGGER nv_schema_migrations_owner_only BEFORE INSERT OR UPDATE OR DELETE ON nv_schema_migrations
  FOR EACH ROW EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_schema_migrations_owner_only_truncate BEFORE TRUNCATE ON nv_schema_migrations
  FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();

-- Provider sessions, webhooks, events, snapshots and the evidence chain.

CREATE TABLE nv_sessions (
  sid text PRIMARY KEY,
  data text NOT NULL,
  identity_keys text[] NOT NULL DEFAULT '{}',
  updated timestamptz DEFAULT now(),
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  session_key_hash text CHECK (session_key_hash IS NULL OR session_key_hash ~ '^[0-9a-f]{64}$'),
  principal_ids uuid[] NOT NULL DEFAULT '{}'
);
CREATE UNIQUE INDEX nv_sessions_alpha_session_key_hash_unique ON nv_sessions (session_key_hash) WHERE session_key_hash IS NOT NULL;
CREATE INDEX nv_sessions_identity_keys_idx ON nv_sessions USING gin (identity_keys);
CREATE TRIGGER nv_sessions_scope_guard BEFORE INSERT OR UPDATE OF identity_keys, session_key_hash, principal_ids ON nv_sessions
  FOR EACH ROW EXECUTE FUNCTION nv_sessions_scope_guard();

CREATE TABLE nv_security_state (
  identity_key text PRIMARY KEY,
  state jsonb NOT NULL DEFAULT '{}',
  updated timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE nv_webhooks (
  hook_id text PRIMARY KEY,
  provider text NOT NULL,
  owner text NOT NULL,
  repo text NOT NULL,
  identity_key text NOT NULL,
  secret_enc text NOT NULL,
  provider_hook_id bigint,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  alpha_resource_key_hash text CHECK (alpha_resource_key_hash IS NULL OR alpha_resource_key_hash ~ '^[0-9a-f]{64}$'),
  UNIQUE (provider, owner, repo, identity_key)
);
CREATE UNIQUE INDEX nv_webhooks_alpha_resource_key_hash_unique ON nv_webhooks (alpha_resource_key_hash) WHERE alpha_resource_key_hash IS NOT NULL;

CREATE TABLE nv_intelligence_events (
  event_id text PRIMARY KEY,
  provider text NOT NULL,
  owner text NOT NULL,
  repo text NOT NULL,
  identity_key text NOT NULL DEFAULT '',
  event_type text NOT NULL,
  action text NOT NULL DEFAULT '',
  actor text NOT NULL DEFAULT '',
  target_type text NOT NULL DEFAULT '',
  target_id text NOT NULL DEFAULT '',
  ref text NOT NULL DEFAULT '',
  before_sha text NOT NULL DEFAULT '',
  after_sha text NOT NULL DEFAULT '',
  severity text NOT NULL DEFAULT 'normal',
  risk_score integer NOT NULL DEFAULT 0,
  reasons jsonb NOT NULL DEFAULT '[]',
  summary text NOT NULL DEFAULT '',
  paths jsonb NOT NULL DEFAULT '[]',
  metadata jsonb NOT NULL DEFAULT '{}',
  delivery_id text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX nv_intelligence_events_identity_repo_time_idx ON nv_intelligence_events (identity_key, provider, owner, repo, created_at DESC);
CREATE INDEX nv_intelligence_events_repo_time_idx ON nv_intelligence_events (provider, owner, repo, created_at DESC);

CREATE TABLE nv_recovery_snapshots (
  snapshot_id text PRIMARY KEY,
  provider text NOT NULL,
  owner text NOT NULL,
  repo text NOT NULL,
  identity_key text NOT NULL,
  snapshot jsonb NOT NULL,
  signature text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX nv_recovery_snapshots_repo_time_idx ON nv_recovery_snapshots (provider, owner, repo, created_at DESC);

CREATE TABLE nv_evidence_chain (
  seq bigserial PRIMARY KEY,
  repo_key text NOT NULL,
  kind text NOT NULL,
  record_id text NOT NULL,
  previous_hash text NOT NULL,
  record_hash text NOT NULL,
  payload_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX nv_evidence_chain_repo_seq_idx ON nv_evidence_chain (repo_key, seq);
CREATE TRIGGER nv_evidence_chain_owner_only BEFORE UPDATE OR DELETE ON nv_evidence_chain FOR EACH ROW EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_evidence_chain_owner_only_truncate BEFORE TRUNCATE ON nv_evidence_chain FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();

-- The GitHub App.

CREATE TABLE nv_github_app_installations (
  identity_key text NOT NULL,
  installation_id bigint NOT NULL,
  account_login text NOT NULL,
  account_id bigint NOT NULL,
  account_type text NOT NULL,
  authorized_by_login text NOT NULL,
  authorized_by_id bigint NOT NULL,
  repository_selection text NOT NULL CHECK (repository_selection IN ('all', 'selected')),
  permissions jsonb NOT NULL DEFAULT '{}',
  status text NOT NULL DEFAULT 'connected' CHECK (status IN ('connected', 'suspended', 'revoked', 'disconnected')),
  suspended_at timestamptz,
  connected_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (identity_key, installation_id)
);
CREATE INDEX nv_github_app_installations_id_idx ON nv_github_app_installations (installation_id);

CREATE TABLE nv_github_app_audit (
  event_id text PRIMARY KEY,
  identity_key text NOT NULL,
  event_type text NOT NULL,
  installation_id bigint,
  details jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX nv_github_app_audit_identity_time_idx ON nv_github_app_audit (identity_key, created_at DESC);

-- Governance: policies and their versions, reviews, activations, decisions, exceptions, and who is told.

CREATE TABLE nv_governance_policies (
  policy_id uuid PRIMARY KEY,
  scope_key text NOT NULL,
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  authority text NOT NULL,
  owner text NOT NULL,
  repo text NOT NULL,
  policy_key text NOT NULL CHECK (policy_key ~ '^[a-z][a-z0-9._-]{1,63}$'),
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  created_by_identity_key text NOT NULL CHECK (created_by_identity_key ~ '^[0-9a-f]{64}$'),
  created_by_login text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  archived_at timestamptz
);
CREATE INDEX nv_governance_policies_archived_idx ON nv_governance_policies (scope_key, archived_at DESC) WHERE archived_at IS NOT NULL;
CREATE UNIQUE INDEX nv_governance_policies_id_scope_key_idx ON nv_governance_policies (policy_id, scope_key);
CREATE UNIQUE INDEX nv_governance_policies_live_key_idx ON nv_governance_policies (scope_key, policy_key) WHERE archived_at IS NULL;
CREATE INDEX nv_governance_policies_scope_idx ON nv_governance_policies (scope_key, created_at DESC);

CREATE TABLE nv_governance_policy_versions (
  version_id uuid PRIMARY KEY,
  policy_id uuid NOT NULL REFERENCES nv_governance_policies(policy_id) ON DELETE RESTRICT,
  version_number integer NOT NULL CHECK (version_number > 0),
  document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
  document_hash text NOT NULL CHECK (document_hash ~ '^[0-9a-f]{64}$'),
  authored_by_identity_key text NOT NULL CHECK (authored_by_identity_key ~ '^[0-9a-f]{64}$'),
  authored_by_login text NOT NULL,
  required_approvals smallint NOT NULL CHECK (required_approvals BETWEEN 1 AND 5),
  disallow_author_approval boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (policy_id, version_number),
  UNIQUE (policy_id, document_hash),
  UNIQUE (policy_id, version_id)
);
CREATE INDEX nv_governance_versions_policy_time_idx ON nv_governance_policy_versions (policy_id, version_number DESC, created_at DESC);
CREATE TRIGGER nv_governance_policy_versions_immutable BEFORE UPDATE OR DELETE ON nv_governance_policy_versions
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_policy_versions_immutable_truncate BEFORE TRUNCATE ON nv_governance_policy_versions
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_review_assignments (
  assignment_id uuid PRIMARY KEY,
  policy_id uuid NOT NULL,
  version_id uuid NOT NULL,
  reviewer_identity_key text NOT NULL CHECK (reviewer_identity_key ~ '^[0-9a-f]{64}$'),
  reviewer_login text NOT NULL CHECK (length(reviewer_login) BETWEEN 1 AND 200),
  reviewer_access_level smallint NOT NULL CHECK (reviewer_access_level IN (40, 50)),
  reviewer_provider_role text NOT NULL CHECK (length(reviewer_provider_role) BETWEEN 1 AND 120),
  authorization_source text NOT NULL CHECK (length(authorization_source) BETWEEN 1 AND 120),
  authorization_fetched_at timestamptz NOT NULL,
  authorization_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_governance_review_assignments_check CHECK (authorization_expires_at > authorization_fetched_at),
  UNIQUE (version_id, reviewer_identity_key),
  UNIQUE (assignment_id, version_id, reviewer_identity_key),
  FOREIGN KEY (policy_id, version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT
);
CREATE INDEX nv_governance_review_assignments_version_time_idx ON nv_governance_review_assignments (version_id, created_at, assignment_id);
CREATE TRIGGER nv_governance_review_assignments_immutable BEFORE UPDATE OR DELETE ON nv_governance_review_assignments
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_review_assignments_immutable_truncate BEFORE TRUNCATE ON nv_governance_review_assignments
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_approvals (
  approval_id uuid PRIMARY KEY,
  version_id uuid NOT NULL REFERENCES nv_governance_policy_versions(version_id) ON DELETE RESTRICT,
  decision text NOT NULL CHECK (decision IN ('approve', 'reject')),
  actor_identity_key text NOT NULL CHECK (actor_identity_key ~ '^[0-9a-f]{64}$'),
  actor_login text NOT NULL,
  rationale text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  assignment_id uuid,
  reviewer_access_level smallint,
  reviewer_provider_role text,
  authorization_source text,
  authorization_fetched_at timestamptz,
  authorization_expires_at timestamptz,
  CONSTRAINT nv_governance_approvals_review_evidence_check CHECK (assignment_id IS NULL OR (
    reviewer_access_level IN (40, 50) AND length(reviewer_provider_role) BETWEEN 1 AND 120
    AND length(authorization_source) BETWEEN 1 AND 120 AND authorization_fetched_at IS NOT NULL
    AND authorization_expires_at IS NOT NULL AND authorization_expires_at > authorization_fetched_at)),
  UNIQUE (version_id, actor_identity_key),
  CONSTRAINT nv_governance_approvals_assignment_fk FOREIGN KEY (assignment_id, version_id, actor_identity_key)
    REFERENCES nv_governance_review_assignments(assignment_id, version_id, reviewer_identity_key) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX nv_governance_approvals_assignment_once_idx ON nv_governance_approvals (assignment_id) WHERE assignment_id IS NOT NULL;
CREATE INDEX nv_governance_approvals_version_time_idx ON nv_governance_approvals (version_id, created_at);
CREATE TRIGGER nv_governance_approvals_immutable BEFORE UPDATE OR DELETE ON nv_governance_approvals
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_approvals_immutable_truncate BEFORE TRUNCATE ON nv_governance_approvals
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_policy_heads (
  policy_id uuid PRIMARY KEY REFERENCES nv_governance_policies(policy_id) ON DELETE RESTRICT,
  active_version_id uuid,
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (policy_id, active_version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT
);

CREATE TABLE nv_governance_activations (
  activation_id uuid PRIMARY KEY,
  policy_id uuid NOT NULL REFERENCES nv_governance_policies(policy_id) ON DELETE RESTRICT,
  version_id uuid NOT NULL,
  previous_version_id uuid,
  action text NOT NULL CHECK (action IN ('activate', 'rollback', 'deactivate')),
  expected_revision bigint NOT NULL CHECK (expected_revision >= 0),
  resulting_revision bigint NOT NULL,
  actor_identity_key text NOT NULL CHECK (actor_identity_key ~ '^[0-9a-f]{64}$'),
  actor_login text NOT NULL,
  reason text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_governance_activations_check CHECK (resulting_revision = expected_revision + 1),
  CONSTRAINT nv_governance_activations_deactivate_check CHECK (action <> 'deactivate' OR previous_version_id = version_id),
  FOREIGN KEY (policy_id, version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT,
  FOREIGN KEY (policy_id, previous_version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX nv_governance_activations_policy_identity_idx ON nv_governance_activations (policy_id, activation_id);
CREATE INDEX nv_governance_activations_policy_time_idx ON nv_governance_activations (policy_id, created_at DESC, activation_id DESC);
CREATE INDEX nv_governance_activations_version_idx ON nv_governance_activations (policy_id, version_id);
CREATE TRIGGER nv_governance_activations_immutable BEFORE UPDATE OR DELETE ON nv_governance_activations
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_activations_immutable_truncate BEFORE TRUNCATE ON nv_governance_activations
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_audit (
  seq bigserial UNIQUE,
  event_id uuid PRIMARY KEY,
  scope_key text NOT NULL,
  policy_id uuid NOT NULL REFERENCES nv_governance_policies(policy_id) ON DELETE RESTRICT,
  version_id uuid,
  event_type text NOT NULL,
  actor_identity_key text NOT NULL CHECK (actor_identity_key ~ '^[0-9a-f]{64}$'),
  actor_login text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(details) = 'object'),
  details_hash text NOT NULL CHECK (details_hash ~ '^[0-9a-f]{64}$'),
  previous_hash text NOT NULL,
  record_hash text NOT NULL CHECK (record_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (policy_id, version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX nv_governance_audit_policy_record_hash_idx ON nv_governance_audit (policy_id, record_hash);
CREATE INDEX nv_governance_audit_policy_time_idx ON nv_governance_audit (policy_id, seq);
CREATE TRIGGER nv_governance_audit_event_outbox AFTER INSERT ON nv_governance_audit
  FOR EACH ROW EXECUTE FUNCTION nv_governance_enqueue_lifecycle_event();
CREATE TRIGGER nv_governance_audit_immutable BEFORE UPDATE OR DELETE ON nv_governance_audit
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_governance_audit_purge_guard();
CREATE TRIGGER nv_governance_audit_immutable_truncate BEFORE TRUNCATE ON nv_governance_audit
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_policy_drafts (
  draft_id uuid PRIMARY KEY,
  policy_id uuid NOT NULL REFERENCES nv_governance_policies(policy_id) ON DELETE RESTRICT,
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  document jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
  document_hash text NOT NULL CHECK (document_hash ~ '^[0-9a-f]{64}$'),
  authored_by_identity_key text NOT NULL CHECK (authored_by_identity_key ~ '^[0-9a-f]{64}$'),
  authored_by_login text NOT NULL,
  required_approvals smallint NOT NULL CHECK (required_approvals BETWEEN 1 AND 5),
  disallow_author_approval boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_governance_active_draft_per_author UNIQUE (policy_id, authored_by_identity_key)
);
CREATE INDEX nv_governance_drafts_policy_time_idx ON nv_governance_policy_drafts (policy_id, updated_at DESC, draft_id DESC);

CREATE TABLE nv_governance_version_withdrawals (
  version_id uuid PRIMARY KEY,
  policy_id uuid NOT NULL,
  scope_key text NOT NULL,
  actor_identity_key text NOT NULL CHECK (actor_identity_key ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (policy_id, version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT,
  FOREIGN KEY (policy_id, scope_key) REFERENCES nv_governance_policies(policy_id, scope_key) ON DELETE RESTRICT
);
CREATE TRIGGER nv_governance_version_withdrawals_immutable BEFORE UPDATE OR DELETE ON nv_governance_version_withdrawals
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_version_withdrawals_immutable_truncate BEFORE TRUNCATE ON nv_governance_version_withdrawals
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_idempotency (
  scope_key text NOT NULL,
  actor_identity_key text NOT NULL CHECK (actor_identity_key ~ '^[0-9a-f]{64}$'),
  operation text NOT NULL CHECK (operation ~ '^[a-z][a-z0-9._-]{2,99}$'),
  idempotency_key_hash text NOT NULL CHECK (idempotency_key_hash ~ '^[0-9a-f]{64}$'),
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  response_body jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (scope_key, actor_identity_key, operation, idempotency_key_hash)
);
CREATE INDEX nv_governance_idempotency_created_idx ON nv_governance_idempotency (created_at);

CREATE TABLE nv_governance_activation_evidence (
  activation_id uuid PRIMARY KEY,
  policy_id uuid NOT NULL REFERENCES nv_governance_policies(policy_id) ON DELETE RESTRICT,
  version_id uuid NOT NULL,
  scope_key text NOT NULL,
  simulation_schema_version smallint NOT NULL CHECK (simulation_schema_version = 1),
  simulation_engine_version smallint NOT NULL CHECK (simulation_engine_version > 0),
  simulation_hash text NOT NULL CHECK (simulation_hash ~ '^[0-9a-f]{64}$'),
  scenario_set_hash text NOT NULL CHECK (scenario_set_hash ~ '^[0-9a-f]{64}$'),
  result_hash text NOT NULL CHECK (result_hash ~ '^[0-9a-f]{64}$'),
  proposed_document_hash text NOT NULL CHECK (proposed_document_hash ~ '^[0-9a-f]{64}$'),
  baseline_kind text NOT NULL CHECK (baseline_kind IN ('no-policy', 'active-version')),
  baseline_version_id uuid,
  baseline_document_hash text NOT NULL CHECK (baseline_document_hash ~ '^[0-9a-f]{64}$'),
  scenario_count smallint NOT NULL CHECK (scenario_count BETWEEN 1 AND 200),
  strengthened_count smallint NOT NULL CHECK (strengthened_count BETWEEN 0 AND 200),
  relaxed_count smallint NOT NULL CHECK (relaxed_count BETWEEN 0 AND 200),
  changed_count smallint NOT NULL CHECK (changed_count BETWEEN 0 AND 200),
  rollback_source_activation_id uuid,
  actor_access_level smallint NOT NULL CHECK (actor_access_level = 50),
  actor_provider_role text NOT NULL CHECK (length(actor_provider_role) BETWEEN 1 AND 120),
  authorization_source text NOT NULL CHECK (length(authorization_source) BETWEEN 1 AND 120),
  authorization_fetched_at timestamptz NOT NULL,
  authorization_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_governance_activation_evidence_check CHECK (authorization_expires_at > authorization_fetched_at),
  CONSTRAINT nv_governance_activation_evidence_check1 CHECK (
    (baseline_kind = 'no-policy' AND baseline_version_id IS NULL) OR (baseline_kind = 'active-version' AND baseline_version_id IS NOT NULL)),
  FOREIGN KEY (policy_id, activation_id) REFERENCES nv_governance_activations(policy_id, activation_id) ON DELETE RESTRICT,
  FOREIGN KEY (policy_id, version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT,
  FOREIGN KEY (policy_id, baseline_version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT,
  FOREIGN KEY (policy_id, rollback_source_activation_id) REFERENCES nv_governance_activations(policy_id, activation_id) ON DELETE RESTRICT
);
CREATE INDEX nv_governance_activation_evidence_policy_time_idx ON nv_governance_activation_evidence (policy_id, created_at DESC, activation_id DESC);
CREATE TRIGGER nv_governance_activation_evidence_immutable BEFORE UPDATE OR DELETE ON nv_governance_activation_evidence
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_activation_evidence_immutable_truncate BEFORE TRUNCATE ON nv_governance_activation_evidence
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_policy_decisions (
  seq bigserial UNIQUE,
  decision_id uuid PRIMARY KEY,
  mutation_id uuid NOT NULL UNIQUE,
  scope_key text NOT NULL,
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  authority text NOT NULL,
  owner text NOT NULL,
  repo text NOT NULL,
  actor_identity_key text NOT NULL CHECK (actor_identity_key ~ '^[0-9a-f]{64}$'),
  actor_login text NOT NULL CHECK (length(actor_login) BETWEEN 1 AND 200),
  action text NOT NULL CHECK (action ~ '^[a-z][a-z0-9._-]{1,99}$'),
  category text NOT NULL CHECK (length(category) BETWEEN 1 AND 80),
  risk text NOT NULL CHECK (risk IN ('low', 'medium', 'high', 'critical')),
  source text NOT NULL CHECK (source IN ('active-policy-set', 'no-active-policy')),
  descriptor_hash text NOT NULL CHECK (descriptor_hash ~ '^[0-9a-f]{64}$'),
  policy_set_hash text NOT NULL CHECK (policy_set_hash ~ '^[0-9a-f]{64}$'),
  active_policy_count smallint NOT NULL CHECK (active_policy_count BETWEEN 0 AND 100),
  effective_effect text NOT NULL CHECK (effective_effect IN ('allow', 'require-approval', 'deny')),
  rollout_mode text NOT NULL CHECK (rollout_mode IN ('observe', 'warn', 'block')),
  enforcement_outcome text NOT NULL CHECK (enforcement_outcome IN ('allow', 'warn', 'block')),
  warning_codes jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(warning_codes) = 'array'),
  block_code text CHECK (block_code IS NULL OR block_code IN ('POLICY_MUTATION_BLOCKED', 'POLICY_APPROVAL_REQUIRED')),
  control_mapping jsonb NOT NULL CHECK (jsonb_typeof(control_mapping) = 'object'),
  decision jsonb NOT NULL CHECK (jsonb_typeof(decision) = 'object'),
  decision_hash text NOT NULL CHECK (decision_hash ~ '^[0-9a-f]{64}$'),
  previous_hash text NOT NULL CHECK (previous_hash = 'NV-POLICY-DECISION-GENESIS-V1' OR previous_hash ~ '^[0-9a-f]{64}$'),
  record_hash text NOT NULL CHECK (record_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_governance_policy_decisions_check CHECK ((enforcement_outcome = 'block') = (block_code IS NOT NULL)),
  CONSTRAINT nv_governance_policy_decisions_check1 CHECK (decision->>'descriptorHash' = descriptor_hash),
  CONSTRAINT nv_governance_policy_decisions_check2 CHECK (decision->>'mutationId' = mutation_id::text),
  CONSTRAINT nv_governance_policy_decisions_check3 CHECK (decision->'scope'->>'scopeKey' = scope_key),
  CONSTRAINT nv_governance_policy_decisions_check4 CHECK (decision->>'action' = action),
  CONSTRAINT nv_governance_policy_decisions_control_mapping_check1 CHECK (control_mapping->>'schemaVersion' = '1'),
  CONSTRAINT nv_governance_policy_decisions_control_mapping_check2 CHECK (control_mapping->>'status' IN ('mapped', 'partial', 'unmapped', 'unavailable')),
  CONSTRAINT nv_governance_policy_decisions_control_mapping_check3 CHECK ((control_mapping->>'mappingHash') ~ '^[0-9a-f]{64}$'),
  CONSTRAINT nv_governance_policy_decisions_decision_check1 CHECK (decision->>'schemaVersion' = '1')
);
CREATE INDEX nv_governance_policy_decisions_action_time_idx ON nv_governance_policy_decisions (action, created_at DESC);
CREATE INDEX nv_governance_policy_decisions_control_mapping_idx ON nv_governance_policy_decisions USING gin (control_mapping jsonb_path_ops);
CREATE UNIQUE INDEX nv_governance_policy_decisions_scope_record_hash_idx ON nv_governance_policy_decisions (scope_key, record_hash);
CREATE INDEX nv_governance_policy_decisions_scope_time_idx ON nv_governance_policy_decisions (scope_key, seq);
CREATE TRIGGER nv_governance_policy_decision_event_outbox AFTER INSERT ON nv_governance_policy_decisions
  FOR EACH ROW EXECUTE FUNCTION nv_governance_enqueue_policy_decision();
CREATE TRIGGER nv_governance_policy_decisions_immutable BEFORE UPDATE OR DELETE ON nv_governance_policy_decisions
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_governance_decision_purge_guard();
CREATE TRIGGER nv_governance_policy_decisions_immutable_truncate BEFORE TRUNCATE ON nv_governance_policy_decisions
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_exception_requests (
  exception_id uuid PRIMARY KEY,
  scope_key text NOT NULL,
  policy_id uuid NOT NULL,
  version_id uuid NOT NULL,
  document_hash text NOT NULL CHECK (document_hash ~ '^[0-9a-f]{64}$'),
  head_revision bigint NOT NULL CHECK (head_revision >= 0),
  kind text NOT NULL CHECK (kind IN ('exception', 'waiver')),
  action text NOT NULL CHECK (action ~ '^[a-z][a-z0-9._-]{1,99}$'),
  rule_ids jsonb NOT NULL CHECK (jsonb_typeof(rule_ids) = 'array' AND jsonb_array_length(rule_ids) BETWEEN 1 AND 50),
  target jsonb NOT NULL CHECK (jsonb_typeof(target) = 'object' AND target <> '{}' AND octet_length(target::text) <= 4096),
  target_hash text NOT NULL CHECK (target_hash ~ '^[0-9a-f]{64}$'),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 4000),
  requested_by_identity_key text NOT NULL CHECK (requested_by_identity_key ~ '^[0-9a-f]{64}$'),
  requested_by_login text NOT NULL CHECK (length(requested_by_login) BETWEEN 1 AND 200),
  authorization_access_level smallint NOT NULL CHECK (authorization_access_level IN (30, 40, 50)),
  authorization_provider_role text NOT NULL CHECK (length(authorization_provider_role) BETWEEN 1 AND 120),
  authorization_source text NOT NULL CHECK (length(authorization_source) BETWEEN 1 AND 120),
  authorization_fetched_at timestamptz NOT NULL,
  authorization_expires_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_governance_exception_requests_check CHECK (authorization_expires_at > authorization_fetched_at),
  CONSTRAINT nv_governance_exception_requests_check1 CHECK (expires_at >= created_at + interval '5 minutes'),
  CONSTRAINT nv_governance_exception_requests_check2 CHECK (expires_at <= created_at + interval '30 days'),
  UNIQUE (exception_id, policy_id, version_id),
  FOREIGN KEY (policy_id, version_id) REFERENCES nv_governance_policy_versions(policy_id, version_id) ON DELETE RESTRICT,
  FOREIGN KEY (policy_id, scope_key) REFERENCES nv_governance_policies(policy_id, scope_key) ON DELETE RESTRICT
);
CREATE INDEX nv_governance_exception_requests_runtime_idx ON nv_governance_exception_requests (scope_key, action, version_id, expires_at);
CREATE INDEX nv_governance_exception_requests_scope_time_idx ON nv_governance_exception_requests (scope_key, created_at DESC, exception_id DESC);
CREATE TRIGGER nv_governance_exception_requests_immutable BEFORE UPDATE OR DELETE ON nv_governance_exception_requests
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_exception_requests_immutable_truncate BEFORE TRUNCATE ON nv_governance_exception_requests
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_exception_events (
  event_id uuid PRIMARY KEY,
  exception_id uuid NOT NULL,
  policy_id uuid NOT NULL,
  version_id uuid NOT NULL,
  event_type text NOT NULL CHECK (event_type IN ('approve', 'reject', 'revoke')),
  actor_identity_key text NOT NULL CHECK (actor_identity_key ~ '^[0-9a-f]{64}$'),
  actor_login text NOT NULL CHECK (length(actor_login) BETWEEN 1 AND 200),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 4000),
  authorization_access_level smallint NOT NULL CHECK (authorization_access_level = 50),
  authorization_provider_role text NOT NULL CHECK (length(authorization_provider_role) BETWEEN 1 AND 120),
  authorization_source text NOT NULL CHECK (length(authorization_source) BETWEEN 1 AND 120),
  authorization_fetched_at timestamptz NOT NULL,
  authorization_expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_governance_exception_events_check CHECK (authorization_expires_at > authorization_fetched_at),
  FOREIGN KEY (exception_id, policy_id, version_id)
    REFERENCES nv_governance_exception_requests(exception_id, policy_id, version_id) ON DELETE RESTRICT
);
CREATE INDEX nv_governance_exception_events_request_time_idx ON nv_governance_exception_events (exception_id, created_at, event_id);
CREATE UNIQUE INDEX nv_governance_exception_one_decision_idx ON nv_governance_exception_events (exception_id) WHERE event_type IN ('approve', 'reject');
CREATE UNIQUE INDEX nv_governance_exception_one_revoke_idx ON nv_governance_exception_events (exception_id) WHERE event_type = 'revoke';
CREATE TRIGGER nv_governance_exception_events_immutable BEFORE UPDATE OR DELETE ON nv_governance_exception_events
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_exception_events_immutable_truncate BEFORE TRUNCATE ON nv_governance_exception_events
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_event_outbox (
  event_seq bigserial PRIMARY KEY,
  source_kind text NOT NULL CHECK (source_kind IN ('lifecycle', 'runtime-decision')),
  source_seq bigint NOT NULL CHECK (source_seq > 0),
  source_id uuid NOT NULL,
  scope_key text NOT NULL,
  event_type text NOT NULL CHECK (event_type IN (
    'policy.created', 'draft.created', 'draft.updated', 'version.created', 'reviewer.assigned', 'approval.recorded',
    'policy.activated', 'policy.rolled-back', 'exception.requested', 'exception.approved', 'exception.rejected', 'exception.revoked',
    'policy.decision.allow', 'policy.decision.warn', 'policy.decision.block',
    'policy.deactivated', 'policy.archived', 'policy.restored', 'draft.discarded', 'version.withdrawn')),
  occurred_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (source_kind, source_id),
  UNIQUE (source_kind, source_seq)
);
CREATE INDEX nv_governance_event_outbox_scope_seq_idx ON nv_governance_event_outbox (scope_key, event_seq);
CREATE INDEX nv_governance_event_outbox_type_time_idx ON nv_governance_event_outbox (event_type, occurred_at DESC);
CREATE TRIGGER nv_governance_event_outbox_immutable BEFORE UPDATE OR DELETE ON nv_governance_event_outbox
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_event_outbox_immutable_truncate BEFORE TRUNCATE ON nv_governance_event_outbox
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_event_webhook_deliveries AFTER INSERT ON nv_governance_event_outbox
  FOR EACH ROW EXECUTE FUNCTION nv_governance_enqueue_webhook_deliveries();

CREATE TABLE nv_governance_notification_preferences (
  scope_key text NOT NULL,
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  enabled boolean NOT NULL DEFAULT true,
  event_types jsonb NOT NULL CHECK (jsonb_typeof(event_types) = 'array' AND jsonb_array_length(event_types) <= 32),
  last_read_seq bigint NOT NULL DEFAULT 0 CHECK (last_read_seq >= 0),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (scope_key, identity_key)
);

CREATE TABLE nv_governance_webhooks (
  webhook_id uuid PRIMARY KEY,
  scope_key text NOT NULL,
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  authority text NOT NULL,
  owner text NOT NULL,
  repo text NOT NULL,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  endpoint_url text NOT NULL CHECK (length(endpoint_url) BETWEEN 1 AND 2000),
  event_types jsonb NOT NULL CHECK (jsonb_typeof(event_types) = 'array' AND jsonb_array_length(event_types) BETWEEN 1 AND 32),
  enabled boolean NOT NULL DEFAULT true,
  secret_salt text NOT NULL CHECK (secret_salt ~ '^[0-9a-f]{64}$'),
  secret_version integer NOT NULL DEFAULT 1 CHECK (secret_version BETWEEN 1 AND 1000000),
  created_by_identity_key text NOT NULL CHECK (created_by_identity_key ~ '^[0-9a-f]{64}$'),
  created_by_login text NOT NULL CHECK (length(created_by_login) BETWEEN 1 AND 200),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz
);
CREATE INDEX nv_governance_webhooks_scope_idx ON nv_governance_webhooks (scope_key, created_at) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX nv_governance_webhooks_scope_name_idx ON nv_governance_webhooks (scope_key, lower(name)) WHERE deleted_at IS NULL;

CREATE TABLE nv_governance_webhook_deliveries (
  delivery_id uuid PRIMARY KEY,
  webhook_id uuid NOT NULL REFERENCES nv_governance_webhooks(webhook_id) ON DELETE RESTRICT,
  event_seq bigint NOT NULL REFERENCES nv_governance_event_outbox(event_seq) ON DELETE RESTRICT,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivering', 'retry', 'delivered', 'dead-letter')),
  attempt_count smallint NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  lease_until timestamptz,
  last_status_code integer CHECK (last_status_code IS NULL OR last_status_code BETWEEN 100 AND 599),
  last_error_code text CHECK (last_error_code IS NULL OR last_error_code ~ '^[A-Z][A-Z0-9_]{2,99}$'),
  delivered_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (webhook_id, event_seq)
);
CREATE INDEX nv_governance_webhook_deliveries_due_idx ON nv_governance_webhook_deliveries (next_attempt_at, delivery_id)
  WHERE status IN ('pending', 'retry', 'delivering');
CREATE INDEX nv_governance_webhook_deliveries_webhook_time_idx ON nv_governance_webhook_deliveries (webhook_id, created_at DESC, delivery_id DESC);

CREATE TABLE nv_governance_webhook_attempts (
  attempt_id uuid PRIMARY KEY,
  delivery_id uuid NOT NULL REFERENCES nv_governance_webhook_deliveries(delivery_id) ON DELETE RESTRICT,
  attempt_number smallint NOT NULL CHECK (attempt_number BETWEEN 1 AND 5),
  event_hash text NOT NULL CHECK (event_hash ~ '^[0-9a-f]{64}$'),
  request_timestamp timestamptz NOT NULL,
  signature_hash text NOT NULL CHECK (signature_hash ~ '^[0-9a-f]{64}$'),
  result text NOT NULL CHECK (result IN ('delivered', 'retry', 'dead-letter')),
  status_code integer CHECK (status_code IS NULL OR status_code BETWEEN 100 AND 599),
  error_code text CHECK (error_code IS NULL OR error_code ~ '^[A-Z][A-Z0-9_]{2,99}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (delivery_id, attempt_number)
);
CREATE INDEX nv_governance_webhook_attempts_delivery_idx ON nv_governance_webhook_attempts (delivery_id, attempt_number);
CREATE TRIGGER nv_governance_webhook_attempts_immutable BEFORE UPDATE OR DELETE ON nv_governance_webhook_attempts
  FOR EACH ROW EXECUTE FUNCTION nv_governance_reject_history_mutation();
CREATE TRIGGER nv_governance_webhook_attempts_immutable_truncate BEFORE TRUNCATE ON nv_governance_webhook_attempts
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

CREATE TABLE nv_governance_exports (
  export_id uuid PRIMARY KEY,
  scope_key text NOT NULL,
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  authority text NOT NULL,
  owner text NOT NULL,
  repo text NOT NULL,
  actor_identity_key text NOT NULL CHECK (actor_identity_key ~ '^[0-9a-f]{64}$'),
  actor_login text NOT NULL CHECK (length(actor_login) BETWEEN 1 AND 200),
  idempotency_key_hash text NOT NULL CHECK (idempotency_key_hash ~ '^[0-9a-f]{64}$'),
  request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
  export_format text NOT NULL CHECK (export_format IN ('json', 'csv')),
  after_event_seq bigint NOT NULL CHECK (after_event_seq >= 0),
  through_event_seq bigint,
  record_count integer NOT NULL CHECK (record_count BETWEEN 0 AND 1000),
  content_hash text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  manifest jsonb NOT NULL CHECK (jsonb_typeof(manifest) = 'object' AND manifest->>'schemaVersion' = '1'),
  signature jsonb NOT NULL CHECK (jsonb_typeof(signature) = 'object' AND signature->>'algorithm' = 'hmac-sha256'),
  content text NOT NULL CHECK (octet_length(content) <= 4194304),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_governance_exports_check CHECK (through_event_seq IS NULL OR through_event_seq > after_event_seq)
);
CREATE UNIQUE INDEX nv_governance_exports_idempotency_idx ON nv_governance_exports (scope_key, actor_identity_key, idempotency_key_hash);
CREATE INDEX nv_governance_exports_scope_time_idx ON nv_governance_exports (scope_key, created_at DESC, export_id DESC);
CREATE TRIGGER nv_governance_exports_immutable BEFORE UPDATE OR DELETE ON nv_governance_exports
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_governance_export_retention_guard();
CREATE TRIGGER nv_governance_exports_immutable_truncate BEFORE TRUNCATE ON nv_governance_exports
  FOR EACH STATEMENT EXECUTE FUNCTION nv_governance_reject_history_mutation();

-- The closed alpha: invitations, testers, what they own at a provider, and its removal.

CREATE TABLE nv_alpha_invites (
  invite_id text PRIMARY KEY CHECK (invite_id ~ '^[0-9a-z]{20,40}$'),
  secret_digest text CHECK (secret_digest ~ '^[0-9a-f]{64}$'),
  tester_label text CHECK (length(tester_label) BETWEEN 1 AND 120),
  repository_scopes text[],
  terms_version text CHECK (terms_version ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}(\.[1-9][0-9]*)?$'),
  created_at timestamptz DEFAULT now(),
  expires_at timestamptz,
  redeemed_at timestamptz,
  revoked_at timestamptz,
  metadata_purged_at timestamptz,
  CONSTRAINT nv_alpha_invites_check CHECK (expires_at > created_at),
  CONSTRAINT nv_alpha_invites_repository_scopes_card_check CHECK (cardinality(repository_scopes) BETWEEN 0 AND 20)
);
CREATE INDEX nv_alpha_invites_expiry_idx ON nv_alpha_invites (expires_at, invite_id) WHERE redeemed_at IS NULL;
CREATE TRIGGER nv_alpha_invites_metadata_purge BEFORE UPDATE ON nv_alpha_invites
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_cohort_metadata_purge_guard();

CREATE TABLE nv_alpha_testers (
  tester_id uuid PRIMARY KEY,
  invite_id text NOT NULL UNIQUE REFERENCES nv_alpha_invites(invite_id) ON DELETE RESTRICT,
  tester_label text CHECK (length(tester_label) BETWEEN 1 AND 120),
  repository_scopes text[] CHECK (cardinality(repository_scopes) BETWEEN 1 AND 20),
  terms_version text CHECK (terms_version ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}(\.[1-9][0-9]*)?$'),
  terms_accepted_at timestamptz,
  created_at timestamptz DEFAULT now(),
  revoked_at timestamptz,
  revocation_reason text DEFAULT '' CHECK (length(revocation_reason) <= 240),
  metadata_purged_at timestamptz,
  UNIQUE (invite_id, tester_id)
);
CREATE INDEX nv_alpha_testers_revocation_idx ON nv_alpha_testers (revoked_at, tester_id);
CREATE TRIGGER nv_alpha_testers_metadata_purge BEFORE UPDATE ON nv_alpha_testers
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_cohort_metadata_purge_guard();

CREATE TABLE nv_alpha_sessions (
  session_id text PRIMARY KEY CHECK (session_id ~ '^[A-Za-z0-9_-]{43}$'),
  tester_id uuid NOT NULL REFERENCES nv_alpha_testers(tester_id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CONSTRAINT nv_alpha_sessions_check CHECK (expires_at > created_at),
  CONSTRAINT nv_alpha_sessions_check1 CHECK (last_seen_at >= created_at),
  CONSTRAINT nv_alpha_sessions_check2 CHECK (last_seen_at <= expires_at)
);
CREATE INDEX nv_alpha_sessions_expiry_idx ON nv_alpha_sessions (expires_at, session_id);
CREATE INDEX nv_alpha_sessions_last_seen_idx ON nv_alpha_sessions (last_seen_at, session_id);
CREATE INDEX nv_alpha_sessions_tester_idx ON nv_alpha_sessions (tester_id, expires_at DESC);

CREATE TABLE nv_alpha_redemption_locks (
  ip_hash text PRIMARY KEY CHECK (ip_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz NOT NULL,
  failed_count integer NOT NULL CHECK (failed_count BETWEEN 0 AND 1000),
  locked_until timestamptz
);
CREATE INDEX nv_alpha_redemption_locks_expiry_idx ON nv_alpha_redemption_locks (window_started_at, locked_until, ip_hash);

CREATE TABLE nv_alpha_provider_bindings (
  tester_id uuid NOT NULL REFERENCES nv_alpha_testers(tester_id) ON DELETE RESTRICT,
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  connected_at timestamptz NOT NULL DEFAULT now(),
  disconnected_at timestamptz,
  CONSTRAINT nv_alpha_provider_bindings_authority_check1 CHECK (authority ~ '^[a-z0-9]([a-z0-9.-]{0,253}[a-z0-9])?(:[1-9][0-9]{0,4})?$'),
  CONSTRAINT nv_alpha_provider_bindings_check CHECK (disconnected_at IS NULL OR disconnected_at >= connected_at),
  PRIMARY KEY (tester_id, identity_key, provider)
);
CREATE INDEX nv_alpha_provider_bindings_identity_idx ON nv_alpha_provider_bindings (identity_key, tester_id, provider) WHERE disconnected_at IS NULL;
CREATE TRIGGER nv_alpha_provider_bindings_monotonic BEFORE UPDATE OR DELETE ON nv_alpha_provider_bindings
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_provider_bindings_monotonic_guard();

CREATE TABLE nv_alpha_provider_webhook_ownership (
  tester_id uuid NOT NULL,
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  resource_key_hash text NOT NULL CHECK (resource_key_hash ~ '^[0-9a-f]{64}$'),
  claimed_at timestamptz NOT NULL DEFAULT now(),
  released_at timestamptz,
  CONSTRAINT nv_alpha_provider_webhook_ownership_check CHECK (released_at IS NULL OR released_at >= claimed_at),
  PRIMARY KEY (tester_id, identity_key, provider, resource_key_hash),
  FOREIGN KEY (tester_id, identity_key, provider) REFERENCES nv_alpha_provider_bindings(tester_id, identity_key, provider) ON DELETE RESTRICT
);
CREATE INDEX nv_alpha_provider_webhook_ownership_resource_idx ON nv_alpha_provider_webhook_ownership (identity_key, provider, resource_key_hash, tester_id)
  WHERE released_at IS NULL;
CREATE TRIGGER nv_alpha_provider_webhook_ownership_monotonic BEFORE UPDATE OR DELETE ON nv_alpha_provider_webhook_ownership
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_provider_webhook_ownership_monotonic_guard();

CREATE TABLE nv_alpha_cleanup_manifest (
  manifest_id uuid PRIMARY KEY,
  tester_id uuid NOT NULL,
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  resource_type text NOT NULL CHECK (resource_type IN ('provider-webhook', 'temporary-branch', 'provider-session')),
  resource_key_hash text NOT NULL CHECK (resource_key_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tester_id, identity_key, provider, resource_type, resource_key_hash),
  UNIQUE (manifest_id, tester_id, identity_key, provider, resource_type, resource_key_hash),
  FOREIGN KEY (tester_id, identity_key, provider) REFERENCES nv_alpha_provider_bindings(tester_id, identity_key, provider) ON DELETE RESTRICT
);
CREATE INDEX nv_alpha_cleanup_manifest_tester_idx ON nv_alpha_cleanup_manifest (tester_id, identity_key, provider, created_at);
CREATE TRIGGER nv_alpha_cleanup_manifest_immutable BEFORE UPDATE OR DELETE ON nv_alpha_cleanup_manifest
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_privacy_reject_immutable();
CREATE TRIGGER nv_alpha_cleanup_manifest_immutable_truncate BEFORE TRUNCATE ON nv_alpha_cleanup_manifest
  FOR EACH STATEMENT EXECUTE FUNCTION nv_alpha_privacy_reject_immutable();
CREATE CONSTRAINT TRIGGER nv_alpha_cleanup_manifest_task_required AFTER INSERT ON nv_alpha_cleanup_manifest
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION nv_alpha_cleanup_manifest_require_task();

CREATE TABLE nv_alpha_cleanup_tasks (
  cleanup_id uuid PRIMARY KEY,
  manifest_id uuid NOT NULL UNIQUE,
  tester_id uuid NOT NULL,
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  resource_type text NOT NULL CHECK (resource_type IN ('provider-webhook', 'temporary-branch', 'provider-session')),
  resource_key_hash text NOT NULL CHECK (resource_key_hash ~ '^[0-9a-f]{64}$'),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'failed')),
  reason_code text NOT NULL DEFAULT '' CHECK (reason_code = '' OR reason_code ~ '^[A-Z][A-Z0-9_]{1,79}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  verified_at timestamptz,
  CONSTRAINT nv_alpha_cleanup_tasks_check CHECK ((status = 'verified') = (verified_at IS NOT NULL)),
  CONSTRAINT nv_alpha_cleanup_tasks_check1 CHECK (verified_at IS NULL OR verified_at >= created_at),
  FOREIGN KEY (manifest_id, tester_id, identity_key, provider, resource_type, resource_key_hash)
    REFERENCES nv_alpha_cleanup_manifest(manifest_id, tester_id, identity_key, provider, resource_type, resource_key_hash) ON DELETE RESTRICT
);
CREATE INDEX nv_alpha_cleanup_tasks_tester_idx ON nv_alpha_cleanup_tasks (tester_id, status, created_at, cleanup_id);
CREATE TRIGGER nv_alpha_cleanup_tasks_immutable_truncate BEFORE TRUNCATE ON nv_alpha_cleanup_tasks
  FOR EACH STATEMENT EXECUTE FUNCTION nv_alpha_privacy_reject_immutable();
CREATE TRIGGER nv_alpha_cleanup_tasks_monotonic BEFORE UPDATE OR DELETE ON nv_alpha_cleanup_tasks
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_cleanup_tasks_monotonic_guard();

CREATE TABLE nv_alpha_provider_session_ownership (
  session_key_hash text NOT NULL CHECK (session_key_hash ~ '^[0-9a-f]{64}$'),
  tester_id uuid NOT NULL,
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  claimed_at timestamptz NOT NULL DEFAULT now(),
  released_at timestamptz,
  CONSTRAINT nv_alpha_provider_session_ownership_check CHECK (released_at IS NULL OR released_at >= claimed_at),
  PRIMARY KEY (session_key_hash, tester_id, identity_key, provider),
  FOREIGN KEY (tester_id, identity_key, provider) REFERENCES nv_alpha_provider_bindings(tester_id, identity_key, provider) ON DELETE RESTRICT
);
CREATE INDEX nv_alpha_provider_session_ownership_session_idx ON nv_alpha_provider_session_ownership (session_key_hash, tester_id) WHERE released_at IS NULL;
CREATE INDEX nv_alpha_provider_session_ownership_tester_idx ON nv_alpha_provider_session_ownership (tester_id, identity_key, provider)
  WHERE released_at IS NULL;
CREATE TRIGGER nv_alpha_provider_session_owner_guard BEFORE INSERT OR UPDATE ON nv_alpha_provider_session_ownership
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_provider_session_owner_guard();
CREATE TRIGGER nv_alpha_provider_session_ownership_monotonic BEFORE UPDATE OR DELETE ON nv_alpha_provider_session_ownership
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_provider_session_ownership_monotonic_guard();

CREATE TABLE nv_alpha_feedback (
  feedback_id uuid PRIMARY KEY,
  tester_id uuid NOT NULL REFERENCES nv_alpha_testers(tester_id) ON DELETE RESTRICT,
  release_version text NOT NULL CHECK (length(release_version) BETWEEN 1 AND 80),
  correlation_id text NOT NULL CHECK (correlation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$'),
  provider text NOT NULL CHECK (provider IN ('github', 'gitlab', 'gitea')),
  feature text NOT NULL CHECK (feature ~ '^[a-z][a-z0-9._-]{0,79}$'),
  capability_status text NOT NULL CHECK (capability_status IN ('Supported', 'Experimental', 'Unavailable')),
  error_code text NOT NULL CHECK (error_code ~ '^[A-Z][A-Z0-9_]{1,79}$'),
  runtime text NOT NULL CHECK (runtime IN ('chrome', 'firefox', 'safari', 'edge', 'node', 'unknown')),
  occurred_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_alpha_feedback_release_version_check1 CHECK (release_version ~ '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'),
  UNIQUE (tester_id, correlation_id)
);
CREATE INDEX nv_alpha_feedback_tester_time_idx ON nv_alpha_feedback (tester_id, created_at, feedback_id);

CREATE TABLE nv_alpha_deletion_requests (
  request_id uuid PRIMARY KEY,
  tester_id uuid NOT NULL UNIQUE REFERENCES nv_alpha_testers(tester_id) ON DELETE RESTRICT,
  status text NOT NULL CHECK (status IN ('requested', 'blocked', 'complete')),
  blocked_cleanup_ids uuid[] NOT NULL DEFAULT '{}',
  requested_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  CONSTRAINT nv_alpha_deletion_requests_check CHECK ((status = 'complete') = (completed_at IS NOT NULL)),
  CONSTRAINT nv_alpha_deletion_requests_check1 CHECK (completed_at IS NULL OR completed_at >= requested_at)
);
CREATE TRIGGER nv_alpha_deletion_requests_monotonic BEFORE UPDATE OR DELETE ON nv_alpha_deletion_requests
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_deletion_requests_monotonic_guard();

CREATE TABLE nv_alpha_deletion_blocks (
  request_id uuid NOT NULL REFERENCES nv_alpha_deletion_requests(request_id) ON DELETE RESTRICT,
  block_code text NOT NULL CHECK (block_code IN ('CLEANUP_MISSING', 'CLEANUP_ORPHAN', 'CLEANUP_MISMATCHED', 'CLEANUP_EXTRA', 'CLEANUP_REPLACEMENT', 'CLEANUP_UNVERIFIED')),
  blocked_count integer NOT NULL CHECK (blocked_count BETWEEN 1 AND 10000),
  cleanup_ids uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(cleanup_ids) <= 100),
  PRIMARY KEY (request_id, block_code)
);

CREATE TABLE nv_alpha_purge_reports (
  report_id uuid PRIMARY KEY,
  tester_id_hash text NOT NULL UNIQUE CHECK (tester_id_hash ~ '^[0-9a-f]{64}$'),
  status text NOT NULL DEFAULT 'complete' CHECK (status = 'complete'),
  token_bearing_state_removed boolean NOT NULL CHECK (token_bearing_state_removed),
  provider_cleanup_verified boolean NOT NULL CHECK (provider_cleanup_verified),
  retained_integrity_metadata boolean NOT NULL CHECK (retained_integrity_metadata),
  provider_sessions_removed integer NOT NULL CHECK (provider_sessions_removed >= 0),
  webhooks_removed integer NOT NULL CHECK (webhooks_removed >= 0),
  events_removed integer NOT NULL CHECK (events_removed >= 0),
  snapshots_removed integer NOT NULL CHECK (snapshots_removed >= 0),
  feedback_removed integer NOT NULL CHECK (feedback_removed >= 0),
  completed_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER nv_alpha_purge_reports_immutable BEFORE UPDATE OR DELETE ON nv_alpha_purge_reports
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_privacy_reject_immutable();

CREATE TABLE nv_alpha_retained_integrity (
  tester_id_hash text NOT NULL CHECK (tester_id_hash ~ '^[0-9a-f]{64}$'),
  record_kind text NOT NULL CHECK (record_kind IN ('governance-audit', 'governance-decision')),
  record_hash text NOT NULL CHECK (record_hash ~ '^[0-9a-f]{64}$'),
  previous_hash text NOT NULL CHECK (previous_hash IN ('NEBULAVERSE-GOVERNANCE-GENESIS-V1', 'NV-POLICY-DECISION-GENESIS-V1') OR previous_hash ~ '^[0-9a-f]{64}$'),
  payload_hash text NOT NULL CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
  recorded_at timestamptz NOT NULL,
  retained_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (record_kind, record_hash)
);
CREATE TRIGGER nv_alpha_retained_integrity_immutable BEFORE UPDATE OR DELETE ON nv_alpha_retained_integrity
  FOR EACH ROW EXECUTE FUNCTION nv_alpha_privacy_reject_immutable();

CREATE TABLE nv_alpha_audit_purge_authorizations (
  tester_id uuid NOT NULL REFERENCES nv_alpha_testers(tester_id) ON DELETE RESTRICT,
  tester_id_hash text NOT NULL CHECK (tester_id_hash ~ '^[0-9a-f]{64}$'),
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  record_kind text NOT NULL CHECK (record_kind IN ('governance-audit', 'governance-decision')),
  record_hash text NOT NULL CHECK (record_hash ~ '^[0-9a-f]{64}$'),
  previous_hash text NOT NULL,
  payload_hash text NOT NULL CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tester_id, record_kind, record_hash),
  FOREIGN KEY (record_kind, record_hash) REFERENCES nv_alpha_retained_integrity(record_kind, record_hash) ON DELETE RESTRICT
);
CREATE CONSTRAINT TRIGGER nv_alpha_audit_purge_authorizations_cleared AFTER INSERT ON nv_alpha_audit_purge_authorizations
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION nv_alpha_audit_purge_authorizations_must_clear();

CREATE TABLE nv_alpha_cohort_retention (
  cohort_key text PRIMARY KEY CHECK (cohort_key = 'public-alpha-17'),
  closed_at timestamptz NOT NULL,
  purge_after timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_alpha_cohort_retention_check CHECK (purge_after = closed_at + interval '30 days')
);

-- What may be used once, and how often one may ask.

CREATE TABLE nv_single_use_guards (
  guard_kind text NOT NULL CHECK (guard_kind IN ('step-up', 'github-app-state', 'restore-authorization', 'account-token')),
  guard_key text NOT NULL CHECK (guard_key ~ '^[0-9a-f]{64}$'),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (guard_kind, guard_key)
);
CREATE INDEX nv_single_use_guards_expiry_idx ON nv_single_use_guards (expires_at);

CREATE TABLE nv_rate_limit_buckets (
  bucket_namespace text NOT NULL CHECK (bucket_namespace IN ('api', 'webhook')),
  bucket_key text NOT NULL CHECK (bucket_key ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz NOT NULL,
  request_count integer NOT NULL DEFAULT 0 CHECK (request_count >= 0),
  PRIMARY KEY (bucket_namespace, bucket_key)
);
CREATE INDEX nv_rate_limit_buckets_window_idx ON nv_rate_limit_buckets (window_started_at);

-- Exposure: credentials found in a tree or its history, by fingerprint alone.

CREATE TABLE nv_exposure_scans (
  scan_id uuid PRIMARY KEY,
  provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  owner_login text NOT NULL CHECK (length(owner_login) BETWEEN 1 AND 255),
  repo_name text NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 255),
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  requested_by text NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 255),
  ref_name text NOT NULL CHECK (length(ref_name) BETWEEN 1 AND 255),
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  rules_version integer NOT NULL CHECK (rules_version >= 1),
  engine_version integer NOT NULL CHECK (engine_version >= 1),
  fingerprint_key_version integer NOT NULL CHECK (fingerprint_key_version >= 1),
  config_version integer NOT NULL CHECK (config_version >= 1),
  state text NOT NULL CHECK (state IN ('queued', 'running', 'complete', 'partial', 'failed', 'canceled')),
  coverage text NOT NULL CHECK (coverage IN ('unknown', 'complete', 'partial')),
  skipped_reason text CHECK (skipped_reason IS NULL OR skipped_reason IN (
    'file-count-limit', 'byte-limit', 'time-limit', 'tree-truncated', 'unreadable-files', 'canceled', 'transport-refused',
    'authorization-revoked', 'finding-limit', 'configuration-changed', 'commit-limit', 'rate-limited')),
  files_scanned integer NOT NULL DEFAULT 0 CHECK (files_scanned >= 0),
  bytes_scanned bigint NOT NULL DEFAULT 0 CHECK (bytes_scanned >= 0),
  parent_scan_id uuid REFERENCES nv_exposure_scans(scan_id) ON DELETE SET NULL,
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 200),
  claim_owner text CHECK (claim_owner IS NULL OR length(claim_owner) BETWEEN 1 AND 200),
  claim_expires_at timestamptz,
  retain_until timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz,
  fingerprint_key_id text CHECK (fingerprint_key_id IS NULL OR fingerprint_key_id ~ '^[0-9a-f]{64}$'),
  files_total integer CHECK (files_total IS NULL OR files_total BETWEEN 0 AND 2000000000),
  files_skipped_binary integer CHECK (files_skipped_binary IS NULL OR files_skipped_binary BETWEEN 0 AND 2000000000),
  files_skipped_other integer CHECK (files_skipped_other IS NULL OR files_skipped_other BETWEEN 0 AND 2000000000),
  scan_mode text NOT NULL DEFAULT 'tree' CHECK (scan_mode IN ('tree', 'history')),
  history_base_commit text CHECK (history_base_commit IS NULL OR history_base_commit ~ '^[0-9a-f]{40}$'),
  commits_total integer CHECK (commits_total IS NULL OR commits_total BETWEEN 0 AND 2000000000),
  commits_scanned integer CHECK (commits_scanned IS NULL OR commits_scanned BETWEEN 0 AND 2000000000),
  commits_skipped integer CHECK (commits_skipped IS NULL OR commits_skipped BETWEEN 0 AND 2000000000),
  archives_scanned integer CHECK (archives_scanned IS NULL OR archives_scanned BETWEEN 0 AND 2000000000),
  archive_members_scanned integer CHECK (archive_members_scanned IS NULL OR archive_members_scanned BETWEEN 0 AND 2000000000),
  CONSTRAINT nv_exposure_scans_check CHECK ((state IN ('complete', 'partial', 'failed', 'canceled')) = (finished_at IS NOT NULL)),
  CONSTRAINT nv_exposure_scans_check1 CHECK (coverage <> 'complete' OR state = 'complete'),
  CONSTRAINT nv_exposure_scans_check2 CHECK (state <> 'partial' OR coverage = 'partial'),
  CONSTRAINT nv_exposure_scans_history_base_check CHECK (history_base_commit IS NULL OR scan_mode = 'history')
);
CREATE UNIQUE INDEX nv_exposure_scans_idempotency_idx ON nv_exposure_scans (provider, authority, owner_login, repo_name, idempotency_key);
CREATE UNIQUE INDEX nv_exposure_scans_active_idx ON nv_exposure_scans (provider, authority, owner_login, repo_name) WHERE state IN ('queued', 'running');
CREATE INDEX nv_exposure_scans_history_base_idx ON nv_exposure_scans (provider, authority, owner_login, repo_name, identity_key, ref_name, finished_at DESC)
  WHERE scan_mode = 'history' AND state = 'complete';
CREATE INDEX nv_exposure_scans_history_idx ON nv_exposure_scans (provider, authority, owner_login, repo_name, identity_key, created_at DESC, scan_id);
CREATE INDEX nv_exposure_scans_identity_idx ON nv_exposure_scans (identity_key);
CREATE INDEX nv_exposure_scans_lineage_idx ON nv_exposure_scans (provider, authority, owner_login, repo_name, ref_name, finished_at);
CREATE INDEX nv_exposure_scans_retention_idx ON nv_exposure_scans (retain_until);

CREATE TABLE nv_exposure_findings (
  provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  owner_login text NOT NULL CHECK (length(owner_login) BETWEEN 1 AND 255),
  repo_name text NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 255),
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  fingerprint_key_version integer NOT NULL CHECK (fingerprint_key_version >= 1),
  rules_version integer NOT NULL CHECK (rules_version >= 1),
  engine_version integer NOT NULL CHECK (engine_version >= 1),
  rule text NOT NULL CHECK (length(rule) BETWEEN 1 AND 64),
  file_path text NOT NULL CHECK (length(file_path) BETWEEN 1 AND 1024),
  placeholder text NOT NULL CHECK (placeholder ~ '^<[a-z-]+ #[0-9]+>$'),
  disposition text NOT NULL DEFAULT 'open' CHECK (disposition IN ('open', 'credential-rejected', 'accepted-risk', 'removed-from-tree')),
  disposition_at timestamptz,
  disposition_by text CHECK (disposition_by IS NULL OR length(disposition_by) BETWEEN 1 AND 255),
  first_observed_at timestamptz NOT NULL DEFAULT now(),
  last_observed_at timestamptz NOT NULL DEFAULT now(),
  commit_sha text CHECK (commit_sha IS NULL OR commit_sha ~ '^[0-9a-f]{40}$'),
  CONSTRAINT nv_exposure_findings_check CHECK ((disposition = 'accepted-risk') = (disposition_by IS NOT NULL)),
  CONSTRAINT nv_exposure_findings_check1 CHECK ((disposition = 'open') = (disposition_at IS NULL)),
  CONSTRAINT nv_exposure_findings_check2 CHECK (last_observed_at >= first_observed_at),
  PRIMARY KEY (provider, authority, owner_login, repo_name, fingerprint, identity_key)
);
CREATE INDEX nv_exposure_findings_disposition_idx ON nv_exposure_findings (provider, authority, owner_login, repo_name, disposition);
CREATE INDEX nv_exposure_findings_identity_idx ON nv_exposure_findings (identity_key);

CREATE TABLE nv_exposure_observations (
  scan_id uuid NOT NULL REFERENCES nv_exposure_scans(scan_id) ON DELETE CASCADE,
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  occurrence_count integer NOT NULL CHECK (occurrence_count >= 1),
  occurrence_lines integer[] NOT NULL CHECK (array_length(occurrence_lines, 1) BETWEEN 1 AND 20),
  occurrence_columns integer[] NOT NULL,
  truncated boolean NOT NULL DEFAULT false,
  verification_state text CHECK (verification_state IS NULL OR verification_state IN ('verified', 'rejected', 'unverifiable')),
  verification_reason text CHECK (verification_reason IS NULL OR verification_reason ~ '^[a-z][a-z0-9-]{2,63}$'),
  verification_adapter text CHECK (verification_adapter IS NULL OR verification_adapter ~ '^[a-z][a-z0-9-]{2,63}$'),
  verification_subject_digest text CHECK (verification_subject_digest IS NULL OR verification_subject_digest ~ '^[0-9a-f]{32}$'),
  verification_observed_at timestamptz,
  verification_freshness_deadline timestamptz,
  verification_retry_after_ms integer CHECK (verification_retry_after_ms IS NULL OR verification_retry_after_ms BETWEEN 1000 AND 3600000),
  observed_at timestamptz NOT NULL DEFAULT now(),
  in_tree boolean,
  introduced_commit text CHECK (introduced_commit IS NULL OR introduced_commit ~ '^[0-9a-f]{40}$'),
  introduced_at timestamptz,
  history_commits integer CHECK (history_commits IS NULL OR history_commits BETWEEN 1 AND 2000000000),
  decoded_from text CHECK (decoded_from IS NULL OR decoded_from = 'base64'),
  history_count_exact boolean NOT NULL DEFAULT false,
  CONSTRAINT nv_exposure_observations_check CHECK (array_length(occurrence_columns, 1) = array_length(occurrence_lines, 1)),
  CONSTRAINT nv_exposure_observations_check1 CHECK (occurrence_count >= array_length(occurrence_lines, 1)),
  CONSTRAINT nv_exposure_observations_check2 CHECK (truncated = (occurrence_count > array_length(occurrence_lines, 1))),
  CONSTRAINT nv_exposure_observations_check3 CHECK ((verification_state IS NULL) = (verification_observed_at IS NULL)),
  CONSTRAINT nv_exposure_observations_check4 CHECK (verification_state IS NOT NULL OR verification_reason IS NULL),
  CONSTRAINT nv_exposure_observations_history_check CHECK ((introduced_commit IS NULL) = (history_commits IS NULL)),
  CONSTRAINT nv_exposure_observations_presence_check CHECK (in_tree IS NOT FALSE OR introduced_commit IS NOT NULL),
  PRIMARY KEY (scan_id, fingerprint)
);
CREATE INDEX nv_exposure_observations_fingerprint_idx ON nv_exposure_observations (fingerprint);

CREATE TABLE nv_exposure_history_sightings (
  scan_id uuid NOT NULL,
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  PRIMARY KEY (scan_id, fingerprint, commit_sha),
  FOREIGN KEY (scan_id, fingerprint) REFERENCES nv_exposure_observations(scan_id, fingerprint) ON DELETE CASCADE
);

CREATE TABLE nv_exposure_verifications (
  verification_id uuid PRIMARY KEY,
  provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  owner_login text NOT NULL CHECK (length(owner_login) BETWEEN 1 AND 255),
  repo_name text NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 255),
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  requested_by text NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 255),
  adapter text CHECK (adapter IS NULL OR adapter ~ '^[a-z][a-z0-9-]{2,63}$'),
  adapter_version integer CHECK (adapter_version IS NULL OR adapter_version >= 1),
  target_id text CHECK (target_id IS NULL OR length(target_id) BETWEEN 1 AND 255),
  authorization_id text CHECK (authorization_id IS NULL OR length(authorization_id) BETWEEN 1 AND 200),
  state text NOT NULL CHECK (state IN ('verified', 'rejected', 'unverifiable')),
  reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9-]{2,63}$'),
  subject_digest text CHECK (subject_digest IS NULL OR subject_digest ~ '^[0-9a-f]{32}$'),
  retry_after_ms integer CHECK (retry_after_ms IS NULL OR retry_after_ms BETWEEN 1000 AND 3600000),
  observed_at timestamptz NOT NULL DEFAULT now(),
  freshness_deadline timestamptz NOT NULL,
  CONSTRAINT nv_exposure_verifications_check CHECK (subject_digest IS NULL OR state = 'verified'),
  CONSTRAINT nv_exposure_verifications_check1 CHECK (freshness_deadline > observed_at),
  FOREIGN KEY (provider, authority, owner_login, repo_name, fingerprint, identity_key)
    REFERENCES nv_exposure_findings(provider, authority, owner_login, repo_name, fingerprint, identity_key) ON DELETE CASCADE
);
CREATE INDEX nv_exposure_verifications_finding_idx ON nv_exposure_verifications (provider, authority, owner_login, repo_name, fingerprint, observed_at DESC);
CREATE INDEX nv_exposure_verifications_identity_idx ON nv_exposure_verifications (identity_key);

CREATE TABLE nv_exposure_readability_probes (
  probe_id uuid PRIMARY KEY,
  provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  owner_login text NOT NULL CHECK (length(owner_login) BETWEEN 1 AND 255),
  repo_name text NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 255),
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  requested_by text NOT NULL CHECK (length(requested_by) BETWEEN 1 AND 255),
  authorization_id text CHECK (authorization_id IS NULL OR length(authorization_id) BETWEEN 1 AND 200),
  project_ref text CHECK (project_ref IS NULL OR project_ref ~ '^[a-z]{20}$'),
  relation text CHECK (relation IS NULL OR relation ~ '^[a-z_][a-z0-9_]{0,62}$'),
  projection text CHECK (projection IS NULL OR projection ~ '^[a-z_][a-z0-9_]{0,62}(,[a-z_][a-z0-9_]{0,62}){0,7}$'),
  state text NOT NULL CHECK (state IN ('readable', 'denied', 'unverifiable')),
  reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9-]{2,63}$'),
  tested_role text CHECK (tested_role IS NULL OR tested_role IN ('anon', 'publishable')),
  row_count integer NOT NULL DEFAULT 0 CHECK (row_count BETWEEN 0 AND 1),
  observed_at timestamptz NOT NULL DEFAULT now(),
  freshness_deadline timestamptz NOT NULL,
  CONSTRAINT nv_exposure_readability_probes_check CHECK ((row_count > 0) = (state = 'readable')),
  CONSTRAINT nv_exposure_readability_probes_check1 CHECK (freshness_deadline > observed_at),
  FOREIGN KEY (provider, authority, owner_login, repo_name, fingerprint, identity_key)
    REFERENCES nv_exposure_findings(provider, authority, owner_login, repo_name, fingerprint, identity_key) ON DELETE CASCADE
);
CREATE INDEX nv_exposure_readability_probes_finding_idx ON nv_exposure_readability_probes (provider, authority, owner_login, repo_name, fingerprint, observed_at DESC);
CREATE INDEX nv_exposure_readability_probes_identity_idx ON nv_exposure_readability_probes (identity_key);

-- Code audits of the page, before scans were the worker's.

CREATE TABLE nv_code_audits (
  audit_id uuid PRIMARY KEY,
  provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  owner_login text NOT NULL CHECK (length(owner_login) BETWEEN 1 AND 255),
  repo_name text NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 255),
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  ref_name text NOT NULL CHECK (length(ref_name) BETWEEN 1 AND 255),
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  engine_version text NOT NULL CHECK (engine_version ~ '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$'),
  audited_at timestamptz NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  score smallint NOT NULL CHECK (score BETWEEN 0 AND 100),
  grade text NOT NULL CHECK (grade IN ('A', 'B', 'C', 'D', 'F')),
  cap_reason text CHECK (cap_reason IS NULL OR cap_reason IN ('critical', 'exploited')),
  category_ids text[] NOT NULL CHECK (cardinality(category_ids) BETWEEN 0 AND 16
    AND (cardinality(category_ids) = 0 OR array_to_string(category_ids, ',') ~ '^[a-z][a-z-]{1,31}(,[a-z][a-z-]{1,31})*$')),
  category_scores smallint[] NOT NULL,
  critical_count integer NOT NULL CHECK (critical_count >= 0),
  serious_count integer NOT NULL CHECK (serious_count >= 0),
  warning_count integer NOT NULL CHECK (warning_count >= 0),
  to_confirm_count integer NOT NULL CHECK (to_confirm_count >= 0),
  waived_count integer NOT NULL CHECK (waived_count >= 0),
  exploited_count integer NOT NULL CHECK (exploited_count >= 0),
  risk_urgent integer NOT NULL CHECK (risk_urgent >= 0),
  risk_high integer NOT NULL CHECK (risk_high >= 0),
  risk_moderate integer NOT NULL CHECK (risk_moderate >= 0),
  risk_low integer NOT NULL CHECK (risk_low >= 0),
  files_read integer NOT NULL CHECK (files_read >= 0),
  files_eligible integer NOT NULL CHECK (files_eligible >= 0),
  coverage_complete boolean NOT NULL,
  components_total integer NOT NULL CHECK (components_total >= 0),
  findings_total integer NOT NULL CHECK (findings_total >= 0),
  findings_stored integer NOT NULL CHECK (findings_stored BETWEEN 0 AND 1500),
  new_count integer CHECK (new_count IS NULL OR new_count >= 0),
  resolved_count integer CHECK (resolved_count IS NULL OR resolved_count >= 0),
  watch_checked_at timestamptz,
  watch_state text CHECK (watch_state IS NULL OR watch_state IN ('ok', 'partial', 'unavailable')),
  watch_checked integer CHECK (watch_checked IS NULL OR watch_checked >= 0),
  watch_total integer CHECK (watch_total IS NULL OR watch_total >= 0),
  watch_kev text CHECK (watch_kev IS NULL OR watch_kev IN ('ok', 'unavailable', 'not-needed')),
  sla_critical smallint CHECK (sla_critical IS NULL OR sla_critical BETWEEN 1 AND 365),
  sla_serious smallint CHECK (sla_serious IS NULL OR sla_serious BETWEEN 1 AND 365),
  sla_warning smallint CHECK (sla_warning IS NULL OR sla_warning BETWEEN 1 AND 365),
  policy_source text CHECK (policy_source IS NULL OR policy_source IN ('default', 'repository', 'invalid')),
  analysis_complete boolean,
  ruleset_digest text CHECK (ruleset_digest ~ '^[a-f0-9]{64}$'),
  CONSTRAINT nv_code_audits_check CHECK (cardinality(category_scores) = cardinality(category_ids)
    AND 0 <= ALL (category_scores) AND 100 >= ALL (category_scores)),
  CONSTRAINT nv_code_audits_check1 CHECK (findings_stored <= findings_total),
  CONSTRAINT nv_code_audits_check2 CHECK ((new_count IS NULL) = (resolved_count IS NULL)),
  CONSTRAINT nv_code_audits_check3 CHECK ((watch_checked_at IS NULL) = (watch_state IS NULL)),
  CONSTRAINT nv_code_audits_sla_complete CHECK ((sla_critical IS NULL) = (policy_source IS NULL)
    AND (sla_serious IS NULL) = (policy_source IS NULL) AND (sla_warning IS NULL) = (policy_source IS NULL))
);
CREATE INDEX nv_code_audits_history_idx ON nv_code_audits (provider, authority, owner_login, repo_name, identity_key, ref_name, audited_at DESC, audit_id);
CREATE INDEX nv_code_audits_identity_idx ON nv_code_audits (identity_key);

CREATE TABLE nv_code_audit_findings (
  audit_id uuid NOT NULL REFERENCES nv_code_audits(audit_id) ON DELETE CASCADE,
  finding_id text NOT NULL CHECK (finding_id ~ '^[0-9a-f]{24}$'),
  rule text NOT NULL CHECK (rule ~ '^[A-Z]{2,4}-[0-9]{3}$'),
  category text NOT NULL CHECK (category ~ '^[a-z][a-z-]{1,31}$'),
  severity text NOT NULL CHECK (severity IN ('critical', 'serious', 'warning')),
  verdict text NOT NULL CHECK (verdict IN ('confirmed', 'needs-validation')),
  file_path text CHECK (file_path IS NULL OR length(file_path) BETWEEN 1 AND 1024),
  line_number integer CHECK (line_number IS NULL OR line_number BETWEEN 1 AND 100000000),
  ecosystem text CHECK (ecosystem IS NULL OR ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  package_name text CHECK (package_name IS NULL
    OR (length(package_name) BETWEEN 1 AND 214 AND package_name ~ '^[A-Za-z0-9@_.][A-Za-z0-9@/._:+~-]*$')),
  package_version text CHECK (package_version IS NULL OR package_version ~ '^[A-Za-z0-9][A-Za-z0-9._+~:!-]{0,99}$'),
  fixed_version text CHECK (fixed_version IS NULL OR fixed_version ~ '^[A-Za-z0-9][A-Za-z0-9._+~:!-]{0,99}$'),
  advisory_ids text[] CHECK (advisory_ids IS NULL OR (cardinality(advisory_ids) BETWEEN 1 AND 6
    AND array_to_string(advisory_ids, ' ') ~ '^[A-Za-z][A-Za-z0-9._-]{2,63}( [A-Za-z][A-Za-z0-9._-]{2,63})*$')),
  cve_ids text[] CHECK (cve_ids IS NULL OR (cardinality(cve_ids) BETWEEN 1 AND 6
    AND array_to_string(cve_ids, ' ') ~ '^CVE-[0-9]{4}-[0-9]{4,7}( CVE-[0-9]{4}-[0-9]{4,7})*$')),
  cvss numeric(3,1) CHECK (cvss IS NULL OR cvss BETWEEN 0 AND 10),
  risk_score smallint CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
  risk_band text CHECK (risk_band IS NULL OR risk_band IN ('urgent', 'high', 'moderate', 'low')),
  reach_tier text CHECK (reach_tier IS NULL OR reach_tier IN ('imported', 'named', 'bundled', 'transitive', 'installed', 'unknown', 'build', 'test', 'dev')),
  exploited boolean NOT NULL DEFAULT false,
  ransomware boolean NOT NULL DEFAULT false,
  epss numeric(6,5) CHECK (epss IS NULL OR epss BETWEEN 0 AND 1),
  first_seen_at timestamptz,
  waived text CHECK (waived IS NULL OR waived IN ('code', 'policy', 'triage')),
  CONSTRAINT nv_code_audit_findings_check CHECK (ransomware = false OR exploited = true),
  CONSTRAINT nv_code_audit_findings_check1 CHECK ((package_name IS NULL) = (ecosystem IS NULL) AND (package_name IS NULL) = (package_version IS NULL)),
  PRIMARY KEY (audit_id, finding_id)
);

CREATE TABLE nv_code_audit_components (
  audit_id uuid NOT NULL REFERENCES nv_code_audits(audit_id) ON DELETE CASCADE,
  ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  package_name text NOT NULL CHECK (length(package_name) BETWEEN 1 AND 214 AND package_name ~ '^[A-Za-z0-9@_.][A-Za-z0-9@/._:+~-]*$'),
  package_version text NOT NULL CHECK (package_version ~ '^[A-Za-z0-9][A-Za-z0-9._+~:!-]{0,99}$'),
  direct boolean NOT NULL,
  dev boolean NOT NULL,
  advisory_ids text[] NOT NULL DEFAULT '{}' CHECK (cardinality(advisory_ids) <= 200 AND (cardinality(advisory_ids) = 0
    OR array_to_string(advisory_ids, ' ') ~ '^[A-Za-z][A-Za-z0-9._-]{2,63}( [A-Za-z][A-Za-z0-9._-]{2,63})*$')),
  cve_ids text[] NOT NULL DEFAULT '{}' CHECK (cardinality(cve_ids) <= 200 AND (cardinality(cve_ids) = 0
    OR array_to_string(cve_ids, ' ') ~ '^CVE-[0-9]{4}-[0-9]{4,7}( CVE-[0-9]{4}-[0-9]{4,7})*$')),
  exploited_cve_ids text[] NOT NULL DEFAULT '{}' CHECK (cardinality(exploited_cve_ids) <= 200 AND (cardinality(exploited_cve_ids) = 0
    OR array_to_string(exploited_cve_ids, ' ') ~ '^CVE-[0-9]{4}-[0-9]{4,7}( CVE-[0-9]{4}-[0-9]{4,7})*$')),
  PRIMARY KEY (audit_id, ecosystem, package_name, package_version)
);

CREATE TABLE nv_code_audit_alerts (
  audit_id uuid NOT NULL REFERENCES nv_code_audits(audit_id) ON DELETE CASCADE,
  alert_key text NOT NULL CHECK (alert_key ~ '^[0-9a-f]{64}$'),
  kind text NOT NULL CHECK (kind IN ('advisory', 'exploited')),
  ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  package_name text NOT NULL CHECK (length(package_name) BETWEEN 1 AND 214 AND package_name ~ '^[A-Za-z0-9@_.][A-Za-z0-9@/._:+~-]*$'),
  package_version text NOT NULL CHECK (package_version ~ '^[A-Za-z0-9][A-Za-z0-9._+~:!-]{0,99}$'),
  direct boolean NOT NULL,
  dev boolean NOT NULL,
  advisory_id text CHECK (advisory_id IS NULL OR advisory_id ~ '^[A-Za-z][A-Za-z0-9._-]{2,63}$'),
  cve_id text CHECK (cve_id IS NULL OR cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
  severity text CHECK (severity IS NULL OR severity IN ('critical', 'serious', 'warning')),
  cvss numeric(3,1) CHECK (cvss IS NULL OR cvss BETWEEN 0 AND 10),
  fixed_version text CHECK (fixed_version IS NULL OR fixed_version ~ '^[A-Za-z0-9][A-Za-z0-9._+~:!-]{0,99}$'),
  malicious boolean NOT NULL DEFAULT false,
  exploited boolean NOT NULL DEFAULT false,
  ransomware boolean NOT NULL DEFAULT false,
  kev_added date,
  kev_due date,
  epss numeric(6,5) CHECK (epss IS NULL OR epss BETWEEN 0 AND 1),
  first_seen_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL,
  CONSTRAINT nv_code_audit_alerts_check CHECK (last_seen_at >= first_seen_at),
  CONSTRAINT nv_code_audit_alerts_check1 CHECK (kind <> 'advisory' OR advisory_id IS NOT NULL),
  CONSTRAINT nv_code_audit_alerts_check2 CHECK (kind <> 'exploited' OR (cve_id IS NOT NULL AND exploited = true)),
  CONSTRAINT nv_code_audit_alerts_check3 CHECK (ransomware = false OR exploited = true),
  PRIMARY KEY (audit_id, alert_key)
);

CREATE TABLE nv_code_audit_triage (
  provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  owner_login text NOT NULL CHECK (length(owner_login) BETWEEN 1 AND 255),
  repo_name text NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 255),
  finding_id text NOT NULL CHECK (finding_id ~ '^[0-9a-f]{24}$'),
  rule text NOT NULL CHECK (rule ~ '^[A-Z]{2,4}-[0-9]{3}$'),
  disposition text NOT NULL CHECK (disposition IN ('accepted-risk', 'false-positive')),
  reason text NOT NULL CHECK (reason IN ('not-reachable', 'validated', 'test-code', 'not-sensitive', 'misread',
    'compensating-control', 'low-impact', 'fix-scheduled', 'no-fix-available', 'third-party')),
  decided_by text NOT NULL CHECK (decided_by ~ '^(alpha:[0-9a-f]{12}|[A-Za-z0-9][A-Za-z0-9._-]{0,254})$'),
  decided_by_key text NOT NULL CHECK (decided_by_key ~ '^[0-9a-f]{64}$'),
  decided_at timestamptz NOT NULL,
  expires_at timestamptz,
  CONSTRAINT nv_code_audit_triage_check CHECK ((disposition = 'accepted-risk') = (expires_at IS NOT NULL)),
  CONSTRAINT nv_code_audit_triage_check1 CHECK (expires_at IS NULL OR expires_at > decided_at),
  CONSTRAINT nv_code_audit_triage_check2 CHECK ((disposition = 'false-positive')
    = (reason IN ('not-reachable', 'validated', 'test-code', 'not-sensitive', 'misread'))),
  PRIMARY KEY (provider, authority, owner_login, repo_name, finding_id)
);
CREATE INDEX nv_code_audit_triage_decider_idx ON nv_code_audit_triage (decided_by_key);

CREATE TABLE nv_code_audit_triage_events (
  event_id uuid PRIMARY KEY,
  provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  owner_login text NOT NULL CHECK (length(owner_login) BETWEEN 1 AND 255),
  repo_name text NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 255),
  finding_id text NOT NULL CHECK (finding_id ~ '^[0-9a-f]{24}$'),
  rule text NOT NULL CHECK (rule ~ '^[A-Z]{2,4}-[0-9]{3}$'),
  event text NOT NULL CHECK (event IN ('decided', 'reopened')),
  disposition text CHECK (disposition IS NULL OR disposition IN ('accepted-risk', 'false-positive')),
  reason text CHECK (reason IS NULL OR reason IN ('not-reachable', 'validated', 'test-code', 'not-sensitive', 'misread',
    'compensating-control', 'low-impact', 'fix-scheduled', 'no-fix-available', 'third-party')),
  expires_at timestamptz,
  actor text NOT NULL CHECK (actor ~ '^(alpha:[0-9a-f]{12}|[A-Za-z0-9][A-Za-z0-9._-]{0,254})$'),
  actor_key text NOT NULL CHECK (actor_key ~ '^[0-9a-f]{64}$'),
  occurred_at timestamptz NOT NULL,
  CONSTRAINT nv_code_audit_triage_events_check CHECK ((event = 'decided') = (disposition IS NOT NULL AND reason IS NOT NULL)),
  CONSTRAINT nv_code_audit_triage_events_check1 CHECK (expires_at IS NULL OR disposition = 'accepted-risk')
);
CREATE INDEX nv_code_audit_triage_events_actor_idx ON nv_code_audit_triage_events (actor_key);
CREATE INDEX nv_code_audit_triage_events_finding_idx ON nv_code_audit_triage_events (provider, authority, owner_login, repo_name, finding_id, occurred_at DESC);

CREATE TABLE nv_code_audit_resolutions (
  provider text NOT NULL CHECK (length(provider) BETWEEN 1 AND 40),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  owner_login text NOT NULL CHECK (length(owner_login) BETWEEN 1 AND 255),
  repo_name text NOT NULL CHECK (length(repo_name) BETWEEN 1 AND 255),
  identity_key text NOT NULL CHECK (identity_key ~ '^[0-9a-f]{64}$'),
  ref_name text NOT NULL CHECK (length(ref_name) BETWEEN 1 AND 255),
  finding_id text NOT NULL CHECK (finding_id ~ '^[0-9a-f]{24}$'),
  rule text NOT NULL CHECK (rule ~ '^[A-Z]{2,4}-[0-9]{3}$'),
  severity text NOT NULL CHECK (severity IN ('critical', 'serious', 'warning')),
  first_seen_at timestamptz NOT NULL,
  resolved_at timestamptz NOT NULL,
  CONSTRAINT nv_code_audit_resolutions_check CHECK (resolved_at >= first_seen_at),
  PRIMARY KEY (provider, authority, owner_login, repo_name, identity_key, ref_name, finding_id, resolved_at)
);
CREATE INDEX nv_code_audit_resolutions_identity_idx ON nv_code_audit_resolutions (identity_key);

-- The identity directory.

CREATE TABLE nv_identity_principals (
  principal_id uuid PRIMARY KEY,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'closed')),
  session_epoch bigint NOT NULL DEFAULT 0 CHECK (session_epoch >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  status_changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER nv_account_sessions_end AFTER UPDATE ON nv_identity_principals FOR EACH ROW EXECUTE FUNCTION nv_account_sessions_end();
CREATE TRIGGER nv_identity_principals_decision BEFORE UPDATE ON nv_identity_principals FOR EACH ROW EXECUTE FUNCTION nv_identity_principals_decision();
CREATE TRIGGER nv_identity_principals_enforce AFTER UPDATE ON nv_identity_principals FOR EACH ROW EXECUTE FUNCTION nv_identity_principals_enforce();
CREATE TRIGGER nv_identity_principals_guard BEFORE UPDATE ON nv_identity_principals FOR EACH ROW EXECUTE FUNCTION nv_identity_principals_guard();
CREATE TRIGGER nv_identity_principals_no_delete BEFORE DELETE ON nv_identity_principals FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();
CREATE TRIGGER nv_identity_principals_standing BEFORE UPDATE OF status ON nv_identity_principals
  FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION nv_principal_standing_lock();

CREATE TABLE nv_external_identities (
  provider text NOT NULL CHECK (provider ~ '^[a-z][a-z0-9-]{0,31}$'),
  authority text NOT NULL CHECK (length(authority) BETWEEN 1 AND 255),
  subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
  principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  login text NOT NULL CHECK (length(login) BETWEEN 1 AND 255),
  linked_at timestamptz NOT NULL DEFAULT now(),
  seen_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_external_identities_check CHECK (provider <> 'github' OR subject ~ '^[1-9][0-9]{0,18}$'),
  PRIMARY KEY (provider, authority, subject),
  UNIQUE (provider, authority, subject, principal_id)
);
CREATE INDEX nv_external_identities_principal_idx ON nv_external_identities (principal_id);
CREATE TRIGGER nv_external_identities_guard BEFORE UPDATE ON nv_external_identities FOR EACH ROW EXECUTE FUNCTION nv_external_identities_guard();
CREATE TRIGGER nv_external_identities_no_delete BEFORE DELETE ON nv_external_identities FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();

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
  CONSTRAINT nv_identity_scopes_check CHECK ((state = 'owned') = (principal_id IS NOT NULL)),
  CONSTRAINT nv_identity_scopes_check1 CHECK ((state = 'owned')
    = (provider IS NOT NULL AND authority IS NOT NULL AND subject IS NOT NULL AND connection IS NOT NULL)),
  CONSTRAINT nv_identity_scopes_check2 CHECK (state <> 'owned' OR basis IN ('provider-id', 'operator')),
  CONSTRAINT nv_identity_scopes_check3 CHECK (state <> 'held' OR basis IN ('migration', 'operator')),
  CONSTRAINT nv_identity_scopes_check4 CHECK (state <> 'retired' OR basis IN ('operator', 'closure')),
  FOREIGN KEY (provider, authority, subject, principal_id)
    REFERENCES nv_external_identities(provider, authority, subject, principal_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX nv_identity_scopes_connection_idx ON nv_identity_scopes (principal_id, provider, authority, connection) WHERE state = 'owned';
CREATE INDEX nv_identity_scopes_state_idx ON nv_identity_scopes (state, state_changed_at);
CREATE TRIGGER nv_identity_scopes_decision BEFORE INSERT OR UPDATE ON nv_identity_scopes FOR EACH ROW EXECUTE FUNCTION nv_identity_scopes_decision();
CREATE TRIGGER nv_identity_scopes_enforce AFTER UPDATE ON nv_identity_scopes FOR EACH ROW EXECUTE FUNCTION nv_identity_scopes_enforce();
CREATE TRIGGER nv_identity_scopes_guard BEFORE INSERT OR UPDATE ON nv_identity_scopes FOR EACH ROW EXECUTE FUNCTION nv_identity_scopes_guard();
CREATE TRIGGER nv_identity_scopes_no_delete BEFORE DELETE ON nv_identity_scopes FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();

CREATE TABLE nv_identity_scope_claims (
  scope_key text NOT NULL REFERENCES nv_identity_scopes(scope_key) ON DELETE RESTRICT,
  principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  basis text NOT NULL CHECK (basis = 'login'),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  sightings integer NOT NULL DEFAULT 1 CHECK (sightings >= 1),
  PRIMARY KEY (scope_key, principal_id)
);
CREATE TRIGGER nv_identity_scope_claims_no_delete BEFORE DELETE ON nv_identity_scope_claims FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();

CREATE TABLE nv_identity_events (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  kind text NOT NULL CHECK (kind ~ '^[a-z][a-z-]*(\.[a-z-]+)+$'),
  actor text NOT NULL CHECK (length(actor) BETWEEN 1 AND 128),
  principal_id uuid,
  scope_key text CHECK (scope_key IS NULL OR scope_key ~ '^[0-9a-f]{64}$'),
  detail jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX nv_identity_events_principal_idx ON nv_identity_events (principal_id, seq) WHERE principal_id IS NOT NULL;
CREATE INDEX nv_identity_events_scope_idx ON nv_identity_events (scope_key, seq) WHERE scope_key IS NOT NULL;
CREATE TRIGGER nv_identity_events_actor BEFORE INSERT ON nv_identity_events FOR EACH ROW EXECUTE FUNCTION nv_identity_events_actor();
CREATE TRIGGER nv_identity_events_append_only BEFORE UPDATE OR DELETE ON nv_identity_events FOR EACH ROW EXECUTE FUNCTION nv_identity_refuse();
CREATE TRIGGER nv_identity_events_no_truncate BEFORE TRUNCATE ON nv_identity_events FOR EACH STATEMENT EXECUTE FUNCTION nv_identity_refuse();

-- Every key a principal has acted under.
CREATE VIEW nv_identity_actor_keys AS
  SELECT principal_id, scope_key FROM nv_identity_scopes WHERE principal_id IS NOT NULL
  UNION
  SELECT principal_id, scope_key FROM nv_identity_scope_claims
  UNION
  SELECT principal_id, scope_key FROM nv_identity_events
   WHERE kind IN ('scope.issued', 'scope.released') AND principal_id IS NOT NULL AND scope_key IS NOT NULL;

-- Workspaces and their sessions.

CREATE TABLE nv_account_workspaces (
  workspace_id uuid PRIMARY KEY,
  kind text NOT NULL CHECK (kind = 'personal'),
  owner_principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, owner_principal_id)
);
CREATE UNIQUE INDEX nv_account_workspaces_personal_idx ON nv_account_workspaces (owner_principal_id) WHERE kind = 'personal';
CREATE TRIGGER nv_account_workspaces_immutable BEFORE UPDATE ON nv_account_workspaces FOR EACH ROW EXECUTE FUNCTION nv_account_workspaces_immutable();
CREATE TRIGGER nv_account_workspaces_owner_only BEFORE DELETE ON nv_account_workspaces FOR EACH ROW EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_account_workspaces_owner_only_truncate BEFORE TRUNCATE ON nv_account_workspaces FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();

CREATE TABLE nv_account_workspace_members (
  workspace_id uuid NOT NULL,
  principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  role text NOT NULL CHECK (role = 'owner'),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, principal_id),
  FOREIGN KEY (workspace_id, principal_id) REFERENCES nv_account_workspaces(workspace_id, owner_principal_id) ON DELETE RESTRICT
);
CREATE INDEX nv_account_workspace_members_principal_idx ON nv_account_workspace_members (principal_id);
CREATE TRIGGER nv_account_workspace_members_immutable BEFORE UPDATE ON nv_account_workspace_members
  FOR EACH ROW EXECUTE FUNCTION nv_account_workspaces_immutable();
CREATE TRIGGER nv_account_workspace_members_owner_only BEFORE DELETE ON nv_account_workspace_members
  FOR EACH ROW EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_account_workspace_members_owner_only_truncate BEFORE TRUNCATE ON nv_account_workspace_members
  FOR EACH STATEMENT EXECUTE FUNCTION nv_owner_only();
CREATE TRIGGER nv_account_workspace_members_standing BEFORE DELETE ON nv_account_workspace_members
  FOR EACH ROW EXECUTE FUNCTION nv_principal_standing_lock();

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
  lineage text NOT NULL DEFAULT replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''),
  CONSTRAINT nv_account_sessions_check CHECK (verified_until <= expires_at AND expires_at > created_at),
  CONSTRAINT nv_account_sessions_lineage_shape CHECK (lineage ~ '^[0-9a-f]{64}$'),
  FOREIGN KEY (workspace_id, principal_id) REFERENCES nv_account_workspace_members(workspace_id, principal_id) ON DELETE CASCADE
);
CREATE INDEX nv_account_sessions_expiry_idx ON nv_account_sessions (expires_at);
CREATE INDEX nv_account_sessions_lineage_idx ON nv_account_sessions (lineage);
CREATE INDEX nv_account_sessions_principal_idx ON nv_account_sessions (principal_id);
CREATE TRIGGER nv_account_sessions_guard BEFORE INSERT OR UPDATE ON nv_account_sessions FOR EACH ROW EXECUTE FUNCTION nv_account_sessions_guard();
CREATE TRIGGER nv_account_sessions_lineage BEFORE UPDATE OF lineage ON nv_account_sessions
  FOR EACH ROW WHEN (NEW.lineage IS DISTINCT FROM OLD.lineage) EXECUTE FUNCTION nv_account_sessions_lineage_kept();

-- Assets: connections proven by the provider, the repositories they reach, and the authority over each.

CREATE TABLE nv_asset_issuers (
  issuer_id text PRIMARY KEY CHECK (issuer_id ~ '^github-app:[1-9][0-9]{0,18}$'),
  provider text NOT NULL CHECK (provider = 'github'),
  method text NOT NULL CHECK (method = 'provider-installation'),
  app_id bigint NOT NULL CHECK (app_id > 0),
  app_slug text NOT NULL CHECK (app_slug ~ '^[a-z0-9][a-z0-9-]{0,99}$'),
  state text NOT NULL CHECK (state IN ('trusted', 'retired')),
  registered_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_asset_issuers_check CHECK (issuer_id = 'github-app:' || app_id::text),
  UNIQUE (provider, app_id)
);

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
  epoch bigint NOT NULL CHECK (epoch >= 1),
  revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  proof_version integer NOT NULL CHECK (proof_version >= 0),
  verified_at timestamptz,
  verified_provider_user bigint CHECK (verified_provider_user > 0),
  connected_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT nv_asset_connections_check CHECK (state <> 'verified' OR verified_at IS NOT NULL),
  UNIQUE (connection_id, workspace_id)
);
CREATE UNIQUE INDEX nv_asset_connections_installation_idx ON nv_asset_connections (issuer_id, installation_id) WHERE state <> 'revoked';
CREATE INDEX nv_asset_connections_workspace_idx ON nv_asset_connections (workspace_id);

CREATE TABLE nv_asset_proofs (
  proof_id uuid PRIMARY KEY,
  connection_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  method text NOT NULL CHECK (method = 'provider-installation'),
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
  head_sha text CHECK (head_sha ~ '^[0-9a-f]{40}$'),
  head_branch text CHECK (length(head_branch) BETWEEN 1 AND 255),
  head_checked_at timestamptz,
  CONSTRAINT nv_asset_repositories_head CHECK ((head_sha IS NULL) = (head_checked_at IS NULL) AND (head_branch IS NULL) = (head_checked_at IS NULL)),
  UNIQUE (connection_id, provider_repository_id),
  UNIQUE (asset_id, workspace_id),
  FOREIGN KEY (connection_id, workspace_id) REFERENCES nv_asset_connections(connection_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_asset_repositories_workspace_idx ON nv_asset_repositories (workspace_id);

CREATE TABLE nv_asset_grants (
  authority_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  version integer NOT NULL CHECK (version = 2),
  canonical_target text NOT NULL CHECK (canonical_target ~ '^github:repository:[1-9][0-9]{0,18}$'),
  basis text NOT NULL CHECK (basis = 'provider-access'),
  proof_method text NOT NULL CHECK (proof_method = 'provider-installation'),
  proof_issuer text NOT NULL REFERENCES nv_asset_issuers(issuer_id),
  proof_verified_at timestamptz NOT NULL,
  grantee_principal_id uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  grantee_role text NOT NULL CHECK (grantee_role = 'owner'),
  purposes text[] NOT NULL CHECK (purposes <@ ARRAY['inventory', 'static-analysis'] AND cardinality(purposes) >= 1),
  actions text[] NOT NULL CHECK (actions <@ ARRAY['read-metadata', 'read-content', 'run-analysis', 'publish'] AND cardinality(actions) >= 1),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  epoch bigint NOT NULL CHECK (epoch >= 1),
  state text NOT NULL CHECK (state IN ('verified', 'revoked')),
  revoked_at timestamptz,
  revoked_reason text CHECK (revoked_reason ~ '^[a-z][a-z0-9_]{0,63}$'),
  CONSTRAINT nv_asset_grants_check CHECK (proof_verified_at <= issued_at AND issued_at < expires_at),
  CONSTRAINT nv_asset_grants_check1 CHECK ((state = 'revoked') = (revoked_at IS NOT NULL AND revoked_reason IS NOT NULL)),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX nv_asset_grants_live_idx ON nv_asset_grants (asset_id) WHERE state = 'verified';
CREATE INDEX nv_asset_grants_workspace_idx ON nv_asset_grants (workspace_id);

CREATE TABLE nv_asset_connect_states (
  state_digest text PRIMARY KEY CHECK (state_digest ~ '^[0-9a-f]{64}$'),
  flow text NOT NULL CHECK (flow IN ('install', 'authorize')),
  issuer_id text NOT NULL REFERENCES nv_asset_issuers(issuer_id),
  principal_id uuid NOT NULL,
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  session_binding text NOT NULL CHECK (session_binding ~ '^[0-9a-f]{64}$'),
  installation_id bigint CHECK (installation_id > 0),
  verifier text CHECK (verifier ~ '^[A-Za-z0-9_-]{43,128}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  CONSTRAINT nv_asset_connect_states_check CHECK (expires_at > created_at AND expires_at <= created_at + interval '15 minutes'),
  CONSTRAINT nv_asset_connect_states_check1 CHECK ((flow = 'authorize') = (installation_id IS NOT NULL)),
  CONSTRAINT nv_asset_connect_states_check2 CHECK (consumed_at IS NOT NULL OR flow = 'install' OR verifier IS NOT NULL),
  CONSTRAINT nv_asset_connect_states_check3 CHECK (consumed_at IS NULL OR verifier IS NULL)
);
CREATE INDEX nv_asset_connect_states_expiry_idx ON nv_asset_connect_states (expires_at);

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
  job_id uuid,
  scan_stage text CHECK (scan_stage IN ('queued', 'claimed', 'listing', 'reading', 'analysing', 'scanning', 'publishing', 'finished')),
  finding_id text CHECK (finding_id ~ '^[A-Za-z0-9_-]{1,128}$'),
  observation_id uuid
);
CREATE INDEX nv_asset_audit_workspace_idx ON nv_asset_audit (workspace_id, at);

-- Scans of a pinned commit: the queue, what was listed and read, what was found, and what is decided of it.

CREATE TABLE nv_code_scans (
  scan_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  authority_id uuid NOT NULL,
  authority_epoch bigint NOT NULL CHECK (authority_epoch >= 1),
  requested_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{8,128}$'),
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  engine text NOT NULL CHECK (engine = 'uranus'),
  engine_version text NOT NULL CHECK (engine_version ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
  ruleset text NOT NULL CHECK (ruleset ~ '^[A-Za-z0-9:._-]{1,128}$'),
  state text NOT NULL CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled', 'fenced')),
  reason text NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{0,63}$'),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts integer NOT NULL CHECK (max_attempts BETWEEN 1 AND 5),
  lease_owner text CHECK (lease_owner ~ '^[A-Za-z0-9._:-]{1,64}$'),
  lease_digest text CHECK (lease_digest ~ '^[0-9a-f]{64}$'),
  lease_expires_at timestamptz,
  cancel_requested boolean NOT NULL DEFAULT false,
  budget_files integer NOT NULL CHECK (budget_files BETWEEN 1 AND 100000),
  budget_bytes bigint NOT NULL CHECK (budget_bytes BETWEEN 1 AND 1073741824),
  budget_seconds integer NOT NULL CHECK (budget_seconds BETWEEN 1 AND 3600),
  files_served integer NOT NULL DEFAULT 0,
  bytes_served bigint NOT NULL DEFAULT 0,
  listed_at timestamptz,
  tree_truncated boolean,
  ruleset_digest text CHECK (ruleset_digest ~ '^[0-9a-f]{64}$'),
  requested_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz,
  coverage jsonb CHECK (coverage IS NULL OR jsonb_typeof(coverage) = 'object'),
  finding_count integer CHECK (finding_count >= 0),
  files_released integer NOT NULL DEFAULT 0,
  bytes_released bigint NOT NULL DEFAULT 0,
  stage text NOT NULL DEFAULT 'queued' CHECK (stage IN ('queued', 'claimed', 'listing', 'reading', 'analysing', 'scanning', 'publishing', 'finished')),
  stage_at timestamptz NOT NULL DEFAULT now(),
  progress_done integer CHECK (progress_done BETWEEN 0 AND 1000000),
  progress_total integer CHECK (progress_total BETWEEN 0 AND 1000000),
  last_progress_at timestamptz,
  failed_stage text CHECK (failed_stage IN ('queued', 'claimed', 'listing', 'reading', 'analysing', 'scanning', 'publishing', 'finished')),
  claimed_at timestamptz,
  seconds_used integer NOT NULL DEFAULT 0 CHECK (seconds_used >= 0),
  CONSTRAINT nv_code_scans_check CHECK (files_served BETWEEN 0 AND budget_files),
  CONSTRAINT nv_code_scans_check1 CHECK (bytes_served BETWEEN 0 AND budget_bytes),
  CONSTRAINT nv_code_scans_check2 CHECK ((state = 'running') = (lease_digest IS NOT NULL AND lease_expires_at IS NOT NULL AND lease_owner IS NOT NULL)),
  CONSTRAINT nv_code_scans_check3 CHECK ((state IN ('succeeded', 'failed', 'cancelled', 'fenced')) = (finished_at IS NOT NULL)),
  CONSTRAINT nv_code_scans_check4 CHECK ((state = 'succeeded') = (coverage IS NOT NULL AND finding_count IS NOT NULL)),
  CONSTRAINT nv_code_scans_claimed CHECK ((claimed_at IS NULL) = (started_at IS NULL)),
  CONSTRAINT nv_code_scans_finished_stage CHECK ((state IN ('succeeded', 'failed', 'cancelled', 'fenced')) = (stage = 'finished')),
  CONSTRAINT nv_code_scans_progress_counted CHECK ((progress_done IS NULL) = (progress_total IS NULL)
    AND (progress_done IS NULL OR progress_done <= progress_total)),
  CONSTRAINT nv_code_scans_released_within_reserved CHECK (files_released BETWEEN 0 AND files_served AND bytes_released BETWEEN 0 AND bytes_served),
  UNIQUE (workspace_id, idempotency_key),
  UNIQUE (scan_id, workspace_id),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_code_scans_asset_idx ON nv_code_scans (workspace_id, asset_id, requested_at DESC);
CREATE INDEX nv_code_scans_claimed_idx ON nv_code_scans (workspace_id, claimed_at) WHERE claimed_at IS NOT NULL;
CREATE UNIQUE INDEX nv_code_scans_live_idx ON nv_code_scans (asset_id) WHERE state IN ('queued', 'running');
CREATE INDEX nv_code_scans_queue_idx ON nv_code_scans (requested_at) WHERE state IN ('queued', 'running');
CREATE INDEX nv_code_scans_running_idx ON nv_code_scans (workspace_id) WHERE state = 'running';
COMMENT ON COLUMN nv_code_scans.files_served IS 'Distinct blobs reserved against the budget; nothing refunds a reservation.';
COMMENT ON COLUMN nv_code_scans.bytes_served IS 'Listed bytes charged against the budget, once per reserved read; nothing refunds a reservation.';

CREATE TABLE nv_code_scan_files (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  path text NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
  kind text NOT NULL CHECK (kind IN ('blob', 'symlink', 'submodule', 'unsupported_entry')),
  blob_sha text CHECK (blob_sha ~ '^[0-9a-f]{40}$'),
  size bigint CHECK (size >= 0),
  served boolean NOT NULL DEFAULT false,
  withheld boolean NOT NULL DEFAULT false,
  delivery text CHECK (delivery IN ('released', 'not_text', 'too_large', 'unavailable')),
  released_attempt integer CHECK (released_attempt >= 1),
  lines integer CHECK (lines >= 1),
  CONSTRAINT nv_code_scan_files_check CHECK ((kind = 'blob') = (blob_sha IS NOT NULL AND size IS NOT NULL)),
  CONSTRAINT nv_code_scan_files_check1 CHECK (kind = 'blob' OR NOT (served OR withheld)),
  CONSTRAINT nv_code_scan_files_check2 CHECK (NOT (served AND withheld)),
  CONSTRAINT nv_code_scan_files_delivery_reserved CHECK (delivery IS NULL OR served),
  CONSTRAINT nv_code_scan_files_lines_released CHECK (lines IS NULL OR delivery = 'released'),
  CONSTRAINT nv_code_scan_files_released_attempt CHECK ((delivery = 'released') = (released_attempt IS NOT NULL)),
  PRIMARY KEY (scan_id, path),
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_code_scan_files_blob_idx ON nv_code_scan_files (scan_id, blob_sha) WHERE kind = 'blob';
COMMENT ON COLUMN nv_code_scan_files.served IS
  'Reserved: in the recorded tree, within the budget, its listed size charged before the read. Not that it was released (delivery).';

CREATE TABLE nv_code_scan_findings (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  finding_id text NOT NULL CHECK (finding_id ~ '^[A-Za-z0-9_-]{1,128}$'),
  asset_id uuid NOT NULL,
  commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
  engine_version text NOT NULL,
  ruleset text NOT NULL,
  rule_id text NOT NULL CHECK (rule_id ~ '^[A-Za-z0-9._:/-]{1,128}$'),
  category text NOT NULL CHECK (length(category) BETWEEN 1 AND 64),
  severity text NOT NULL CHECK (severity IN ('critical', 'serious', 'warning')),
  verdict text NOT NULL CHECK (length(verdict) BETWEEN 1 AND 64),
  title text NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
  why text NOT NULL CHECK (length(why) <= 4000),
  fix text NOT NULL CHECK (length(fix) <= 4000),
  path text CHECK (length(path) BETWEEN 1 AND 4096),
  line integer CHECK (line >= 1),
  evidence jsonb CHECK (evidence IS NULL OR (jsonb_typeof(evidence) = 'object' AND evidence->>'v' = '1' AND octet_length(evidence::text) <= 16384)),
  advisory_binding text CHECK (advisory_binding IN ('not_applicable', 'unasked', 'stale', 'unavailable', 'checked', 'verified')),
  PRIMARY KEY (scan_id, finding_id),
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);

CREATE TABLE nv_code_finding_decisions (
  decision_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  finding_id text NOT NULL CHECK (finding_id ~ '^[A-Za-z0-9_-]{1,128}$'),
  disposition text NOT NULL CHECK (disposition IN ('open', 'accepted_risk', 'false_positive')),
  reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
  expires_at timestamptz,
  decided_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  decided_at timestamptz NOT NULL DEFAULT now(),
  idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._:-]{8,128}$'),
  CONSTRAINT nv_code_finding_decisions_check CHECK ((disposition = 'accepted_risk') = (expires_at IS NOT NULL)),
  CONSTRAINT nv_code_finding_decisions_check1 CHECK (expires_at IS NULL OR expires_at > decided_at),
  UNIQUE (workspace_id, idempotency_key),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_code_finding_decisions_finding_idx ON nv_code_finding_decisions (workspace_id, asset_id, finding_id, decided_at DESC);

-- The packages a scan stated, by attempt, and where each version stands written.

CREATE TABLE nv_code_scan_inventories (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  attempt integer NOT NULL CHECK (attempt >= 1),
  listed integer NOT NULL CHECK (listed >= 0),
  kept integer NOT NULL CHECK (kept BETWEEN 0 AND 5000),
  published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT nv_code_scan_inventories_check CHECK (kept <= listed),
  PRIMARY KEY (scan_id, attempt),
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);

CREATE TABLE nv_code_scan_components (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  attempt integer NOT NULL,
  ordinal integer NOT NULL CHECK (ordinal BETWEEN 0 AND 4999),
  ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'pypi', 'go', 'maven', 'packagist', 'rubygems', 'cargo', 'nuget')),
  name text NOT NULL CHECK (name ~ '^[!-~]+$' AND length(name) <= 256),
  version text NOT NULL CHECK (version ~ '^[!-~]([ -~]{0,126}[!-~])?$'),
  purl text CHECK (purl ~ '^pkg:[!-~]+$' AND length(purl) <= 604),
  source text NOT NULL CHECK (source IN ('lock', 'pin', 'range')),
  direct boolean NOT NULL,
  dev boolean NOT NULL,
  path text NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
  PRIMARY KEY (scan_id, attempt, ordinal),
  FOREIGN KEY (scan_id, attempt) REFERENCES nv_code_scan_inventories(scan_id, attempt) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);

CREATE TABLE nv_code_scan_manifests (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  attempt integer NOT NULL CHECK (attempt >= 1),
  path text NOT NULL,
  blob_sha text NOT NULL CHECK (blob_sha ~ '^[0-9a-f]{40}$'),
  names text[] NOT NULL CHECK (cardinality(names) <= 40000),
  versions text[] NOT NULL CHECK (cardinality(versions) <= 40000),
  PRIMARY KEY (scan_id, attempt, path),
  FOREIGN KEY (scan_id, path) REFERENCES nv_code_scan_files(scan_id, path) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);

-- What is asked of public sources, by consent alone, and the answers a finding rests on.

CREATE TABLE nv_asset_dependency_consents (
  consent_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  sources text[] NOT NULL CHECK (sources <@ ARRAY['osv', 'deps_dev', 'epss', 'kev'] AND cardinality(sources) <= 4),
  registry boolean NOT NULL,
  decided_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  decided_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_repositories(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_asset_dependency_consents_asset_idx ON nv_asset_dependency_consents (workspace_id, asset_id, decided_at DESC);

CREATE TABLE nv_dependency_lookup_cache (
  workspace_id uuid NOT NULL REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  source text NOT NULL CHECK (source IN ('osv', 'deps_dev', 'epss', 'kev', 'registry')),
  request_key text NOT NULL CHECK (request_key ~ '^[0-9a-f]{64}$'),
  fetched_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  http_status integer NOT NULL CHECK (http_status BETWEEN 100 AND 599),
  body text NOT NULL CHECK (octet_length(body) <= 8388608),
  body_sha256 text NOT NULL CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT nv_dependency_lookup_cache_check CHECK (expires_at > fetched_at),
  PRIMARY KEY (workspace_id, source, request_key)
);
CREATE INDEX nv_dependency_lookup_cache_expiry_idx ON nv_dependency_lookup_cache (expires_at);

CREATE TABLE nv_code_scan_lookups (
  lookup_id uuid PRIMARY KEY,
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('osv_query', 'osv_record', 'licence', 'epss', 'kev', 'registry')),
  source text NOT NULL CHECK (source IN ('osv', 'deps_dev', 'epss', 'kev', 'registry')),
  request_key text NOT NULL CHECK (request_key ~ '^[0-9a-f]{64}$'),
  subjects text[] NOT NULL CHECK (cardinality(subjects) <= 250),
  status text NOT NULL CHECK (status IN ('asking', 'checked', 'unknown', 'unavailable', 'rate_limited')),
  from_cache boolean,
  fetched_at timestamptz,
  http_status integer CHECK (http_status BETWEEN 100 AND 599),
  body_sha256 text CHECK (body_sha256 ~ '^[0-9a-f]{64}$'),
  incomplete text[] NOT NULL DEFAULT '{}' CHECK (cardinality(incomplete) <= 250),
  answered text[] NOT NULL DEFAULT '{}' CHECK (cardinality(answered) <= 8192),
  advisories jsonb,
  asked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  attempt integer CHECK (attempt >= 1),
  CONSTRAINT nv_code_scan_lookups_check CHECK (
    CASE WHEN jsonb_typeof(advisories) = 'array'
      THEN kind = 'osv_query' AND status = 'checked' AND jsonb_array_length(advisories) = cardinality(subjects)
      ELSE advisories IS NULL END),
  CONSTRAINT nv_code_scan_lookups_check1 CHECK ((status = 'asking') = (from_cache IS NULL)),
  CONSTRAINT nv_code_scan_lookups_scan_key UNIQUE (lookup_id, scan_id, workspace_id),
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_code_scan_lookups_asking_idx ON nv_code_scan_lookups (asked_at) WHERE status = 'asking';
CREATE INDEX nv_code_scan_lookups_scan_idx ON nv_code_scan_lookups (scan_id, kind);

CREATE TABLE nv_code_scan_finding_advisories (
  scan_id uuid NOT NULL,
  workspace_id uuid NOT NULL,
  finding_id text NOT NULL,
  advisory_id text NOT NULL CHECK (advisory_id ~ '^[A-Za-z][A-Za-z0-9._-]{2,63}$'),
  cve text CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
  query_lookup_id uuid,
  record_lookup_id uuid,
  CONSTRAINT nv_code_scan_finding_advisories_check CHECK (record_lookup_id IS NULL OR query_lookup_id IS NOT NULL),
  PRIMARY KEY (scan_id, finding_id, advisory_id),
  FOREIGN KEY (scan_id, finding_id) REFERENCES nv_code_scan_findings(scan_id, finding_id) ON DELETE CASCADE,
  FOREIGN KEY (scan_id, workspace_id) REFERENCES nv_code_scans(scan_id, workspace_id) ON DELETE CASCADE,
  FOREIGN KEY (query_lookup_id, scan_id, workspace_id) REFERENCES nv_code_scan_lookups(lookup_id, scan_id, workspace_id) ON DELETE CASCADE,
  FOREIGN KEY (record_lookup_id, scan_id, workspace_id) REFERENCES nv_code_scan_lookups(lookup_id, scan_id, workspace_id) ON DELETE CASCADE
);

-- Domains and sites: control proven by the name itself, a policy with a budget, and what was observed under it.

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
  proven_at timestamptz,
  renewal_tried_at timestamptz,
  CONSTRAINT nv_asset_sites_check CHECK ((state = 'verified') = (verified_at IS NOT NULL)),
  CONSTRAINT nv_asset_sites_check1 CHECK ((verified_at IS NULL) = (verified_until IS NULL) AND (verified_at IS NULL) = (verified_method IS NULL)),
  CONSTRAINT nv_asset_sites_check2 CHECK (verified_until IS NULL
    OR (verified_until > verified_at AND verified_until <= verified_at + interval '7 days')),
  CONSTRAINT nv_asset_sites_check3 CHECK (verified_method IS DISTINCT FROM 'https_well_known' OR kind = 'host'),
  CONSTRAINT nv_asset_sites_check4 CHECK ((state = 'removed') = (removed_at IS NOT NULL)),
  CONSTRAINT nv_asset_sites_proven_check CHECK ((proven_at IS NULL) = (verified_at IS NULL)
    AND (proven_at IS NULL OR (proven_at <= verified_at AND verified_until <= proven_at + interval '90 days'))),
  UNIQUE (asset_id, workspace_id)
);
CREATE INDEX nv_asset_sites_any_name_idx ON nv_asset_sites (target);
CREATE INDEX nv_asset_sites_name_idx ON nv_asset_sites (workspace_id, target);
CREATE UNIQUE INDEX nv_asset_sites_target_idx ON nv_asset_sites (workspace_id, target) WHERE state <> 'removed';

CREATE TABLE nv_asset_site_challenges (
  challenge_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  target text NOT NULL,
  method text NOT NULL CHECK (method IN ('dns_txt', 'https_well_known')),
  purpose text NOT NULL CHECK (purpose = 'control'),
  token_digest text NOT NULL UNIQUE CHECK (token_digest ~ '^[0-9a-f]{64}$'),
  issued_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  reads integer NOT NULL DEFAULT 0 CHECK (reads BETWEEN 0 AND 20),
  consumed_at timestamptz,
  outcome text CHECK (outcome IN ('verified', 'absent', 'mismatch', 'unavailable', 'expired', 'superseded')),
  last_read_at timestamptz,
  answered_reads integer NOT NULL DEFAULT 0,
  CONSTRAINT nv_asset_site_challenges_answered_check CHECK (answered_reads BETWEEN 0 AND reads),
  CONSTRAINT nv_asset_site_challenges_check CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '72 hours'),
  CONSTRAINT nv_asset_site_challenges_check1 CHECK ((consumed_at IS NULL) = (outcome IS NULL)),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_sites(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_asset_site_challenges_asset_idx ON nv_asset_site_challenges (workspace_id, asset_id, issued_at DESC);
CREATE INDEX nv_asset_site_challenges_day_idx ON nv_asset_site_challenges (last_read_at) WHERE last_read_at IS NOT NULL;
CREATE UNIQUE INDEX nv_asset_site_challenges_open_idx ON nv_asset_site_challenges (asset_id) WHERE consumed_at IS NULL;
CREATE INDEX nv_asset_site_challenges_read_idx ON nv_asset_site_challenges (workspace_id, last_read_at) WHERE last_read_at IS NOT NULL;

CREATE TABLE nv_asset_site_policies (
  policy_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  classes text[] NOT NULL CHECK (cardinality(classes) BETWEEN 1 AND 3
    AND classes <@ ARRAY['tls_certificate', 'dns_email_policy', 'security_headers']),
  interval_seconds integer NOT NULL CHECK (interval_seconds BETWEEN 3600 AND 604800),
  daily_budget integer NOT NULL CHECK (daily_budget BETWEEN 1 AND 24),
  approved_by uuid NOT NULL REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  approved_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoked_by uuid REFERENCES nv_identity_principals(principal_id) ON DELETE RESTRICT,
  scheduled boolean NOT NULL DEFAULT false,
  CONSTRAINT nv_asset_site_policies_check CHECK (expires_at > approved_at AND expires_at <= approved_at + interval '90 days'),
  CONSTRAINT nv_asset_site_policies_check1 CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_sites(asset_id, workspace_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX nv_asset_site_policies_live_idx ON nv_asset_site_policies (asset_id) WHERE revoked_at IS NULL;
ALTER TABLE nv_asset_site_policies ADD CONSTRAINT nv_asset_site_policies_site_key UNIQUE (policy_id, asset_id, workspace_id);
CREATE INDEX nv_asset_site_policies_scheduled_idx ON nv_asset_site_policies (expires_at) WHERE scheduled AND revoked_at IS NULL;

CREATE TABLE nv_asset_site_observations (
  observation_id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL,
  asset_id uuid NOT NULL,
  policy_id uuid NOT NULL,
  class text NOT NULL CHECK (class IN ('tls_certificate', 'dns_email_policy', 'security_headers')),
  epoch integer NOT NULL CHECK (epoch >= 1),
  ticket_digest text NOT NULL UNIQUE CHECK (ticket_digest ~ '^[0-9a-f]{64}$'),
  state text NOT NULL CHECK (state IN ('admitted', 'recorded', 'unavailable', 'stale')),
  admitted_at timestamptz NOT NULL DEFAULT now(),
  observed_at timestamptz,
  result jsonb CHECK (result IS NULL OR (jsonb_typeof(result) = 'object' AND octet_length(result::text) <= 16384)),
  requested_by uuid,
  scheduled boolean NOT NULL DEFAULT false,
  CONSTRAINT nv_asset_site_observations_check CHECK ((state = 'recorded') = (result IS NOT NULL)),
  CONSTRAINT nv_asset_site_observations_check1 CHECK ((state = 'admitted') = (observed_at IS NULL)),
  FOREIGN KEY (asset_id, workspace_id) REFERENCES nv_asset_sites(asset_id, workspace_id) ON DELETE CASCADE,
  CONSTRAINT nv_asset_site_observations_policy_fkey FOREIGN KEY (policy_id, asset_id, workspace_id)
    REFERENCES nv_asset_site_policies(policy_id, asset_id, workspace_id) ON DELETE CASCADE
);
CREATE INDEX nv_asset_site_observations_admitted_idx ON nv_asset_site_observations (workspace_id, admitted_at) WHERE state = 'admitted';
CREATE INDEX nv_asset_site_observations_asset_idx ON nv_asset_site_observations (workspace_id, asset_id, class, admitted_at DESC);
CREATE INDEX nv_asset_site_observations_day_idx ON nv_asset_site_observations (admitted_at);

CREATE TABLE nv_asset_site_suspensions (
  suspension_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid REFERENCES nv_account_workspaces(workspace_id) ON DELETE CASCADE,
  target text CHECK (target = lower(target) AND length(target) BETWEEN 4 AND 253),
  reason text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 500),
  created_at timestamptz NOT NULL DEFAULT now(),
  lifted_at timestamptz,
  CONSTRAINT nv_asset_site_suspensions_check CHECK (lifted_at >= created_at)
);
CREATE INDEX nv_asset_site_suspensions_live_idx ON nv_asset_site_suspensions (target, workspace_id) WHERE lifted_at IS NULL;

-- Row security: a request sees its own workspace's rows, and the service, where it says so, all of them.

ALTER TABLE nv_account_workspaces ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_account_workspaces_read ON nv_account_workspaces FOR SELECT USING (owner_principal_id = nv_request_principal()
  OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()));
CREATE POLICY nv_account_workspaces_create ON nv_account_workspaces FOR INSERT WITH CHECK (owner_principal_id = nv_request_principal());
ALTER TABLE nv_account_workspace_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_account_workspace_members_read ON nv_account_workspace_members FOR SELECT USING (principal_id = nv_request_principal());
CREATE POLICY nv_account_workspace_members_create ON nv_account_workspace_members FOR INSERT WITH CHECK (principal_id = nv_request_principal());

ALTER TABLE nv_asset_audit ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_audit_scope ON nv_asset_audit
  USING (workspace_id IS NULL OR nv_asset_scope(workspace_id)) WITH CHECK (workspace_id IS NULL OR nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_site_suspensions ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_site_suspensions_scope ON nv_asset_site_suspensions
  USING (workspace_id IS NULL OR nv_asset_scope(workspace_id)) WITH CHECK (workspace_id IS NULL OR nv_asset_scope(workspace_id));

ALTER TABLE nv_asset_connect_states ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_connect_states_scope ON nv_asset_connect_states USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_connections ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_connections_scope ON nv_asset_connections USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_dependency_consents ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_dependency_consents_scope ON nv_asset_dependency_consents USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_grants_scope ON nv_asset_grants USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_proofs ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_proofs_scope ON nv_asset_proofs USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_repositories ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_repositories_scope ON nv_asset_repositories USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_site_policies ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_site_policies_scope ON nv_asset_site_policies USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_sites ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_sites_scope ON nv_asset_sites USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_finding_decisions ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_finding_decisions_scope ON nv_code_finding_decisions USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_scan_components ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_components_scope ON nv_code_scan_components USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_scan_files ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_files_scope ON nv_code_scan_files USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_scan_finding_advisories ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_finding_advisories_scope ON nv_code_scan_finding_advisories
  USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_scan_inventories ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_inventories_scope ON nv_code_scan_inventories USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_scan_lookups ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_lookups_scope ON nv_code_scan_lookups USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_scan_manifests ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_manifests_scope ON nv_code_scan_manifests USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_dependency_lookup_cache ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_dependency_lookup_cache_scope ON nv_dependency_lookup_cache USING (nv_asset_scope(workspace_id)) WITH CHECK (nv_asset_scope(workspace_id));

-- The four that lists and counts read by the thousand ask once for each statement, not for each row.
ALTER TABLE nv_asset_site_challenges ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_site_challenges_scope ON nv_asset_site_challenges
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
    OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_asset_site_observations ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_asset_site_observations_scope ON nv_asset_site_observations
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
    OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_scan_findings ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scan_findings_scope ON nv_code_scan_findings
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
    OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));
ALTER TABLE nv_code_scans ENABLE ROW LEVEL SECURITY;
CREATE POLICY nv_code_scans_scope ON nv_code_scans
  USING ((SELECT current_setting('nv.asset_scope', true) = 'system')
    OR workspace_id IN (SELECT m.workspace_id FROM nv_account_workspace_members m WHERE m.principal_id = nv_request_principal()))
  WITH CHECK (nv_asset_scope(workspace_id));

-- Each function made here looks its names up in this schema alone, whatever the session's search path is. An extension's are its own.
DO $pin$
DECLARE routine record;
BEGIN
  FOR routine IN SELECT p.oid::regprocedure AS signature FROM pg_proc p
                  WHERE p.pronamespace = current_schema()::regnamespace AND p.proname LIKE 'nv\_%' LOOP
    EXECUTE format('ALTER FUNCTION %s SET search_path = %I, pg_temp', routine.signature, current_schema());
  END LOOP;
END
$pin$;
