-- A CANDIDATE. Nothing applies this file: no runner, image or release reads
-- db/candidates. It would drop the 57 tables of the earlier product with every
-- row in them, and only the owner of a database may decide that. README.md
-- beside it says what has to be decided and done first, and what a release that
-- takes it as a numbered migration has to change with it.
--
-- It cannot be undone but by a backup taken before it. So it refuses to run
-- over rows that nobody has said may go. `nv.retirement`, a setting of the
-- transaction, says for each table that holds rows how many, and their digest,
-- as scripts/alpha-db.js retired counted and exported them. A row that came,
-- changed or went since is refused. A database with none of these rows needs
-- no word.
--
-- Written for the schema at 062, in one transaction, in any schema.

SET LOCAL TimeZone = 'UTC';
SET LOCAL lock_timeout = '10s';

-- 1. Nobody writes meanwhile: neither these tables nor, for the two triggers
-- that change, the directory. A sign-in under way is waited for, ten seconds.
LOCK TABLE nv_identity_principals, nv_identity_scopes IN ACCESS EXCLUSIVE MODE;
LOCK TABLE
  nv_sessions, nv_security_state, nv_webhooks, nv_intelligence_events, nv_recovery_snapshots, nv_evidence_chain,
  nv_github_app_installations, nv_github_app_audit,
  nv_governance_policies, nv_governance_policy_versions, nv_governance_review_assignments, nv_governance_approvals,
  nv_governance_policy_heads, nv_governance_activations, nv_governance_audit, nv_governance_policy_drafts,
  nv_governance_version_withdrawals, nv_governance_idempotency, nv_governance_activation_evidence,
  nv_governance_policy_decisions, nv_governance_exception_requests, nv_governance_exception_events,
  nv_governance_event_outbox, nv_governance_notification_preferences, nv_governance_webhooks,
  nv_governance_webhook_deliveries, nv_governance_webhook_attempts, nv_governance_exports,
  nv_alpha_invites, nv_alpha_testers, nv_alpha_sessions, nv_alpha_redemption_locks, nv_alpha_provider_bindings,
  nv_alpha_provider_webhook_ownership, nv_alpha_cleanup_manifest, nv_alpha_cleanup_tasks,
  nv_alpha_provider_session_ownership, nv_alpha_feedback, nv_alpha_deletion_requests, nv_alpha_deletion_blocks,
  nv_alpha_purge_reports, nv_alpha_retained_integrity, nv_alpha_audit_purge_authorizations, nv_alpha_cohort_retention,
  nv_exposure_scans, nv_exposure_findings, nv_exposure_observations, nv_exposure_history_sightings,
  nv_exposure_verifications, nv_exposure_readability_probes,
  nv_code_audits, nv_code_audit_findings, nv_code_audit_components, nv_code_audit_alerts, nv_code_audit_triage,
  nv_code_audit_triage_events, nv_code_audit_resolutions
IN ACCESS EXCLUSIVE MODE;

-- 2. What may go, and the receipt of it. Names and counts are all that a
-- refusal tells. A digest is over the digests of the rows, each a row as JSON
-- text in UTC, sorted: scripts/retired-tables.js works out the same.
DO $guard$
DECLARE
  said jsonb := nullif(current_setting('nv.retirement', true), '')::jsonb;
  kept text;
  held bigint;
  digest text;
  entry jsonb;
  unended text[] := '{}';
  refused text[] := '{}';
BEGIN
  -- What was begun and is not ended has no word that lets it go.
  SELECT count(*) INTO held FROM nv_exposure_scans WHERE state IN ('queued', 'running');
  IF held > 0 THEN unended := unended || format('nv_exposure_scans (%s queued or running)', held); END IF;
  SELECT count(*) INTO held FROM nv_alpha_cleanup_tasks WHERE status <> 'verified';
  IF held > 0 THEN unended := unended || format('nv_alpha_cleanup_tasks (%s not verified)', held); END IF;
  IF cardinality(unended) > 0 THEN
    RAISE EXCEPTION 'NV_RETIREMENT_UNENDED: nothing was dropped. Not ended: %', array_to_string(unended, ', ')
      USING ERRCODE = 'object_not_in_prerequisite_state';
  END IF;

  IF said IS NOT NULL AND (said->>'schema' IS DISTINCT FROM 'nv.retirement/1' OR said->>'confirm' IS DISTINCT FROM 'DROP THE EARLIER PRODUCT'
      OR coalesce(said->>'export', '') !~ '^[0-9a-f]{64}$' OR jsonb_typeof(said->'tables') IS DISTINCT FROM 'object') THEN
    RAISE EXCEPTION 'NV_RETIREMENT_FORM: nothing was dropped. nv.retirement is not an acknowledgement of this kind' USING ERRCODE = 'invalid_parameter_value';
  END IF;

  FOREACH kept IN ARRAY ARRAY[
    'nv_sessions', 'nv_security_state', 'nv_webhooks', 'nv_intelligence_events', 'nv_recovery_snapshots', 'nv_evidence_chain',
    'nv_github_app_installations', 'nv_github_app_audit',
    'nv_governance_policies', 'nv_governance_policy_versions', 'nv_governance_review_assignments', 'nv_governance_approvals',
    'nv_governance_policy_heads', 'nv_governance_activations', 'nv_governance_audit', 'nv_governance_policy_drafts',
    'nv_governance_version_withdrawals', 'nv_governance_idempotency', 'nv_governance_activation_evidence',
    'nv_governance_policy_decisions', 'nv_governance_exception_requests', 'nv_governance_exception_events',
    'nv_governance_event_outbox', 'nv_governance_notification_preferences', 'nv_governance_webhooks',
    'nv_governance_webhook_deliveries', 'nv_governance_webhook_attempts', 'nv_governance_exports',
    'nv_alpha_invites', 'nv_alpha_testers', 'nv_alpha_sessions', 'nv_alpha_redemption_locks', 'nv_alpha_provider_bindings',
    'nv_alpha_provider_webhook_ownership', 'nv_alpha_cleanup_manifest', 'nv_alpha_cleanup_tasks',
    'nv_alpha_provider_session_ownership', 'nv_alpha_feedback', 'nv_alpha_deletion_requests', 'nv_alpha_deletion_blocks',
    'nv_alpha_purge_reports', 'nv_alpha_retained_integrity', 'nv_alpha_audit_purge_authorizations', 'nv_alpha_cohort_retention',
    'nv_exposure_scans', 'nv_exposure_findings', 'nv_exposure_observations', 'nv_exposure_history_sightings',
    'nv_exposure_verifications', 'nv_exposure_readability_probes',
    'nv_code_audits', 'nv_code_audit_findings', 'nv_code_audit_components', 'nv_code_audit_alerts', 'nv_code_audit_triage',
    'nv_code_audit_triage_events', 'nv_code_audit_resolutions']
  LOOP
    EXECUTE format($digest$
      SELECT count(*), encode(sha256(convert_to(coalesce(string_agg(line, E'\n' ORDER BY line COLLATE "C"), ''), 'UTF8')), 'hex')
        FROM (SELECT encode(sha256(convert_to(to_jsonb(kept)::text, 'UTF8')), 'hex') AS line FROM %I kept) lines
    $digest$, kept) INTO held, digest;
    entry := said->'tables'->kept;
    CONTINUE WHEN held = 0 AND entry IS NULL;
    IF entry IS NULL THEN
      refused := refused || format('%s (%s rows, not acknowledged)', kept, held);
    ELSIF entry->'rows' IS DISTINCT FROM to_jsonb(held) OR entry->>'sha256' IS DISTINCT FROM digest THEN
      refused := refused || format('%s (%s rows, not those acknowledged)', kept, held);
    ELSIF held > 0 THEN
      INSERT INTO nv_identity_events(kind, actor, detail)
      VALUES ('schema.retired', 'migration:retire_earlier_product', jsonb_build_object('table', kept, 'rows', held, 'sha256', digest, 'export', said->>'export'));
    END IF;
  END LOOP;
  IF cardinality(refused) > 0 THEN
    RAISE EXCEPTION 'NV_RETIREMENT_UNACKNOWLEDGED: nothing was dropped. %', array_to_string(refused, ', ')
      USING ERRCODE = 'object_not_in_prerequisite_state', HINT = 'Export them with scripts/alpha-db.js retired, decide, and acknowledge exactly that export.';
  END IF;

  -- A hook that an earlier release made in somebody's repository goes on
  -- sending until it is removed there. These rows are the only list of them.
  SELECT (SELECT count(*) FROM nv_webhooks WHERE active AND provider_hook_id IS NOT NULL)
       + (SELECT count(*) FROM nv_alpha_provider_webhook_ownership WHERE released_at IS NULL) INTO held;
  IF held > 0 AND said->>'hooksRemoved' IS DISTINCT FROM 'yes' THEN
    RAISE EXCEPTION 'NV_RETIREMENT_HOOKS: nothing was dropped. % hooks may still stand at the provider, and nobody said that they are removed', held
      USING ERRCODE = 'object_not_in_prerequisite_state';
  END IF;
END $guard$;

-- 3. Two rules of the directory reached into these tables. A principal that
-- closes still gives up its scopes, and a retired scope's rows are still
-- removed by the owner alone, from whatever table keeps rows under a key: none
-- does now. 034's and 035's functions, less their last statements.
CREATE OR REPLACE FUNCTION nv_identity_principals_enforce() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status = 'closed' AND OLD.status <> 'closed' THEN
    UPDATE nv_identity_scopes SET state = 'retired', basis = 'closure'
     WHERE principal_id = NEW.principal_id AND state = 'owned';
  END IF;
  RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION nv_identity_scope_purge(key text) RETURNS TABLE(table_name text, row_count bigint)
LANGUAGE plpgsql AS $$
DECLARE source record;
BEGIN
  IF NOT nv_role_owns_directory() THEN
    RAISE EXCEPTION 'NV_OWNER_ONLY: the rows of a retired scope are removed by the role that owns the directory'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  PERFORM 1 FROM nv_identity_scopes WHERE scope_key = key AND state = 'retired' FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NV_IDENTITY_PURGE_STATE: only the rows of a retired scope are removed' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN QUERY SELECT counted.table_name, counted.row_count FROM nv_identity_scope_rows(key) counted;
  FOR source IN
    SELECT c.oid::regclass AS relation, nv_identity_key_column(c.oid::regclass) AS field
      FROM pg_class c
     WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p')
       AND c.relname LIKE 'nv\_%' AND c.relname NOT LIKE 'nv\_identity\_%'
       AND nv_identity_key_column(c.oid::regclass) IS NOT NULL
     ORDER BY c.relname
  LOOP
    EXECUTE format('DELETE FROM %s WHERE %I = $1', source.relation, source.field) USING key;
  END LOOP;
END $$;

-- Its one act was to end the earlier product's sessions.
DROP TRIGGER nv_identity_scopes_enforce ON nv_identity_scopes;
DROP FUNCTION nv_identity_scopes_enforce();

-- 4. The tables, each after those that refer to it. RESTRICT is the default:
-- a table that something unforeseen hangs from stops all of this.
DROP TABLE nv_governance_webhook_attempts;
DROP TABLE nv_governance_approvals;
DROP TABLE nv_governance_policy_heads;
DROP TABLE nv_governance_audit;
DROP TABLE nv_governance_policy_drafts;
DROP TABLE nv_governance_version_withdrawals;
DROP TABLE nv_governance_idempotency;
DROP TABLE nv_governance_activation_evidence;
DROP TABLE nv_governance_policy_decisions;
DROP TABLE nv_governance_exception_events;
DROP TABLE nv_governance_notification_preferences;
DROP TABLE nv_governance_exports;
DROP TABLE nv_alpha_sessions;
DROP TABLE nv_alpha_redemption_locks;
DROP TABLE nv_alpha_provider_webhook_ownership;
DROP TABLE nv_alpha_cleanup_tasks;
DROP TABLE nv_alpha_provider_session_ownership;
DROP TABLE nv_alpha_feedback;
DROP TABLE nv_alpha_deletion_blocks;
DROP TABLE nv_alpha_purge_reports;
DROP TABLE nv_alpha_audit_purge_authorizations;
DROP TABLE nv_alpha_cohort_retention;
DROP TABLE nv_exposure_history_sightings;
DROP TABLE nv_exposure_verifications;
DROP TABLE nv_exposure_readability_probes;
DROP TABLE nv_code_audit_findings;
DROP TABLE nv_code_audit_components;
DROP TABLE nv_code_audit_alerts;
DROP TABLE nv_code_audit_triage;
DROP TABLE nv_code_audit_triage_events;
DROP TABLE nv_code_audit_resolutions;
DROP TABLE nv_sessions;
DROP TABLE nv_security_state;
DROP TABLE nv_webhooks;
DROP TABLE nv_intelligence_events;
DROP TABLE nv_recovery_snapshots;
DROP TABLE nv_evidence_chain;
DROP TABLE nv_github_app_installations;
DROP TABLE nv_github_app_audit;

DROP TABLE nv_governance_webhook_deliveries;
DROP TABLE nv_governance_review_assignments;
DROP TABLE nv_governance_activations;
DROP TABLE nv_governance_exception_requests;
DROP TABLE nv_alpha_cleanup_manifest;
DROP TABLE nv_alpha_deletion_requests;
DROP TABLE nv_alpha_retained_integrity;
DROP TABLE nv_exposure_observations;
DROP TABLE nv_exposure_findings;
DROP TABLE nv_code_audits;

DROP TABLE nv_governance_event_outbox;
DROP TABLE nv_governance_webhooks;
DROP TABLE nv_governance_policy_versions;
DROP TABLE nv_alpha_provider_bindings;
DROP TABLE nv_exposure_scans;

DROP TABLE nv_governance_policies;
DROP TABLE nv_alpha_testers;

DROP TABLE nv_alpha_invites;

-- 5. What only they used. Their triggers held these functions until now.
DROP FUNCTION nv_identity_same_actor(text, text);
DROP VIEW nv_identity_actor_keys;
DROP FUNCTION nv_identity_records_held(text);
DROP FUNCTION nv_sessions_scope_guard();
DROP FUNCTION nv_governance_reject_history_mutation();
DROP FUNCTION nv_governance_enqueue_lifecycle_event();
DROP FUNCTION nv_governance_enqueue_policy_decision();
DROP FUNCTION nv_governance_enqueue_webhook_deliveries();
DROP FUNCTION nv_governance_delivery_uuid(uuid, bigint);
DROP FUNCTION nv_alpha_provider_session_owner_guard();
DROP FUNCTION nv_alpha_cohort_metadata_purge_guard();
DROP FUNCTION nv_alpha_privacy_reject_immutable();
DROP FUNCTION nv_alpha_cleanup_manifest_require_task();
DROP FUNCTION nv_alpha_cleanup_tasks_monotonic_guard();
DROP FUNCTION nv_alpha_provider_bindings_monotonic_guard();
DROP FUNCTION nv_alpha_provider_session_ownership_monotonic_guard();
DROP FUNCTION nv_alpha_provider_webhook_ownership_monotonic_guard();
DROP FUNCTION nv_alpha_deletion_requests_monotonic_guard();
DROP FUNCTION nv_alpha_audit_purge_authorizations_must_clear();
DROP FUNCTION nv_alpha_governance_audit_purge_guard();
DROP FUNCTION nv_alpha_governance_decision_purge_guard();
DROP FUNCTION nv_alpha_governance_export_retention_guard();

-- 6. A function that is replaced loses its search path (035).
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
