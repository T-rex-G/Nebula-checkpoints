'use strict';
/*
 * The earlier product's 57 tables, and rows in them as its releases left them.
 *
 * No migration from 034 on changes one of the 57, so the same rows stand in a
 * database at 042 and in one at the newest. Every value is made up.
 */

/* One of the 57, by its family: nothing that is made since is named so. */
const EARLIER = /^nv_(?:alpha_|code_audit|exposure_|github_app_|governance_|(?:evidence_chain|intelligence_events|recovery_snapshots|security_state|sessions|webhooks)$)/;

/* Cannot hold a row past the end of a transaction: 015 refuses the commit. */
const NEVER_HELD = 'nv_alpha_audit_purge_authorizations';

const hex = (digit, length = 64) => digit.repeat(length);
const id = n => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const [TESTER, POLICY, VERSION, ACTIVATION, ASSIGNMENT, EXCEPTION, HOOK, MANIFEST, REQUEST, AUDIT, SCAN, MUTATION] = Array.from({ length: 12 }, (unused, n) => id(n + 1));

/* What each table is given, in an order the foreign keys allow. $KEY is whom the rows are kept under, $TESTER an invited tester's own key. */
const ROWS = `
INSERT INTO nv_security_state(identity_key, state) VALUES ('$KEY', '{"protected":["main"]}');
INSERT INTO nv_webhooks(hook_id, provider, owner, repo, identity_key, secret_enc, provider_hook_id)
  VALUES ('hook-1', 'github', 'fixture', 'notes', '$KEY', 'token-in-a-seal', 901);
INSERT INTO nv_intelligence_events(event_id, provider, owner, repo, identity_key, event_type, created_at)
  SELECT 'event-' || n, 'github', 'fixture', 'notes', '$KEY', 'push', '2026-01-01T00:00:00Z'::timestamptz + n * interval '1 hour' FROM generate_series(1, 3) n;
INSERT INTO nv_recovery_snapshots(snapshot_id, provider, owner, repo, identity_key, snapshot, signature)
  VALUES ('snap-1', 'github', 'fixture', 'notes', '$KEY', '{"files":[]}', 'sig');
INSERT INTO nv_evidence_chain(repo_key, kind, record_id, previous_hash, record_hash, payload_hash)
  VALUES ('safety:$KEY', 'safety-change', 'r1', '0', 'h1', 'p1'), ('github:fixture/notes:$KEY', 'webhook', 'r2', '0', 'h2', 'p2');
INSERT INTO nv_github_app_installations(identity_key, installation_id, account_login, account_id, account_type, authorized_by_login, authorized_by_id, repository_selection)
  VALUES ('$KEY', 61, 'fixture', 7, 'User', 'fixture', 7, 'selected');
INSERT INTO nv_github_app_audit(event_id, identity_key, event_type) VALUES ('app-1', '$KEY', 'authorization.refreshed');

INSERT INTO nv_governance_policies(policy_id, scope_key, provider, authority, owner, repo, policy_key, name, created_by_identity_key, created_by_login)
  VALUES ('${POLICY}', 'github:github.com:fixture/notes', 'github', 'github.com', 'fixture', 'notes', 'main-policy', 'Main', '$KEY', 'fixture');
INSERT INTO nv_governance_policy_versions(version_id, policy_id, version_number, document, document_hash, authored_by_identity_key, authored_by_login, required_approvals)
  VALUES ('${VERSION}', '${POLICY}', 1, '{"rules":[]}', '${hex('1')}', '$KEY', 'fixture', 1);
INSERT INTO nv_governance_policy_heads(policy_id, active_version_id, revision) VALUES ('${POLICY}', '${VERSION}', 1);
INSERT INTO nv_governance_policy_drafts(draft_id, policy_id, document, document_hash, authored_by_identity_key, authored_by_login, required_approvals)
  VALUES ('${id(20)}', '${POLICY}', '{"rules":[]}', '${hex('2')}', '$KEY', 'fixture', 1);
INSERT INTO nv_governance_review_assignments(assignment_id, policy_id, version_id, reviewer_identity_key, reviewer_login, reviewer_access_level, reviewer_provider_role,
    authorization_source, authorization_fetched_at, authorization_expires_at)
  VALUES ('${ASSIGNMENT}', '${POLICY}', '${VERSION}', '${hex('8')}', 'reviewer', 40, 'maintain', 'provider', '2026-01-01', '2026-01-02');
INSERT INTO nv_governance_approvals(approval_id, version_id, decision, actor_identity_key, actor_login)
  VALUES ('${id(21)}', '${VERSION}', 'approve', '${hex('8')}', 'reviewer');
INSERT INTO nv_governance_activations(activation_id, policy_id, version_id, action, expected_revision, resulting_revision, actor_identity_key, actor_login, reason)
  VALUES ('${ACTIVATION}', '${POLICY}', '${VERSION}', 'activate', 0, 1, '$KEY', 'fixture', 'first');
INSERT INTO nv_governance_activation_evidence(activation_id, policy_id, version_id, scope_key, simulation_schema_version, simulation_engine_version, simulation_hash, scenario_set_hash,
    result_hash, proposed_document_hash, baseline_kind, baseline_document_hash, scenario_count, strengthened_count, relaxed_count, changed_count, actor_access_level,
    actor_provider_role, authorization_source, authorization_fetched_at, authorization_expires_at)
  VALUES ('${ACTIVATION}', '${POLICY}', '${VERSION}', 'github:github.com:fixture/notes', 1, 1, '${hex('1')}', '${hex('1')}', '${hex('1')}', '${hex('1')}', 'no-policy', '${hex('1')}',
    1, 0, 0, 0, 50, 'admin', 'provider', '2026-01-01', '2026-01-02');
INSERT INTO nv_governance_version_withdrawals(version_id, policy_id, scope_key, actor_identity_key)
  VALUES ('${VERSION}', '${POLICY}', 'github:github.com:fixture/notes', '$KEY');
INSERT INTO nv_governance_idempotency(scope_key, actor_identity_key, operation, idempotency_key_hash, request_hash)
  VALUES ('github:github.com:fixture/notes', '$KEY', 'policy.save', '${hex('3')}', '${hex('4')}');
INSERT INTO nv_governance_exception_requests(exception_id, scope_key, policy_id, version_id, document_hash, head_revision, kind, action, rule_ids, target, target_hash, reason,
    requested_by_identity_key, requested_by_login, authorization_access_level, authorization_provider_role, authorization_source, authorization_fetched_at, authorization_expires_at, expires_at)
  VALUES ('${EXCEPTION}', 'github:github.com:fixture/notes', '${POLICY}', '${VERSION}', '${hex('1')}', 1, 'waiver', 'branch.delete', '["one"]', '{"branch":"old"}', '${hex('5')}', 'planned',
    '$KEY', 'fixture', 30, 'write', 'provider', '2026-01-01', '2026-01-02', now() + interval '1 day');
INSERT INTO nv_governance_exception_events(event_id, exception_id, policy_id, version_id, event_type, actor_identity_key, actor_login, reason, authorization_access_level,
    authorization_provider_role, authorization_source, authorization_fetched_at, authorization_expires_at)
  VALUES ('${id(22)}', '${EXCEPTION}', '${POLICY}', '${VERSION}', 'approve', '${hex('8')}', 'reviewer', 'agreed', 50, 'admin', 'provider', '2026-01-01', '2026-01-02');
INSERT INTO nv_governance_notification_preferences(scope_key, identity_key, event_types) VALUES ('github:github.com:fixture/notes', '$KEY', '["policy.created"]');
INSERT INTO nv_governance_webhooks(webhook_id, scope_key, provider, authority, owner, repo, name, endpoint_url, event_types, secret_salt, created_by_identity_key, created_by_login)
  VALUES ('${HOOK}', 'github:github.com:fixture/notes', 'github', 'github.com', 'fixture', 'notes', 'Chat', 'https://receiver.example/hook', '["policy.created"]', '${hex('6')}', '$KEY', 'fixture');
-- The outbox and a delivery follow from this one, by 013's triggers.
INSERT INTO nv_governance_audit(event_id, scope_key, policy_id, version_id, event_type, actor_identity_key, actor_login, details, details_hash, previous_hash, record_hash)
  VALUES ('${id(23)}', 'github:github.com:fixture/notes', '${POLICY}', '${VERSION}', 'policy.created', '$KEY', 'fixture', '{}', '${hex('7')}', '0', '${hex('9')}');
INSERT INTO nv_governance_webhook_attempts(attempt_id, delivery_id, attempt_number, event_hash, request_timestamp, signature_hash, result, status_code)
  SELECT '${id(24)}', delivery_id, 1, '${hex('1')}', '2026-01-01', '${hex('2')}', 'delivered', 200 FROM nv_governance_webhook_deliveries;
UPDATE nv_governance_webhook_deliveries SET status = 'delivered', attempt_count = 1, last_status_code = 200, delivered_at = '2026-01-01';
INSERT INTO nv_governance_policy_decisions(decision_id, mutation_id, scope_key, provider, authority, owner, repo, actor_identity_key, actor_login, action, category, risk, source,
    descriptor_hash, policy_set_hash, active_policy_count, effective_effect, rollout_mode, enforcement_outcome, control_mapping, decision, decision_hash, previous_hash, record_hash)
  VALUES ('${id(25)}', '${MUTATION}', 'github:github.com:fixture/notes', 'github', 'github.com', 'fixture', 'notes', '$KEY', 'fixture', 'branch.delete', 'branch', 'high', 'active-policy-set',
    '${hex('1')}', '${hex('2')}', 1, 'allow', 'block', 'allow', '{"schemaVersion":1,"status":"unmapped","mappingHash":"${hex('3')}"}',
    '{"schemaVersion":1,"descriptorHash":"${hex('1')}","mutationId":"${MUTATION}","scope":{"scopeKey":"github:github.com:fixture/notes"},"action":"branch.delete"}',
    '${hex('4')}', '${hex('5')}', '${hex('6')}');
INSERT INTO nv_governance_exports(export_id, scope_key, provider, authority, owner, repo, actor_identity_key, actor_login, idempotency_key_hash, request_hash, export_format, after_event_seq,
    record_count, content_hash, manifest, signature, content)
  VALUES ('${id(26)}', 'github:github.com:fixture/notes', 'github', 'github.com', 'fixture', 'notes', '$KEY', 'fixture', '${hex('1')}', '${hex('2')}', 'json', 0, 0, '${hex('3')}',
    '{"schemaVersion":1}', '{"algorithm":"hmac-sha256"}', '[]');

INSERT INTO nv_alpha_invites(invite_id, secret_digest, tester_label, repository_scopes, terms_version, expires_at)
  VALUES ('fixtureinvite0000000001', '${hex('a')}', 'Synthetic tester', '{github:fixture/notes}', '2026-01-01', now() + interval '1 day');
INSERT INTO nv_alpha_testers(tester_id, invite_id, tester_label, repository_scopes, terms_version, terms_accepted_at)
  VALUES ('${TESTER}', 'fixtureinvite0000000001', 'Synthetic tester', '{github:fixture/notes}', '2026-01-01', now());
INSERT INTO nv_alpha_sessions(session_id, tester_id, expires_at) VALUES (repeat('s', 43), '${TESTER}', now() + interval '1 day');
INSERT INTO nv_alpha_redemption_locks(ip_hash, window_started_at, failed_count) VALUES ('${hex('b')}', '2026-01-01', 1);
INSERT INTO nv_alpha_provider_bindings(tester_id, identity_key, provider, authority) VALUES ('${TESTER}', '$TESTER', 'github', 'github.com');
INSERT INTO nv_alpha_provider_webhook_ownership(tester_id, identity_key, provider, resource_key_hash) VALUES ('${TESTER}', '$TESTER', 'github', '${hex('c')}');
INSERT INTO nv_alpha_provider_session_ownership(session_key_hash, tester_id, identity_key, provider) VALUES ('${hex('d')}', '${TESTER}', '$TESTER', 'github');
INSERT INTO nv_alpha_cleanup_manifest(manifest_id, tester_id, identity_key, provider, resource_type, resource_key_hash)
  VALUES ('${MANIFEST}', '${TESTER}', '$TESTER', 'github', 'provider-webhook', '${hex('c')}');
INSERT INTO nv_alpha_cleanup_tasks(cleanup_id, manifest_id, tester_id, identity_key, provider, resource_type, resource_key_hash, status, verified_at)
  VALUES ('${id(27)}', '${MANIFEST}', '${TESTER}', '$TESTER', 'github', 'provider-webhook', '${hex('c')}', 'verified', now());
INSERT INTO nv_alpha_feedback(feedback_id, tester_id, release_version, correlation_id, provider, feature, capability_status, error_code, runtime, occurred_at)
  VALUES ('${id(28)}', '${TESTER}', '1.0.0', 'corr-1', 'github', 'browse', 'Supported', 'PROVIDER_ERROR', 'firefox', '2026-01-01');
INSERT INTO nv_alpha_deletion_requests(request_id, tester_id, status) VALUES ('${REQUEST}', '${TESTER}', 'blocked');
INSERT INTO nv_alpha_deletion_blocks(request_id, block_code, blocked_count) VALUES ('${REQUEST}', 'CLEANUP_MISSING', 1);
INSERT INTO nv_alpha_purge_reports(report_id, tester_id_hash, token_bearing_state_removed, provider_cleanup_verified, retained_integrity_metadata, provider_sessions_removed, webhooks_removed,
    events_removed, snapshots_removed, feedback_removed, completed_at)
  VALUES ('${id(29)}', '${hex('e')}', true, true, true, 1, 1, 1, 1, 1, '2026-01-01');
INSERT INTO nv_alpha_retained_integrity(tester_id_hash, record_kind, record_hash, previous_hash, payload_hash, recorded_at)
  VALUES ('${hex('e')}', 'governance-audit', '${hex('1')}', '${hex('2')}', '${hex('3')}', '2026-01-01');
INSERT INTO nv_alpha_cohort_retention(cohort_key, closed_at, purge_after) VALUES ('public-alpha-17', '2026-01-01T00:00:00Z', '2026-01-31T00:00:00Z');
-- An invited tester's session, sealed tokens and all: the only kind that 034 left.
INSERT INTO nv_sessions(sid, data, identity_keys, session_key_hash) VALUES ('invitation', 'token-in-a-seal', '{$TESTER}', '${hex('d')}');

INSERT INTO nv_exposure_scans(scan_id, provider, authority, owner_login, repo_name, identity_key, requested_by, ref_name, commit_sha, rules_version, engine_version, fingerprint_key_version,
    config_version, state, coverage, idempotency_key, retain_until, finished_at)
  VALUES ('${SCAN}', 'github', 'github.com', 'fixture', 'notes', '$KEY', 'fixture', 'refs/heads/main', '${hex('1', 40)}', 1, 1, 1, 1, 'complete', 'complete', 'idem-0001', '2027-01-01', now());
INSERT INTO nv_exposure_findings(provider, authority, owner_login, repo_name, identity_key, fingerprint, fingerprint_key_version, rules_version, engine_version, rule, file_path, placeholder)
  VALUES ('github', 'github.com', 'fixture', 'notes', '$KEY', '${hex('2')}', 1, 1, 1, 'github-token', 'config.js', '<github-token #1>');
INSERT INTO nv_exposure_observations(scan_id, fingerprint, occurrence_count, occurrence_lines, occurrence_columns) VALUES ('${SCAN}', '${hex('2')}', 1, '{4}', '{11}');
INSERT INTO nv_exposure_history_sightings(scan_id, fingerprint, commit_sha) VALUES ('${SCAN}', '${hex('2')}', '${hex('1', 40)}');
INSERT INTO nv_exposure_verifications(verification_id, provider, authority, owner_login, repo_name, fingerprint, identity_key, requested_by, state, reason, freshness_deadline)
  VALUES ('${id(30)}', 'github', 'github.com', 'fixture', 'notes', '${hex('2')}', '$KEY', 'fixture', 'rejected', 'not-accepted', now() + interval '1 day');
INSERT INTO nv_exposure_readability_probes(probe_id, provider, authority, owner_login, repo_name, fingerprint, identity_key, requested_by, state, reason, row_count, freshness_deadline)
  VALUES ('${id(31)}', 'github', 'github.com', 'fixture', 'notes', '${hex('2')}', '$KEY', 'fixture', 'denied', 'not-readable', 0, now() + interval '1 day');

INSERT INTO nv_code_audits(audit_id, provider, authority, owner_login, repo_name, identity_key, ref_name, commit_sha, engine_version, audited_at, score, grade, category_ids, category_scores,
    critical_count, serious_count, warning_count, to_confirm_count, waived_count, exploited_count, risk_urgent, risk_high, risk_moderate, risk_low, files_read, files_eligible, coverage_complete,
    components_total, findings_total, findings_stored)
  VALUES ('${AUDIT}', 'github', 'github.com', 'fixture', 'notes', '$KEY', 'refs/heads/main', '${hex('1', 40)}', '2.5.0', '2026-01-01', 80, 'B', '{security}', '{80}',
    0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 9, 9, true, 1, 1, 1);
INSERT INTO nv_code_audit_findings(audit_id, finding_id, rule, category, severity, verdict, file_path, line_number)
  VALUES ('${AUDIT}', '${hex('1', 24)}', 'CA-001', 'security', 'serious', 'confirmed', 'src/app.js', 4);
INSERT INTO nv_code_audit_components(audit_id, ecosystem, package_name, package_version, direct, dev) VALUES ('${AUDIT}', 'npm', 'left', '1.0.0', true, false);
INSERT INTO nv_code_audit_alerts(audit_id, alert_key, kind, ecosystem, package_name, package_version, direct, dev, advisory_id, first_seen_at, last_seen_at)
  VALUES ('${AUDIT}', '${hex('4')}', 'advisory', 'npm', 'left', '1.0.0', true, false, 'GHSA-fixture', '2026-01-01', '2026-01-01');
INSERT INTO nv_code_audit_triage(provider, authority, owner_login, repo_name, finding_id, rule, disposition, reason, decided_by, decided_by_key, decided_at)
  VALUES ('github', 'github.com', 'fixture', 'notes', '${hex('1', 24)}', 'CA-001', 'false-positive', 'misread', 'fixture', '$KEY', '2026-01-01');
INSERT INTO nv_code_audit_triage_events(event_id, provider, authority, owner_login, repo_name, finding_id, rule, event, disposition, reason, actor, actor_key, occurred_at)
  VALUES ('${id(32)}', 'github', 'github.com', 'fixture', 'notes', '${hex('1', 24)}', 'CA-001', 'decided', 'false-positive', 'misread', 'fixture', '$KEY', '2026-01-01');
INSERT INTO nv_code_audit_resolutions(provider, authority, owner_login, repo_name, identity_key, ref_name, finding_id, rule, severity, first_seen_at, resolved_at)
  VALUES ('github', 'github.com', 'fixture', 'notes', '$KEY', 'refs/heads/main', '${hex('3', 24)}', 'CA-002', 'warning', '2026-01-01', '2026-01-02');
`;

/* The tables of the earlier product that a database has, by name. */
async function earlierTables(client) {
  const { rows } = await client.query(`SELECT relname FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind = 'r' ORDER BY relname COLLATE "C"`);
  return rows.map(row => row.relname).filter(name => EARLIER.test(name));
}

/* A row at least in each table that can hold one, in one transaction. */
async function seedEarlier(client, { key = hex('5'), testerKey = hex('7') } = {}) {
  await client.query('BEGIN');
  await client.query(ROWS.replaceAll('$KEY', key).replaceAll('$TESTER', testerKey));
  await client.query('COMMIT');
}

/* Each table's rows, as a count and a digest: SHA-256 of its rows as text, sorted. */
async function earlierContents(client) {
  const contents = {};
  await client.query('BEGIN');
  await client.query(`SET LOCAL TimeZone = 'UTC'`);
  for (const table of await earlierTables(client)) {
    const { rows: [held] } = await client.query(`SELECT count(*)::int AS rows, encode(sha256(convert_to(coalesce(string_agg(line, E'\\n' ORDER BY line COLLATE "C"), ''), 'UTF8')), 'hex') AS sha256
      FROM (SELECT to_jsonb(kept)::text AS line FROM ${table} kept) lines`);
    contents[table] = held;
  }
  await client.query('COMMIT');
  return contents;
}

module.exports = { EARLIER, NEVER_HELD, earlierContents, earlierTables, seedEarlier };
