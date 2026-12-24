'use strict';
/*
 * A deployment's database as the release at 042 left it, with a working
 * day's rows: what an upgrade must keep and what a recovery must bring back.
 * test/migrations-upgrade-postgres.test.js upgrades it; test/integration/
 * recovery-rehearsal.js backs it up, upgrades it and goes back to it.
 *
 * The rows are written as the server's superuser, which row security does not
 * bind; no table of the asset store forces it. Every account, repository and
 * finding here is synthetic.
 */
const crypto = require('node:crypto');

const BASELINE = '042_finding_decisions';

/* The tables the fixture writes, each with the order its rows are compared in. */
const KEPT = Object.freeze({
  nv_identity_principals: 'principal_id',
  nv_account_workspaces: 'workspace_id',
  nv_account_workspace_members: 'workspace_id, principal_id',
  nv_asset_issuers: 'issuer_id',
  nv_asset_connections: 'connection_id',
  nv_asset_proofs: 'proof_id',
  nv_asset_repositories: 'asset_id',
  nv_asset_grants: 'authority_id',
  nv_asset_audit: 'audit_id',
  nv_code_scans: 'scan_id',
  nv_code_scan_files: 'scan_id, path',
  nv_code_scan_findings: 'scan_id, finding_id',
  nv_code_finding_decisions: 'decision_id'
});

/*
 * What the native plane's two roles hold at 042, as the release at 042 gives
 * them (its native/slice/vertical-slice.cjs) and its plane requires them: no
 * more and no less. This release's own are in role-grants.ts.
 */
const NATIVE_GRANTS_042 = Object.freeze({
  reader: Object.freeze(['GRANT SELECT ON nv_account_sessions, nv_identity_principals, nv_account_workspaces, nv_account_workspace_members TO']),
  writer: Object.freeze([
    'GRANT SELECT ON nv_identity_principals, nv_account_workspaces, nv_account_workspace_members TO',
    'GRANT SELECT, INSERT, UPDATE ON nv_asset_issuers, nv_asset_connections, nv_asset_repositories, nv_asset_grants, nv_code_scans, nv_code_scan_files TO',
    'GRANT SELECT, INSERT ON nv_asset_proofs, nv_asset_webhook_deliveries, nv_asset_audit, nv_code_scan_findings, nv_code_finding_decisions TO',
    'GRANT SELECT, INSERT, UPDATE, DELETE ON nv_asset_connect_states TO'
  ])
});

/*
 * What ends every session after a way back (runbook 06, "Back across a
 * migration", which test/runbook-contract.test.js holds to these): an
 * account's, an invited tester's, and the provider's. One signed out of or
 * revoked since the backup is open again in it.
 */
const END_SESSIONS = Object.freeze([
  'DELETE FROM nv_account_sessions',
  'DELETE FROM nv_sessions',
  'UPDATE nv_alpha_sessions SET revoked_at = now() WHERE revoked_at IS NULL'
]);

const identities = () =>Object.fromEntries(['owner', 'workspace', 'connection', 'proof', 'service', 'worker', 'serviceAuthority', 'workerAuthority',
  'published', 'exhausted', 'waiting', 'leased', 'decision', 'audit'].map(name => [name, crypto.randomUUID()]));

async function snapshot(client) {
  const rows = {};
  for (const [table, order] of Object.entries(KEPT)) {
    rows[table] = (await client.query(`SELECT to_jsonb(t) AS row FROM ${table} t ORDER BY ${order}`)).rows.map(item => item.row);
  }
  return rows;
}

/*
 * A deployment as 042 left it: one owner's workspace, an installation it
 * connected and the proof of it, two repositories each under a live
 * authority, and a working day's scans. One was published with the files it
 * read, two findings and the owner's decision on one of them; one spent its
 * attempts; one waits for a worker; and a worker holds one under a lease that
 * is still live, with a blob reserved and not yet delivered.
 */
async function seed(client, f) {
  await client.query('INSERT INTO nv_identity_principals(principal_id) VALUES ($1)', [f.owner]);
  await client.query(`INSERT INTO nv_account_workspaces(workspace_id, kind, owner_principal_id) VALUES ($1, 'personal', $2)`, [f.workspace, f.owner]);
  await client.query(`INSERT INTO nv_account_workspace_members(workspace_id, principal_id, role) VALUES ($1, $2, 'owner')`, [f.workspace, f.owner]);
  await client.query(`INSERT INTO nv_asset_issuers(issuer_id, provider, method, app_id, app_slug, state)
    VALUES ('github-app:4242', 'github', 'provider-installation', 4242, 'nebulavisory-fixture', 'trusted')`);
  await client.query(`INSERT INTO nv_asset_connections(connection_id, workspace_id, issuer_id, installation_id, account_id, account_login,
      account_kind, repository_selection, permissions, state, reason, epoch, revision, proof_version, verified_at, verified_provider_user, connected_by)
    VALUES ($1, $2, 'github-app:4242', 7001, 7002, 'fixture-org', 'organization', 'selected', '{"contents": "read", "metadata": "read"}',
      'verified', 'installation_verified', 1, 2, 1, now() - interval '3 days', 7003, $3)`, [f.connection, f.workspace, f.owner]);
  await client.query(`INSERT INTO nv_asset_proofs(proof_id, connection_id, workspace_id, version, method, issuer_id, source, installation_id,
      account_id, repository_selection, permissions, outcome, verified_at)
    VALUES ($1, $2, $3, 1, 'provider-installation', 'github-app:4242', 'connect', 7001, 7002, 'selected',
      '{"contents": "read", "metadata": "read"}', 'verified', now() - interval '3 days')`, [f.proof, f.connection, f.workspace]);
  for (const [asset, authority, repository, name] of [[f.service, f.serviceAuthority, 9001, 'fixture-org/service'], [f.worker, f.workerAuthority, 9002, 'fixture-org/worker']]) {
    await client.query(`INSERT INTO nv_asset_repositories(asset_id, workspace_id, connection_id, provider_repository_id, full_name, default_branch, private, presence)
      VALUES ($1, $2, $3, $4, $5, 'main', true, 'listed')`, [asset, f.workspace, f.connection, repository, name]);
    await client.query(`INSERT INTO nv_asset_grants(authority_id, workspace_id, asset_id, version, canonical_target, basis, proof_method, proof_issuer,
        proof_verified_at, grantee_principal_id, grantee_role, purposes, actions, issued_at, expires_at, epoch, state)
      VALUES ($1, $2, $3, 2, $4, 'provider-access', 'provider-installation', 'github-app:4242', now() - interval '3 days', $5, 'owner',
        ARRAY['inventory', 'static-analysis'], ARRAY['read-metadata', 'read-content', 'run-analysis', 'publish'],
        now() - interval '3 days', now() + interval '27 days', 1, 'verified')`, [authority, f.workspace, asset, `github:repository:${repository}`, f.owner]);
  }
  await client.query(`INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key,
      commit_sha, engine, engine_version, ruleset, ruleset_digest, state, reason, attempts, max_attempts, lease_owner, lease_digest,
      lease_expires_at, budget_files, budget_bytes, budget_seconds, files_served, bytes_served, files_released, bytes_released,
      listed_at, tree_truncated, requested_at, started_at, finished_at, coverage, finding_count)
    VALUES
      ($7, $1, $3, $4, 1, $2, 'scan-published-0001', repeat('a', 40), 'uranus', '1.4.0', 'uranus:default', repeat('d', 64),
       'succeeded', 'published', 1, 3, NULL, NULL, NULL, 500, 10485760, 600, 2, 2048, 2, 2048, now() - interval '2 days', false,
       now() - interval '2 days', now() - interval '2 days', now() - interval '2 days' + interval '40 seconds',
       '{"files_listed": 3, "files_read": 2}', 2),
      ($8, $1, $3, $4, 1, $2, 'scan-exhausted-0002', repeat('b', 40), 'uranus', '1.4.0', 'uranus:default', repeat('d', 64),
       'failed', 'attempts_spent', 3, 3, NULL, NULL, NULL, 500, 10485760, 600, 0, 0, 0, 0, NULL, NULL,
       now() - interval '1 day', now() - interval '1 day', now() - interval '23 hours', NULL, NULL),
      ($9, $1, $5, $6, 1, $2, 'scan-waiting-0003', repeat('c', 40), 'uranus', '1.4.0', 'uranus:default', NULL,
       'queued', 'admitted', 0, 3, NULL, NULL, NULL, 500, 10485760, 600, 0, 0, 0, 0, NULL, NULL,
       now() - interval '1 minute', NULL, NULL, NULL, NULL),
      ($10, $1, $3, $4, 1, $2, 'scan-leased-0004', repeat('e', 40), 'uranus', '1.4.0', 'uranus:default', repeat('d', 64),
       'running', 'claimed', 1, 3, 'worker-1', repeat('f', 64), now() + interval '10 minutes', 500, 10485760, 600, 1, 1024, 0, 0,
       now() - interval '2 minutes', false, now() - interval '3 minutes', now() - interval '3 minutes', NULL, NULL, NULL)`,
  [f.workspace, f.owner, f.service, f.serviceAuthority, f.worker, f.workerAuthority, f.published, f.exhausted, f.waiting, f.leased]);
  await client.query(`INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size, served, withheld, delivery, released_attempt, lines)
    VALUES ($1, $2, 'src/server.js', 'blob', repeat('1', 40), 1024, true, false, 'released', 1, 42),
           ($1, $2, 'src/config.js', 'blob', repeat('2', 40), 1024, true, false, 'released', 1, 17),
           ($1, $2, 'vendor/shared', 'symlink', NULL, NULL, false, false, NULL, NULL, NULL),
           ($3, $2, 'src/server.js', 'blob', repeat('1', 40), 1024, true, false, NULL, NULL, NULL)`, [f.published, f.workspace, f.leased]);
  await client.query(`INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id,
      category, severity, verdict, title, why, fix, path, line, evidence)
    VALUES ($1, $2, 'fp-query-from-request', $3, repeat('a', 40), '1.4.0', 'uranus:default', 'js/sql-injection', 'injection', 'critical',
            'confirmed', 'A query is built from request input', 'A request parameter reaches the text of a query.',
            'Pass the value as a query parameter.', 'src/server.js', 12,
            '{"v": "1", "kind": "flow", "steps": [{"path": "src/server.js", "line": 4}, {"path": "src/server.js", "line": 12}]}'),
           ($1, $2, 'fp-credential-in-source', $3, repeat('a', 40), '1.4.0', 'uranus:default', 'js/hardcoded-credential', 'secrets', 'serious',
            'likely', 'A credential is written in the source', 'A string shaped like an access key is assigned in configuration.',
            'Read it from the environment.', 'src/config.js', 3, NULL)`, [f.published, f.workspace, f.service]);
  await client.query(`INSERT INTO nv_code_finding_decisions(decision_id, workspace_id, asset_id, finding_id, disposition, reason, expires_at,
      decided_by, decided_at, idempotency_key)
    VALUES ($1, $2, $3, 'fp-credential-in-source', 'accepted_risk', 'The key is a revoked fixture the parser tests keep.',
            now() + interval '30 days', $4, now() - interval '1 day', 'decision-0001')`, [f.decision, f.workspace, f.service, f.owner]);
  await client.query(`INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, actor_principal_id, asset_id)
    VALUES ($1, $2, now() - interval '1 day', 'triage', 'record', 'accepted_risk', 'decision-0001', $3, $4)`, [f.audit, f.workspace, f.owner, f.service]);
}

/* What the seed writes, by table: a fixture that lost a row is not the one a test was written for. */
const SEEDED = Object.freeze({
  nv_identity_principals: 1, nv_account_workspaces: 1, nv_account_workspace_members: 1, nv_asset_issuers: 1, nv_asset_connections: 1,
  nv_asset_proofs: 1, nv_asset_repositories: 2, nv_asset_grants: 2, nv_asset_audit: 1, nv_code_scans: 4, nv_code_scan_files: 4,
  nv_code_scan_findings: 2, nv_code_finding_decisions: 1
});

module.exports = { BASELINE, END_SESSIONS, NATIVE_GRANTS_042, SEEDED, identities, seed, snapshot };
