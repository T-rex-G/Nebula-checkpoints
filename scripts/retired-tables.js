'use strict';

/*
 * The earlier product's 57 tables, for an operator who has to decide what
 * becomes of them: their rows exported, a digest of each table, and whether
 * what that product signed still verifies. scripts/alpha-db.js has the two
 * commands (retired, retired-verify); this is what they do.
 *
 * A digest is over the digests of a table's rows, each a row as PostgreSQL
 * writes it as JSON, in UTC, sorted. db/candidates/retire_earlier_product.sql
 * works out the same and drops nothing whose digest is another.
 *
 * The chains are HMACs under secrets that no database holds. This is all that
 * is left of the code that made them, and it only verifies: the audit records
 * and the policy decisions by the rules that the engine's ruleset still keeps,
 * the evidence records, snapshots and exports by the formulas written here,
 * which test/retired-tables.test.js holds to records that the earlier release
 * signed.
 */
const { createHash, createHmac, hkdfSync } = require('node:crypto');
const fs = require('node:fs');
const { once } = require('node:events');
const { HKDF_SALT } = require('../apps/api/src/platform/crypto/key-derivation.ts');
const { hmacJson } = require('../apps/api/src/platform/values/stable-hash.ts');
const { stableJson } = require('../packages/contracts/src/canonical-json.ts');
const { GOVERNANCE_AUDIT_GENESIS, createGovernanceAuditRecord } = require('../apps/api/src/modules/kepler/domain/governance-model.ts');
const { POLICY_DECISION_GENESIS, normalizePolicyDecision } = require('../apps/api/src/modules/kepler/domain/governance-enforcement.ts');

/* Exported row by row, without the columns named: evidence, results and configuration. */
const ROWS = Object.freeze({
  nv_evidence_chain: [], nv_recovery_snapshots: [], nv_intelligence_events: [], nv_security_state: [], nv_github_app_installations: [], nv_github_app_audit: [],
  /* The only list of the hooks that may still stand at the provider. */
  nv_webhooks: ['secret_enc'],
  nv_governance_policies: [], nv_governance_policy_versions: [], nv_governance_policy_heads: [], nv_governance_policy_drafts: [], nv_governance_review_assignments: [],
  nv_governance_approvals: [], nv_governance_activations: [], nv_governance_activation_evidence: [], nv_governance_version_withdrawals: [], nv_governance_audit: [],
  nv_governance_policy_decisions: [], nv_governance_exception_requests: [], nv_governance_exception_events: [], nv_governance_event_outbox: [],
  nv_governance_webhooks: ['secret_salt'], nv_governance_webhook_attempts: [], nv_governance_exports: [],
  nv_alpha_cleanup_manifest: [], nv_alpha_cleanup_tasks: [], nv_alpha_deletion_requests: [], nv_alpha_purge_reports: [], nv_alpha_retained_integrity: [],
  nv_exposure_scans: [], nv_exposure_findings: [], nv_exposure_observations: [], nv_exposure_history_sightings: [], nv_exposure_verifications: [], nv_exposure_readability_probes: [],
  nv_code_audits: [], nv_code_audit_findings: [], nv_code_audit_components: [], nv_code_audit_alerts: [], nv_code_audit_triage: [], nv_code_audit_triage_events: [],
  nv_code_audit_resolutions: []
});
/* Counted, and nothing of them written: sessions and their tokens, invited testers' personal data, and what served a request once. */
const COUNTS = Object.freeze([
  'nv_sessions', 'nv_governance_idempotency', 'nv_governance_notification_preferences', 'nv_governance_webhook_deliveries', 'nv_alpha_invites', 'nv_alpha_testers',
  'nv_alpha_sessions', 'nv_alpha_redemption_locks', 'nv_alpha_provider_bindings', 'nv_alpha_provider_webhook_ownership', 'nv_alpha_provider_session_ownership',
  'nv_alpha_feedback', 'nv_alpha_deletion_blocks', 'nv_alpha_audit_purge_authorizations', 'nv_alpha_cohort_retention'
]);
const EXPORT_SCHEMA = 'nv.retired/1';
const ACKNOWLEDGEMENT_SCHEMA = 'nv.retirement/1';
const FETCH = 1000;

const sha256 = value => createHash('sha256').update(value, 'utf8').digest('hex');
const digestOfLines = digests => sha256([...digests].sort().join('\n'));

/* The same words as in the candidate. A row's text never leaves the database here. */
const DIGEST = table => `SELECT count(*)::int AS rows, encode(sha256(convert_to(coalesce(string_agg(line, E'\\n' ORDER BY line COLLATE "C"), ''), 'UTF8')), 'hex') AS sha256
  FROM (SELECT encode(sha256(convert_to(to_jsonb(kept)::text, 'UTF8')), 'hex') AS line FROM ${table} kept) lines`;

/*
 * The tables as one moment has them, on a connection of the caller's: each
 * one's rows into a file of its own in `directory`, one JSON object a line, and
 * for every table how many and their digest. It changes nothing.
 */
async function readRetired(client, directory) {
  const tables = {};
  await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
  try {
    await client.query(`SET LOCAL TimeZone = 'UTC'`);
    for (const table of [...Object.keys(ROWS), ...COUNTS].sort()) {
      const { rows: [held] } = await client.query(DIGEST(table));
      const leftOut = ROWS[table];
      tables[table] = { rows: held.rows, sha256: held.sha256, kept: leftOut ? 'rows' : 'count' };
      if (!leftOut || held.rows === 0) continue;
      if (leftOut.length) tables[table].leftOut = leftOut;
      const file = `${table}.jsonl`;
      const out = fs.createWriteStream(`${directory}/${file}`, { flags: 'wx', mode: 0o600 });
      await client.query(`DECLARE retired NO SCROLL CURSOR FOR SELECT (to_jsonb(kept)${leftOut.map(column => ` - '${column}'`).join('')})::text AS line FROM ${table} kept`);
      for (;;) {
        const { rows } = await client.query(`FETCH ${FETCH} FROM retired`);
        if (rows.length && !out.write(rows.map(row => `${row.line}\n`).join(''))) await once(out, 'drain');
        if (rows.length < FETCH) break;
      }
      await client.query('CLOSE retired');
      out.end();
      await once(out, 'close');
      tables[table].file = file;
    }
    const { rows: [open] } = await client.query(`SELECT
      (SELECT count(*) FROM nv_exposure_scans WHERE state IN ('queued', 'running'))::int AS "scansNotEnded",
      (SELECT count(*) FROM nv_alpha_cleanup_tasks WHERE status <> 'verified')::int AS "cleanupsNotVerified",
      ((SELECT count(*) FROM nv_webhooks WHERE active AND provider_hook_id IS NOT NULL)
        + (SELECT count(*) FROM nv_alpha_provider_webhook_ownership WHERE released_at IS NULL))::int AS "hooksToRemove"`);
    return { tables, open: { ...open } };
  } finally {
    await client.query('ROLLBACK');
  }
}

/* shortcut: a file is read whole, up to what a string can hold (512 MB). Split the file by lines when a table is larger. */
const linesOf = file => fs.readFileSync(file, 'utf8').split('\n').slice(0, -1);

/* What an exported file says that is not what its table's entry says: nothing, where it is the export's own. */
function differencesOf(entry, file) {
  const lines = linesOf(file);
  if (lines.length !== entry.rows) return `${lines.length} rows for ${entry.rows}`;
  /* A row that a column was left out of has another digest than the database's. The file's own is what holds it then. */
  if (!entry.leftOut && digestOfLines(lines.map(sha256)) !== entry.sha256) return 'the rows have another digest';
  return null;
}

/* ---- What was signed ---- */
/* Signatures are compared plainly: whoever runs this holds the keys, and nobody else is there to time it. */

const earlierKey = (secret, purpose) => Buffer.from(hkdfSync('sha256', secret, HKDF_SALT, `${HKDF_SALT.split('/')[0]}/${purpose}`, 32));
/* The evidence chain's first link. It has the audit chain's form, and that one is still in the tree. */
const EVIDENCE_GENESIS = GOVERNANCE_AUDIT_GENESIS.replace('GOVERNANCE-GENESIS-V1', 'EVIDENCE-GENESIS-V2');
const evidenceHash = (key, previous, row) => createHmac('sha256', key).update(`${previous}|${row.repo_key}|${row.kind}|${row.record_id}|${row.payload_hash}`).digest('hex');
const iso = value => new Date(value).toISOString();
const grouped = (rows, key) => [...Map.groupBy(rows, row => row[key]).values()].map(chain => chain.sort((one, other) => Number(one.seq) - Number(other.seq)));

/*
 * Chains, each walked from its first record. A record whose predecessor is not
 * there breaks its chain, unless the records between were removed with an
 * invited tester's and their hashes kept: that is a gap, and is counted. After a
 * break nothing of that chain is looked at.
 */
function walk(chains, genesis, holds, removed = new Map()) {
  const found = { records: 0, chains: chains.length, verified: 0, gaps: 0, brokenAt: [] };
  for (const chain of chains) {
    found.records += chain.length;
    let previous = genesis;
    for (const row of chain) {
      let link = row.previous_hash;
      while (link !== previous && removed.has(link)) link = removed.get(link);
      if (link !== previous || !holds(row, row.previous_hash)) { found.brokenAt.push(Number(row.seq)); break; }
      if (link !== row.previous_hash) found.gaps += 1;
      found.verified += 1;
      previous = row.record_hash;
    }
  }
  return found;
}

/* Records that stand alone, by whether each one's signature is its own. */
const each = (rows, holds) => ({ records: rows.length, verified: rows.filter(holds).length });

function auditHolds(secret) {
  return (row, previousHash) => {
    try {
      const expected = createGovernanceAuditRecord(secret, {
        eventId: row.event_id, policyId: row.policy_id, versionId: row.version_id, eventType: row.event_type, actorIdentityKey: row.actor_identity_key,
        actorLogin: row.actor_login, details: row.details, previousHash, createdAt: iso(row.created_at)
      });
      return expected.detailsHash === row.details_hash && expected.recordHash === row.record_hash;
    } catch { return false; }
  };
}

function decisionHolds(secret) {
  return (row, previousHash) => {
    try {
      const decision = normalizePolicyDecision(row.decision);
      const createdAt = iso(row.created_at);
      const decisionHash = sha256(stableJson(decision));
      const signed = { decisionId: row.decision_id, mutationId: row.mutation_id, scopeKey: row.scope_key, decisionHash, previousHash, createdAt };
      return decision.evaluatedAt === createdAt && decision.mutationId === row.mutation_id && decisionHash === row.decision_hash
        && createHmac('sha256', secret).update(stableJson(signed), 'utf8').digest('hex') === row.record_hash;
    } catch { return false; }
  };
}

function exportHolds(secret) {
  return row => {
    const { manifestHash, ...manifest } = row.manifest;
    return sha256(stableJson(manifest)) === manifestHash && sha256(row.content) === manifest.contentHash && Buffer.byteLength(row.content, 'utf8') === Number(manifest.contentBytes)
      && createHmac('sha256', secret).update(stableJson(manifest)).digest('hex') === row.signature.value;
  };
}

function snapshotHolds(keys, legacy) {
  return row => {
    const signed = { snapshotId: row.snapshot_id, snapshot: row.snapshot };
    const [, keyId, digest] = /:([^:]+):([0-9a-f]{64})$/.exec(row.signature) || [];
    if (keyId) return Object.hasOwn(keys, keyId) && hmacJson(keys[keyId], signed) === digest;
    return legacy.some(secret => hmacJson(secret, signed) === row.signature);
  };
}

/* The earlier product's secrets, as one JSON object under the names its settings had (runbook 06, item 7). None is written or said anywhere. */
const SECRET_NAMES = Object.freeze(['SESSION_SECRET', 'NV_GOVERNANCE_AUDIT_SECRET', 'NV_SNAPSHOT_SIGNING_SECRET', 'NV_SNAPSHOT_SIGNING_KEY_ID', 'NV_SNAPSHOT_RETIRED_KEYS_JSON',
  'NV_SNAPSHOT_LEGACY_KEYS_JSON', 'NV_EVIDENCE_RETIRED_SESSION_SECRETS_JSON']);
function readSecrets(raw) {
  if (!String(raw || '').trim()) return {};
  let given;
  try { given = JSON.parse(raw); } catch { throw new TypeError('NV_RETIRED_KEYS_JSON must be a JSON object'); }
  if (!given || typeof given !== 'object' || Array.isArray(given) || Object.entries(given).some(([name, value]) => !SECRET_NAMES.includes(name) || typeof value !== 'string')) {
    throw new TypeError(`NV_RETIRED_KEYS_JSON holds text under ${SECRET_NAMES.join(', ')}, and nothing else`);
  }
  return given;
}

const NO_KEY = 'not looked at: its key was not given';

/*
 * What the signatures say, for each kind that has records. A record signed
 * under a secret that was not given does not verify, and reads here as one that
 * was changed: the answer is only as good as the keys are complete.
 */
function verdicts(rowsOf, given) {
  const session = given.SESSION_SECRET;
  const parsed = (name, none) => (given[name] ? JSON.parse(given[name]) : none);
  const said = {};
  const judge = (name, table, able, work) => {
    const rows = rowsOf(table);
    if (rows.length) said[name] = able ? work(rows) : { records: rows.length, verdict: NO_KEY };
  };
  const removed = kind => new Map(rowsOf('nv_alpha_retained_integrity').filter(row => row.record_kind === kind).map(row => [row.record_hash, row.previous_hash]));

  const sessions = [session, ...parsed('NV_EVIDENCE_RETIRED_SESSION_SECRETS_JSON', [])].filter(Boolean);
  /* Under the key made for the ledger, and as records were before it had one, under the secret itself. */
  const ledger = [...sessions.map(secret => earlierKey(secret, 'evidence-ledger-hmac').toString('base64url')), ...sessions];
  judge('evidenceChain', 'nv_evidence_chain', ledger.length, rows => walk(grouped(rows, 'repo_key'), EVIDENCE_GENESIS,
    (row, previous) => ledger.some(key => evidenceHash(key, previous, row) === row.record_hash)));

  const audit = given.NV_GOVERNANCE_AUDIT_SECRET || session;
  const governance = audit && earlierKey(audit, 'governance-audit').toString('hex');
  judge('governanceAudit', 'nv_governance_audit', governance, rows => walk(grouped(rows, 'policy_id'), GOVERNANCE_AUDIT_GENESIS, auditHolds(governance), removed('governance-audit')));
  judge('policyDecisions', 'nv_governance_policy_decisions', governance, rows => walk(grouped(rows, 'scope_key'), POLICY_DECISION_GENESIS, decisionHolds(governance), removed('governance-decision')));
  judge('governanceExports', 'nv_governance_exports', governance, rows => each(rows, exportHolds(governance)));

  const snapshotKeys = { ...parsed('NV_SNAPSHOT_RETIRED_KEYS_JSON', {}), ...(given.NV_SNAPSHOT_SIGNING_KEY_ID ? { [given.NV_SNAPSHOT_SIGNING_KEY_ID]: given.NV_SNAPSHOT_SIGNING_SECRET } : {}) };
  const legacy = [...parsed('NV_SNAPSHOT_LEGACY_KEYS_JSON', []), session].filter(Boolean);
  judge('snapshots', 'nv_recovery_snapshots', Object.keys(snapshotKeys).length || legacy.length, rows => each(rows, snapshotHolds(snapshotKeys, legacy)));
  return said;
}

/* Rows of an exported table, from the file that holds them. */
const rowsIn = (tables, fileOf) => table => (tables[table]?.file ? linesOf(fileOf(tables[table].file)).map(line => JSON.parse(line)) : []);

/* What the candidate wants to be told, but for the words that a person adds: that it may go, and that the hooks are gone. */
function acknowledgementOf(tables, exportSha256) {
  return {
    schema: ACKNOWLEDGEMENT_SCHEMA, export: exportSha256,
    tables: Object.fromEntries(Object.entries(tables).filter(([, { rows }]) => rows > 0).map(([table, { rows, sha256: digest }]) => [table, { rows, sha256: digest }]))
  };
}

module.exports = { COUNTS, DIGEST, EXPORT_SCHEMA, ROWS, acknowledgementOf, differencesOf, readRetired, readSecrets, rowsIn, verdicts };
