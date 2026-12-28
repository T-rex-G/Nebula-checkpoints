'use strict';

/*
 * The earlier product's tables, without a database (scripts/retired-tables.js).
 *
 *  1. What that product signed still verifies. test/fixtures/earlier-chains.json
 *     was written by its own last release (7635a76f), with made-up secrets: an
 *     evidence chain under two session secrets and one from before the ledger
 *     had a key, an audit chain, a decision chain, two exports and three
 *     snapshots. Each change of a record, of its place or of the key is seen.
 *     A record without a key is said to be not looked at.
 *  2. The 57 tables are named in four places, and they are the same 57.
 *  3. Nothing applies db/candidates: the runner does not see it, the image does
 *     not hold it, and no program reads it.
 *
 * test/retirement-candidate-postgres.test.js applies it to a real server.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadBaseline, loadMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { COUNTS, ROWS, acknowledgementOf, readSecrets, verdicts } = require('../scripts/retired-tables.js');
const { EARLIER } = require('./helpers/earlier-rows');

const root = path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const signed = JSON.parse(read('test/fixtures/earlier-chains.json'));
const keys = readSecrets(JSON.stringify(signed.secrets));
const NOT_LOOKED_AT = 'not looked at: its key was not given';

/* The verdict on the fixture's rows, changed first. */
function judged(change = () => {}, given = keys) {
  const rows = structuredClone(signed.rows);
  change(rows);
  return verdicts(table => rows[table] ?? [], given);
}
const bySeq = rows => rows.sort((one, other) => one.seq - other.seq);

/* 1. As they were signed, and in whatever order a file has them. */
const whole = {
  evidenceChain: { records: 5, chains: 2, verified: 5, gaps: 0, brokenAt: [] },
  governanceAudit: { records: 2, chains: 1, verified: 2, gaps: 0, brokenAt: [] },
  policyDecisions: { records: 3, chains: 1, verified: 3, gaps: 0, brokenAt: [] },
  governanceExports: { records: 2, verified: 2 },
  snapshots: { records: 3, verified: 3 }
};
assert.deepEqual(judged(), whole);
assert.deepEqual(judged(rows => { for (const list of Object.values(rows)) list.reverse(); }), whole);
assert.deepEqual(judged(rows => { for (const table of Object.keys(rows)) rows[table] = []; }), {}, 'nothing is said of what is not there');

const chains = [
  ['evidenceChain', 'nv_evidence_chain', { payload_hash: '0'.repeat(64), kind: 'other', record_id: 'other', repo_key: 'github:fixture/other:k', previous_hash: '0'.repeat(64), record_hash: '0'.repeat(64) }],
  ['governanceAudit', 'nv_governance_audit', { actor_login: 'mallory', event_type: 'policy.archived', details: {}, details_hash: '0'.repeat(64), previous_hash: '0'.repeat(64), record_hash: '0'.repeat(64), created_at: '2026-07-22T18:00:00+00:00' }],
  ['policyDecisions', 'nv_governance_policy_decisions', { decision_id: '00000000-0000-4000-8000-0000000000ff', decision_hash: '0'.repeat(64), previous_hash: '0'.repeat(64), record_hash: '0'.repeat(64), created_at: '2026-07-22T18:00:00+00:00' }]
];
for (const [name, table, changes] of chains) {
  for (const [column, value] of Object.entries(changes)) {
    const seen = judged(rows => { bySeq(rows[table])[1][column] = value; })[name];
    assert(seen.brokenAt.length > 0 && seen.verified < whole[name].verified, `${table}.${column} changed is seen: ${JSON.stringify(seen)}`);
  }
  assert.deepEqual(judged(rows => { bySeq(rows[table]).shift(); })[name].brokenAt.length, 1, `${table}: a first record that is gone is seen`);
}
/* What no walk can see: a chain's last records gone leave a shorter one that holds. The count and the digest are what tell. */
assert.deepEqual(judged(rows => { bySeq(rows.nv_governance_policy_decisions).pop(); }).policyDecisions, { records: 2, chains: 1, verified: 2, gaps: 0, brokenAt: [] });
assert.equal(judged(rows => { rows.nv_governance_policy_decisions[0].decision.action = 'branch.delete'; }).policyDecisions.verified < 3, true, 'a decision\'s own words are signed');

/* A record that went with an invited tester's, its hashes kept, is a gap and no break. Without them it is a break. */
const taken = kept => rows => {
  const [, gone] = bySeq(rows.nv_governance_policy_decisions);
  rows.nv_governance_policy_decisions = rows.nv_governance_policy_decisions.filter(row => row !== gone);
  if (kept) rows.nv_alpha_retained_integrity = [{ record_kind: kept, record_hash: gone.record_hash, previous_hash: gone.previous_hash }];
};
assert.deepEqual(judged(taken('governance-decision')).policyDecisions, { records: 2, chains: 1, verified: 2, gaps: 1, brokenAt: [] });
for (const other of [null, 'governance-audit']) assert.equal(judged(taken(other)).policyDecisions.brokenAt.length, 1);

for (const [table, change] of [
  ['nv_governance_exports', row => { row.content += ' '; }], ['nv_governance_exports', row => { row.manifest.recordCount += 1; }], ['nv_governance_exports', row => { row.signature.value = '0'.repeat(64); }],
  ['nv_recovery_snapshots', row => { row.snapshot.files += 1; }], ['nv_recovery_snapshots', row => { row.snapshot_id = 'other'; }]
]) {
  const name = table === 'nv_recovery_snapshots' ? 'snapshots' : 'governanceExports';
  assert.equal(judged(rows => change(rows[table][0]))[name].verified, whole[name].verified - 1, `${table}: ${change}`);
}

/* Another key, and none. What cannot be looked at is not called broken, and not called good. */
assert.deepEqual(judged(undefined, {}), Object.fromEntries(Object.entries(whole).map(([name, { records }]) => [name, { records, verdict: NOT_LOOKED_AT }])));
const other = judged(undefined, { SESSION_SECRET: 'another session secret, as long as it has to be' });
assert.deepEqual([other.evidenceChain.verified, other.governanceAudit.verified, other.policyDecisions.verified, other.governanceExports.verified, other.snapshots.verified], [0, 0, 0, 0, 0]);
assert.deepEqual(judged(undefined, { ...keys, NV_EVIDENCE_RETIRED_SESSION_SECRETS_JSON: undefined }).evidenceChain.brokenAt.length, 1, 'a chain needs every secret it was written under');
for (const bad of ['{', '[]', '7', '{"SESSION_SECRET":7}', '{"OTHER":"x"}']) assert.throws(() => readSecrets(bad), error => { assert(!error.message.includes('"x"')); return error instanceof TypeError; }, bad);
assert.deepEqual([readSecrets(undefined), readSecrets(' ')], [{}, {}]);

/* What is told of an export for an acknowledgement: how many, and which. The words that let it go are a person's to add. */
assert.deepEqual(acknowledgementOf({ nv_a: { rows: 0, sha256: 'x' }, nv_b: { rows: 2, sha256: 'y', kept: 'count' } }, 'e'), { schema: 'nv.retirement/1', export: 'e', tables: { nv_b: { rows: 2, sha256: 'y' } } });

/* 2. The same 57 everywhere: in the schema, in the export, and in the candidate's lock, its guard and its drops. */
const live = new Set();
for (const { sql } of loadMigrations(path.join(root, 'db/migrations'))) {
  for (const [, verb, name] of sql.replace(/--.*$/gm, '').matchAll(/\b(CREATE TABLE(?: IF NOT EXISTS)?|DROP TABLE(?: IF EXISTS)?) (nv_\w+)/gi)) if (/^CREATE/i.test(verb)) live.add(name); else live.delete(name);
}
const earlier = [...live].filter(name => EARLIER.test(name)).sort();
assert.equal(earlier.length, 57);
assert.deepEqual([...Object.keys(ROWS), ...COUNTS].sort(), earlier, 'each is exported or counted, and one or the other');
const candidate = read('db/candidates/retire_earlier_product.sql').replace(/--.*$/gm, '');
const names = text => [...text.matchAll(/\bnv_\w+/g)].map(([name]) => name).sort();
assert.deepEqual(names(/LOCK TABLE\s+(nv_sessions[\s\S]*?)IN ACCESS EXCLUSIVE MODE/.exec(candidate)[1]), earlier);
assert.deepEqual(names(/FOREACH kept IN ARRAY ARRAY\[([\s\S]*?)\]/.exec(candidate)[1]), earlier);
assert.deepEqual([...candidate.matchAll(/^DROP TABLE (nv_\w+);$/gm)].map(([, name]) => name).sort(), earlier);
assert(!/\bCASCADE\b|IF EXISTS/i.test(candidate.replace(/IF EXISTS \(SELECT/g, '')), 'what hangs from a table unforeseen stops it');

/* 3. Nothing applies it. */
const file = 'retire_earlier_product';
for (const migration of [...loadMigrations(path.join(root, 'db/migrations')), ...loadBaseline(path.join(root, 'db/migrations'))]) assert(!migration.id.includes(file), 'the runner has no such migration');
assert.deepEqual(fs.readdirSync(path.join(root, 'db')).sort(), ['candidates', 'migrations']);
assert.deepEqual(fs.readdirSync(path.join(root, 'db/candidates')).sort(), ['README.md', `${file}.sql`]);
assert.deepEqual(loadMigrations(path.join(root, 'db/candidates')), [], 'nor would it take the file for one, pointed at its folder');
const image = read('deploy/genesis/Dockerfile').split('\nFROM ').at(-1);
assert(/^COPY --from=web \/app\/db\/migrations \.\/db\/migrations$/m.test(image) && !/db\/candidates|\/app\/db \.|\/app \./.test(image), 'the image holds the migrations and not the candidates');
const readers = [];
(function walk(directory) {
  for (const entry of fs.readdirSync(path.join(root, directory), { withFileTypes: true })) {
    const name = path.posix.join(directory, entry.name);
    if (/^(?:node_modules|dist|target|test|docs)$/.test(name)) continue;
    if (entry.isDirectory()) walk(name);
    /* A comment may say where the file is. What runs may not. */
    else if (/\.(?:[cm]?[jt]sx?|rs|sh|ya?ml|toml)$|Dockerfile$|^package\.json$/.test(name) && /db\/candidates|retire_earlier_product/.test(read(name).replace(/\/\*[\s\S]*?\*\/|(?:\/\/|#).*$/gm, ''))) readers.push(name);
  }
})('.');
assert.deepEqual(readers, [], 'no program, workflow or build step names it');

console.log(`retired tables tests passed: ${Object.values(whole).reduce((sum, { records }) => sum + records, 0)} records of the earlier release verify, 57 tables are one list, and nothing applies the candidate`);
