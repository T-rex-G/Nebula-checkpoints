#!/usr/bin/env node
'use strict';

/*
 * Differential comparison of nv-contracts against its TypeScript reference
 * (packages/contracts/src/api-envelope.ts and ids.ts).
 *
 * A seeded corpus of synthetic cases goes to `publicErrorBody` and the format
 * checks in this process, and to the native `contracts_jsonl` example in a
 * child process; the answers are compared as canonical JSON. Exits 1 on any
 * difference that is not a named divergence, or on any unsupported or
 * malformed case the native side does not refuse explicitly.
 *
 *   cargo build --release --locked -p nv-contracts --example contracts_jsonl
 *   node native/differential/contracts.cjs [--cases N] [--seed S] [--native PATH]
 *
 * Named divergences (counted, never hidden):
 *   utf16-truncation-splits-pair  a 300-unit slice ends inside a surrogate
 *     pair: the reference keeps a lone high surrogate, which a Rust string
 *     cannot hold, so the native text is the reference text without it.
 * Refused input (asserted, not compared):
 *   a lone surrogate cannot cross the native JSON boundary (InvalidJson), and a
 *   fact of the wrong type is not a native fact (InvalidCase).
 */

const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const envelope = require(path.join(ROOT, 'packages/contracts/src/api-envelope.ts'));
const ids = require(path.join(ROOT, 'packages/contracts/src/ids.ts'));
const workspaceModule = require(path.join(ROOT, 'packages/contracts/src/workspace-contract.ts'));

function option(name, fallback) {
  const index = process.argv.indexOf(name);
  return index > 0 && index + 1 < process.argv.length ? process.argv[index + 1] : fallback;
}

const CASES = Number(option('--cases', '20000'));
const SEED = Number(option('--seed', '20261214'));
/* The generator keeps 32 bits of the seed: a seed outside them would alias another one. */
if (!Number.isSafeInteger(CASES) || CASES < 1 || !Number.isSafeInteger(SEED) || SEED < 0 || SEED > 0xFFFFFFFF) {
  console.error('--cases must be a positive integer and --seed an integer from 0 to 4294967295');
  process.exit(2);
}
const WORKSPACE_CASES = Number(option('--workspace-cases', '5000'));
if (!Number.isSafeInteger(WORKSPACE_CASES) || WORKSPACE_CASES < 1) {
  console.error('--workspace-cases must be a positive integer');
  process.exit(2);
}
const NATIVE = path.resolve(option('--native', path.join(ROOT, 'target/release/examples/contracts_jsonl')));
const MINTED = 'nvx-00000000000000ff';

/* mulberry32, as in codeowners.cjs. */
function generator(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const random = generator(SEED);
const pick = list => list[Math.floor(random() * list.length)];
const count = (low, high) => low + Math.floor(random() * (high - low + 1));
const times = (n, make) => Array.from({ length: n }, make);
const hex = n => times(n, () => pick('0123456789abcdef')).join('');

/* Whitespace and near-whitespace the two sides must agree on; escapes only. */
const SPACES = [' ', '\t', '\n', '\r', '\u000b', '\u000c', '\u00a0', '\u1680', '\u2000', '\u200a', '\u2028', '\u2029',
  '\u202f', '\u205f', '\u3000', '\ufeff', '\u0085', '\u180e', '\u200b'];
const CONTROLS = ['\u0000', '\u0001', '\u001f', '\u007f', '\u0080', '\u009f'];
const SIGNALS = ['ghp_', 'GHO_', 'ghu_', 'ghs_', 'ghr_', 'ghx_', 'glpat-', 'GLPAT-', 'token=', 'Token :', 'access_token:',
  'ACCESS TOKEN=', 'access-token =', 'authorization:', 'Authorization :', 'bearer ', 'Bearer\u00a0', 'BEARER\u2028',
  'bearer', 'pass=', 'password:', 'PASSWORD =', 'passwd=', 'private_key', 'Private Key', 'private-key', 'privatekey',
  'client_secret', 'Client Secret', 'clientsecret', 'session_cookie', 'session cookie', 'postgres://', 'POSTGRESQL://',
  'postgresql:/', 'pa\u017f\u017fword=', 'to\u212aen=', 'token\u2028=', 'token\u0085='];
const WORDS = ['Repository', 'not', 'found', 'the', 'provider', 'refused', '\u00e9', '\u00df', '\u{1F600}', '\u{10FFFF}', 'x',
  'retry', '0', 'false', 'null', '<b>', '&amp;', '"quoted"', '\\'];
const CODE_HEADS = ['A', 'Z', 'a', '1', '_', '\u00c9', ''];
const CODE_TAIL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_';

function code() {
  switch (count(0, 5)) {
    case 0: return pick(['NOT_FOUND', 'RATE_LIMITED', 'OPERATION_FAILED', 'ACCOUNT_REVERIFY']);
    case 1: return `A${times(pick([1, 2, 80, 81]), () => pick(CODE_TAIL)).join('')}`;
    case 2: return pick(CODE_HEADS) + times(count(0, 6), () => pick(CODE_TAIL)).join('');
    case 3: return pick(['not_found', 'NOT FOUND', 'NOT-FOUND', 'NOT_FOUND\n', ' NOT_FOUND', 'NOT_FOUND\u00e9', 'AB']);
    case 4: return undefined;
    default: return null;
  }
}

/* A keyword, a run of space-like characters, then its separator: probes the whitespace class itself. */
function spacedSignal() {
  const keyword = pick(['token', 'access token', 'authorization', 'bearer', 'pass', 'password', 'TOKEN', 'Bearer']);
  return `${keyword}${times(count(0, 3), () => pick(SPACES)).join('')}${pick(['=', ':', 'x', ''])}`;
}

function phrase(maxWords) {
  return times(count(0, maxWords), () => {
    const roll = random();
    if (roll < 0.08) return pick(SIGNALS);
    if (roll < 0.15) return spacedSignal();
    if (roll < 0.25) return pick(SPACES);
    if (roll < 0.3) return pick(CONTROLS);
    return pick(WORDS);
  }).join(pick(['', ' ', ' ', pick(SPACES)]));
}

/* Text near the 300-unit bound, with a surrogate pair placed to straddle it sometimes. */
function longText() {
  const lead = count(0, 3) === 0 ? pick(SPACES) : '';
  const fill = 'a'.repeat(count(290, 305));
  return `${lead}${fill}${pick(['\u{1F600}', '\u00e9', '\u{1F600}\u{1F600}', pick(SPACES), ''])}${phrase(3)}`;
}

function text() {
  return count(0, 6) === 0 ? longText() : phrase(8);
}

function maybe(make) {
  const roll = random();
  if (roll < 0.15) return undefined;
  if (roll < 0.2) return null;
  return make();
}

function correlation() {
  return pick([
    () => `nvx-${hex(16)}`,
    () => `nvx-${hex(15)}`,
    () => `nvx-${hex(17)}`,
    () => `NVX-${hex(16)}`,
    () => `nvx-${hex(16).toUpperCase()}`,
    () => `nvx-${hex(16)}\n`,
    () => ` nvx-${hex(16)}`,
    () => '',
    () => undefined,
    () => null
  ])();
}

function idLike() {
  return pick([
    () => hex(64),
    () => hex(64).toUpperCase(),
    () => hex(63),
    () => hex(65),
    () => hex(40),
    () => `${hex(40)}\n`,
    () => `${hex(8)}-${hex(4)}-${pick('0123456789')}${hex(3)}-${pick('89abcdef')}${hex(3)}-${hex(12)}`,
    () => `nvx-${hex(16)}`,
    () => pick('abcz0') + times(count(0, 66), () => pick('abcz09._-A ')).join(''),
    () => pick(['.', '..', 'a b', 'a\n', '\u00e9', 'repo.name', 'Repo_Name-1', '', '-', '\u{1F600}']),
    () => code() || 'X',
    () => text()
  ])();
}

function envelopeCase(id) {
  const facts = {};
  const message = maybe(text);
  if (message !== undefined) facts.message = message;
  const errorCode = code();
  if (errorCode !== undefined) facts.code = errorCode;
  const changed = pick([true, false, undefined, null]);
  if (changed !== undefined) facts.providerChanged = changed;
  const safe = maybe(() => pick([text(), '', '   ', '\u0001\u0002', pick(SPACES)]));
  if (safe !== undefined) facts.safeState = safe;
  const next = maybe(() => pick([text(), '', '\t', '\u007f']));
  if (next !== undefined) facts.nextAction = next;
  const item = { id, op: 'envelope', facts };
  const ref = correlation();
  if (ref !== undefined) item.correlationId = ref;
  return item;
}

/*
 * Workspace contract cases (N2.2), from a generator of their own so the
 * envelope and text corpus stays what it was for the same seed. Most facts
 * are well formed; the rest break one format the contract checks.
 */
const workspaceRandom = generator((SEED ^ 0x57534b50) >>> 0);
const wpick = list => list[Math.floor(workspaceRandom() * list.length)];
const wtimes = (n, alphabet) => Array.from({ length: n }, () => wpick(alphabet)).join('');
const FEATURES = ['assets', 'sites', 'findings', 'activity', 'reports', 'neural', 'code-security', 'assessments', 'cyber-defense',
  'agent-center', 'integrations', 'ai-providers', 'tools-and-skills', 'policies', 'audit', 'account-settings'];

function uuidLike() {
  const h = n => wtimes(n, '0123456789abcdef');
  const valid = `${h(8)}-${h(4)}-${wpick('12345678')}${h(3)}-${wpick('89ab')}${h(3)}-${h(12)}`;
  if (workspaceRandom() < 0.85) return valid;
  return wpick([valid.toUpperCase(), valid.slice(1), `${valid}0`, valid.replace('-', '_'), '', 'x',
    `${h(8)}-${h(4)}-0${h(3)}-8${h(3)}-${h(12)}`, `${h(8)}-${h(4)}-4${h(3)}-c${h(3)}-${h(12)}`, `${h(8)}-${h(4)}-9${h(3)}-a${h(3)}-${h(12)}`]);
}

function instantLike() {
  const d = n => wtimes(n, '0123456789');
  const base = `${d(4)}-${d(2)}-${d(2)}T${d(2)}:${d(2)}:${d(2)}`;
  if (workspaceRandom() < 0.85) return wpick([`${base}Z`, `${base}.${d(1)}Z`, `${base}.${d(3)}Z`, `${base}.${d(6)}Z`]);
  return wpick([`${base}.${d(7)}Z`, `${base}.Z`, base, `${base}z`, `${base}+00:00`, `${base.replace('T', ' ')}Z`, '',
    `${base}Z\n`, `٢${base.slice(1)}Z`, `${base.slice(0, -1)}Z`]);
}

function featureLike() {
  if (workspaceRandom() < 0.9) return wpick([...FEATURES, 'other', 'a', 'x-1']);
  return wpick(['Assets', '', '-x', 'a_b', 'a'.repeat(48), 'a'.repeat(49), 'é', 'assets ']);
}

function workspaceCase(id) {
  const offered = Array.from({ length: Math.floor(workspaceRandom() * 6) }, featureLike);
  return {
    id,
    op: 'workspace',
    facts: {
      workspace: {
        id: uuidLike(),
        kind: wpick(['personal', 'personal', 'personal', 'team', '', 'Personal']),
        role: wpick(['owner', 'owner', 'owner', 'viewer', '', 'OWNER']),
        createdAt: instantLike()
      },
      session: { expiresAt: instantLike(), verifiedUntil: instantLike() },
      offered
    }
  };
}

/* The reference's answer: the contract, or the field its refusal names. */
function workspaceReference(item) {
  try {
    return { id: item.id, body: JSON.parse(JSON.stringify(workspaceModule.workspaceContract(item.facts))) };
  } catch (error) {
    const named = /malformed: (.+)$/.exec(error.message);
    return { id: item.id, refused: named ? named[1] : `unexpected: ${error.message}` };
  }
}

const hasLoneSurrogate = value => /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(value);
function containsLone(value) {
  if (typeof value === 'string') return hasLoneSurrogate(value);
  if (value && typeof value === 'object') return Object.values(value).some(containsLone);
  return false;
}

function referenceAnswer(item) {
  if (item.op === 'workspace') return workspaceReference(item);
  if (item.op === 'text') {
    const value = item.value;
    return {
      id: item.id,
      checks: {
        errorCode: envelope.ERROR_CODE_FORMAT.test(value),
        secretSignal: envelope.SECRET_SIGNAL.test(value),
        sha256Hex: ids.isSha256Hex(value),
        commitSha: ids.isCommitSha(value),
        recordId: ids.isRecordId(value),
        mutationId: ids.isMutationId(value),
        correlationId: ids.isCorrelationId(value),
        policyKey: ids.isPolicyKey(value),
        repositorySegment: ids.REPOSITORY_SEGMENT.test(value)
      }
    };
  }
  const body = envelope.publicErrorBody(item.facts, { correlationId: item.correlationId }, () => MINTED);
  return { id: item.id, body: { ...body } };
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  }
  return value;
}

/* The one named divergence: the reference text minus a trailing lone high surrogate. */
function sameKeys(left, right) {
  return JSON.stringify(Object.keys(left).sort()) === JSON.stringify(Object.keys(right).sort());
}

/* Only the text may differ: the id, the answer's shape and every other field must match. */
function splitPairDivergence(expected, actual) {
  if (!expected.body || !actual.body || actual.id !== expected.id) return false;
  if (!sameKeys(expected, actual) || !sameKeys(expected.body, actual.body)) return false;
  let differs = false;
  for (const key of Object.keys(expected.body)) {
    const want = expected.body[key];
    const got = actual.body[key];
    if (want === got) continue;
    if (typeof want !== 'string' || !/[\ud800-\udbff]$/.test(want) || want.slice(0, -1) !== got) return false;
    differs = true;
  }
  return differs;
}

function main() {
  const compared = [];
  for (let index = 0; index < CASES; index += 1) {
    const id = `c${index}`;
    compared.push(random() < 0.6 ? envelopeCase(id) : { id, op: 'text', value: idLike() });
  }
  for (let index = 0; index < WORKSPACE_CASES; index += 1) compared.push(workspaceCase(`w${index}`));
  /*
   * Inputs a lone surrogate makes unrepresentable are moved to the refused
   * set: each is still sent, and each must be refused as InvalidJson.
   */
  const representable = compared.filter(item => !containsLone(item));
  const lone = compared.filter(containsLone);
  const refusedJson = [
    '{"id":"lone","op":"text","value":"\\ud800"}',
    '{"id":"lone2","op":"envelope","facts":{"message":"x\\udc00"}}',
    '{"id":', 'not json'
  ];
  const refusedCases = [
    { id: 'u1', op: 'envelope', facts: { message: 42 } },
    { id: 'u2', op: 'envelope', facts: { providerChanged: 'true' } },
    { id: 'u3', op: 'envelope', facts: { code: ['NOT_FOUND'] } },
    { id: 'u4', op: 'envelope', facts: {}, correlationId: 7 },
    { id: 'u5', op: 'envelope' },
    { id: 'u6', op: 'text', value: 1 },
    { id: 'u7', op: 'unknown' },
    { id: 'u8' },
    /* Workspace facts of the wrong JSON shape: not native facts, and refused by the reference too (asserted below). */
    { id: 'uw1', op: 'workspace' },
    { id: 'uw2', op: 'workspace', facts: { workspace: { id: 'x', kind: 1, role: 'owner', createdAt: 'x' }, session: {}, offered: [] } },
    { id: 'uw3', op: 'workspace', facts: { workspace: {}, session: {}, offered: 'assets' } },
    { id: 'uw4', op: 'workspace', facts: { workspace: {}, offered: [] } },
    { id: 'uw5', op: 'workspace', facts: { workspace: {}, session: {}, offered: [1] } }
  ];
  for (const item of refusedCases.filter(entry => entry.op === 'workspace')) {
    if (!workspaceReference(item).refused) {
      console.error(`the reference builds a contract from malformed facts: ${JSON.stringify(item)}`);
      process.exit(1);
    }
  }
  const input = [
    ...representable.map(item => JSON.stringify(item)),
    ...refusedCases.map(item => JSON.stringify(item)),
    ...refusedJson,
    ...lone.map(item => JSON.stringify(item))
  ].join('\n');

  const started = process.hrtime.bigint();
  const expected = representable.map(referenceAnswer);
  const referenceMs = Number(process.hrtime.bigint() - started) / 1e6;
  const nativeStarted = process.hrtime.bigint();
  const run = spawnSync(NATIVE, [], { input: `${input}\n`, encoding: 'utf8', maxBuffer: 1 << 30, timeout: 120000 });
  const nativeMs = Number(process.hrtime.bigint() - nativeStarted) / 1e6;
  if (run.error || run.status !== 0) {
    console.error(`native run failed: ${run.error ? run.error.message : `exit ${run.status}`}\n${run.stderr}`);
    process.exit(2);
  }
  const actual = run.stdout.split('\n').filter(Boolean).map(line => JSON.parse(line));

  const mismatches = [];
  let divergences = 0;
  representable.forEach((item, index) => {
    const want = expected[index];
    const got = actual[index];
    if (JSON.stringify(canonical(want)) === JSON.stringify(canonical(got))) return;
    if (got && splitPairDivergence(want, got)) {
      divergences += 1;
      return;
    }
    mismatches.push({ case: item, expected: want, actual: got });
  });
  const refusals = actual.slice(representable.length);
  const wantRefusals = [
    ...refusedCases.map(item => ({ id: item.id, error: 'InvalidCase' })),
    ...refusedJson.map(() => ({ id: null, error: 'InvalidJson' })),
    ...lone.map(() => ({ id: null, error: 'InvalidJson' }))
  ];
  const refusalMismatches = wantRefusals
    .filter((want, index) => JSON.stringify(canonical(refusals[index])) !== JSON.stringify(canonical(want)));

  const summary = {
    reference: ['packages/contracts/src/api-envelope.ts', 'packages/contracts/src/ids.ts', 'packages/contracts/src/workspace-contract.ts'],
    seed: SEED,
    corpusSha256: require('crypto').createHash('sha256').update(input).digest('hex'),
    cases: CASES,
    compared: representable.length,
    envelopeCases: representable.filter(item => item.op === 'envelope').length,
    textCases: representable.filter(item => item.op === 'text').length,
    workspaceCases: representable.filter(item => item.op === 'workspace').length,
    workspaceRefusedByBoth: expected.filter(answer => answer.refused).length,
    workspaceContracts: expected.filter(answer => answer.body && answer.body.version).length,
    movedToRefusedForLoneSurrogate: CASES - representable.length,
    mismatches: mismatches.length,
    namedDivergences: { 'utf16-truncation-splits-pair': divergences },
    refusedExplicitly: refusals.length - refusalMismatches.length,
    refusalsExpected: wantRefusals.length,
    referenceMs: Math.round(referenceMs),
    nativeMsIncludingSpawn: Math.round(nativeMs),
    node: process.version
  };
  console.log(JSON.stringify(summary, null, 2));
  for (const mismatch of mismatches.slice(0, 5)) console.error(JSON.stringify(mismatch));
  for (const refusal of refusalMismatches) console.error(JSON.stringify({ refusalExpected: refusal }));
  if (!representable.length || mismatches.length || refusalMismatches.length
    || actual.length !== representable.length + wantRefusals.length) process.exit(1);
}

main();
