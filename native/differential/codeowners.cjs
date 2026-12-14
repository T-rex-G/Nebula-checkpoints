'use strict';

/*
 * The native CODEOWNERS port against its TypeScript reference.
 *
 * Builds one deterministic corpus (the documented examples, hand-made edge
 * cases, and seeded random files, wire lists and paths), answers every case
 * with packages/contracts/src/codeowners.ts in this process and with the
 * native evaluator (native/crates/nv-codeowners/examples/codeowners_jsonl.rs)
 * in a child process, and compares the answers as canonical JSON. Exits 1 on
 * any difference. Synthetic input only: no repository is read but this one.
 *
 *   cargo build --release --locked -p nv-codeowners --example codeowners_jsonl
 *   node native/differential/codeowners.cjs [--cases N] [--seed S]
 *        [--native PATH] [--write-golden PATH] [--check-golden PATH]
 *
 * The corpus stays inside what the reference answers quickly: at most five
 * wildcards a pattern and short paths. Hostile patterns are measured by the
 * benchmark, not compared here, because the reference takes seconds on them.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const REFERENCE = path.join(ROOT, 'packages/contracts/src/codeowners.ts');
const reference = require(REFERENCE);

function option(name, fallback) {
  const index = process.argv.indexOf(name);
  if (index < 0) return fallback;
  const value = process.argv[index + 1];
  if (value === undefined || value.startsWith('--')) {
    console.error(`${name} needs a value`);
    process.exit(2);
  }
  return value;
}

const CASES = Number(option('--cases', '5000'));
const SEED = Number(option('--seed', '20261214'));
/* The generator keeps 32 bits of the seed: a seed outside them would alias another one. */
if (!Number.isSafeInteger(CASES) || CASES < 1 || !Number.isSafeInteger(SEED) || SEED < 0 || SEED > 0xFFFFFFFF) {
  console.error('--cases must be a positive integer and --seed an integer from 0 to 4294967295');
  process.exit(2);
}
const NATIVE = path.resolve(option('--native', path.join(ROOT, 'target/release/examples/codeowners_jsonl')));
const GOLDEN_RANDOM_CASES = 120;
const GOLDEN_MAX_CASE_BYTES = 8192;

/* mulberry32: small, seedable, and the same on every machine. */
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

const ATOMS = ['*', '**', '?', '/', '\\', '\\*', '\\?', '\\#', '#', '!', '[', ']', 'a', 'b', 'c', 'x', '.', '-', '_',
  'é', '\u{1F600}', 'ß', 'docs', 'src', 'logs', '*.js', '**/', '/**', '~', '$', '(', ')', '+', '^', '{', '}', '|', '@'];
const OWNERS = ['@octocat', '@org/team', '@a', '@-bad', '@a/b/c', 'user@example.com', 'a@b@c', `@${'a'.repeat(39)}`,
  `@${'a'.repeat(40)}`, 'x', '#comment', 'é@\u{1F600}', '@not-an-owner!', '@o.k', '@org/t.e_a-m'];
const SEPARATORS = [' ', '\t', '  ', ' ', '　', '\ufeff', ' \u2028 ', '\u000b'];
/*
 * Every other ECMAScript whitespace unit separates too (trim and \s must agree
 * with the native table on each), and three that look like whitespace but are
 * not -- U+0085, U+180E, U+200B -- must not.
 */
SEPARATORS.push('\u000c', '\u1680', '\u2000', '\u2001', '\u2002', '\u2003', '\u2004', '\u2005', '\u2006', '\u2007',
  '\u2008', '\u2009', '\u200a', '\u2029', '\u202f', '\u205f', ' \u0085 ', ' \u180e ', ' \u200b ');
const SEGMENTS = ['a', 'b', 'x.js', 'docs', 'src', 'logs', 'build', '*.js', 'é', '\u{1F600}', 'a b', '#n', '\u2028', '.', 'c?', '\\', 'ab'];
const BREAKS = ['\n', '\r\n', '\r\r\n', '\n\n'];

function randomPattern() {
  for (;;) {
    /*
     * Literal runs of up to 140 units before some atoms move wildcards and
     * groups across the native matcher's 64-unit word boundaries, where its
     * carries are; instantiate() fills them, so paths reach them too.
     */
    const pattern = times(count(1, 6), () => (random() < 0.35 ? pick(['a', 'b', 'x']).repeat(count(0, 140)) : '') + pick(ATOMS)).join('');
    if ((pattern.match(/\*/g) || []).length <= 5) return pattern;
  }
}

function randomLine() {
  const roll = random();
  if (roll < 0.08) return '';
  if (roll < 0.14) return `#${pick(ATOMS)} ${pick(OWNERS)}`;
  const sep = () => pick(SEPARATORS);
  let line = randomPattern();
  for (let index = count(0, 4); index > 0; index -= 1) line += sep() + pick(OWNERS);
  if (random() < 0.15) line += `${sep()}#${pick(ATOMS)} ${pick(OWNERS)}`;
  if (random() < 0.1) line = sep() + line;
  if (random() < 0.1) line += sep();
  return line;
}

function randomText() {
  const lines = times(count(1, 12), randomLine);
  const sep = pick(BREAKS);
  return lines.join(sep) + (random() < 0.3 ? sep : '');
}

/* A path a pattern is likely to own: its wildcards filled in. */
function instantiate(pattern) {
  return pattern
    .replace(/\\(.)/g, '$1')
    .replace(/\*\*/g, () => times(count(0, 2), () => pick(SEGMENTS)).join('/'))
    .replace(/\*/g, () => pick(['', 'a', 'x', 'é', 'ab']))
    .replace(/\?/g, () => pick(['a', 'é', '\u{1F600}', '/']));
}

function randomPath(patterns) {
  if (patterns.length && random() < 0.5) {
    const base = instantiate(pick(patterns));
    return random() < 0.3 ? `${base}/${pick(SEGMENTS)}` : base;
  }
  const lead = pick(['', '', '', '/', '//']);
  return lead + times(count(1, 4), () => pick(SEGMENTS)).join('/');
}

function patternsOf(text) {
  return text.split(/\r?\n/).map(line => line.trim().split(/\s+/)[0]).filter(Boolean);
}

function randomOwnersValue() {
  const roll = random();
  if (roll < 0.1) return pick([null, '@octocat', 5, {}]);
  return times(count(0, 4), () => (random() < 0.8 ? pick(OWNERS) : pick([1, null, true, ['@a'], { owner: '@a' }])));
}

function randomEntry() {
  const roll = random();
  if (roll < 0.06) return pick([null, 1, 'x', [], true]);
  if (roll < 0.1) return { pattern: pick([1, null, ['a'], { p: 'a' }]), owners: ['@a'] };
  const entry = { pattern: random() < 0.15 ? pick(['', '/', '//', '!a', '[a]', '\\#x', '\\', 'a\\']) : randomPattern() };
  if (random() < 0.9) entry.owners = randomOwnersValue();
  return entry;
}

function randomList() {
  if (random() < 0.05) return pick([null, {}, 'list', 7, { 0: { pattern: 'a' } }]);
  return times(count(0, 10), randomEntry);
}

const FIXTURE = [
  '# Lines starting with # are comments.',
  '*       @global-owner1 @global-owner2',
  '*.js    @js-owner #This is an inline comment.',
  '*.go docs@example.com',
  '*.txt @octo-org/octocats',
  '/build/logs/ @doctocat',
  'docs/*  docs@example.com',
  'apps/ @octocat',
  '/docs/ @doctocat',
  '/scripts/ @doctocat @octocat',
  '**/logs @octocat',
  '/apps/github',
  '!secret.txt @nobody',
  '[abc].md @nobody',
  '\\#notes.md @hash-owner',
  'odd @not-an-owner!'
].join('\n');
const FIXTURE_PATHS = ['README.md', 'src/deep/app.js', 'main.go', 'notes/a.txt', 'build/logs/today.log', 'docs/getting-started.md',
  'apps/web/index.html', 'lib/apps/x.rb', 'apps/github/x.rb', 'scripts/run.sh', 'src/scripts/run.sh', 'secret.txt', 'a.md',
  '#notes.md', 'odd', '', '/README.md', '///docs/a.md', 'docs/build/b.md'];

function handmade() {
  const long = n => 'a'.repeat(n);
  const cases = [
    { text: FIXTURE, paths: FIXTURE_PATHS },
    { text: 'docs/* @docs\n', paths: ['docs/a.md', 'docs/build/b.md', 'docs', 'x/docs/a.md'] },
    { text: 'docs/** @deep\n', paths: ['docs/build/b.md', 'docs', 'docs/'] },
    { text: '* @all\n\\*.js @star\nab\\? @question\nlib/\\*x @lib\n', paths: ['*.js', 'app.js', 'ab?', 'a', 'lib/*x', 'libx'] },
    { text: '', paths: ['a', ''] },
    { text: '# only a comment\n\n   \n', paths: ['a'] },
    { text: '*\r\n*.md @md\r\r\nx\r', paths: ['a.md', 'x', 'x\r'] },
    { text: 'a\u2028b @o\n', paths: ['a', 'a\u2028b'] },
    { text: '\ufeff* @bom\n', paths: ['x'] },
    { text: 'a #x\u2028#z @o', paths: ['a'] },
    { text: '* @a #c @b', paths: ['x'] },
    { text: `${long(512)} @o\n${long(513)} @p\n`, paths: [long(512), long(513)] },
    { text: `${'\u{1F600}'.repeat(256)} @o\n${'\u{1F600}'.repeat(257)} @p\n`, paths: ['\u{1F600}'.repeat(256), '\u{1F600}'.repeat(257)] },
    { text: `* ${times(25, (_, i) => `@o${i}`).join(' ')}`, paths: ['x'] },
    { text: times(2050, (_, i) => `f${i}.x @o${i}`).join('\n'), paths: ['f0.x', 'f1999.x', 'f2000.x', 'f2049.x'] },
    { text: '/ @root\n', paths: ['a', 'a/b', ''] },
    { text: '// @slashes\n', paths: ['a', '/a'] },
    { text: '\\ @back\na\\ @trail\n', paths: ['\\', 'a\\', 'a'] },
    { text: '?.md @q\n', paths: ['a.md', 'é.md', '\u{1F600}.md', 'ab.md', '/.md'] },
    { text: 'a?b @q\n', paths: ['a\u{1F600}b', 'aéb', 'a/b'] },
    { text: '**/x/** @x\n**x @y\na/**/b @z\n', paths: ['x/a', 'q/x/a', 'ax', 'a/b', 'a/q/r/b', 'a/qb'] },
    { text: '/a*\n/b @b\n', paths: ['ab\nc', 'a\u2028', 'b\nc', 'b/c\u2029d'] },
    { text: 'docs/ @d\n/docs/x/ @e\n', paths: ['docs', 'docs/', 'docs/a', 'a/docs/b', 'docs/x', 'docs/x/y'] },
    { list: JSON.parse(JSON.stringify(reference.serialize(reference.parse(FIXTURE)))), paths: FIXTURE_PATHS },
    { list: [{ pattern: '\\*x', owners: ['@a'] }, { pattern: '!neg', owners: ['@b'] }, { pattern: '[a]', owners: ['@c'] }], paths: ['*x', '!neg', '[a]'] },
    { list: [{ pattern: '*', owners: times(25, (_, i) => `@o${i}`) }], paths: ['x'] },
    { list: times(2050, (_, i) => ({ pattern: `f${i}`, owners: ['@o'] })), paths: ['f1999', 'f2000'] },
    { list: null, paths: ['a'] },
    { list: { 0: { pattern: 'a' } }, paths: ['a'] },
    { list: [{ pattern: 'a', owners: '@a' }, { pattern: 'b' }, { pattern: 'c', owners: [1, '@c', null] }], paths: ['a', 'b', 'c'] }
  ];
  return cases.map((value, index) => ({ id: `h${index}`, ...value }));
}

function corpus() {
  const cases = handmade();
  for (let index = 0; index < CASES; index += 1) {
    if (random() < 0.75) {
      const text = randomText();
      const patterns = patternsOf(text);
      cases.push({ id: `r${index}`, text, paths: times(6, () => randomPath(patterns)) });
    } else {
      const list = randomList();
      const patterns = Array.isArray(list) ? list.map(entry => entry && entry.pattern).filter(p => typeof p === 'string' && p) : [];
      cases.push({ id: `r${index}`, list, paths: times(6, () => randomPath(patterns)) });
    }
  }
  return cases;
}

function referenceAnswer(item) {
  try {
    const rules = 'text' in item ? reference.parse(item.text) : reference.revive(item.list);
    return { id: item.id, rules: reference.serialize(rules), owners: item.paths.map(target => reference.ownersOf(rules, target)) };
  } catch (error) {
    return { id: item.id, error: `Reference${error && error.name}` };
  }
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  }
  return value;
}

/*
 * JSON with every code unit outside printable ASCII escaped, so the golden file
 * carries no format or separator character for the repository's hidden-text scan
 * (scripts/check-secrets.js) to refuse. A surrogate pair becomes two escapes.
 */
function asciiJson(value) {
  return JSON.stringify(value).replace(/[^\x20-\x7e]/g, unit => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

const digest = text => crypto.createHash('sha256').update(text).digest('hex');

function nativeAnswers(lines) {
  if (!fs.existsSync(NATIVE)) {
    throw new Error(`no native evaluator at ${NATIVE}: cargo build --release --locked -p nv-codeowners --example codeowners_jsonl`);
  }
  const run = spawnSync(NATIVE, [], { input: lines, maxBuffer: 1 << 30, encoding: 'utf8' });
  if (run.status !== 0) throw new Error(`native evaluator exited ${run.status}: ${run.stderr}`);
  return run.stdout.split('\n').filter(Boolean).map(line => JSON.parse(line));
}

function main() {
  const cases = corpus();
  const input = `${cases.map(item => JSON.stringify(item)).join('\n')}\n`;
  const referenceStarted = process.hrtime.bigint();
  const expected = cases.map(referenceAnswer);
  const referenceMs = Number(process.hrtime.bigint() - referenceStarted) / 1e6;
  const nativeStarted = process.hrtime.bigint();
  const actual = nativeAnswers(input);
  const nativeMs = Number(process.hrtime.bigint() - nativeStarted) / 1e6;

  /*
   * One named divergence (ADR-106): revive refuses a pattern over 512 UTF-16
   * units, where the reference keeps it. A difference counts as that only
   * when every part of it holds; any other difference is a mismatch.
   */
  const revivePatternTooLong = (item, reference, native) =>
    'list' in item && !reference.error && Array.isArray(item.list) &&
    item.list.some(entry => entry && typeof entry.pattern === 'string' && entry.pattern.length > 512) &&
    JSON.stringify(native) === JSON.stringify({ error: 'PatternTooLong', id: item.id });
  const mismatches = [];
  let divergences = 0;
  cases.forEach((item, index) => {
    const want = JSON.stringify(canonical(expected[index]));
    const got = JSON.stringify(canonical(actual[index]));
    if (want === got) return;
    if (revivePatternTooLong(item, expected[index], actual[index])) divergences += 1;
    else mismatches.push({ case: item, reference: expected[index], native: actual[index] });
  });
  const paths = cases.reduce((sum, item) => sum + item.paths.length, 0);
  const owned = expected.reduce((sum, answer) => sum + (answer.owners || []).filter(list => list.length).length, 0);
  const summary = {
    reference: path.relative(ROOT, REFERENCE),
    referenceSha256: digest(fs.readFileSync(REFERENCE)),
    corpusSha256: digest(input),
    seed: SEED,
    cases: cases.length,
    parseCases: cases.filter(item => 'text' in item).length,
    reviveCases: cases.filter(item => 'list' in item).length,
    paths,
    pathsWithOwners: owned,
    referenceErrors: expected.filter(answer => answer.error).length,
    nativeAnswers: actual.length,
    mismatches: mismatches.length,
    namedDivergences: { revivePatternTooLong: divergences },
    referenceMs: Math.round(referenceMs),
    nativeMsIncludingSpawn: Math.round(nativeMs),
    node: process.version
  };
  console.log(JSON.stringify(summary, null, 2));
  for (const mismatch of mismatches.slice(0, 5)) console.error(JSON.stringify(mismatch));

  /*
   * The golden file is what this run would write: small entries only (the two
   * 2,050-rule cases are covered by Rust tests of the bound), the reference's
   * answers, and a header naming their count and digest. --check-golden
   * compares the file with it byte for byte, so an entry pruned, reordered or
   * made stale fails, and so does an empty file.
   */
  const golden = () => {
    const chosen = cases
      .filter(item => item.id.startsWith('h') || Number(item.id.slice(1)) < GOLDEN_RANDOM_CASES)
      .filter(item => JSON.stringify(item).length <= GOLDEN_MAX_CASE_BYTES);
    const body = chosen.map(item => asciiJson({ case: item, expected: referenceAnswer(item) }));
    const header = {
      reference: summary.reference, referenceSha256: summary.referenceSha256, seed: SEED,
      generator: 'native/differential/codeowners.cjs', entries: body.length, entriesSha256: digest(`${body.join('\n')}\n`)
    };
    return `${[asciiJson(header), ...body].join('\n')}\n`;
  };
  const write = option('--write-golden', null);
  if (write) fs.writeFileSync(write, golden());
  const check = option('--check-golden', null);
  let goldenDiffers = false;
  if (check) {
    const want = golden();
    let have;
    try {
      have = fs.readFileSync(check, 'utf8');
    } catch (error) {
      console.error(`--check-golden cannot read ${check}: ${error.code || error.message}`);
      process.exit(2);
    }
    goldenDiffers = have !== want;
    const entries = have.split('\n').filter(Boolean).length - 1;
    console.log(JSON.stringify({ golden: path.relative(ROOT, check), entries, expectedEntries: want.split('\n').filter(Boolean).length - 1, current: !goldenDiffers }));
  }
  if (mismatches.length || actual.length !== cases.length || goldenDiffers) process.exit(1);
}

main();
