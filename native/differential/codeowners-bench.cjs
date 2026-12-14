'use strict';

/*
 * Times the CODEOWNERS reference and its native port on the same workloads.
 *
 *   cargo build --release --locked -p nv-codeowners --example codeowners_bench
 *   node native/differential/codeowners-bench.cjs [--out DIR] [--repetitions N] [--timeout-ms MS]
 *
 * Each workload is one file and its paths, written to DIR as JSON. The
 * reference runs in a child Node process with a time limit, so a workload it
 * cannot finish is reported as such instead of hanging the run; the native
 * side runs the example binary. Both report parse and match times per
 * repetition and peak resident memory. Synthetic input only.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const REFERENCE = path.join(ROOT, 'packages/contracts/src/codeowners.ts');
const NATIVE = path.join(ROOT, 'target/release/examples/codeowners_bench');

function option(name, fallback) {
  const index = process.argv.indexOf(name);
  return index > 0 && index + 1 < process.argv.length ? process.argv[index + 1] : fallback;
}

function referenceRun(file, repetitions) {
  const reference = require(REFERENCE);
  const workload = JSON.parse(fs.readFileSync(file, 'utf8'));
  const parseMicros = [];
  const matchMicros = [];
  let rules = [];
  let owned = 0;
  for (let index = 0; index < repetitions; index += 1) {
    let started = process.hrtime.bigint();
    rules = reference.parse(workload.text);
    parseMicros.push(Number((process.hrtime.bigint() - started) / 1000n));
    started = process.hrtime.bigint();
    owned = workload.paths.filter(target => reference.ownersOf(rules, target).length).length;
    matchMicros.push(Number((process.hrtime.bigint() - started) / 1000n));
  }
  process.stdout.write(`${JSON.stringify({ rules: rules.length, paths: workload.paths.length, owned, parseMicros, matchMicros, peakResidentKib: process.resourceUsage().maxRSS })}\n`);
}

/* mulberry32, as in the differential corpus. */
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

function workloads() {
  const random = generator(20261214);
  const pick = list => list[Math.floor(random() * list.length)];
  const times = (n, make) => Array.from({ length: n }, make);
  const DIRS = ['apps', 'api', 'web', 'packages', 'contracts', 'docs', 'scripts', 'test', 'native', 'crates', 'src', 'lib', 'build', 'ci'];
  const EXTENSIONS = ['js', 'ts', 'rs', 'md', 'json', 'yml', 'sql', 'css'];
  const TEAMS = ['@org/platform', '@org/web', '@org/security', '@org/docs', '@alice', '@bob', 'ops@example.com'];
  const realisticRule = () => {
    const shape = random();
    const dir = times(1 + Math.floor(random() * 3), () => pick(DIRS)).join('/');
    let pattern;
    if (shape < 0.25) pattern = `*.${pick(EXTENSIONS)}`;
    else if (shape < 0.5) pattern = `/${dir}/`;
    else if (shape < 0.65) pattern = `${dir}/**/*.${pick(EXTENSIONS)}`;
    else if (shape < 0.8) pattern = `${pick(DIRS)}/*`;
    else pattern = `**/${pick(DIRS)}/`;
    return `${pattern} ${times(1 + Math.floor(random() * 2), () => pick(TEAMS)).join(' ')}`;
  };
  const realisticPath = () => `${times(2 + Math.floor(random() * 5), () => pick(DIRS)).join('/')}/file${Math.floor(random() * 100)}.${pick(EXTENSIONS)}`;
  const hostileStars = `*${'a*'.repeat(255)}b`;
  const hostileQuestions = `**a${'?'.repeat(60)}z`;
  const bytes = text => Buffer.byteLength(text, 'utf8');
  const within = (lines, limit) => {
    const kept = [];
    let size = 0;
    for (const line of lines) {
      if (size + bytes(line) + 1 > limit) break;
      kept.push(line);
      size += bytes(line) + 1;
    }
    return kept.join('\n');
  };
  const LIMIT = 256 * 1024;
  return {
    typical: { text: times(200, realisticRule).join('\n'), paths: times(100, realisticPath) },
    maxRules: { text: within(times(2000, realisticRule), LIMIT), paths: times(100, realisticPath) },
    hostileStarsSmall: { text: `*${'a*'.repeat(12)}b @o`, paths: ['a'.repeat(32)] },
    hostileStars: { text: within(times(2000, () => `${hostileStars} @o`), LIMIT), paths: times(100, () => 'a'.repeat(1024)) },
    hostileQuestions: { text: within(times(2000, () => `${hostileQuestions} @o`), LIMIT), paths: times(100, () => times(1024, () => pick(['a', 'b'])).join('')) },
    /* The same files with paths that hold every unit the rules need, so no rule is skipped before matching. */
    hostileStarsUnfiltered: { text: within(times(2000, () => `${hostileStars} @o`), LIMIT), paths: times(100, () => `b${'a'.repeat(1023)}`) },
    hostileQuestionsUnfiltered: { text: within(times(2000, () => `${hostileQuestions} @o`), LIMIT), paths: times(100, () => `z${times(1023, () => pick(['a', 'b'])).join('')}`) }
  };
}

function run(command, args, timeoutMs) {
  const started = process.hrtime.bigint();
  const child = spawnSync(command, args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 1 << 26 });
  const wallMs = Number((process.hrtime.bigint() - started) / 1000000n);
  if (child.error && child.error.code === 'ETIMEDOUT') return { timedOutAfterMs: timeoutMs };
  if (child.status !== 0) return { failed: child.status, stderr: child.stderr.slice(0, 500) };
  return { ...JSON.parse(child.stdout.trim().split('\n').pop()), wallMs };
}

const median = list => {
  const sorted = [...list].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
};

function main() {
  if (process.argv[2] === '--reference') {
    referenceRun(process.argv[3], Number(process.argv[4]));
    return;
  }
  const out = path.resolve(option('--out', path.join(os.tmpdir(), 'nv-codeowners-bench')));
  const repetitions = option('--repetitions', '5');
  const timeoutMs = Number(option('--timeout-ms', '60000'));
  if (!fs.existsSync(NATIVE)) throw new Error(`no native bench at ${NATIVE}: cargo build --release --locked -p nv-codeowners --example codeowners_bench`);
  fs.mkdirSync(out, { recursive: true });
  const results = {};
  for (const [name, workload] of Object.entries(workloads())) {
    const file = path.join(out, `${name}.json`);
    fs.writeFileSync(file, JSON.stringify(workload));
    const reference = run(process.execPath, [__filename, '--reference', file, repetitions], timeoutMs);
    const native = run(NATIVE, [file, repetitions], timeoutMs);
    const brief = side => (side.parseMicros
      ? { rules: side.rules, paths: side.paths, owned: side.owned, parseMedianMicros: median(side.parseMicros), matchMedianMicros: median(side.matchMicros), peakResidentKib: side.peakResidentKib, wallMs: side.wallMs }
      : side);
    results[name] = { fileBytes: Buffer.byteLength(workload.text, 'utf8'), reference: brief(reference), native: brief(native) };
  }
  console.log(JSON.stringify({ repetitions: Number(repetitions), timeoutMs, node: process.version, results }, null, 2));
}

main();
