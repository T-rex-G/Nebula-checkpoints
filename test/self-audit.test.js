'use strict';

/*
 * The audit of our own stack (scripts/self-audit.js) against sources of this test's own: what it says and how it exits
 * are read together in every case, for a run that prints a pass and fails, or fails and prints a pass, is what it must
 * never be. Then the workflow that runs it daily once it is on main.
 */
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { STATUS, verdictOf, headline } = require('../scripts/self-audit.js');
const { pinnedNode } = require('../scripts/audit-production.js');

const ROOT = path.join(__dirname, '..');
const PINNED = pinnedNode();
const [MAJOR, MINOR, PATCH] = PINNED.split('.').map(Number);
const LATER = `${MAJOR}.${MINOR}.${PATCH + 1}`;
const day = ago => new Date(Date.now() - ago * 86_400_000).toISOString();
const NOT_COVERED = ['Rust toolchain', 'Packages inside the base images', 'Caddy', 'PostgreSQL', 'GitHub Actions', 'Editions of standards', 'What is deployed'];
const REQUIRED = ['Node runtime', 'npm packages, production', 'npm packages, development', 'Rust crates'];

const npm = (counts = {}, vulnerabilities = {}) => JSON.stringify({
  vulnerabilities, metadata: { vulnerabilities: { info: 0, low: 0, moderate: 0, high: 0, critical: 0, ...counts, total: Object.values(counts).reduce((sum, count) => sum + count, 0) } }
});
const deny = (errors, ...lines) => [...lines, { type: 'summary', fields: { advisories: { errors, warnings: 0 } } }].map(line => JSON.stringify(line)).join('\n');
const USABLE = {
  packages: npm(), development: npm({ moderate: 12 }), runtime: npm(), control: npm({ critical: 1 }),
  releases: JSON.stringify([{ version: `v${PINNED}`, date: day(6).slice(0, 10), security: false }]),
  crates: deny(0), crateControl: deny(1), database: day(1)
};

/*
 * A copy of what the script reads, so that a case may change a pin, and stand-ins for the programs it asks: each answers
 * the file named for its question, and exits as the real one does.
 */
const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-self-audit-'));
const write = (file, text, mode) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text, mode ? { mode } : undefined); };
const PROGRAMS = {
  npm: `#!/usr/bin/env bash
if grep -qs '"name":"runtime"' package-lock.json; then
  if grep -q '"node_modules/node":{"version":"26.15.0"' package-lock.json; then answer=control; else answer=runtime; fi
# Of the packages it is asked by name of the registry, and of the development ones by name too: a shell's own settings can leave either out.
elif [[ "$*" != *--registry=https://registry.npmjs.org/* ]]; then exit 9
elif [[ "$*" == *--omit=dev* ]]; then answer=packages; elif [[ "$*" == *--include=dev* ]]; then answer=development; else exit 9; fi
cat "$NV_FAKE/$answer"
grep -q '"total":0' "$NV_FAKE/$answer" || exit 1
`,
  curl: '#!/usr/bin/env bash\ncat "$NV_FAKE/releases"\ngrep -q . "$NV_FAKE/releases" || exit 6\n',
  cargo: `#!/usr/bin/env bash
if grep -qs 'name = "control"' Cargo.toml; then answer=crateControl; else answer=crates; fi
cat "$NV_FAKE/$answer"
grep -q '"errors":0' "$NV_FAKE/$answer" || exit 1
`,
  git: '#!/usr/bin/env bash\ncat "$NV_FAKE/database"\n'
};
fs.mkdirSync(path.join(workspace, '.cargo', 'advisory-dbs', 'advisory-db-0a'), { recursive: true });
const READS = ['package.json', '.nvmrc', 'package-lock.json', 'Cargo.lock', 'rust-toolchain.toml', 'deploy/genesis/Dockerfile', 'deploy/vps/app-net.Dockerfile', 'deploy/vps/compose.yaml',
  '.github/workflows/ci.yml', 'config/standards.json', 'scripts/self-audit.js', 'scripts/audit-production.js'];

let made = 0;
function audit(answers = {}, { pins = {}, missing = [] } = {}) {
  made += 1;
  const [root, fake, programs] = ['root', 'fake', 'bin'].map(name => path.join(workspace, `${made}-${name}`));
  for (const file of READS) write(path.join(root, file), (pins[file] ?? (text => text))(fs.readFileSync(path.join(ROOT, file), 'utf8')));
  for (const [name, text] of Object.entries({ ...USABLE, ...answers })) write(path.join(fake, name), text);
  /* These and the system's own programs only: a tool this machine has elsewhere is not asked in their place. */
  for (const [name, text] of Object.entries(PROGRAMS)) if (!missing.includes(name)) write(path.join(programs, name), text, 0o755);
  const run = (...args) => spawnSync(process.execPath, [path.join(root, 'scripts', 'self-audit.js'), ...args], { encoding: 'utf8', timeout: 20_000, env: {
    PATH: `${programs}:/usr/bin:/bin`, HOME: workspace, NV_FAKE: fake, NV_AUDIT_ATTEMPTS: '1', NV_AUDIT_BACKOFF_MS: '0', GITHUB_STEP_SUMMARY: path.join(fake, 'summary')
  } });
  const [asText, asJson] = [run(), run('--json')];
  const answer = JSON.parse(asJson.stdout);
  /* Whatever happened: one answer, however it is asked for. */
  assert.equal(asText.status, asJson.status, asText.stderr);
  assert.equal(answer.exit, asJson.status, 'the exit is the one it says');
  assert.equal(answer.passed, asJson.status === 0);
  assert.equal(/with nothing blocking/.test(asText.stdout), asJson.status === 0, `the words and the exit agree: ${asText.stdout.split('\n')[0]}`);
  assert(asText.stdout.includes(answer.says) && fs.readFileSync(path.join(fake, 'summary'), 'utf8').includes(answer.says), 'the page of the run says the same');
  assert.deepEqual(answer.components.map(({ component }) => component), [...REQUIRED, ...NOT_COVERED], 'every component is listed, whatever was found of the others');
  assert.deepEqual(answer.notCovered, NOT_COVERED);
  assert(NOT_COVERED.every(name => asText.stdout.split('\n')[0].includes(name)), 'and what is not covered is in its first line');
  const of = name => answer.components.find(({ component }) => component === name);
  return { status: asJson.status, answer, of, text: asText.stdout };
}

try {
  /* Everything answered and nothing blocking: a pass, which still says what it does not cover, and names what it found below blocking. */
  const usable = audit();
  assert.deepEqual([usable.status, usable.answer.affected, usable.answer.unanswered], [0, [], []], JSON.stringify(usable.answer.components, null, 1));
  assert.equal(usable.of('npm packages, development').detail, '12 moderate');
  assert(REQUIRED.every(name => usable.of(name).status === STATUS.none) && NOT_COVERED.every(name => usable.of(name).status === STATUS.unknown));

  /* How long ago the page of a standard was read is told, by name, and is no reason to fail. */
  const readOn = (ago, only = () => true) => ({ pins: { 'config/standards.json': text => {
    const held = JSON.parse(text);
    return JSON.stringify({ ...held, standards: held.standards.map(one => ({ ...one, checkedOn: (only(one) ? day(ago) : day(0)).slice(0, 10) })) });
  } } });
  for (const [options, says] of [[readOn(1), /^none is due/], [readOn(1000, ({ id }) => id === 'sarif'), /^1 due to be read again: sarif$/], [readOn(1000), /^\d+ due to be read again: cyclonedx, /]]) {
    const read = audit({}, options);
    assert.deepEqual([read.status, read.of('Editions of standards').status], [0, STATUS.unknown]);
    assert.match(read.of('Editions of standards').detail, says);
  }

  /* A clean set of packages hides no failed runtime, nor the other way round. CVE-2026-143945 as the registry gives it, with a title that tries to be a table. */
  const advisory = { node: { name: 'node', severity: 'critical', via: [{ title: 'V8\'s JSON parser | has a <b>use-after-free</b>\n| none |', url: 'https://github.com/advisories/GHSA-x786-6gw9-p85p', severity: 'critical', range: '>=26.0.0 <26.15.1' }] } };
  for (const [name, answers, says] of [
    ['Node runtime', { runtime: npm({ critical: 1 }, advisory) }, /^critical: V8's JSON parser .*use-after-free.*\(https:\/\/github\.com\/advisories\/GHSA-x786-6gw9-p85p\)/],
    ['Node runtime', { releases: JSON.stringify([{ version: `v${LATER}`, date: day(1), security: true }, ...JSON.parse(USABLE.releases)]) }, new RegExp(`security release ${LATER.replaceAll('.', '\\.')} is newer`)],
    ['npm packages, production', { packages: npm({ high: 1 }, { 'proxy-addr': { name: 'proxy-addr', severity: 'high' } }) }, /^proxy-addr \(high\)$/],
    ['npm packages, development', { development: npm({ critical: 1 }) }, /^1 critical$/],
    ['Rust crates', { crates: deny(1, { type: 'diagnostic', fields: { severity: 'error', message: 'a crate overflows', code: 'vulnerability', advisory: { id: 'RUSTSEC-2026-0001' } } }) }, /^RUSTSEC-2026-0001: a crate overflows$/]
  ]) {
    const found = audit(answers);
    assert.deepEqual([found.status, found.answer.affected, found.answer.unanswered], [1, [name], []], name);
    assert.match(found.of(name).detail, says);
    assert.equal(found.text.split('\n').filter(line => line.startsWith('|')).length, 2 + REQUIRED.length + NOT_COVERED.length, 'one line each: nothing a source wrote adds a row');
  }

  /* No answer, half an answer, an old one, or one about something else is no pass; the other questions keep theirs. */
  const offline = JSON.stringify({ message: 'request to https://registry.npmjs.org failed', error: { summary: '' } });
  const unreachable = JSON.stringify({ type: 'log', fields: { level: 'ERROR', message: 'failed to fetch advisory database' } });
  const only = version => text => text.replaceAll(PINNED, version);
  for (const [what, name, answers, options, says] of [
    /* One source, one trust: what it does not know of the runtime makes its silence about the packages worth as little. */
    ['the registry is silent about a version it must know', ['Node runtime', 'npm packages, production', 'npm packages, development'], { control: npm() }, {}, /its silence says nothing/],
    ['whether a crate was withdrawn cannot be read', 'Rust crates', { crates: deny(0, { type: 'diagnostic', fields: { severity: 'warning', message: 'unable to check for yanked crates', code: 'index-failure' } }) }, {}, /withdrawn/],
    ['the release index cannot be read', 'Node runtime', { releases: '' }, {}, /release index/],
    ['the release index is an old copy', 'Node runtime', { releases: JSON.stringify([{ version: `v${PINNED}`, date: day(61), security: false }]) }, {}, /old copy/],
    ['the release index gives no date', 'Node runtime', { releases: JSON.stringify([{ version: `v${PINNED}`, security: false }]) }, {}, /old copy: its newest release is of no known date/],
    ['one pin names another version', 'Node runtime', {}, { pins: { '.nvmrc': only(LATER) } }, /the pins disagree: .*\.nvmrc/],
    ['an image was left behind', 'Node runtime', {}, { pins: { 'deploy/genesis/Dockerfile': only('26.15.0') } }, /the pins disagree: .*deploy\/genesis\/Dockerfile 26\.15\.0/],
    ['the packages\' half is missing', 'npm packages, production', { packages: offline }, {}, /registry refused/],
    ['the packages\' answer has no counts', 'npm packages, development', { development: '{}' }, {}, /no vulnerability counts/],
    ['the crates\' database cannot be fetched', 'Rust crates', { crates: unreachable, crateControl: unreachable }, {}, /failed to fetch advisory database/],
    ['the crates\' database is empty', 'Rust crates', { crateControl: deny(0) }, {}, /its silence says nothing/],
    ['the crates\' database is an old copy', 'Rust crates', { database: day(31) }, {}, /old copy/],
    ['cargo deny counts and exits otherwise', 'Rust crates', { crates: `${deny(1)}\n"errors":0` }, {}, /no answer/],
    ['there is no cargo', 'Rust crates', {}, { missing: ['cargo'] }, /could not be run|no answer/]
  ]) {
    const open = audit(answers, options);
    const names = [name].flat();
    assert.deepEqual([open.status, open.answer.affected, open.answer.unanswered], [2, [], names], `${what}: ${JSON.stringify(open.answer.unanswered)}`);
    for (const one of names) {
      assert.equal(open.of(one).status, STATUS.unknown);
      assert.match(open.of(one).detail, says, what);
    }
    assert.match(open.text, /^Self-audit of \S+\. NOT KNOWN, which is not a pass\./);
  }
  /* Both at once: affected, and the rest still open. */
  const both = audit({ runtime: npm({ critical: 1 }), crates: unreachable });
  assert.deepEqual([both.status, both.answer.affected, both.answer.unanswered], [1, ['Node runtime'], ['Rust crates']]);
  assert.match(both.answer.says, /^FAILED\. Affected: Node runtime\. No answer that can be trusted for: Rust crates\./);

  /* The judgement itself: a status it does not know, or nothing asked at all, is no pass. */
  assert.equal(verdictOf([{ component: 'a', required: true, status: 'fine' }]).exit, 2);
  assert.equal(verdictOf([{ component: 'a', required: false, status: STATUS.unknown }]).exit, 2);
  assert.match(headline(verdictOf([])), /NOT KNOWN/);
  assert.equal(spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'self-audit.js'), '--quiet'], { encoding: 'utf8' }).status, 2, 'an option it does not have is refused');
  const misset = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'self-audit.js')], { encoding: 'utf8', env: { ...process.env, NV_AUDIT_ATTEMPTS: '9' } });
  assert.deepEqual([misset.status, misset.stdout], [2, ''], 'a setting it cannot use is no advisory');
  assert.match(misset.stderr, /^self-audit could not run: NV_AUDIT_ATTEMPTS/);

  /*
   * The workflow. It asks and it tells, and can do nothing else: it reads the repository, holds no secret, pins what it
   * runs, ends in time, and its verdict is the script's own exit, with nothing between them to swallow it.
   */
  const workflow = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'self-audit.yml'), 'utf8');
  const steps = workflow.replace(/^\s*#.*\n/gm, '');
  assert.match(steps, /^on:\n {2}schedule:\n {4}- cron: '\d{1,2} \d{1,2} \* \* \*'\n {2}workflow_dispatch:\n\n/m, 'daily, or by hand, and on no push or pull request');
  assert.match(steps, /^permissions:\n {2}contents: read\n\n/m);
  assert.equal((steps.match(/permissions:/g) || []).length, 1);
  assert(!/secrets\.|github\.token|GITHUB_TOKEN|GH_TOKEN|continue-on-error|\|\||set \+e|\|\s*tee/.test(steps), 'no secret, and no failure excused');
  assert.match(steps, /^ {4}timeout-minutes: \d+$/m);
  assert((steps.match(/uses: /g) || []).length === 2 && [...steps.matchAll(/uses: (\S+)/g)].every(([, action]) => /@[0-9a-f]{40}$/.test(action)), 'each action by commit');
  assert.match(steps, /persist-credentials: false/);
  assert.equal([...steps.matchAll(/- run: (.+)/g)].map(([, run]) => run).join('; '), 'bash ci/install-rust.sh; node scripts/self-audit.js');
  assert.match(steps, /- run: node scripts\/self-audit\.js\n {8}if: \$\{\{ !cancelled\(\) \}\}\n/, 'a toolchain that will not install fails the job, and the other answers are still given');
  console.log('self-audit tests passed');
} finally {
  fs.rmSync(workspace, { recursive: true, force: true });
}
