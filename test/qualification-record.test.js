'use strict';

/*
 * The record of this repository's own build (scripts/qualification-record.js, ADR-127): it states what the checkout
 * states and nothing it did not see, each check rests on parts it names, and a change of the native core is no reason to
 * ask about the server again. Made from what a build left behind, it takes an outcome from a whole report of that very
 * archive alone, says why where it has none, and is worked out again from the same files. By a key that is made here and
 * thrown away it is signed as well, so that a changed byte and another's key are seen. That the service takes both as they
 * are written is the native slice's to show.
 */
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { stableJson } = require('../packages/contracts/src/canonical-json.ts');
const { createZipArchive } = require('../scripts/package-release.js');
const { CHECKS, envelopeOf, keyId, makerOf, opened, readArguments, readReports, recordOf, recordOfBuild, statementOf, verify } = require('../scripts/qualification-record.js');
const { qualificationProgramClosure } = require('../scripts/qualify-candidate-archive.js');

/*
 * A commit of the test's own, with this tree's pins and runners and a file for each part: a release archive, in which
 * every test runs as well, is no checkout and has no commit to ask (test/helpers/tracked-paths.js).
 */
const tree = path.join(__dirname, '..');
const work = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'qualification-record-')));
process.on('exit', () => fs.rmSync(work, { recursive: true, force: true }));
const root = path.join(work, 'checkout');
const at = name => path.join(work, name);
const git = (...args) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', '-c', 'user.name=test', '-c', 'user.email=test@example.test', ...args], { cwd: root, encoding: 'utf8' }).trim();
const put = (file, text) => {
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.writeFileSync(path.join(root, file), text);
};
const copy = file => {
  put(file, '');
  fs.copyFileSync(path.join(tree, file), path.join(root, file));
};
const PROGRAM = 'scripts/qualification-record.js';
for (const file of ['package.json', 'apps/package.json', 'packages/package.json', 'package-lock.json', 'Cargo.lock', 'deploy/genesis/Dockerfile', 'scripts/genesis-host.js', 'playwright.config.js', 'src/test-matrix.js', 'scripts/test-matrix.js', 'scripts/build-web.js',
  ...qualificationProgramClosure(tree, [PROGRAM])]) copy(file);
const parts = new Set(Object.values(CHECKS).flatMap(({ restsOn }) => restsOn).filter(({ kind }) => kind === 'source').map(({ name }) => name));
for (const name of parts) {
  assert(fs.statSync(path.join(tree, name)).isDirectory(), `${name}/ is part of this tree`);
  put(`${name}/part.txt`, name);
}
for (const name of ['one', 'two', 'three']) put(`test/${name}.test.js`, `console.log('${name}');\n`);
/* The pages' own tests are named by the line they stand in, and one is for a desktop alone. */
put('test/e2e/account-workspace.spec.js', `const { test } = require('@playwright/test');
test('on both', async () => {});
test('on a desktop', async ({}, info) => {
  test.skip(info.project.name === 'mobile', 'A phone has none.');
});
test('one more', async () => {});
test('and another', async () => {});
`);
git('init', '-q');
git('add', '.');
git('commit', '-q', '-m', 'a release');

const partOf = ({ layer, kind, name }, { components }) => components.find(one => one.layer === layer && one.kind === kind && one.name === name);
const claimOf = (key, { claims }) => claims.find(one => one.key === key);
const node = layer => ({ layer, kind: 'npm', name: 'node' });

/* ---- As whoever ran the checks says ---- */

const outcomes = Object.fromEntries(Object.keys(CHECKS).map(key => [key, 'pass']));
const record = recordOf(root, { outcomes, observedAt: '2026-12-24T10:00:00Z' });
assert.deepEqual([...parts].map(name => partOf({ layer: 'resolved', kind: 'source', name }, record).version), [...parts].map(name => git('rev-parse', `HEAD:${name}`)), 'each part as the commit has it');
assert.equal(partOf(node('declared'), record).version, fs.readFileSync(path.join(tree, '.nvmrc'), 'utf8').trim());
assert.equal(partOf(node('resolved'), record).version, process.versions.node, 'the runtime that runs, and not the one declared');
/* That is no word on what is installed in a build: nobody looked into one. */
assert.equal(partOf(node('installed'), record).version, null);
assert.match(partOf({ layer: 'resolved', kind: 'image', name: 'node' }, record).version, /^sha256:[0-9a-f]{64}$/);
assert.match(partOf({ layer: 'declared', kind: 'toolchain', name: 'rust' }, record).version, /^\d+\.\d+\.\d+$/);
assert.match(record.revision, /^[0-9a-f]{40}$/);
/* Nobody looked at what is deployed, and it is said so, not left out and not taken from what was built. */
assert.deepEqual([partOf(node('deployed'), record).version, record.claims.at(-1).outcome], [null, 'unknown']);
const seen = version => recordOf(root, { outcomes: {}, node: '26.15.1', deployed: version });
assert.deepEqual([partOf(node('deployed'), seen('26.15.0')).version, seen('26.15.0').claims.map(one => one.outcome)], ['26.15.0', ['fail']]);
assert.deepEqual(seen('26.15.1').claims.map(one => [one.key, one.outcome]), [['deployed.runtime', 'pass']]);
/* Whatever was typed says so, and nothing else does. */
const isTyped = one => one.scope.endsWith('As typed by whoever made this record: no report shows it.');
assert.deepEqual([record.claims.map(isTyped), seen('26.15.1').claims.map(isTyped)], [[true, true, true, false], [true]]);
assert.deepEqual(record.claims.map(({ engine }) => [engine.name, engine.version]), [['node', process.versions.node], ['cargo', null], ['playwright', null], ['node', process.versions.node]], 'no version is said of what nobody saw run');

/* Every part is there once, every check rests on parts that are there, and the two halves rest on what is theirs. */
const sound = ({ components, claims }) => {
  const keys = components.map(one => `${one.layer} ${one.kind} ${one.name}`);
  assert.equal(new Set(keys).size, keys.length);
  for (const one of claims) for (const need of one.restsOn) assert(partOf(need, { components }), `${one.key} rests on ${need.layer} ${need.name}`);
  for (const one of components) assert(one.foundIn && one.foundIn.length <= 200 && one.version !== undefined && one.version !== '', `${one.layer} ${one.name} says how it is known`);
  assert(Buffer.byteLength(JSON.stringify({ components, claims })) < 32_000, 'it is within what the service takes');
};
sound(record);
const rests = key => claimOf(key, record).restsOn.map(one => one.name);
assert(!rests('server.tests').includes('native') && !rests('web.pages').includes('native') && !rests('server.tests').includes('Cargo.lock'));
assert(!rests('native.tests').includes('node') && !rests('native.tests').includes('apps') && !rests('native.tests').includes('package-lock.json'));
/* Another lockfile is another product: the half that is built from it is asked about again. */
assert(rests('server.tests').includes('package-lock.json') && rests('native.tests').includes('Cargo.lock'));
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
assert.equal(partOf({ layer: 'resolved', kind: 'lockfile', name: 'Cargo.lock' }, record).version, `sha256:${sha256(fs.readFileSync(path.join(root, 'Cargo.lock')))}`);

assert.deepEqual(readArguments(['server.tests=pass', 'deployed=26.15.1']), { deployed: '26.15.1', outcomes: { 'server.tests': 'pass' } });
assert.deepEqual(readArguments([]), { deployed: null, outcomes: {} });
for (const wrong of ['server.tests', 'server.tests=ok', 'another=pass', 'server.tests=pass=fail', 'deployed=', 'toString=pass']) assert.throws(() => readArguments([wrong]), /is not one of/, wrong);
assert.deepEqual(readReports(['server.tests=a=b.json', 'web.pages=c']), { 'server.tests': 'a=b.json', 'web.pages': 'c' });
for (const wrong of [['server.tests'], ['server.tests='], ['native.tests=x'], ['toString=x'], ['server.tests=a', 'server.tests=b']]) assert.throws(() => readReports(wrong), /no other report is read here/, wrong.join(' '));

/* ---- From what a build left behind ---- */

async function pack(name, change = {}) {
  const [archive, out, tracked] = [createZipArchive(), fs.createWriteStream(at(name)), git('ls-files').split('\n')];
  const closed = new Promise((resolve, reject) => out.on('close', resolve).on('error', reject));
  archive.pipe(out);
  for (const file of new Set([...tracked, ...Object.keys(change)])) {
    if (change[file] !== null) archive.append(Buffer.from(change[file] ?? fs.readFileSync(path.join(root, file))), { name: `Release-v1/${file}`, date: new Date('2026-01-01T00:00:00Z'), mode: 0o644 });
  }
  await archive.finalize();
  await closed;
  return at(name);
}
const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const written = (name, value) => { fs.writeFileSync(at(name), typeof value === 'string' ? value : JSON.stringify(value)); return at(name); };

(async () => {
  const archive = await pack('Release-v1.zip');
  const subject = sha256(fs.readFileSync(archive));
  const env = { ...process.env, NV_STAGING_SUBJECT_SHA256: subject, NV_E2E_SHARD: '' };
  /* Both reports are the runners' own, so that another form of either is seen here. No page is asked for, so no browser is started, and no server either. */
  const matrix = at('matrix.json');
  const ran = spawnSync(process.execPath, ['scripts/test-matrix.js', '--require-all', '--require-subject', '--report', matrix], { cwd: root, env, encoding: 'utf8' });
  assert.equal(ran.status, 0, ran.stderr);
  const modules = path.join(tree, 'node_modules');
  fs.symlinkSync(modules, path.join(root, 'node_modules'));
  const config = written('pages.config.js', `const { webServer, ...config } = require(${JSON.stringify(path.join(root, 'playwright.config.js'))});\nmodule.exports = { ...config, testDir: ${JSON.stringify(path.join(root, 'test/e2e'))}, outputDir: ${JSON.stringify(at('results'))} };\n`);
  const pages = at('pages.json');
  const played = spawnSync(process.execPath, [path.join(modules, '@playwright/test/cli.js'), 'test', '--config', config, '--reporter=json'], { cwd: root, env: { ...env, PLAYWRIGHT_JSON_OUTPUT_FILE: pages }, encoding: 'utf8' });
  assert.equal(played.status, 0, `${played.stdout}${played.stderr}`);
  const locked = name => sha256(fs.readFileSync(path.join(root, name)));
  const BUILT = `sha256:${'c'.repeat(64)}`;
  const billed = (more = {}) => ({ metadata: { properties: Object.entries({ 'nv:commit': git('rev-parse', 'HEAD'), 'nv:package-lock.json:sha256': locked('package-lock.json'), 'nv:Cargo.lock:sha256': locked('Cargo.lock'), 'nv:artifact:nv-control-plane': `${BUILT} bytes:12`, ...more }).map(([name, value]) => ({ name, value })) } });
  const given = { archive, reports: { 'server.tests': matrix, 'web.pages': pages }, sbom: written('sbom.json', billed()) };
  const made = recordOfBuild(root, given);

  /* Whole reports of this archive: what they show is taken, and nothing is said that no file shows. */
  sound(made.record);
  assert.deepEqual(made.record.claims.map(one => [one.key, one.outcome]), [['server.tests', 'pass'], ['web.pages', 'pass'], ['deployed.runtime', 'unknown']]);
  assert.deepEqual(recordOfBuild(root, { ...given, reports: { 'web.pages': pages, 'server.tests': matrix } }).record, made.record, 'in the order of the checks, however the reports are given');
  assert.match(claimOf('server.tests', made.record).scope, /All 3 passed\.$/);
  assert.match(claimOf('web.pages', made.record).scope, /All 4 passed, 1 of them on one of the two alone\.$/);
  /* What nobody checked is not claimed: said to be unknown now, it would take the place of what an earlier record says of it. */
  const reportPart = (key, of) => { const { version, foundIn } = partOf({ layer: 'resolved', kind: 'report', name: key }, of); return [version, foundIn]; };
  assert.deepEqual(reportPart('native.tests', made.record), [null, 'cargo leaves no report that is read here']);
  assert(!made.record.claims.some(isTyped));
  assert.deepEqual([made.record.artifact, made.record.policy.version, record.policy.version], [`sha256:${subject}`, 2, 1], 'another policy than somebody\'s word');
  assert.equal(made.record.observedAt, readJson(matrix).generatedAt > new Date(Date.parse(readJson(pages).stats.startTime) + readJson(pages).stats.duration).toISOString() ? readJson(matrix).generatedAt : new Date(made.ended).toISOString(), 'as of the end of the last report, and not of when it was written down');
  /* The runtime of the checks is one thing, and what is installed in a build another. */
  assert.deepEqual(['declared', 'resolved', 'installed', 'deployed'].map(layer => partOf(node(layer), made.record).version), [readJson(path.join(root, 'package.json')).engines.node, process.versions.node, null, null]);
  assert.match(partOf(node('installed'), made.record).foundIn, /nothing installed/);
  assert.deepEqual([['report', 'server.tests', matrix], ['report', 'web.pages', pages], ['sbom', 'nebulavisory', given.sbom], ['archive', 'nebulavisory', archive]].filter(([kind, name, file]) => partOf({ layer: 'resolved', kind, name }, made.record).version !== `sha256:${sha256(fs.readFileSync(file))}`), []);
  assert.equal(partOf({ layer: 'resolved', kind: 'artifact', name: 'nv-control-plane' }, made.record).version, BUILT);
  assert.equal(partOf({ layer: 'resolved', kind: 'source', name: 'nebulavisory' }, made.record).version, git('rev-parse', 'HEAD^{tree}'));
  /* What is of one build alone recalls nothing of another: no result rests on it. */
  assert.deepEqual([...new Set(made.record.claims.flatMap(one => one.restsOn.map(({ kind }) => kind)))].sort(), ['lockfile', 'npm', 'source']);

  /* ---- What gives no pass, and why ---- */
  const signed = report => {
    const { generatedAt, reportHash, tests, ...rest } = report;
    return { ...report, reportHash: sha256(stableJson({ ...rest, tests: tests.map(({ durationMs, ...one }) => one) })) };
  };
  const [good, played1, day] = [readJson(matrix), readJson(pages), 86_400_000];
  const first = change => signed({ ...good, tests: good.tests.map((one, nth) => (nth ? one : { ...one, ...change })) });
  const earlier = days => ({ ...good, generatedAt: new Date(made.ended - days * day).toISOString() });
  const changed = change => { const copy = structuredClone(played1); change(copy, copy.suites[0].specs.filter(one => one.title === 'on both').flatMap(one => one.tests)); return copy; };
  /* What a report comes to in a record: an outcome, or none where it is of no use, and then its part says why. */
  const outcomeOf = (key, report) => {
    const all = { ...given.reports, [key]: written('other-report.json', report) };
    const { record: other } = recordOfBuild(root, { ...given, reports: all });
    sound(other);
    const [version, foundIn] = reportPart(key, other);
    assert.equal(version, `sha256:${sha256(fs.readFileSync(all[key]))}`, 'named by its digest, whatever it holds');
    const { outcome = null, scope = foundIn, freshDays = null } = claimOf(key, other) ?? {};
    return [outcome, scope, freshDays];
  };
  const inSlices = change => changed(all => { all.config.projects.push({ ...structuredClone(all.config.projects[0]), id: 'desktop1', metadata: { ...all.config.projects[0].metadata, ...change } }); });
  for (const [what, key, report, outcome, why] of [
    ['cut short', 'server.tests', fs.readFileSync(matrix, 'utf8').slice(0, 200), null, /cannot be read whole/],
    ['nothing', 'server.tests', '', null, /cannot be read whole/],
    ['another form', 'server.tests', played1, null, /cannot be read whole/],
    ['one status put another way', 'server.tests', { ...first({ status: 'fail' }), reportHash: good.reportHash }, null, /does not come to its own hash/],
    ['of another archive', 'server.tests', signed({ ...good, subjectHash: 'a'.repeat(64) }), null, /of another archive, sha256:aaaaaaa$/],
    ['of no archive', 'server.tests', signed({ ...good, subjectHash: null }), null, /does not say which archive/],
    ['one program not in it', 'server.tests', signed({ ...good, tests: good.tests.slice(1) }), 'unknown', /lacks 1 of the 3/],
    ['one program skipped', 'server.tests', first({ status: 'blocked' }), 'unknown', /Skipped: 1 of the 3/],
    ['no time', 'server.tests', signed({ ...good, generatedAt: 'then' }), null, /cannot be read whole/],
    ['one program failed', 'server.tests', first({ status: 'fail' }), 'fail', /1 of 3 failed/],
    ['one failed, and one not in it', 'server.tests', signed({ ...first({ status: 'fail' }), tests: first({ status: 'fail' }).tests.slice(0, 2) }), 'fail', /1 of 3 failed/],
    ['one program in it twice, failed and then passed', 'server.tests', signed({ ...good, tests: [first({ status: 'fail' }).tests[0], ...good.tests] }), 'fail', /1 of 3 failed/],
    /* Dated by the newest report beside it, an old pass would take the place of a failure that came after it. */
    ['older than the other by days', 'server.tests', earlier(3.5), null, /ended \S+Z, more than a day before the newest/],
    ['of another archive', 'web.pages', changed(all => all.config.projects.forEach(one => { one.metadata.subjectHash = 'b'.repeat(64); })), null, /of another archive, sha256:bbbbbbb$/],
    ['of no archive', 'web.pages', changed(all => all.config.projects.forEach(one => { one.metadata = {}; })), null, /does not say which archive/],
    /* A report merged from slices keeps the settings of the last of them alone, and the projects of each. */
    ['one slice of another archive', 'web.pages', inSlices({ subjectHash: 'b'.repeat(64) }), null, /of another archive, sha256:bbbbbbb$/],
    ['one slice of no archive', 'web.pages', inSlices({ subjectHash: null }), null, /does not say which archive/],
    ['one test run twice, passed and then failed', 'web.pages', changed((all, tests) => { all.suites[0].specs.find(one => one.title === 'on both').tests.push({ ...tests[0], status: 'unexpected' }); }), 'fail', /1 of 4 failed/],
    ['one test run twice, and cut off the second time', 'web.pages', changed((all, tests) => { all.suites[0].specs.find(one => one.title === 'on both').tests.push({ ...tests[0], status: 'skipped' }); }), 'unknown', /lacks 1 of the 4/],
    ['one test not in it', 'web.pages', changed(all => { all.suites[0].specs = all.suites[0].specs.filter(one => one.title !== 'on both'); }), 'unknown', /lacks 1 of the 4/],
    ['run on a desktop alone', 'web.pages', changed((all, tests) => { tests.find(one => one.projectName === 'mobile').projectName = 'other'; }), 'unknown', /lacks 1 of the 4/],
    ['ended before one ran', 'web.pages', changed((all, tests) => { Object.assign(tests[0], { status: 'skipped', results: [] }); }), 'unknown', /lacks 1 of the 4/],
    ['one skipped on both', 'web.pages', changed((all, tests) => tests.forEach(one => Object.assign(one, { status: 'skipped', expectedStatus: 'skipped' }))), 'unknown', /Skipped: 1 of the 4/],
    ['an error of the run', 'web.pages', changed(all => { all.errors.push({ message: 'synthetic' }); }), 'unknown', /error of its own/],
    ['one test failed', 'web.pages', changed((all, tests) => { tests[1].status = 'unexpected'; }), 'fail', /1 of 4 failed/],
    ['one passed when tried again', 'web.pages', changed((all, tests) => { tests[1].status = 'flaky'; }), 'fail', /1 of 4 failed/]
  ]) {
    const [came, scope] = outcomeOf(key, report);
    assert.equal(came, outcome, `${key}, ${what}`);
    assert.match(scope, why, `${key}, ${what}`);
  }
  /* Fresh from the end of its own run: a report that ended later that day makes none younger. */
  assert.deepEqual([earlier(0), earlier(0.5)].map(report => outcomeOf('server.tests', report)[2]), [30, 29]);
  /* Lines cannot say how many tests a loop makes, so none of them is known to be left out. */
  const looped = CHECKS['web.pages'].read(played1, { subject, pages: `${fs.readFileSync(path.join(root, 'test/e2e/account-workspace.spec.js'), 'utf8')}for (const name of ['a', 'b']) {\n  test(\`made in a loop: \${name}\`, async () => {});\n}\n` });
  assert.deepEqual([looped.outcome, looped.said], ['unknown', 'The commit has a test that is made in a loop, and how many those are is not known here.']);
  /* Made on two runtimes, no one of them is said to be what ran the checks, and what rests on it is told as not observed. */
  for (const [key, report] of [['server.tests', signed({ ...good, nodeVersion: 'v26.15.0' })], ['web.pages', inSlices({ nodeVersion: 'v26.15.0' })]]) {
    const { record: two } = recordOfBuild(root, { ...given, reports: { ...given.reports, [key]: written('other-report.json', report) } });
    assert.deepEqual([partOf(node('resolved'), two).version, partOf(node('resolved'), two).foundIn], [null, `the checks ran on more than one: 26.15.0, ${process.versions.node}`], key);
  }
  /* With no report nothing is claimed of any check, and nothing is known of what would have run it. */
  const { record: bare, ended } = recordOfBuild(root, { archive, madeAt: '2026-12-26T10:00:00.000Z' });
  sound(bare);
  assert.deepEqual([bare.claims.map(one => [one.key, one.outcome]), bare.observedAt, ended, partOf(node('resolved'), bare).version], [[['deployed.runtime', 'unknown']], '2026-12-26T10:00:00.000Z', null, null]);
  assert.deepEqual(reportPart('server.tests', bare), [null, 'no report of it was given']);

  /* ---- An archive or a bill of materials of something else ---- */
  for (const [name, change] of [['other.zip', { 'apps/part.txt': 'another' }], ['less.zip', { 'apps/part.txt': null }], ['more.zip', { 'apps/more.txt': 'more' }]]) {
    const other = await pack(name, change);
    assert.throws(() => recordOfBuild(root, { ...given, archive: other }), /not of the commit checked out here: apps\//, name);
  }
  /* unzip takes a name for a pattern, and adds .zip to one that is no archive: what is hashed has to be what is looked into. */
  await pack('Release1.zip');
  const named1 = await pack('Release[1].zip', { 'apps/part.txt': 'another' });
  assert.throws(() => recordOfBuild(root, { ...given, archive: named1 }), /not of the commit checked out here: apps\/part\.txt/);
  assert.throws(() => recordOfBuild(root, { ...given, archive: written('Release1', 'no archive') }), /archive inventory failed/);
  assert.throws(() => recordOfBuild(root, { ...given, archive: written('none.zip', 'no archive') }), /archive inventory failed/);
  for (const [bill, why] of [[billed({ 'nv:commit': '0'.repeat(40) }), /of another commit/], [billed({ 'nv:Cargo.lock:sha256': '0'.repeat(64) }), /of another Cargo\.lock/], [billed({ 'nv:artifact:nv-control-plane': 'latest' }), /cannot be read whole/], [JSON.stringify(billed()).slice(0, 40), /cannot be read whole/]]) {
    const { record: other } = recordOfBuild(root, { ...given, sbom: written('other-sbom.json', bill) });
    const [sbom, program] = ['sbom nebulavisory', 'artifact nv-control-plane'].map(one => one.split(' ')).map(([kind, name]) => partOf({ layer: 'resolved', kind, name }, other));
    assert.deepEqual([sbom.version, program.version], [null, null]);
    assert.match(sbom.foundIn, why);
  }

  /* ---- What is installed, by an image that is asked without a network ---- */
  const app = at('image');
  const lay = (file, text) => { fs.mkdirSync(path.dirname(path.join(app, file)), { recursive: true }); fs.writeFileSync(path.join(app, file), text); };
  /* An image need not hold the lockfiles, nor what it was built from. */
  const left = ['native/part.txt', 'package-lock.json', 'Cargo.lock'];
  for (const file of git('ls-files').split('\n')) if (!left.includes(file)) lay(file, fs.readFileSync(path.join(root, file)));
  const lockedPackages = Object.entries(readJson(path.join(root, 'package-lock.json')).packages).filter(([name]) => /^node_modules\/(?:@[^/]+\/)?[^/]+$/.test(name));
  const scoped = lockedPackages.find(([name]) => name.includes('@'));
  const plain = lockedPackages.find(([name]) => !name.includes('@'));
  for (const [name, { version }] of [scoped, plain]) lay(`${name}/package.json`, JSON.stringify({ version }));
  lay('node_modules/.package-lock.json', '{}');
  lay('bin/nv-control-plane', 'a program');
  lay('dist/web/index.html', 'a page');
  /* A stand-in for Docker: it knows its images, and runs a program in the folder of one only as it is to be run. One answers with an id of its own, one with something else, and one never. */
  const docker = body => { fs.mkdirSync(at('bin'), { recursive: true }); fs.writeFileSync(at('bin/docker'), `#!${process.execPath}\n${body}`, { mode: 0o755 }); };
  const [BUILT_ID, LYING, ODD, ENDLESS] = ['d', 'e', 'a', 'f'].map(letter => `sha256:${letter.repeat(64)}`);
  docker(`const [, , ...args] = process.argv;
const { execFileSync } = require('node:child_process');
const has = (...words) => words.every(word => args.includes(word));
const ids = ${JSON.stringify({ built: BUILT_ID, lying: LYING, odd: ODD, endless: ENDLESS })};
if (args[0] === 'image' && ids[args.at(-1)]) console.log(ids[args.at(-1)]);
else if (args[0] === 'rm' && has('-f')) require('node:fs').appendFileSync(${JSON.stringify(at('removed'))}, args.at(-1) + '\\n');
else if (args[0] === 'run' && has('--rm', '--name', '--network', 'none', '--read-only', '--cap-drop', 'ALL', 'no-new-privileges', '--memory', '--pids-limit')) {
  const id = args[args.indexOf('-e') - 1];
  process.chdir(${JSON.stringify(app)});
  const told = execFileSync(process.execPath, args.slice(args.indexOf('-e')), { encoding: 'utf8' });
  if (id === ${JSON.stringify(ENDLESS)}) { require('node:fs').writeFileSync(${JSON.stringify(at('started'))}, args[args.indexOf('--name') + 1]); process.on('SIGTERM', () => {}); setInterval(() => {}, 1000); }
  else if (id === ${JSON.stringify(LYING)}) console.log(JSON.stringify({ ...JSON.parse(told), id: ${JSON.stringify(BUILT_ID)}, why: 'as it says itself' }));
  else process.stdout.write(id === ${JSON.stringify(ODD)} ? told.replace(/"node":"[^"]*"/, '"node":"26 <b>"') : told);
} else process.exit(1);\n`);
  process.env.PATH = `${at('bin')}${path.delimiter}${process.env.PATH}`;
  const installed = (image, more = {}) => { const { record: of } = recordOfBuild(root, { ...given, image, ...more }); sound(of); return of.components.filter(one => one.layer === 'installed').map(one => [`${one.kind} ${one.name}`, one.version, one.foundIn]); };
  const insideOf = image => Object.fromEntries(installed(image).map(([what, ...told]) => [what, told]));
  const inside = insideOf('built');
  const listed = lines => `sha256:${sha256(lines.map(line => `${line}\n`).sort().join(''))}`;
  const gitId = text => crypto.createHash('sha1').update(`blob ${Buffer.byteLength(text)}\0${text}`).digest('hex');
  assert.deepEqual(Object.fromEntries(Object.entries(inside).map(([what, [version]]) => [what, version])), {
    'image nebulavisory': BUILT_ID, 'npm node': process.versions.node, 'artifact nv-control-plane': `sha256:${sha256('a program')}`,
    'programs bin': listed([`nv-control-plane@sha256:${sha256('a program')}`]), 'pages dist': listed([`dist/web/index.html@${gitId('a page')}`]),
    'packages node_modules': listed([scoped, plain].map(([name, { version }]) => `${name}@${version}`))
  });
  assert.match(inside['image nebulavisory'][1], /leaves out 3 of the commit's .* nothing outside that folder was looked at$/, 'what an image leaves out is told, and what nobody looked at');
  assert.match(inside['packages node_modules'][1], /^2 packages in the image by their own package\.json; each is as package-lock\.json has it$/);
  /* The page that a browser is given and any other program are in no commit: they are told, and held to nothing. */
  assert.deepEqual([inside['programs bin'][1], inside['pages dist'][1]], ['1 in bin/ of the image, held to nothing: nv-control-plane', '1 file in dist/ of the image, held to nothing: what was built from the sources is not worked out again here']);
  lay('bin/tool', 'another program');
  lay('dist/web/index.html', 'another page');
  assert.match(insideOf('built')['programs bin'][1], /^2 in bin\/ of the image, held to nothing: nv-control-plane, tool$/);
  assert.notEqual(insideOf('built')['pages dist'][0], inside['pages dist'][0], 'another page is another digest');
  lay(`${plain[0]}/package.json`, JSON.stringify({ version: '0.0.0' }));
  assert.match(installed('built').at(-1)[2], /1 are not as package-lock\.json has it/, 'what is installed is not what was resolved');
  /* An image says what is in it, and never which image it is, or why nothing is known of it. */
  assert.deepEqual(insideOf('lying')['image nebulavisory'][0], LYING);
  const noneOf = (why, image = 'built') => assert(installed(image).every(([, version, foundIn]) => version === null && why.test(foundIn)), String(why));
  noneOf(/could not be run here/, 'another');
  noneOf(/could not be run here/, 'odd');
  /* One that never ends is ended when its time is over, by the name it was started under: its client alone would leave it running. */
  const since = Date.now();
  assert(installed('endless', { imageMs: 1500 }).every(([, version, foundIn]) => version === null && /could not be run here/.test(foundIn)));
  assert(Date.now() - since < 20_000, 'and is not waited for');
  assert.equal(fs.readFileSync(at('removed'), 'utf8').trim().split('\n').at(-1), fs.readFileSync(at('started'), 'utf8'));
  lay('apps/part.txt', 'another source');
  noneOf(/holds another source than the commit: apps\/part\.txt/);
  /* One that holds nothing of it has nothing that differs, and is none of it all the same. */
  fs.rmSync(app, { recursive: true });
  fs.mkdirSync(app);
  noneOf(/holds another source than the commit: package\.json/);
  lay('package.json', fs.readFileSync(path.join(root, 'package.json')));
  noneOf(/holds another source than the commit: scripts\/genesis-host\.js/);
  docker('process.exit(1);\n');
  noneOf(/could not be run here/);

  /* ---- The statement beside it: by itself it proves nothing of who wrote it, and it says so ---- */
  const shop = { provider: 'github', id: 42, name: 'acme/shop' };
  const statement = statementOf(made, 'Release-v1.zip', makerOf({}), shop);
  const commit = git('rev-parse', 'HEAD');
  assert.deepEqual([statement._type, statement.subject],
    ['https://in-toto.io/Statement/v1', [{ name: 'Release-v1.zip', digest: { sha256: subject } }, { name: 'acme/shop', digest: { gitCommit: commit } }]]);
  assert.deepEqual(Object.keys(statement).sort(), ['_type', 'predicate', 'predicateType', 'subject']);
  const { predicate } = statement;
  assert.deepEqual([predicate.madeBy, predicate.invocationId, predicate.repository, predicate.record], ['a local build', null, shop, made.record]);
  const nowhere = statementOf(made, 'Release-v1.zip', makerOf({}));
  assert.deepEqual([nowhere.subject[1], nowhere.predicate.repository], [{ name: 'source', digest: { gitCommit: commit } }, null], 'where nobody said which repository it is of');
  for (const moment of [predicate.startedOn, predicate.finishedOn]) assert.match(moment, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  assert(predicate.startedOn <= predicate.finishedOn && predicate.finishedOn.slice(0, 19) === made.record.observedAt.slice(0, 19));
  assert.deepEqual(Object.keys(predicate.notShown), ['authenticity', 'authorization', 'truth', 'provenance'], 'each question with an answer of its own');
  assert.match(predicate.notShown.authenticity, /^By itself this statement proves nothing about who wrote it, .* a signature over it does, to whoever trusts that key\./);
  assert.match(predicate.notShown.provenance, /No SLSA build level is claimed, and none is reached\./);
  assert.deepEqual(makerOf({ GITHUB_RUN_ID: '51921237708', GITHUB_RUN_ATTEMPT: '2' }), { madeBy: 'a CI run', invocationId: 'github-actions/51921237708/2' });
  for (const env of [{ GITHUB_RUN_ID: '51921237708' }, { GITHUB_RUN_ID: 'x', GITHUB_RUN_ATTEMPT: '1' }]) assert.equal(makerOf(env).madeBy, 'a local build', 'a run that is not named by its number is none');

  /* ---- Worked out again: the same files give the same, and a change of any is named ---- */
  const byItsWord = ['who made it, which by its statement was a local build', 'which repository it is of, which by its statement is GitHub\'s 42, acme/shop'];
  assert.deepEqual(verify(root, { record: made.record, statement }, given), { other: [], unseen: byItsWord });
  assert.deepEqual(verify(root, { record: made.record, statement: nowhere }, given), { other: [], unseen: [byItsWord[0], 'which repository it is of, which its statement does not say'] });
  assert.deepEqual(verify(root, { record: made.record }, given), { other: [], unseen: ['its statement, which is not beside it'] });
  assert.deepEqual(verify(root, { record: bare }, { archive }), { other: [], unseen: ['when it was made, which no report says', 'its statement, which is not beside it'] });
  const flipped = file => { const bytes = fs.readFileSync(file); bytes[bytes.length >> 1] ^= 1; fs.writeFileSync(at('flipped'), bytes); return at('flipped'); };
  const named = (what, said, files) => { const { other } = verify(root, { record: made.record, statement, ...said }, { ...given, ...files }); assert(other.some(one => what.test(one)), `${what}: ${other.join('; ')}`); };
  named(/^record, artifact: it says sha256:\w+, the archive given is sha256:/, {}, { archive: flipped(archive) });
  named(/^record, components resolved report server\.tests version: /, {}, { reports: { ...given.reports, 'server.tests': flipped(matrix) } });
  named(/^record, claims web\.pages: it says "there", the files give nothing$/, {}, { reports: { 'server.tests': matrix } });
  named(/^record, components resolved sbom nebulavisory version: /, {}, { sbom: flipped(given.sbom) });
  assert(!verify(root, { record: made.record, statement }, { ...given, sbom: at('flipped') }).other.some(one => one.startsWith('statement')), 'what differs in the record is told once, though its statement holds it too');
  const other = change => { const copy = { record: structuredClone(made.record), statement: structuredClone(statement) }; change(copy); return copy; };
  for (const [what, change] of [
    [/^record, revision: it says 0{40}, the commit checked out here is /, copy => { copy.record.revision = '0'.repeat(40); }],
    /* A result that somebody added is one that no file shows, whoever's word it is said to be. */
    [/^record, claims native\.tests: it says "there", the files give nothing$/, copy => { copy.record.claims.push(record.claims[1]); }],
    [/^record, claims web\.pages outcome: it says "fail", the files give "pass"$/, copy => { copy.record.claims[1].outcome = 'fail'; }],
    [/^record, claims server\.tests restsOn resolved source apps: it says nothing, the files give "there"$/, copy => { copy.record.claims[0].restsOn.splice(1, 1); }],
    [/^record, components installed npm node version: it says "26\.15\.1", the files give null$/, copy => { copy.record.components.find(one => one.layer === 'installed' && one.name === 'node').version = '26.15.1'; }],
    [/^record, observedAt: /, copy => { copy.record.observedAt = '2027-12-26T10:00:00.000Z'; }],
    [/^record: it holds something twice, or in another order$/, copy => { copy.record.components.unshift({ ...copy.record.components[0], version: '1.0.0' }); }],
    [/^record: it is no qualification record$/, copy => { copy.record = []; }],
    [/^statement, subject 0 digest sha256: /, copy => { copy.statement.subject[0].digest.sha256 = '0'.repeat(64); }],
    [/^statement, subject 1 digest gitCommit: /, copy => { copy.statement.subject[1].digest.gitCommit = '0'.repeat(40); }],
    [/^statement, subject 1 name: it says "acme\/shop", the files give "acme\/other"$/, copy => { copy.statement.predicate.repository.name = 'acme/other'; }],
    [/^statement, predicate repository provider: it says "gitlab", the files give "github"$/, copy => { copy.statement.predicate.repository.provider = 'gitlab'; }],
    [/^statement, predicate notShown authenticity: /, copy => { copy.statement.predicate.notShown.authenticity = 'Signed.'; }],
    [/^statement, predicate madeBy: it says "somebody else", the files give "a local build"$/, copy => { copy.statement.predicate.madeBy = 'somebody else'; }],
    [/^statement, predicate record claims web\.pages outcome: /, copy => { copy.statement.predicate.record.claims[1].outcome = 'fail'; }]
  ]) named(what, other(change), {});

  /* ---- The command itself, in the checkout it is of ---- */
  const actions = { GITHUB_RUN_ID: '7', GITHUB_RUN_ATTEMPT: '1', GITHUB_REPOSITORY_ID: '42', GITHUB_REPOSITORY: 'acme/shop' };
  const runIn = (env, args) => { const { status, stdout, stderr } = spawnSync(process.execPath, [PROGRAM, ...args], { cwd: root, env: { ...process.env, ...Object.fromEntries(Object.keys(actions).map(name => [name, ''])), ...env }, encoding: 'utf8' }); return [status, `${stdout}${stderr}`]; };
  const run = (...args) => runIn(actions, args);
  const files = ['--archive', archive, '--report', `server.tests=${matrix}`, '--report', `web.pages=${pages}`, '--sbom', given.sbom];
  const out = at('record.json');
  fs.rmSync(path.join(root, 'node_modules'));
  const [came, told] = run(...files, '--out', out);
  assert.equal(came, 0, told);
  assert.match(told, /server\.tests: pass\. .* All 3 passed\./);
  assert.equal(readJson(at('record.statement.json')).predicate.invocationId, 'github-actions/7/1');
  assert.equal(fs.statSync(out).mode & 0o777, 0o600);
  assert(!fs.existsSync(at('record.envelope.json')), 'nothing is signed that nobody gave a key for');
  const gives = 'The record is what these files give, each part and each result.\n';
  const unseen = 'What none of them shows:\n  who made it, which by its statement was a CI run, github-actions/7/1\n  which repository it is of, which by its statement is GitHub\'s 42, acme/shop\n';
  assert.deepEqual(run(...files, '--verify', out), [0, `${gives}${unseen}`]);

  /* ---- Signed, by each kind of key, each made here and thrown away ---- */
  const pair = (name, type, options) => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync(type, options);
    fs.writeFileSync(at(`${name}.pem`), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    fs.writeFileSync(at(`${name}.pub`), publicKey.export({ type: 'spki', format: 'pem' }));
    return { privateKey, publicKey, id: crypto.createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex') };
  };
  const keys = {
    ed25519: pair('ed25519', 'ed25519'), p256: pair('p256', 'ec', { namedCurve: 'P-256' }), p384: pair('p384', 'ec', { namedCurve: 'P-384' }), nobody: pair('nobody', 'ed25519')
  };
  pair('p521', 'ec', { namedCurve: 'P-521' });
  pair('rsa', 'rsa', { modulusLength: 2048 });
  for (const [name, digest] of [['ed25519', null], ['p256', 'sha256'], ['p384', 'sha384']]) {
    const signedOut = at(`${name}.json`);
    const [status, said] = runIn({}, [...files, '--out', signedOut, '--repository', '42:acme/shop', '--sign', at(`${name}.pem`)]);
    assert.equal(status, 0, said);
    assert.match(said, new RegExp(`\\nSigned by the key ${keys[name].id}, for GitHub's repository 42, acme/shop\\.\\n`));
    const body = fs.readFileSync(at(`${name}.pem`), 'utf8').split('\n')[1];
    const [envelope, stated] = ['envelope', 'statement'].map(what => fs.readFileSync(at(`${name}.${what}.json`), 'utf8'));
    assert(![said, envelope, stated].some(one => one.includes(body)), 'the key is in nothing that is said or written');
    assert.equal(fs.statSync(at(`${name}.envelope.json`)).mode & 0o777, 0o600);
    /* The form is DSSE's: its text is encoded here once more, and is found to be signed by Node's crypto and by OpenSSL. */
    const { payloadType, payload, signatures: [{ keyid, sig }] } = JSON.parse(envelope);
    const text = Buffer.from(payload, 'base64');
    const encoded = Buffer.concat([Buffer.from(`DSSEv1 28 application/vnd.in-toto+json ${text.length} `), text]);
    assert.deepEqual([payloadType, keyid, JSON.parse(text)], ['application/vnd.in-toto+json', keys[name].id, JSON.parse(stated)]);
    assert(crypto.verify(digest, encoded, keys[name].publicKey, Buffer.from(sig, 'base64')));
    fs.writeFileSync(at('encoded'), encoded);
    fs.writeFileSync(at('sig'), Buffer.from(sig, 'base64'));
    execFileSync('openssl', digest ? ['dgst', `-${digest}`, '-verify', at(`${name}.pub`), '-signature', at('sig'), at('encoded')]
      : ['pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', at('ed25519.pub'), '-sigfile', at('sig'), '-in', at('encoded')], { stdio: 'ignore' });

    /* Worked out again with the public half: it was signed by that key. Without it, that is told to be unseen. */
    const again = ['--verify', signedOut];
    const local = 'What none of them shows:\n  who made it, which by its statement was a local build\n  which repository it is of, which by its statement is GitHub\'s 42, acme/shop\n';
    assert.deepEqual(runIn({}, [...files, ...again, '--key', at(`${name}.pub`)]), [0, `${gives}The key ${keys[name].id} signed it, and nobody changed it since. Whose key that is, no file here says.\n${local}`]);
    assert.deepEqual(runIn({}, [...files, ...again]), [0, `${gives}${local}  who signed its envelope, which a public key shows: --key\n`]);
    const refusedFor = (why, key = name) => { const [failed, reason] = runIn({}, [...files, ...again, '--key', at(`${key}.pub`)]); assert.equal(failed, 1, reason); assert.match(reason, why); };
    refusedFor(/was not signed by the key [0-9a-f]{64}, or was changed since: nothing in it is read/, 'nobody');
    /* Changed by who has no key: the payload, the type, the signature; or signed by somebody else under this key's name. */
    const rewritten = change => { const one = JSON.parse(envelope); change(one); fs.writeFileSync(at(`${name}.envelope.json`), JSON.stringify(one)); };
    const passed = JSON.parse(text);
    passed.predicate.record.claims[0].outcome = 'fail';
    const forged = envelopeOf(passed, keys.nobody.privateKey);
    for (const change of [
      one => { one.payload = Buffer.from(JSON.stringify(passed)).toString('base64'); },
      one => { one.payloadType = 'application/json'; },
      one => { const bytes = Buffer.from(sig, 'base64'); bytes[bytes.length - 1] ^= 1; one.signatures[0].sig = bytes.toString('base64'); },
      one => { one.signatures = []; },
      one => { Object.assign(one, forged); one.signatures[0].keyid = keys[name].id; }
    ]) {
      rewritten(change);
      refusedFor(/or was changed since: nothing in it is read/);
    }
    rewritten(() => {});
    /* The statement beside it is another than the one that was signed. */
    fs.writeFileSync(at(`${name}.statement.json`), JSON.stringify({ ...JSON.parse(stated), subject: [] }));
    refusedFor(/the statement beside its envelope, subject 0 name: it says nothing, the files give "Release-v1\.zip"/);
    fs.writeFileSync(at(`${name}.statement.json`), stated);
  }
  /* What anybody signed, of several: the one that the key is of is enough, and what is signed is read as it stands. */
  const two = envelopeOf(statement, keys.nobody.privateKey);
  two.signatures.push(...envelopeOf(statement, keys.p256.privateKey).signatures);
  assert.deepEqual(opened(two, keys.p256.publicKey), statement);
  assert.equal(opened(two, keys.ed25519.publicKey), null);
  assert.deepEqual([keyId(keys.p256.privateKey), keyId(keys.p256.publicKey)], [keys.p256.id, keys.p256.id], 'either half has the id of the public one');
  for (const [args, why, env = {}] of [
    [['--sign', at('p256.pem')], /--sign needs to know which repository the build is of/],
    [['--sign', at('p256.pem'), '--repository', 'acme/shop'], /--repository acme\/shop is not <GitHub's number>:<owner>\/<name>/],
    [['--sign', at('p256.pub')], /holds no private key that can be read/, actions],
    [['--sign', at('missing.pem')], /holds no private key that can be read: ENOENT/, actions],
    [['--sign', at('p521.pem')], /A key of ec is not read here: one of Ed25519 is, or of ECDSA on P-256 or P-384/, actions],
    [['--sign', at('rsa.pem')], /A key of rsa is not read here/, actions],
    [['--key', at('p256.pub')], /--key of one that is worked out again/]
  ]) {
    const [status, said] = runIn(env, [...files, '--out', at('y.json'), ...args]);
    assert.equal(status, 1, String(why));
    assert.match(said, why);
    assert(!['y.json', 'y.statement.json', 'y.envelope.json'].some(name => fs.existsSync(at(name))), 'and nothing is written');
  }
  fs.writeFileSync(at('z.envelope.json'), '{}');
  assert.match(run(...files, '--out', at('z.json'), '--sign', at('p256.pem'))[1], /z\.envelope\.json is there already, and is not written over/);
  assert.match(run(...files, '--verify', out, '--key', at('p256.pub'))[1], /--key shows who signed .*record\.envelope\.json, which is not there/);
  assert.match(run(...files, '--verify', out, '--sign', at('p256.pem'))[1], /--repository and --sign are of a record that is made/);

  fs.writeFileSync(at('record.statement.json'), JSON.stringify({ ...readJson(at('record.statement.json')), subject: [] }));
  const [refused, reasons] = run(...files, '--verify', out);
  assert.deepEqual([refused, reasons.split('\n')[0]], [1, 'The record is not what these files give:']);
  assert.match(reasons, /\n {2}statement, subject 0 name: it says nothing, the files give "Release-v1\.zip"\n/);
  for (const [args, why] of [
    [[...files, '--out', out], /is there already, and is not written over/],
    [[...files, '--out', path.join(root, 'record.json')], /not kept in the repository that it is of/],
    /* Somebody's word is under a policy of its own, so it has a record of its own: the one can then be taken back without the other. */
    [[...files, '--out', at('x.json'), 'native.tests=pass'], /takes no typed word/],
    [[...files, '--out', at('x.json'), 'deployed=26.15.1'], /takes no typed word/],
    [[...files], /takes --out <file>, to make a record, or --verify <record>/],
    [[...files, '--verify', out, 'native.tests=fail'], /takes no typed word/],
    [['--sbom', given.sbom], /--archive names what was built/],
    [['--signed'], /Unknown option/]
  ]) {
    const [status, said] = run(...args);
    assert.equal(status, 1, String(why));
    assert.match(said, why);
  }
  assert.equal(JSON.parse(run('server.tests=pass')[1]).claims.length, 2, 'and as before with somebody\'s word alone, printed');
  put('apps/part.txt', 'changed since');
  assert.match(run('server.tests=pass')[1], /changes that no commit holds/);

  console.log('qualification record tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
