'use strict';

/*
 * The record of this repository's own build (scripts/qualification-record.js, ADR-127): it states what the checkout
 * states and nothing it did not see, each check rests on parts it names, and a change of the native core is no reason to
 * ask about the server again. Made from what a build left behind, it takes an outcome from a whole report of that very
 * archive alone, says why where it has none, and is worked out again from the same files. That the service takes it as it
 * is written is the native slice's to show.
 */
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { stableJson } = require('../packages/contracts/src/canonical-json.ts');
const { createZipArchive } = require('../scripts/package-release.js');
const { CHECKS, makerOf, readArguments, readReports, recordOf, recordOfBuild, statementOf, verify } = require('../scripts/qualification-record.js');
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
const PROGRAM = 'scripts/qualification-record.js';
for (const file of ['package.json', 'apps/package.json', 'packages/package.json', 'package-lock.json', 'Cargo.lock', 'deploy/genesis/Dockerfile', 'scripts/genesis-host.js', 'playwright.config.js', 'src/test-matrix.js', 'scripts/test-matrix.js', 'scripts/build-web.js',
  ...qualificationProgramClosure(tree, [PROGRAM])]) put(file, fs.readFileSync(path.join(tree, file)));
const parts = new Set(Object.values(CHECKS).flatMap(({ restsOn }) => restsOn).filter(({ kind }) => kind === 'source').map(({ name }) => name));
for (const name of parts) {
  assert(fs.statSync(path.join(tree, name)).isDirectory(), `${name}/ is part of this tree`);
  put(`${name}/part.txt`, name);
}
for (const name of ['one', 'two', 'three']) put(`test/${name}.test.js`, `console.log('${name}');\n`);
/* The pages' own tests are named by the line they stand in: one is for a desktop alone, and one line makes two. */
put('test/e2e/account-workspace.spec.js', `const { test } = require('@playwright/test');
test('on both', async () => {});
test('on a desktop', async ({}, info) => {
  test.skip(info.project.name === 'mobile', 'A phone has none.');
});
for (const name of ['a', 'b']) {
  test(\`made in a loop: \${name}\`, async () => {});
}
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
  assert.deepEqual(made.record.claims.map(one => [one.key, one.outcome]), [['server.tests', 'pass'], ['native.tests', 'unknown'], ['web.pages', 'pass'], ['deployed.runtime', 'unknown']]);
  assert.match(claimOf('server.tests', made.record).scope, /All 3 passed\.$/);
  assert.match(claimOf('native.tests', made.record).scope, /No report of it was given\.$/);
  assert.match(claimOf('web.pages', made.record).scope, /All 4 passed, 1 of them on one of the two alone\.$/);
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
  assert.deepEqual([...new Set(made.record.claims.flatMap(one => one.restsOn.map(({ kind }) => kind)))].sort(), ['lockfile', 'npm', 'source', 'toolchain']);

  /* ---- What gives no pass, and why ---- */
  const signed = report => {
    const { generatedAt, reportHash, tests, ...rest } = report;
    return { ...report, reportHash: sha256(stableJson({ ...rest, tests: tests.map(({ durationMs, ...one }) => one) })) };
  };
  const [good, played1, day] = [readJson(matrix), readJson(pages), 86_400_000];
  const first = change => signed({ ...good, tests: good.tests.map((one, nth) => (nth ? one : { ...one, ...change })) });
  const earlier = days => ({ ...good, generatedAt: new Date(made.ended - days * day).toISOString() });
  const changed = change => { const copy = structuredClone(played1); change(copy, copy.suites[0].specs.filter(one => one.title === 'on both').flatMap(one => one.tests)); return copy; };
  const outcomeOf = (key, report) => {
    const all = { ...given.reports, [key]: written('other-report.json', report) };
    const { record: other } = recordOfBuild(root, { ...given, reports: all });
    sound(other);
    assert.equal(partOf({ layer: 'resolved', kind: 'report', name: key }, other).version, `sha256:${sha256(fs.readFileSync(all[key]))}`, 'named by its digest, whatever it holds');
    const { outcome, scope, freshDays } = claimOf(key, other);
    return [outcome, scope, freshDays];
  };
  for (const [what, key, report, outcome, why] of [
    ['cut short', 'server.tests', fs.readFileSync(matrix, 'utf8').slice(0, 200), 'unknown', /cannot be read whole/],
    ['nothing', 'server.tests', '', 'unknown', /cannot be read whole/],
    ['another form', 'server.tests', played1, 'unknown', /cannot be read whole/],
    ['one status put another way', 'server.tests', { ...first({ status: 'fail' }), reportHash: good.reportHash }, 'unknown', /does not come to its own hash/],
    ['of another archive', 'server.tests', signed({ ...good, subjectHash: 'a'.repeat(64) }), 'unknown', /of another archive, sha256:aaaaaaa\.$/],
    ['of no archive', 'server.tests', signed({ ...good, subjectHash: null }), 'unknown', /does not say which archive/],
    ['one program not in it', 'server.tests', signed({ ...good, tests: good.tests.slice(1) }), 'unknown', /lacks 1 of the 3/],
    ['one program skipped', 'server.tests', first({ status: 'blocked' }), 'unknown', /Skipped: 1 of the 3/],
    ['no time', 'server.tests', signed({ ...good, generatedAt: 'then' }), 'unknown', /cannot be read whole/],
    ['one program failed', 'server.tests', first({ status: 'fail' }), 'fail', /1 of 3 failed/],
    ['one failed, and one not in it', 'server.tests', signed({ ...first({ status: 'fail' }), tests: first({ status: 'fail' }).tests.slice(0, 2) }), 'fail', /1 of 3 failed/],
    ['a month older than the other', 'server.tests', earlier(31), 'unknown', /older than the newest by 30 days or more/],
    ['of another archive', 'web.pages', changed(all => { all.config.metadata.subjectHash = 'b'.repeat(64); }), 'unknown', /of another archive, sha256:bbbbbbb\.$/],
    ['of no archive', 'web.pages', changed(all => { all.config.metadata = {}; }), 'unknown', /does not say which archive/],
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
  /* Fresh from the end of its own run: a later report beside it makes no earlier one younger. */
  assert.deepEqual([earlier(0), earlier(3.5), earlier(29.5)].map(report => outcomeOf('server.tests', report)[2]), [30, 27, 1]);
  /* Made on two runtimes, no one of them is said to be what ran the checks, and what rests on it is told as not observed. */
  const { record: two } = recordOfBuild(root, { ...given, reports: { ...given.reports, 'server.tests': written('other-report.json', signed({ ...good, nodeVersion: 'v26.15.0' })) } });
  assert.deepEqual([partOf(node('resolved'), two).version, partOf(node('resolved'), two).foundIn], [null, `the checks ran on more than one: 26.15.0, ${process.versions.node}`]);
  /* With no report nothing is known of any check, or of what would have run it. */
  const { record: bare, ended } = recordOfBuild(root, { archive, madeAt: '2026-12-26T10:00:00.000Z' });
  sound(bare);
  assert.deepEqual([bare.claims.map(one => one.outcome), bare.observedAt, ended, partOf(node('resolved'), bare).version], [['unknown', 'unknown', 'unknown', 'unknown'], '2026-12-26T10:00:00.000Z', null, null]);

  /* A word that was typed stands beside a build's files, marked, and never in the place of a report. */
  const typed = recordOfBuild(root, { ...given, outcomes: { 'native.tests': 'pass' }, deployed: process.versions.node });
  assert.deepEqual(typed.record.claims.map(one => [one.outcome, isTyped(one)]), [['pass', false], ['pass', true], ['pass', false], ['pass', true]]);
  assert.throws(() => recordOfBuild(root, { ...given, outcomes: { 'server.tests': 'pass' } }), /server\.tests has a report/);

  /* ---- An archive or a bill of materials of something else ---- */
  for (const [name, change] of [['other.zip', { 'apps/part.txt': 'another' }], ['less.zip', { 'apps/part.txt': null }], ['more.zip', { 'apps/more.txt': 'more' }]]) {
    const other = await pack(name, change);
    assert.throws(() => recordOfBuild(root, { ...given, archive: other }), /not of the commit checked out here: apps\//, name);
  }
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
  /* A stand-in for Docker: it knows one image, and runs a program in its folder only as it is to be run. */
  const docker = body => { fs.mkdirSync(at('bin'), { recursive: true }); fs.writeFileSync(at('bin/docker'), `#!${process.execPath}\n${body}`, { mode: 0o755 }); };
  docker(`const [, , ...args] = process.argv;
const has = (...words) => words.every(word => args.includes(word));
if (args[0] === 'image' && args.at(-1) === 'built') console.log('sha256:${'d'.repeat(64)}');
else if (args[0] === 'run' && has('--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL', 'no-new-privileges', 'sha256:${'d'.repeat(64)}')) {
  process.chdir(${JSON.stringify(app)});
  process.stdout.write(require('node:child_process').execFileSync(process.execPath, args.slice(args.indexOf('-e'))));
} else process.exit(1);\n`);
  process.env.PATH = `${at('bin')}${path.delimiter}${process.env.PATH}`;
  const installed = image => { const { record: of } = recordOfBuild(root, { ...given, image }); sound(of); return of.components.filter(one => one.layer === 'installed').map(one => [`${one.kind} ${one.name}`, one.version, one.foundIn]); };
  const inside = Object.fromEntries(installed('built').map(([what, ...told]) => [what, told]));
  assert.deepEqual(Object.values(inside).map(([version]) => version), [`sha256:${'d'.repeat(64)}`, process.versions.node, `sha256:${sha256('a program')}`, `sha256:${sha256([scoped, plain].map(([name, { version }]) => `${name}@${version}\n`).sort().join(''))}`]);
  assert.match(inside['image nebulavisory'][1], /leaves out 3 of the commit's/, 'what an image leaves out is told');
  assert.match(inside['packages node_modules'][1], /^2 packages in the image by their own package\.json; each is as package-lock\.json has it$/);
  lay(`${plain[0]}/package.json`, JSON.stringify({ version: '0.0.0' }));
  assert.match(installed('built').at(-1)[2], /1 are not as package-lock\.json has it/, 'what is installed is not what was resolved');
  const noneOf = (why, image = 'built') => assert(installed(image).every(([, version, foundIn]) => version === null && why.test(foundIn)), String(why));
  noneOf(/could not be run here/, 'another');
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

  /* ---- The statement beside it: not signed, and it says so ---- */
  const statement = statementOf(made, 'Release-v1.zip', makerOf({}));
  assert.deepEqual([statement._type, statement.subject], ['https://in-toto.io/Statement/v1', [{ name: 'Release-v1.zip', digest: { sha256: subject } }]]);
  assert.deepEqual(Object.keys(statement).sort(), ['_type', 'predicate', 'predicateType', 'subject']);
  const { predicate } = statement;
  assert.deepEqual([predicate.madeBy, predicate.invocationId, predicate.record], ['a local build', null, made.record]);
  for (const moment of [predicate.startedOn, predicate.finishedOn]) assert.match(moment, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  assert(predicate.startedOn <= predicate.finishedOn && predicate.finishedOn.slice(0, 19) === made.record.observedAt.slice(0, 19));
  assert.deepEqual(Object.keys(predicate.notShown), ['authenticity', 'authorization', 'truth', 'provenance'], 'each question with an answer of its own');
  assert.match(predicate.notShown.authenticity, /not signed\. It proves nothing about who wrote it/);
  assert.match(predicate.notShown.provenance, /No SLSA build level is claimed, and none is reached\./);
  assert.deepEqual(makerOf({ GITHUB_RUN_ID: '51921237708', GITHUB_RUN_ATTEMPT: '2' }), { madeBy: 'a CI run', invocationId: 'github-actions/51921237708/2' });
  for (const env of [{ GITHUB_RUN_ID: '51921237708' }, { GITHUB_RUN_ID: 'x', GITHUB_RUN_ATTEMPT: '1' }]) assert.equal(makerOf(env).madeBy, 'a local build', 'a run that is not named by its number is none');

  /* ---- Worked out again: the same files give the same, and a change of any is named ---- */
  assert.deepEqual(verify(root, { record: made.record, statement }, given), { other: [], unseen: ['who made it, which by its statement was a local build'] });
  assert.deepEqual(verify(root, { record: typed.record }, given), { other: [], unseen: ['native.tests=pass, which was typed', `deployed=${process.versions.node}, which was typed`, 'its statement, which is not beside it'] });
  assert.deepEqual(verify(root, { record: bare }, { archive }).other, []);
  const flipped = file => { const bytes = fs.readFileSync(file); bytes[bytes.length >> 1] ^= 1; fs.writeFileSync(at('flipped'), bytes); return at('flipped'); };
  const named = (what, said, files) => { const { other } = verify(root, { record: made.record, statement, ...said }, { ...given, ...files }); assert(other.some(one => what.test(one)), `${what}: ${other.join('; ')}`); };
  named(/^record, artifact: it says sha256:\w+, the archive given is sha256:/, {}, { archive: flipped(archive) });
  named(/^record, components resolved report server\.tests version: /, {}, { reports: { ...given.reports, 'server.tests': flipped(matrix) } });
  named(/^record, claims web\.pages outcome: it says "pass", the files give "unknown"$/, {}, { reports: { 'server.tests': matrix } });
  named(/^record, components resolved sbom nebulavisory version: /, {}, { sbom: flipped(given.sbom) });
  assert(!verify(root, { record: made.record, statement }, { ...given, sbom: at('flipped') }).other.some(one => one.startsWith('statement')), 'what differs in the record is told once, though its statement holds it too');
  /* What was typed is believed only in the words that can be typed. */
  const odd = structuredClone(typed.record);
  odd.claims[1].outcome = 'passed';
  assert.deepEqual(verify(root, { record: odd }, given).other.at(0), 'record, claims native.tests scope: it says "cargo test of the workspace, on PostgreSQL. As typed by whoever made this record: no report shows it.", the files give "cargo test of the workspace, on PostgreSQL. No report of it was given."');
  const other = change => { const copy = { record: structuredClone(made.record), statement: structuredClone(statement) }; change(copy); return copy; };
  for (const [what, change] of [
    [/^record, revision: it says 0{40}, the commit checked out here is /, copy => { copy.record.revision = '0'.repeat(40); }],
    [/^record, claims native\.tests outcome: it says "pass", the files give "unknown"$/, copy => { copy.record.claims[1].outcome = 'pass'; }],
    [/^record, claims server\.tests restsOn resolved source apps: it says nothing, the files give "there"$/, copy => { copy.record.claims[0].restsOn.splice(1, 1); }],
    [/^record, components installed npm node version: it says "26\.15\.1", the files give null$/, copy => { copy.record.components.find(one => one.layer === 'installed' && one.name === 'node').version = '26.15.1'; }],
    [/^record, observedAt: /, copy => { copy.record.observedAt = '2027-12-26T10:00:00.000Z'; }],
    [/^record: it holds something twice, or in another order$/, copy => { copy.record.components.unshift({ ...copy.record.components[0], version: '1.0.0' }); }],
    [/^record: it is no qualification record$/, copy => { copy.record = []; }],
    [/^statement, subject 0 digest sha256: /, copy => { copy.statement.subject[0].digest.sha256 = '0'.repeat(64); }],
    [/^statement, predicate notShown authenticity: /, copy => { copy.statement.predicate.notShown.authenticity = 'Signed.'; }],
    [/^statement, predicate madeBy: it says "somebody else", the files give "a local build"$/, copy => { copy.statement.predicate.madeBy = 'somebody else'; }],
    [/^statement, predicate record claims native\.tests outcome: /, copy => { copy.statement.predicate.record.claims[1].outcome = 'pass'; }]
  ]) named(what, other(change), {});

  /* ---- The command itself, in the checkout it is of ---- */
  const run = (...args) => { const { status, stdout, stderr } = spawnSync(process.execPath, [PROGRAM, ...args], { cwd: root, env: { ...process.env, GITHUB_RUN_ID: '7', GITHUB_RUN_ATTEMPT: '1' }, encoding: 'utf8' }); return [status, `${stdout}${stderr}`]; };
  const files = ['--archive', archive, '--report', `server.tests=${matrix}`, '--report', `web.pages=${pages}`, '--sbom', given.sbom];
  const out = at('record.json');
  fs.rmSync(path.join(root, 'node_modules'));
  const [came, told] = run(...files, '--out', out, 'native.tests=fail');
  assert.equal(came, 0, told);
  assert.match(told, /native\.tests: fail\. .* As typed by whoever made this record/);
  assert.equal(readJson(at('record.statement.json')).predicate.invocationId, 'github-actions/7/1');
  assert.equal(fs.statSync(out).mode & 0o777, 0o600);
  assert.deepEqual(run(...files, '--verify', out), [0, 'The record is what these files give, each part and each result.\nWhat none of them shows:\n  native.tests=fail, which was typed\n  who made it, which by its statement was a CI run, github-actions/7/1\n']);
  fs.writeFileSync(at('record.statement.json'), JSON.stringify({ ...readJson(at('record.statement.json')), subject: [] }));
  const [refused, reasons] = run(...files, '--verify', out);
  assert.deepEqual([refused, reasons.split('\n')[0]], [1, 'The record is not what these files give:']);
  assert.match(reasons, /\n {2}statement, subject 0 name: it says nothing, the files give "Release-v1\.zip"\n/);
  for (const [args, why] of [
    [[...files, '--out', out], /is there already, and is not written over/],
    [[...files, '--out', path.join(root, 'record.json')], /not kept in the repository that it is of/],
    [[...files, '--out', at('x.json'), 'server.tests=pass'], /server\.tests has a report/],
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
