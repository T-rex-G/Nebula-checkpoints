'use strict';

/*
 * A qualification record of this repository (NX-7, ADR-127): what a build of it is made of, and what was checked of it.
 * The owner adds it on the workspace's Assurance page, where each result is asked about again when something it rests on
 * changes. This asks nobody and changes nothing.
 *
 * From what a build left behind:
 *
 *   node scripts/qualification-record.js --archive <zip> --out <record> [--report <check>=<file>]... [--sbom <file>] [--image <name>]
 *   node scripts/qualification-record.js --archive <zip> --verify <record> [the same files]
 *
 * What a check came to is taken from its report alone, and only from one that is of this archive, as it was made, and whole.
 * Without one it is not known, and the record says why. A run says which archive it is of by NV_STAGING_SUBJECT_SHA256: the
 * program matrix (npm run test:runtime:matrix) for server.tests, and Playwright's JSON (npm run test:e2e:evidence) for
 * web.pages. Every part says where it was read, and none is taken for another: what is declared, what that was resolved to,
 * what is installed, which only an image can show, and what is deployed, which nobody looks at here.
 *
 * Beside the record stands an in-toto Statement of it, not signed. --verify makes both again from the same files and names
 * whatever differs. A record names the commit it was made at, so no commit can hold its own: it is not written into the
 * checkout.
 *
 * Or as whoever ran the checks says, printed, and marked as typed in each result:
 *
 *   node scripts/qualification-record.js server.tests=pass native.tests=pass web.pages=pass > record.json
 *   node scripts/qualification-record.js deployed=26.15.1 > deployed.json
 *
 * A check that is not named is then not claimed. What is deployed is said to be not observed unless `deployed` gives the
 * version of Node that somebody saw there. Run it with the runtime that made the checks, on the commit they were made of.
 * The same words may stand beside a build's files, for a check that has no report.
 */
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parseArgs } = require('node:util');

const { stableJson } = require('../packages/contracts/src/canonical-json.ts');
const { hashFile, inventoryArchive, runCommand } = require('./qualify-candidate-archive.js');

const ROOT = path.join(__dirname, '..');
const SCHEMA = 'nebulavisory.qualification/1';
const OUTCOMES = Object.freeze(['pass', 'fail', 'unknown']);
/* By the first an outcome is what somebody says; by the second it is what a report of the build shows. */
const POLICY = Object.freeze({ id: 'release-gate', version: 1 });
const BUILD_POLICY = Object.freeze({ ...POLICY, version: 2 });
const FRESH_DAYS = 30;
const DAY_MS = 86_400_000;
/* The most that git or an image says in one answer, how long an image may take, and the longest the service reads of where a part was found. */
const MOST_SAID = 64 * 1024 * 1024;
const IMAGE_MS = 120_000;
const LONGEST_FOUND = 200;
/* The trees a check may rest on: a change of any other is no reason to ask about it again. */
const TREES = Object.freeze(['apps', 'packages', 'native', 'db', 'test', 'scripts']);
const LOCKS = Object.freeze(['package-lock.json', 'Cargo.lock']);
/* The one native program that ships; the tests of the workspace's pages, and the devices they run on. */
const PROGRAM = 'nv-control-plane';
const PAGES = 'test/e2e/account-workspace.spec.js';
const DEVICES = Object.freeze(['desktop', 'mobile']);
const TYPED = 'As typed by whoever made this record: no report shows it.';

/* What ran the checks is what the declared version was resolved to there. What is installed is another question: what a build holds. */
const RUNTIME = Object.freeze({ layer: 'resolved', kind: 'npm', name: 'node' });
const INSTALLED = Object.freeze({ ...RUNTIME, layer: 'installed' });
const DEPLOYED = Object.freeze({ ...RUNTIME, layer: 'deployed' });
const RUST = Object.freeze({ layer: 'declared', kind: 'toolchain', name: 'rust' });
const tree = name => ({ layer: 'resolved', kind: 'source', name });
const lock = name => ({ layer: 'resolved', kind: 'lockfile', name });
/*
 * `scope` is what somebody's word is of, and `whole` what a report has to show where that is more. `runner` is the file that
 * says how `engine` runs it. cargo leaves no report that is read here.
 */
const CHECKS = Object.freeze({
  'server.tests': {
    title: 'The server\'s tests pass', scope: 'npm run test:unit, every program.', whole: 'Every program of test/, by src/test-matrix.js.',
    restsOn: [RUNTIME, ...['apps', 'packages', 'db', 'test', 'scripts'].map(tree), lock('package-lock.json')], engine: 'node', runner: 'src/test-matrix.js', read: readMatrix
  },
  'native.tests': { title: 'The native core\'s tests pass', scope: 'cargo test of the workspace, on PostgreSQL.', restsOn: [RUST, tree('native'), tree('db'), lock('Cargo.lock')], engine: 'cargo' },
  'web.pages': {
    title: 'The workspace\'s pages do what their tests say', scope: 'The account workspace in a browser, on a desktop and a phone.',
    restsOn: [RUNTIME, tree('apps'), tree('packages'), tree('test'), lock('package-lock.json')], engine: 'playwright', runner: 'playwright.config.js', read: readPages
  }
});
const DEPLOYED_CHECK = Object.freeze({ title: 'What is deployed runs the runtime that was checked', scope: 'The version of Node alone.', restsOn: [RUNTIME, DEPLOYED] });

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const digest = bytes => bytes && `sha256:${sha256(bytes)}`;
const git = (root, ...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', maxBuffer: MOST_SAID }).trim();

/* ---- What the commit says ---- */

/* What a file holds at the commit, whatever the folder holds now; null where the commit has no such file. */
function fileAt(root, file) {
  const listed = git(root, 'ls-tree', 'HEAD', '--', file);
  return listed ? execFileSync('git', ['cat-file', 'blob', listed.split(/\s/)[2]], { cwd: root, maxBuffer: MOST_SAID }) : null;
}

/* Each file of the commit, by the id that git gives its bytes. */
const filesAt = root => new Map(git(root, 'ls-tree', '-r', '-z', 'HEAD').split('\0').filter(Boolean).map(line => {
  const [about, file] = line.split('\t');
  return [file, about.split(' ')[2]];
}));

/*
 * What the build is made of. A base image is named by its digest, as the Dockerfile pins it:
 * "FROM node:26.15.1-bookworm-slim@sha256:9180…" is read, "FROM scratch" is not.
 * https://regex101.com/?flavor=javascript&regex=%5EFROM%20%28node%7Crust%29%3A%28%5B0-9.%5D%2B%29%5B%5E%40%5Cs%5D*%40%28sha256%3A%5B0-9a-f%5D%7B64%7D%29&testString=FROM%20scratch
 */
const PINNED = /^FROM (node|rust):([0-9.]+)[^@\s]*@(sha256:[0-9a-f]{64})/gm;
function partsOf(root) {
  const recipe = 'deploy/genesis/Dockerfile';
  const pins = new Map([...fileAt(root, recipe).toString().matchAll(PINNED)].map(([, name, version, pinned]) => [name, { version, pinned }]));
  return [
    { ...RUNTIME, layer: 'declared', version: JSON.parse(fileAt(root, 'package.json')).engines.node, foundIn: 'package.json, engines' },
    { layer: 'resolved', kind: 'image', name: 'node', version: pins.get('node')?.pinned ?? null, foundIn: recipe },
    { ...RUST, version: pins.get('rust')?.version ?? null, foundIn: recipe },
    ...TREES.map(name => ({ ...tree(name), version: git(root, 'rev-parse', `HEAD:${name}`), foundIn: `${name}/ at the commit` })),
    ...LOCKS.map(name => {
      const version = digest(fileAt(root, name));
      return { ...lock(name), version, foundIn: version ? `${name} at the commit` : `the commit has no ${name}` };
    })
  ];
}
const deployedPart = deployed => ({ ...DEPLOYED, version: deployed, foundIn: deployed ? 'as seen by whoever wrote this record' : 'nobody looked at what is deployed' });

const claim = (key, { title, restsOn }, { scope, outcome, engine, freshDays = FRESH_DAYS }) => ({ key, title, scope, outcome, engine, freshDays, restsOn });
/* Whether what somebody saw deployed is what ran the checks: not known where either is not. */
function deployedClaim(deployed, node) {
  const { scope } = DEPLOYED_CHECK;
  const seen = deployed === node ? 'pass' : 'fail';
  return claim('deployed.runtime', DEPLOYED_CHECK, { scope: deployed ? `${scope} ${TYPED}` : scope, outcome: deployed && node ? seen : 'unknown', engine: { name: 'node', version: node, digest: null } });
}
const typedClaim = (key, outcome, version) => {
  const { scope, engine } = CHECKS[key];
  return claim(key, CHECKS[key], { scope: `${scope} ${TYPED}`, outcome, engine: { name: engine, version, digest: null } });
};

/* The record of the commit checked out at `root`, by somebody's word; `outcomes` names each check that was made, and `deployed` the version of Node seen there. */
function recordOf(root, { outcomes, observedAt = new Date().toISOString(), node = process.versions.node, deployed = null, artifact = null }) {
  return {
    schema: SCHEMA, name: 'Nebulavisory release gate', revision: git(root, 'rev-parse', 'HEAD'), artifact, observedAt, policy: POLICY,
    components: [
      ...partsOf(root), { ...RUNTIME, version: node, foundIn: 'the runtime that made the checks' }, { ...INSTALLED, version: null, foundIn: 'nobody looked into what was built' }, deployedPart(deployed)
    ],
    claims: [...Object.entries(outcomes).map(([key, outcome]) => typedClaim(key, outcome, CHECKS[key].engine === 'node' ? node : null)), deployedClaim(deployed, node)]
  };
}

/* ---- What a build left behind ---- */

/* Every file under a folder by the id that git gives its bytes, but for the folders in `built`. An image is asked with this same text, so it uses nothing from outside itself. */
function filesOf(folder, built = []) {
  const { createHash } = require('node:crypto');
  const fs = require('node:fs');
  const { join, relative } = require('node:path');
  const id = bytes => createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
  return Object.fromEntries(fs.readdirSync(folder, { recursive: true, withFileTypes: true }).filter(one => !one.isDirectory())
    .map(one => relative(folder, join(one.parentPath, one.name))).filter(file => !built.includes(file.split('/')[0]))
    .map(file => [file, id(fs.readFileSync(join(folder, file)))]));
}

/* Unpacks the archive beside, and holds each file in it to the commit's: that it is a build of this commit is seen, and not supposed. */
function holdToCommit(archive, files) {
  const beside = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-qualification-'));
  try {
    const { rootName } = inventoryArchive(archive);
    runCommand('unzip', ['-q', archive, '-d', beside], { label: 'archive extraction' });
    const held = filesOf(path.join(beside, rootName));
    const other = [...files.keys(), ...Object.keys(held)].find(file => files.get(file) !== held[file]);
    if (other) throw new Error(`The archive is not of the commit checked out here: ${other} is not the same in both`);
  } finally {
    fs.rmSync(beside, { recursive: true, force: true });
  }
}

const unknown = said => ({ outcome: 'unknown', said });
const ofAnother = named => unknown(named ? `Its report is of another archive, sha256:${named.slice(0, 7)}.` : 'Its report does not say which archive it is of.');
/* What a check came to, by what each thing did that the commit has of it to run. One that failed is a failure, however many ran; one that did not run, or was skipped, is no pass. */
function judged(came) {
  const [failed, missing, skipped] = ['failed', 'missing', 'skipped'].map(word => came.filter(one => one === word).length);
  if (!came.length) return unknown('The commit has nothing of it to run.');
  if (failed) return { outcome: 'fail', said: `${failed} of ${came.length} failed.` };
  if (missing) return unknown(`Its report lacks ${missing} of the ${came.length} that the commit has.`);
  return skipped ? unknown(`Skipped: ${skipped} of the ${came.length}.`) : { outcome: 'pass', said: `All ${came.length} passed.` };
}

/* The program matrix's report (src/test-matrix.js): what it holds comes to its own hash, it names the archive, and each program that the commit has is in it. */
function readMatrix(report, { subject, files }) {
  const { generatedAt, reportHash, failureOutputs, tests, ...rest } = report;
  const core = { ...rest, tests: tests.map(({ durationMs, ...test }) => test) };
  if (sha256(stableJson(core)) !== reportHash) return unknown('Its report is not as it was made: it does not come to its own hash.');
  if (report.subjectHash !== subject) return ofAnother(report.subjectHash);
  const programs = [...files.keys()].filter(file => /^test\/[^/]+\.test\.js$/.test(file));
  const status = new Map(tests.map(test => [test.path, test.status]));
  const did = { pass: 'passed', fail: 'failed', blocked: 'skipped' };
  const [ended, node] = [Date.parse(generatedAt), report.nodeVersion.replace(/^v/, '')];
  /* It runs one program after another, so it began before its end by what they took. */
  return { ...judged(programs.map(program => did[status.get(program)] ?? 'missing')), node, version: node, ended, began: ended - tests.reduce((ms, test) => ms + test.durationMs, 0) };
}

/* What a test of a page did on one device: it passed, failed, was skipped as not for that device, or is not there. */
function didOn(run) {
  if (run?.status === 'expected' && run.expectedStatus === 'passed') return 'passed';
  if (run?.status === 'skipped' && run.expectedStatus === 'skipped') return 'skipped';
  return run?.status === 'unexpected' || run?.status === 'flaky' ? 'failed' : 'missing';
}

/* Playwright's own report: it names the archive (playwright.config.js), and each test that the commit has of the pages is in it, by its line, and ran on both devices or on the one it is for. */
function readPages({ config, suites, errors, stats }, { subject, pages }) {
  const { subjectHash, nodeVersion } = config.metadata;
  if (subjectHash !== subject) return ofAnother(subjectHash);
  const specsOf = suite => [...suite.specs, ...(suite.suites ?? []).flatMap(specsOf)];
  const specs = suites.filter(suite => suite.file === path.basename(PAGES)).flatMap(specsOf);
  const lost = pages.split('\n').filter((text, at) => /^\s*test\(/.test(text) && !specs.some(({ line }) => line === at + 1));
  /* A test is there once for each device, as a spec of its own. */
  const did = [...Map.groupBy(specs, ({ line, title }) => `${line} ${title}`).values()]
    .map(same => DEVICES.map(device => didOn(same.flatMap(({ tests }) => tests).find(run => run.projectName === device))));
  const came = judged([...lost.map(() => 'missing'), ...did.map(both => ['failed', 'missing', 'passed', 'skipped'].find(word => both.includes(word)))]);
  const alone = did.filter(both => both.includes('skipped')).length;
  if (came.outcome === 'pass' && alone) came.said = `All ${did.length} passed, ${alone} of them on one of the two alone.`;
  const began = Date.parse(stats.startTime);
  return {
    ...(came.outcome !== 'fail' && errors.length ? unknown('Its run ended with an error of its own.') : came),
    node: nodeVersion.replace(/^v/, ''), version: config.version, began, ended: began + stats.duration
  };
}

/* A report as it was given: its digest, whatever it holds, and what it shows. One that is of this archive says when it was made as well, and on what. */
function reportOf(key, file, known) {
  const bytes = fs.readFileSync(file);
  try {
    const shown = CHECKS[key].read(JSON.parse(bytes), known);
    if ('ended' in shown && !(shown.began <= shown.ended)) throw new TypeError('its times are none');
    return { digest: digest(bytes), ...shown };
  } catch {
    return { digest: digest(bytes), ...unknown('Its report cannot be read whole: it was cut short, or it is none.') };
  }
}

/* The bill of materials (scripts/sbom.js), if it is of this commit and its lockfiles, and the digest of each built file that it names. */
function billOf(file, { revision, parts }) {
  const none = foundIn => ({ version: null, foundIn, built: new Map() });
  if (!file) return none('no bill of materials was given');
  const bytes = fs.readFileSync(file);
  try {
    const said = new Map(JSON.parse(bytes).metadata.properties.map(({ name, value }) => [name, value]));
    if (said.get('nv:commit') !== revision) return none('the bill of materials given is of another commit');
    const other = LOCKS.find(name => `sha256:${said.get(`nv:${name}:sha256`)}` !== parts.find(one => one.name === name).version);
    if (other) return none(`the bill of materials given is of another ${other}`);
    const built = [...said].filter(([name]) => name.startsWith('nv:artifact:')).map(([name, value]) => [name.replace('nv:artifact:', ''), /^(sha256:[0-9a-f]{64}) /.exec(value)[1]]);
    return { version: digest(bytes), foundIn: 'scripts/sbom.js: it names this commit and both lockfiles', built: new Map(built) };
  } catch {
    return none('the bill of materials given cannot be read whole');
  }
}

/* What an image's own Node finds in the folder it starts in. Its text is run there, so it uses nothing from outside itself. */
function lookAround(list) {
  const { createHash } = require('node:crypto');
  const fs = require('node:fs');
  const named = folder => (fs.existsSync(folder) ? fs.readdirSync(folder) : []).filter(name => !name.startsWith('.'));
  const packages = folder => named(folder).flatMap(name => {
    const at = `${folder}/${name}`;
    return name.startsWith('@') ? packages(at) : [[at, JSON.parse(fs.readFileSync(`${at}/package.json`, 'utf8')).version], ...packages(`${at}/node_modules`)];
  });
  const programs = named('bin').map(name => [name, `sha256:${createHash('sha256').update(fs.readFileSync(`bin/${name}`)).digest('hex')}`]);
  return { node: process.versions.node, files: list('.', ['node_modules', 'dist', 'bin']), packages: packages('node_modules'), programs: Object.fromEntries(programs) };
}

/* The image, asked without a network, a capability or a place to write; or why nothing is known of it. What Docker says of a failure goes to whoever runs this, and not into the record. */
function lookInto(image, files) {
  if (!image) return { why: 'an archive of sources has nothing installed, and no image was given' };
  const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', maxBuffer: MOST_SAID, timeout: IMAGE_MS, stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    const id = docker('image', 'inspect', '--format', '{{.Id}}', image).trim();
    const inside = JSON.parse(docker('run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
      '--entrypoint', 'node', id, '-e', `process.stdout.write(JSON.stringify((${lookAround})(${filesOf})))`));
    /* An image that holds none of the commit's files holds none that differs either, so what each one of it starts from is asked for. */
    const other = ['package.json', 'scripts/genesis-host.js', ...Object.keys(inside.files)].find(file => inside.files[file] !== files.get(file));
    return other ? { why: `the image given holds another source than the commit: ${other}`.slice(0, LONGEST_FOUND) } : { id, ...inside };
  } catch {
    return { why: 'the image given could not be run here' };
  }
}

/* What is installed, as the image says of itself; or, of each part, that nobody saw it, and why. */
function installedParts(image, { root, files, product }) {
  const { why, id, node, packages = [], programs = {}, files: held = {} } = lookInto(image, files);
  const part = (named, version, foundIn) => ({ ...INSTALLED, ...named, version: version ?? null, foundIn: why ?? foundIn });
  const locked = JSON.parse(fileAt(root, 'package-lock.json') ?? '{}').packages ?? {};
  const moved = packages.filter(([at, version]) => locked[at]?.version !== version).length;
  return [
    part({ kind: 'image', name: product }, id, `docker image inspect; each source file in it is the commit's, and it leaves out ${files.size - Object.keys(held).length} of the commit's ${files.size}`),
    part({}, node, 'the image\'s own Node, run without a network'),
    part({ kind: 'artifact', name: PROGRAM }, programs[PROGRAM], programs[PROGRAM] ? 'bin/ in the image' : 'bin/ in the image does not have it'),
    part({ kind: 'packages', name: 'node_modules' }, digest(packages.map(([at, version]) => `${at}@${version}\n`).sort().join('')) || null,
      `${packages.length} packages in the image by their own package.json; ${moved ? `${moved} are not as` : 'each is as'} package-lock.json has it`)
  ];
}

/* Each check of a build by its report, or by what somebody typed where there is none. */
function claimsOf(root, { shown, ended, outcomes }) {
  return Object.entries(CHECKS).map(([key, check]) => {
    if (Object.hasOwn(outcomes, key)) return typedClaim(key, outcomes[key], null);
    const report = shown.get(key) ?? unknown('No report of it was given.');
    /* Fresh from the end of its own run: a later one beside it makes no earlier one younger. */
    const days = 'ended' in report ? FRESH_DAYS - Math.floor((ended - report.ended) / DAY_MS) : FRESH_DAYS;
    const { outcome, said, version = null } = days < 1 ? unknown(`Its report is older than the newest by ${FRESH_DAYS} days or more.`) : report;
    const runner = version && fileAt(root, check.runner);
    return claim(key, check, { scope: `${check.whole ?? check.scope} ${said}`, outcome, freshDays: Math.max(days, 1), engine: { name: check.engine, version, digest: runner && sha256(runner) } });
  });
}

/* The record of a build of the commit checked out at `root`, and when its checks began and ended. `outcomes` and `deployed` are what somebody typed beside its files. */
function recordOfBuild(root, { archive, reports = {}, sbom = null, image = null, outcomes = {}, deployed = null, madeAt = new Date().toISOString() }) {
  const both = Object.keys(outcomes).find(key => Object.hasOwn(reports, key));
  if (both) throw new Error(`${both} has a report, which says what it came to: it is not typed as well`);
  const [revision, files, subject, parts] = [git(root, 'rev-parse', 'HEAD'), filesAt(root), hashFile(archive), partsOf(root)];
  holdToCommit(archive, files);
  const { name: product, version: release } = JSON.parse(fileAt(root, 'package.json'));
  const known = { subject, files, pages: String(fileAt(root, PAGES) ?? '') };
  const shown = new Map(Object.entries(reports).map(([key, file]) => [key, reportOf(key, file, known)]));
  const own = [...shown.values()].filter(one => 'ended' in one);
  const [began, ended] = own.length ? [Math.min(...own.map(one => one.began)), Math.max(...own.map(one => one.ended))] : [null, null];
  const nodes = [...new Set(own.map(one => one.node))];
  const node = nodes.length === 1 ? nodes[0] : null;
  const ranOn = nodes.length ? `the checks ran on more than one: ${nodes.join(', ')}` : 'no report says what ran the checks';
  const bill = billOf(sbom, { revision, parts });
  const resolved = (kind, name, version, foundIn) => ({ layer: 'resolved', kind, name, version, foundIn });
  const record = {
    schema: SCHEMA, name: `Nebulavisory ${release}, from its build`, revision, artifact: `sha256:${subject}`, observedAt: ended === null ? madeAt : new Date(ended).toISOString(), policy: BUILD_POLICY,
    components: [
      ...parts,
      { ...tree(product), version: git(root, 'rev-parse', 'HEAD^{tree}'), foundIn: 'every file of the commit' },
      { layer: 'declared', kind: 'policy', name: BUILD_POLICY.id, version: digest(fileAt(root, 'scripts/qualification-record.js')), foundIn: 'scripts/qualification-record.js at the commit: what a build is asked' },
      { ...RUNTIME, version: node, foundIn: node ? 'what ran the checks, as their reports say' : ranOn },
      resolved('archive', product, `sha256:${subject}`, `the release archive: its ${files.size} files are the commit's, each compared`),
      resolved('sbom', product, bill.version, bill.foundIn),
      ...[...new Set([PROGRAM, ...bill.built.keys()])].map(name => resolved('artifact', name, bill.built.get(name) ?? null, `${bill.built.has(name) ? 'the' : 'no'} bill of materials given names it`)),
      ...[...shown].map(([key, report]) => resolved('report', key, report.digest, `the file given as its report${'ended' in report ? `, which says that it ended ${moment(report.ended)}` : ''}`)),
      ...installedParts(image, { root, files, product }),
      deployedPart(deployed)
    ],
    claims: [...claimsOf(root, { shown, ended, outcomes }), deployedClaim(deployed, node)]
  };
  return { record, began, ended };
}

/* ---- The same as an in-toto Statement ---- */

/* The name of the predicate's type. Nothing is served there. */
const PREDICATE = 'https://nebulavisory.com/qualification/v1';
/* Each is a question of its own, and the answer to one is none to another. */
const NOT_SHOWN = Object.freeze({
  authenticity: 'This statement is not signed. It proves nothing about who wrote it, nor that it is as it was written. Who made it is what the machine it was made on said of itself.',
  authorization: 'It does not say that anybody allowed this archive to be released, or to be run anywhere.',
  truth: 'Its digests can be worked out again from the same files. What a check came to, and when it ran, is the word of its report, or of whoever typed it.',
  provenance: 'It says what was checked of the archive, and not how that was built. No SLSA build level is claimed, and none is reached.'
});

/* Who made it, by what the environment says: a run of GitHub Actions by its number and attempt, or whoever ran this. */
function makerOf(env) {
  const run = [env.GITHUB_RUN_ID, env.GITHUB_RUN_ATTEMPT];
  return run.every(number => /^\d{1,20}$/.test(number ?? '')) ? { madeBy: 'a CI run', invocationId: `github-actions/${run.join('/')}` } : { madeBy: 'a local build', invocationId: null };
}

/* A moment as in-toto and SLSA write it, to the second. */
const moment = ms => (ms === null ? null : new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z'));
/* `startedOn`, `finishedOn` and `invocationId` are SLSA's names; the first two are of the checks. */
const statementOf = ({ record, began, ended }, name, { madeBy, invocationId }) => ({
  _type: 'https://in-toto.io/Statement/v1',
  subject: [{ name, digest: { sha256: record.artifact.replace('sha256:', '') } }],
  predicateType: PREDICATE,
  predicate: { madeBy, invocationId, startedOn: moment(began), finishedOn: moment(ended), notShown: NOT_SHOWN, record }
});
const statementPath = file => file.replace(/(?:\.json)?$/, '.statement.json');

/* ---- Working it out again ---- */

/* Every value of a document by its place. A part of a list goes by what names it, and is there whatever else is said of it. */
function* placesOf(value, at = []) {
  if (value === null || typeof value !== 'object') {
    yield [at.join(' '), value];
    return;
  }
  for (const [nth, one] of Object.entries(value)) {
    const { key, layer, kind, name, ...rest } = (Array.isArray(value) && one) || {};
    const named = key ?? (layer && `${layer} ${kind} ${name}`);
    if (named) yield [[...at, named].join(' '), 'there'];
    yield* placesOf(named ? rest : one, [...at, named ?? nth]);
  }
}

const isSame = (one, other) => stableJson(one) === stableJson(other);
function differences(what, said, given) {
  const [there, here] = [said, given].map(one => new Map(placesOf(one)));
  const word = value => (value === undefined ? 'nothing' : JSON.stringify(value));
  const other = [...new Set([...there.keys(), ...here.keys()])].filter(place => there.get(place) !== here.get(place))
    .map(place => `${what}, ${place}: it says ${word(there.get(place))}, the files give ${word(here.get(place))}`);
  return other.length || isSame(said, given) ? other : [`${what}: it holds something twice, or in another order`];
}

/* What a record, and its statement if there is one, say that these files do not give; and what no file can show. */
function verify(root, { record, statement = null }, given) {
  if (!Array.isArray(record?.claims) || !Array.isArray(record.components)) return { other: ['record: it is no qualification record'], unseen: [] };
  /* Of another commit or another archive, everything else would differ too. */
  const [revision, artifact] = [git(root, 'rev-parse', 'HEAD'), `sha256:${hashFile(given.archive)}`];
  if (record.revision !== revision) return { other: [`record, revision: it says ${record.revision}, the commit checked out here is ${revision}`], unseen: [] };
  if (record.artifact !== artifact) return { other: [`record, artifact: it says ${record.artifact}, the archive given is ${artifact}`], unseen: [] };
  const typed = record.claims.filter(one => Object.hasOwn(CHECKS, one?.key) && OUTCOMES.includes(one.outcome) && String(one.scope).endsWith(TYPED)).map(({ key, outcome }) => [key, outcome]);
  const deployed = record.components.find(one => one?.layer === 'deployed')?.version ?? null;
  const again = recordOfBuild(root, { ...given, outcomes: Object.fromEntries(typed), deployed, madeAt: record.observedAt });
  /* Who made it is worked out from the run it names, so a word that no maker would write is seen. */
  const [, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT] = /^github-actions\/(\d+)\/(\d+)$/.exec(statement?.predicate?.invocationId) ?? [];
  const maker = makerOf({ GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT });
  /* What differs in the record is told of the record alone where its statement holds the same. */
  const held = isSame(statement?.predicate?.record, record) ? record : again.record;
  const stated = statementOf({ ...again, record: held }, path.basename(given.archive), maker);
  return {
    other: [...differences('record', record, again.record), ...(statement ? differences('statement', statement, stated) : [])],
    unseen: [
      ...[...typed, ...(deployed ? [['deployed', deployed]] : [])].map(([key, said]) => `${key}=${said}, which was typed`),
      ...(again.ended === null ? ['when it was made, which no report says'] : []),
      statement ? `who made it, which by its statement was ${[maker.madeBy, maker.invocationId].filter(Boolean).join(', ')}` : 'its statement, which is not beside it'
    ]
  };
}

/* ---- The command ---- */

/* "server.tests=pass" is a check and what it came to; "deployed=26.15.1" what was seen deployed. Anything else is refused. */
function readArguments(words) {
  const pairs = words.map(word => word.split('='));
  const wrong = pairs.find(([key, value, ...rest]) => rest.length || !value || !(key === 'deployed' || (Object.hasOwn(CHECKS, key) && OUTCOMES.includes(value))));
  if (wrong) throw new Error(`${wrong.join('=')} is not one of ${Object.keys(CHECKS).join(', ')} with ${OUTCOMES.join(', ')}, or deployed=<version>`);
  const { deployed = null, ...outcomes } = Object.fromEntries(pairs);
  return { deployed, outcomes };
}

/* "server.tests=matrix.json" is a check and the file that is its report, once for each. */
function readReports(words) {
  const readable = Object.keys(CHECKS).filter(key => CHECKS[key].read);
  const pairs = words.map(word => [word.split('=', 1)[0], word.split('=').slice(1).join('=')]);
  const wrong = pairs.findIndex(([key, file], at) => !readable.includes(key) || !file || pairs.findIndex(([other]) => other === key) < at);
  if (wrong >= 0) throw new Error(`--report ${words[wrong]} is not ${readable.join('=<file> or ')}=<file>, once each: no other report is read here`);
  return Object.fromEntries(pairs);
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (cause) {
    throw new Error(`${file} cannot be read: ${cause.message}`, { cause });
  }
}

/* Writes the record and its statement, over nothing that is there, and never into the checkout. */
function writeBuild(out, made, name) {
  const [folder, both] = [fs.realpathSync(path.dirname(path.resolve(out))), [out, statementPath(out)]];
  if (!path.relative(fs.realpathSync(ROOT), folder).startsWith('..')) throw new Error('A record is not kept in the repository that it is of: --out is a file outside the checkout');
  const there = both.find(file => fs.existsSync(file));
  if (there) throw new Error(`${there} is there already, and is not written over`);
  [made.record, statementOf(made, name, makerOf(process.env))].forEach((one, at) => fs.writeFileSync(both[at], `${JSON.stringify(one, null, 2)}\n`, { flag: 'wx', mode: 0o600 }));
  return [`Wrote ${both.join(' and ')}, of the archive ${made.record.artifact} at the commit ${made.record.revision}.`, ...made.record.claims.map(one => `  ${one.key}: ${one.outcome}. ${one.scope}`)];
}

/* What to print, for these arguments. */
function answer(args) {
  const text = { type: 'string' };
  const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { archive: text, out: text, verify: text, report: { ...text, multiple: true }, sbom: text, image: text } });
  const { archive, out, verify: file, report = [], sbom, image } = values;
  if (!archive && Object.keys(values).length) throw new Error('--archive names what was built: without it the other files are of nothing');
  if (archive && Boolean(out) === Boolean(file)) throw new Error('--archive takes --out <file>, to make a record, or --verify <record>, to work one out again');
  if (file && positionals.length) throw new Error('--verify takes no typed word: what was typed is in the record');
  const typed = readArguments(positionals);
  const given = { archive, reports: readReports(report), sbom, image };
  /* A tree that was changed since is not the one its commit names. */
  if (git(ROOT, 'status', '--porcelain', '--untracked-files=no')) throw new Error('The checkout has changes that no commit holds, so no commit says what was checked');
  if (!archive) return [JSON.stringify(recordOf(ROOT, typed), null, 2)];
  if (out) return writeBuild(out, recordOfBuild(ROOT, { ...given, ...typed }), path.basename(archive));
  const beside = statementPath(file);
  const { other, unseen } = verify(ROOT, { record: readJson(file), statement: fs.existsSync(beside) ? readJson(beside) : null }, given);
  if (other.length) throw new Error(['The record is not what these files give:', ...other.map(one => `  ${one}`)].join('\n'));
  return ['The record is what these files give, each part and each result.', 'What none of them shows:', ...unseen.map(one => `  ${one}`)];
}

if (require.main === module) {
  try {
    process.stdout.write(`${answer(process.argv.slice(2)).join('\n')}\n`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { CHECKS, makerOf, readArguments, readReports, recordOf, recordOfBuild, statementOf, verify };
