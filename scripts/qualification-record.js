'use strict';

/*
 * A qualification record of this repository (NX-7, ADR-127): what a build of it is made of, and what was checked of it.
 * The owner adds it on the workspace's Assurance page, where each result is asked about again when something it rests on
 * changes. This asks nobody and changes nothing.
 *
 * From what a build left behind:
 *
 *   node scripts/qualification-record.js --archive <zip> --out <record> [--report <check>=<file>]... [--sbom <file>] [--image <name>]
 *        [--repository <GitHub's number>:<owner>/<name>] [--sign <file with a private key>]
 *   node scripts/qualification-record.js --archive <zip> --verify <record> [the same files] [--key <file with a public key>]
 *
 * What a check came to is taken from its report alone, and only from one that is of this archive and comes to its own hash
 * where it has one, which is of everything but when the run was and how long it took. What such a report does not hold is
 * not known, and the result says so. A check without one is not claimed, since the newest word on a check takes the place
 * of what was said before, and nobody checked it: its part says why. A run says which archive it is of by
 * NV_STAGING_SUBJECT_SHA256: the program matrix (npm run test:runtime:matrix) for server.tests, and Playwright's JSON
 * (npm run test:e2e:evidence) for web.pages. The reports of one record end within a day of each other. Every part says
 * where it was read, and none is taken for another: what is declared, what that was resolved to, what is installed, which
 * only an image can show, and what is deployed, which nobody looks at here.
 *
 * Beside the record stands an in-toto Statement of it: of the archive, of the commit, and of which repository, which a run
 * of GitHub Actions knows and anybody else names. --verify makes both again from the same files and names whatever differs.
 * A record names the commit it was made at, so no commit can hold its own: it is not written into the checkout.
 *
 * --sign signs the statement as well, by a key of Ed25519 or of ECDSA on P-256 or P-384, into an envelope (DSSE) beside the two. The
 * owner adds that in the place of the record, and it is told by the signer's name where the service's operator trusts the
 * key (docs/operations/DEPLOY_VPS.md). The key is read where it is, made nowhere here and never printed: what is printed is
 * its id, the SHA-256 of its public half. --verify with that half shows that the envelope was signed by it.
 *
 * Or as whoever ran the checks says, printed, and marked as typed in each result:
 *
 *   node scripts/qualification-record.js server.tests=pass native.tests=pass web.pages=pass > record.json
 *   node scripts/qualification-record.js deployed=26.15.1 > deployed.json
 *
 * A check that is not named is then not claimed. What is deployed is said to be not observed unless `deployed` gives the
 * version of Node that somebody saw there. Run it with the runtime that made the checks, on the commit they were made of.
 * Somebody's word stands in no build's record: it is under a policy of its own, which can be taken back alone.
 */
const { execFileSync, spawnSync } = require('node:child_process');
const { createHash, createPrivateKey, createPublicKey, randomUUID, sign, verify: isSignedBy } = require('node:crypto');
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
/* The most that git or an image says in one answer, how long an image may take and what it may use, and the longest the service reads of where a part was found. */
const MOST_SAID = 64 * 1024 * 1024;
const IMAGE_MS = 120_000;
const IMAGE_BOUNDS = Object.freeze(['--memory', '1g', '--pids-limit', '64']);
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

/*
 * The archive's digest, once each file in it is held to the commit's: that it is a build of this commit is seen, and not
 * supposed. What is hashed, listed and unpacked is one copy under a name of its own, since unzip reads a name as a pattern.
 */
function subjectOf(archive, files) {
  const beside = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-qualification-'));
  const [copy, unpacked] = ['archive.zip', 'unpacked'].map(name => path.join(beside, name));
  try {
    fs.copyFileSync(archive, copy);
    const { rootName } = inventoryArchive(copy);
    runCommand('unzip', ['-q', copy, '-d', unpacked], { label: 'archive extraction' });
    const held = filesOf(path.join(unpacked, rootName));
    const other = [...files.keys(), ...Object.keys(held)].find(file => files.get(file) !== held[file]);
    if (other) throw new Error(`The archive is not of the commit checked out here: ${other} is not the same in both`);
    return hashFile(copy);
  } finally {
    fs.rmSync(beside, { recursive: true, force: true });
  }
}

const unknown = said => ({ outcome: 'unknown', said });
/* Why nothing is taken from a report. */
const useless = why => ({ why });
const ofAnother = named => useless(named ? `it is of another archive, sha256:${named.slice(0, 7)}` : 'it does not say which archive it is of');
/* What one thing did that ran more than once: the worst of it. */
const WORST = Object.freeze(['failed', 'missing', 'skipped', 'passed']);
const worstOf = did => WORST.find(word => did.includes(word)) ?? 'missing';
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
  if (sha256(stableJson(core)) !== reportHash) return useless('it does not come to its own hash');
  if (report.subjectHash !== subject) return ofAnother(report.subjectHash);
  const programs = [...files.keys()].filter(file => /^test\/[^/]+\.test\.js$/.test(file));
  const runs = Map.groupBy(tests, test => test.path);
  const did = { pass: 'passed', fail: 'failed', blocked: 'skipped' };
  const [ended, node] = [Date.parse(generatedAt), report.nodeVersion.replace(/^v/, '')];
  /* It runs one program after another, so it began before its end by what they took. */
  return {
    ...judged(programs.map(program => worstOf((runs.get(program) ?? []).map(({ status }) => did[status] ?? 'missing')))),
    nodes: [node], version: node, ended, began: ended - tests.reduce((ms, test) => ms + test.durationMs, 0)
  };
}

/* What a run of a page's test did: it passed, failed, was skipped as not for that device, or never came to an end. */
function didOf({ status, expectedStatus }) {
  if (status === 'expected' && expectedStatus === 'passed') return 'passed';
  if (status === 'skipped' && expectedStatus === 'skipped') return 'skipped';
  return status === 'unexpected' || status === 'flaky' ? 'failed' : 'missing';
}

/*
 * Playwright's own report: it names the archive (playwright.config.js), and each test that the commit has of the pages is
 * in it, by its line, and ran on both devices or on the one it is for. One that was merged from slices has the settings of
 * the last of them, and the projects of each: so the archive and the runtime are asked of every project.
 */
function readPages({ config, suites, errors, stats }, { subject, pages }) {
  const slices = config.projects.map(({ metadata }) => metadata);
  const other = slices.find(({ subjectHash }) => subjectHash !== subject);
  if (other || !slices.length) return ofAnother(other?.subjectHash);
  const specsOf = suite => [...suite.specs, ...(suite.suites ?? []).flatMap(specsOf)];
  const specs = suites.filter(suite => suite.file === path.basename(PAGES)).flatMap(specsOf);
  const written = pages.split('\n').map((text, at) => ({ text, line: at + 1 })).filter(({ text }) => /^\s*test\(/.test(text));
  const lost = written.filter(one => !specs.some(({ line }) => line === one.line));
  const did = [...Map.groupBy(specs, ({ line, title }) => `${line} ${title}`).values()].map(same => {
    const runs = same.flatMap(({ tests }) => tests);
    return DEVICES.map(device => worstOf(runs.filter(run => run.projectName === device).map(didOf)));
  });
  const came = judged([...lost.map(() => 'missing'), ...did.map(both => ['failed', 'missing', 'passed', 'skipped'].find(word => both.includes(word)))]);
  const alone = did.filter(both => both.includes('skipped')).length;
  if (came.outcome === 'pass' && alone) came.said = `All ${did.length} passed, ${alone} of them on one of the two alone.`;
  /* A title that is put together is one of a loop's: "test(`made for ${name}`" stands in one line and makes many. */
  const isLooped = written.some(({ text }) => /^\s*test\(`[^`]*\$\{/.test(text));
  const said = [[isLooped, 'The commit has a test that is made in a loop, and how many those are is not known here.'], [errors.length > 0, 'Its run ended with an error of its own.']].find(([is]) => is)?.[1];
  const began = Date.parse(stats.startTime);
  return {
    ...(came.outcome !== 'fail' && said ? unknown(said) : came),
    nodes: [...new Set(slices.map(({ nodeVersion }) => nodeVersion.replace(/^v/, '')))], version: config.version, began, ended: began + Math.round(stats.duration)
  };
}

/* A report as it was given: its digest, whatever it holds; and what it shows, when it was made and on what, or why nothing is taken from it. */
function reportOf(key, file, known) {
  const bytes = fs.readFileSync(file);
  try {
    const shown = CHECKS[key].read(JSON.parse(bytes), known);
    if (!shown.why && !(shown.began <= shown.ended)) throw new TypeError('its times are none');
    return { digest: digest(bytes), ...shown };
  } catch {
    return { digest: digest(bytes), ...useless('it cannot be read whole: it was cut short, or it is none') };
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
  return { node: process.versions.node, files: list('.', ['node_modules', 'bin']), packages: packages('node_modules'), programs: Object.fromEntries(programs) };
}

/* An image says what is in it, in this form; anything else that it says is not read. */
const isText = value => typeof value === 'string';
const isMap = value => Object.prototype.toString.call(value) === '[object Object]' && Object.values(value).every(isText);
function insideOf(said) {
  const { node, files, packages, programs } = JSON.parse(said);
  const isWhole = /^\d+\.\d+\.\d+$/.test(node) && isMap(files) && isMap(programs) && Array.isArray(packages) && packages.every(one => Array.isArray(one) && one.length === 2 && one.every(isText));
  if (!isWhole) throw new TypeError('the image does not answer as it was asked');
  return { node, files, packages, programs };
}

/*
 * The image, asked without a network, a capability or a place to write, and ended when its time is over; or why nothing is
 * known of it. What Docker says of a failure goes to whoever runs this, and not into the record.
 */
function lookInto(image, files, imageMs) {
  if (!image) return { why: 'an archive of sources has nothing installed, and no image was given' };
  const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', maxBuffer: MOST_SAID, timeout: imageMs, killSignal: 'SIGKILL', stdio: ['ignore', 'pipe', 'inherit'] });
  const name = `nv-qualification-${randomUUID()}`;
  try {
    const id = docker('image', 'inspect', '--format', '{{.Id}}', image).trim();
    const inside = insideOf(docker('run', '--rm', '--name', name, '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', ...IMAGE_BOUNDS,
      '--entrypoint', 'node', id, '-e', `process.stdout.write(JSON.stringify((${lookAround})(${filesOf})))`));
    const [pages, sources] = [true, false].map(isPage => Object.entries(inside.files).filter(([file]) => file.startsWith('dist/') === isPage));
    /* An image that holds none of the commit's files holds none that differs either, so what each one of it starts from is asked for. */
    const held = Object.fromEntries(sources);
    const other = ['package.json', 'scripts/genesis-host.js', ...Object.keys(held)].find(file => held[file] !== files.get(file));
    return other ? { why: `the image given holds another source than the commit: ${other}`.slice(0, LONGEST_FOUND) } : { ...inside, id, pages, sources };
  } catch {
    return { why: 'the image given could not be run here' };
  } finally {
    /* One whose time was over goes on without its client. */
    spawnSync('docker', ['rm', '-f', name], { stdio: 'ignore', timeout: IMAGE_MS });
  }
}

const listDigest = pairs => (pairs.length ? digest(pairs.map(([name, version]) => `${name}@${version}\n`).sort().join('')) : null);
/* What is installed, as the image says of itself; or, of each part, that nobody saw it, and why. */
function installedParts(image, { root, files, product, imageMs }) {
  const { why, id, node, packages = [], programs = {}, pages = [], sources = [] } = lookInto(image, files, imageMs);
  const part = (named, version, foundIn) => ({ ...INSTALLED, ...named, version: version ?? null, foundIn: why ?? foundIn.slice(0, LONGEST_FOUND) });
  const locked = JSON.parse(fileAt(root, 'package-lock.json') ?? '{}').packages ?? {};
  const moved = packages.filter(([at, version]) => locked[at]?.version !== version).length;
  const all = Object.entries(programs);
  return [
    part({ kind: 'image', name: product }, id, `docker image inspect; each source file it starts beside is the commit's, it leaves out ${files.size - sources.length} of the commit's ${files.size}, and nothing outside that folder was looked at`),
    part({}, node, 'the image\'s own Node, run without a network'),
    part({ kind: 'artifact', name: PROGRAM }, programs[PROGRAM], programs[PROGRAM] ? 'bin/ in the image' : 'bin/ in the image does not have it'),
    part({ kind: 'programs', name: 'bin' }, listDigest(all), `${all.length} in bin/ of the image, held to nothing: ${all.map(([name]) => name).join(', ')}`),
    part({ kind: 'pages', name: 'dist' }, listDigest(pages), `${pages.length} ${pages.length === 1 ? 'file' : 'files'} in dist/ of the image, held to nothing: what was built from the sources is not worked out again here`),
    part({ kind: 'packages', name: 'node_modules' }, listDigest(packages), `${packages.length} packages in the image by their own package.json; ${moved ? `${moved} are not as` : 'each is as'} package-lock.json has it`)
  ];
}

/* Whether a report is of the time that a record is of: an older one would be dated by the newest beside it, and take the place of what was seen in between. */
const isInTime = (report, ended) => !report.why && ended - report.ended <= DAY_MS;
/* Each check of a build that has a report, by what that shows. */
function claimsOf(root, { shown, ended }) {
  return [...shown].filter(([, report]) => isInTime(report, ended)).map(([key, report]) => {
    const { outcome, said, version } = report, check = CHECKS[key], runner = fileAt(root, check.runner);
    /* Fresh from the end of its own run. */
    const freshDays = FRESH_DAYS - Math.ceil((ended - report.ended) / DAY_MS);
    return claim(key, check, { scope: `${check.whole ?? check.scope} ${said}`, outcome, freshDays, engine: { name: check.engine, version, digest: runner && sha256(runner) } });
  });
}
/* The report of each check: the file that was given as it, and what was made of that; or that there is none. */
function reportParts({ shown, ended }) {
  return Object.keys(CHECKS).map(key => {
    const report = shown.get(key);
    const part = (version, foundIn) => ({ layer: 'resolved', kind: 'report', name: key, version, foundIn });
    if (!report) return part(null, CHECKS[key].read ? 'no report of it was given' : `${CHECKS[key].engine} leaves no report that is read here`);
    if (report.why) return part(report.digest, `the file given as its report, of which nothing is taken: ${report.why}`);
    const said = `the file given as its report, which says that it ended ${moment(report.ended)}`;
    return part(report.digest, isInTime(report, ended) ? said : `${said}, more than a day before the newest: a record of its own can hold it`);
  });
}

/* The record of a build of the commit checked out at `root`, and when its checks began and ended. */
function recordOfBuild(root, { archive, reports = {}, sbom = null, image = null, imageMs = IMAGE_MS, madeAt = new Date().toISOString() }) {
  const [revision, files, parts] = [git(root, 'rev-parse', 'HEAD'), filesAt(root), partsOf(root)];
  const subject = subjectOf(archive, files);
  const { name: product, version: release } = JSON.parse(fileAt(root, 'package.json'));
  const known = { subject, files, pages: String(fileAt(root, PAGES) ?? '') };
  /* In the order of the checks, however they were given. */
  const order = Object.keys(CHECKS);
  const shown = new Map(Object.entries(reports).map(([key, file]) => [key, reportOf(key, file, known)]).sort(([one], [other]) => order.indexOf(one) - order.indexOf(other)));
  const read = [...shown.values()].filter(one => !one.why);
  const ended = read.length ? Math.max(...read.map(one => one.ended)) : null;
  const own = read.filter(one => isInTime(one, ended));
  const began = own.length ? Math.min(...own.map(one => one.began)) : null;
  const nodes = [...new Set(own.flatMap(one => one.nodes))].sort();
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
      ...reportParts({ shown, ended }),
      ...installedParts(image, { root, files, product, imageMs }),
      deployedPart(null)
    ],
    claims: [...claimsOf(root, { shown, ended }), deployedClaim(null, node)]
  };
  return { record, began, ended };
}

/* ---- The same as an in-toto Statement ---- */

/* The name of the predicate's type. Nothing is served there. */
const PREDICATE = 'https://nebulavisory.com/qualification/v1';
/* Each is a question of its own, and the answer to one is none to another. */
const NOT_SHOWN = Object.freeze({
  authenticity: 'By itself this statement proves nothing about who wrote it, nor that it is as it was written: a signature over it does, to whoever trusts that key. Who made it is what the machine it was made on said of itself.',
  authorization: 'It does not say that anybody allowed this archive to be released, or to be run anywhere.',
  truth: 'Its digests can be worked out again from the same files. What a check came to, and when it ran, is the word of its report, or of whoever typed it.',
  provenance: 'It says what was checked of the archive, and not how that was built. No SLSA build level is claimed, and none is reached.'
});

/* Who made it, by what the environment says: a run of GitHub Actions by its number and attempt, or whoever ran this. */
function makerOf(env) {
  const run = [env.GITHUB_RUN_ID, env.GITHUB_RUN_ATTEMPT];
  return run.every(number => /^\d{1,20}$/.test(number ?? '')) ? { madeBy: 'a CI run', invocationId: `github-actions/${run.join('/')}` } : { madeBy: 'a local build', invocationId: null };
}

/* Which repository it is of: by GitHub's number, since another may have its name tomorrow, and by that name, for people. None where they are not such. */
const repositoryOf = (id, name) => (/^[1-9]\d{0,15}$/.test(id) && /^[\w.-]{1,100}\/[\w.-]{1,100}$/.test(name) ? { provider: 'github', id: Number(id), name } : null);

/* A moment as in-toto and SLSA write it, to the second. */
const moment = ms => (ms === null ? null : new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z'));
/* `startedOn`, `finishedOn` and `invocationId` are SLSA's names; the first two are of the checks. */
const statementOf = ({ record, began, ended }, name, { madeBy, invocationId }, repository = null) => ({
  _type: 'https://in-toto.io/Statement/v1',
  subject: [{ name, digest: { sha256: record.artifact.replace('sha256:', '') } }, { name: repository?.name ?? 'source', digest: { gitCommit: record.revision } }],
  predicateType: PREDICATE,
  predicate: { madeBy, invocationId, startedOn: moment(began), finishedOn: moment(ended), notShown: NOT_SHOWN, repository, record }
});
/* What stands beside a record: its statement, and that in its envelope. */
const beside = (file, what) => file.replace(/(?:\.json)?$/, `.${what}.json`);

/* ---- And signed ---- */

const PAYLOAD_TYPE = 'application/vnd.in-toto+json';
/* What DSSE has signed: the type and the text, each after its length, so that neither can be read as a part of the other. */
const encoded = payload => Buffer.concat([Buffer.from(`DSSEv1 ${PAYLOAD_TYPE.length} ${PAYLOAD_TYPE} ${payload.length} `), payload]);
/* The digest that a key signs by, of the kinds that the service reads: P-256, P-384, and Ed25519, which has its own. */
const DIGESTS = new Map([['prime256v1', 'sha256'], ['secp384r1', 'sha384']]);
function digestOf(key) {
  if (key.asymmetricKeyType === 'ed25519') return null;
  const digest = DIGESTS.get(key.asymmetricKeyDetails.namedCurve);
  if (!digest) throw new Error(`A key of ${key.asymmetricKeyType} is not read here: one of Ed25519 is, or of ECDSA on P-256 or P-384`);
  return digest;
}
/* A key is known by the SHA-256 of its public half, as the service works it out. */
const keyId = key => sha256((key.type === 'private' ? createPublicKey(key) : key).export({ type: 'spki', format: 'der' }));
function keyIn(file, read, what) {
  try {
    return read(fs.readFileSync(file));
  } catch (cause) {
    throw new Error(`${file} holds no ${what} key that can be read: ${cause.message}`, { cause });
  }
}

/* The statement in an envelope (DSSE) that this private key signs. */
function envelopeOf(statement, key) {
  const payload = Buffer.from(JSON.stringify(statement));
  const signature = { keyid: keyId(key), sig: sign(digestOf(key), encoded(payload), key).toString('base64') };
  return { payloadType: PAYLOAD_TYPE, payload: payload.toString('base64'), signatures: [signature] };
}

/* The statement that an envelope holds, if the other half of this public key signed it: none of it is read before that is known. */
function opened(envelope, key) {
  const { payloadType, payload, signatures } = envelope ?? {};
  const text = Buffer.from(String(payload), 'base64');
  const isBy = one => isSignedBy(digestOf(key), encoded(text), key, Buffer.from(String(one?.sig), 'base64'));
  return payloadType === PAYLOAD_TYPE && Array.isArray(signatures) && signatures.some(isBy) ? JSON.parse(text) : null;
}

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
  const again = recordOfBuild(root, { ...given, madeAt: record.observedAt });
  /* Who made it is worked out from the run it names, so a word that no maker would write is seen. */
  const [, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT] = /^github-actions\/(\d+)\/(\d+)$/.exec(statement?.predicate?.invocationId) ?? [];
  const maker = makerOf({ GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT });
  const repository = repositoryOf(statement?.predicate?.repository?.id, statement?.predicate?.repository?.name);
  /* What differs in the record is told of the record alone where its statement holds the same. */
  const held = isSame(statement?.predicate?.record, record) ? record : again.record;
  const stated = statementOf({ ...again, record: held }, path.basename(given.archive), maker, repository);
  return {
    other: [...differences('record', record, again.record), ...(statement ? differences('statement', statement, stated) : [])],
    unseen: [
      ...(again.ended === null ? ['when it was made, which no report says'] : []),
      ...(statement ? [
        `who made it, which by its statement was ${[maker.madeBy, maker.invocationId].filter(Boolean).join(', ')}`,
        `which repository it is of, which ${repository ? `by its statement is GitHub's ${repository.id}, ${repository.name}` : 'its statement does not say'}`
      ] : ['its statement, which is not beside it'])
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

/* Writes the record, its statement and, by a key, that in its envelope, over nothing that is there, and never into the checkout. */
function writeBuild(out, made, statement, key) {
  const folder = fs.realpathSync(path.dirname(path.resolve(out)));
  if (!path.relative(fs.realpathSync(ROOT), folder).startsWith('..')) throw new Error('A record is not kept in the repository that it is of: --out is a file outside the checkout');
  const all = [[out, made.record], [beside(out, 'statement'), statement], ...(key ? [[beside(out, 'envelope'), envelopeOf(statement, key)]] : [])];
  const there = all.find(([file]) => fs.existsSync(file));
  if (there) throw new Error(`${there[0]} is there already, and is not written over`);
  all.forEach(([file, one]) => fs.writeFileSync(file, `${JSON.stringify(one, null, 2)}\n`, { flag: 'wx', mode: 0o600 }));
  return [
    `Wrote ${all.map(([file]) => file).join(' and ')}, of the archive ${made.record.artifact} at the commit ${made.record.revision}.`,
    ...(key ? [`Signed by the key ${keyId(key)}, for GitHub's repository ${statement.predicate.repository.id}, ${statement.predicate.repository.name}.`] : []),
    ...made.record.claims.map(one => `  ${one.key}: ${one.outcome}. ${one.scope}`)
  ];
}

/* The repository that is named, or that a run of GitHub Actions says that it is of. */
function namedRepository(word, env) {
  if (word === undefined) return repositoryOf(env.GITHUB_REPOSITORY_ID, env.GITHUB_REPOSITORY);
  const [id, ...name] = word.split(':');
  const named = repositoryOf(id, name.join(':'));
  if (!named) throw new Error(`--repository ${word} is not <GitHub's number>:<owner>/<name>`);
  return named;
}

/* What stands beside a record, worked out again; and by whose key its envelope was signed, where the public half of that is given. */
function verified(file, key, given) {
  const [of, enclosing] = ['statement', 'envelope'].map(what => beside(file, what)).map(one => (fs.existsSync(one) ? readJson(one) : null));
  if (key && !enclosing) throw new Error(`--key shows who signed ${beside(file, 'envelope')}, which is not there`);
  const inside = key && opened(enclosing, key);
  if (key && !inside) throw new Error(`${beside(file, 'envelope')} was not signed by the key ${keyId(key)}, or was changed since: nothing in it is read`);
  const { other, unseen } = verify(ROOT, { record: readJson(file), statement: inside || of }, given);
  if (inside && of) other.push(...differences('the statement beside its envelope', of, inside));
  if (other.length) throw new Error(['The record is not what these files give:', ...other.map(one => `  ${one}`)].join('\n'));
  if (enclosing && !key) unseen.push('who signed its envelope, which a public key shows: --key');
  return [
    'The record is what these files give, each part and each result.',
    ...(key ? [`The key ${keyId(key)} signed it, and nobody changed it since. Whose key that is, no file here says.`] : []),
    'What none of them shows:', ...unseen.map(one => `  ${one}`)
  ];
}

/* What to print, for these arguments. */
function answer(args) {
  const text = { type: 'string' };
  const { values, positionals } = parseArgs({
    args, allowPositionals: true,
    options: { archive: text, out: text, verify: text, report: { ...text, multiple: true }, sbom: text, image: text, repository: text, sign: text, key: text }
  });
  const { archive, out, verify: file, report = [], sbom, image } = values;
  if (!archive && Object.keys(values).length) throw new Error('--archive names what was built: without it the other files are of nothing');
  if (archive && Boolean(out) === Boolean(file)) throw new Error('--archive takes --out <file>, to make a record, or --verify <record>, to work one out again');
  if (file ? values.sign ?? values.repository : values.key) throw new Error('--repository and --sign are of a record that is made, and --key of one that is worked out again');
  if (archive && positionals.length) throw new Error('--archive takes no typed word: what somebody says is a record of its own, made without it');
  const typed = readArguments(positionals);
  const given = { archive, reports: readReports(report), sbom, image };
  /* A tree that was changed since is not the one its commit names. */
  if (git(ROOT, 'status', '--porcelain', '--untracked-files=no')) throw new Error('The checkout has changes that no commit holds, so no commit says what was checked');
  if (!archive) return [JSON.stringify(recordOf(ROOT, typed), null, 2)];
  if (file) return verified(file, values.key && keyIn(values.key, createPublicKey, 'public'), given);
  const [repository, key] = [namedRepository(values.repository, process.env), values.sign && keyIn(values.sign, createPrivateKey, 'private')];
  if (key && !repository) throw new Error('--sign needs to know which repository the build is of: --repository <GitHub\'s number>:<owner>/<name>');
  const made = recordOfBuild(ROOT, given);
  return writeBuild(out, made, statementOf(made, path.basename(archive), makerOf(process.env), repository), key);
}

if (require.main === module) {
  try {
    process.stdout.write(`${answer(process.argv.slice(2)).join('\n')}\n`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { CHECKS, envelopeOf, keyId, makerOf, opened, readArguments, readReports, recordOf, recordOfBuild, statementOf, verify };
