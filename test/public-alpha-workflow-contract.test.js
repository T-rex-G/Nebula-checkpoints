'use strict';

/*
 * The two workflows, read as text: the qualification of a candidate
 * (.github/workflows/public-alpha-alpha17.yml) and, where the two must agree,
 * the main one (ci.yml). What each job owes the run is
 * test/aggregate-gate.test.js's; here is how each does its work: on a pinned
 * runner, with pinned actions, from a full history, with its browsers and its
 * database, and with nothing GitHub fills in written into a script.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const workflowPath = path.join(__dirname, '..', '.github', 'workflows', 'public-alpha-alpha17.yml');
const workflow = fs.readFileSync(workflowPath, 'utf8');
const ciWorkflow = fs.readFileSync(path.join(path.dirname(workflowPath), 'ci.yml'), 'utf8');

function remoteActionReferences(source) {
  return [...source.matchAll(/^\s*(?:-\s*)?uses:\s*([^\s#]+)(?:\s+#.*)?$/gm)]
    .map(match => match[1])
    .filter(reference => !reference.startsWith('./'));
}

function assertImmutableActionReference(reference, workflowName) {
  if (reference.startsWith('docker://')) {
    assert.match(
      reference,
      /^docker:\/\/[^\s@]+@sha256:[0-9a-f]{64}$/,
      `${workflowName} Docker action ${reference} must use an immutable SHA-256 digest`
    );
    return;
  }
  const separator = reference.lastIndexOf('@');
  assert(separator > 0, `${workflowName} remote action ${reference} must include a ref`);
  assert.match(
    reference.slice(separator + 1),
    /^[0-9a-f]{40}$/,
    `${workflowName} remote action ${reference} must use a full immutable commit SHA`
  );
}

for (const name of fs.readdirSync(path.dirname(workflowPath))) {
  const source = fs.readFileSync(path.join(path.dirname(workflowPath), name), 'utf8');
  for (const reference of remoteActionReferences(source)) {
    assertImmutableActionReference(reference, name);
  }
  /*
   * Checked without parsing the workflow.
   *
   * Three consecutive reviews found a valid YAML spelling that the previous
   * step-parser skipped -- a named step, then a bare dash, then a comment after
   * the dash -- and each time the contract reported a pass it had never made.
   * The lesson is not to parse better; a fourth regular expression still owes
   * flow mappings, quoted keys, anchors and block scalars. It is to assert a
   * property that does not depend on where a step begins.
   *
   * Two facts give that property. actions/checkout defaults persist-credentials
   * to true, so an omitted setting is the dangerous state, not a neutral one --
   * which the count catches. And every setting present must read false, which
   * the value check catches. No layout can satisfy both while leaving a
   * checkout persisting credentials.
   *
   * What it deliberately does not prove: which false belongs to which checkout.
   * Two on one step and none on another would pass. That limit is visible in
   * four lines, which is the whole point -- the parser's limits were invisible
   * and surprised us three times.
   */
  const checkouts = source.match(/uses:[ \t]*actions\/checkout@/g) || [];
  const persistSettings = [...source.matchAll(/persist-credentials:[ \t]*(\S*)/g)];
  for (const [, value] of persistSettings) {
    assert.strictEqual(value, 'false',
      `${name} must never set persist-credentials to anything but false`);
  }
  assert.strictEqual(persistSettings.length, checkouts.length,
    `${name} must set persist-credentials: false on every checkout, including omitted ones`);
}
assert.doesNotThrow(() => assertImmutableActionReference(
  `docker://example.invalid/qualifier@sha256:${'a'.repeat(64)}`,
  'fixture'
));
assert.throws(
  () => assertImmutableActionReference('docker://example.invalid/qualifier:latest', 'fixture'),
  /immutable SHA-256 digest/i
);

assert(/^on:\n(?:[\s\S]*\n)?  pull_request:/m.test(workflow), 'pull_request trigger is required');
assert(/^  workflow_dispatch:/m.test(workflow), 'workflow_dispatch trigger is required');
assert(!/^\s{2}push:/m.test(workflow), 'qualification must not run on push');
assert(/^permissions:\n  contents: read$/m.test(workflow), 'default permissions must be contents: read');
assert(/node-version:\s*['"]?26\.15\.1['"]?/m.test(workflow), 'exact Node 26.15.1 setup is required');
assert(!/group:[^\n]*github\.run_id/.test(workflow), 'a run-unique concurrency group would end no older run');
/* A newer head ends the older one's run, on its first attempt alone. */
const cancels = text => (/^concurrency:\n(?:  .*\n)*?  cancel-in-progress: (.*)$/m.exec(text) || [])[1];
assert.strictEqual(cancels(workflow), '${{ github.run_attempt == 1 }}');
assert.strictEqual((workflow.match(/^ *cancel-in-progress:/gm) || []).length, 1, 'no job has a group of its own that could end another');
/* Its longest job is bounded above what a slow runner needs (121 minutes, by 1.4) and below GitHub's 360. */
const automatedMinutes = Number((/^  automated:\n(?:    .*\n)*?    timeout-minutes: (\d+)$/m.exec(workflow) || [])[1]);
assert(automatedMinutes >= 170 && automatedMinutes <= 240, `automated is bounded: ${automatedMinutes} minutes`);
/*
 * The claim is "every job", so count every job rather than a number that has
 * to be edited each time one is added -- a hardcoded 6 fails on a new job that
 * pins the runner correctly, and would keep passing if someone swapped one of
 * the six for a different image while adding a seventh on ubuntu-24.04.
 */
const runnerPins = workflow.match(/^\s*runs-on:\s*\S+/gm) || [];
assert.strictEqual(runnerPins.length, 3, `the candidate, the browser slices and the gate, found ${runnerPins.length} jobs`);
assert(
  runnerPins.every(line => /runs-on:\s*ubuntu-24\.04$/.test(line.trim())),
  `every job must pin ubuntu-24.04, found: ${runnerPins.map(l => l.trim()).join(', ')}`
);
const actionPins = {
  'actions/checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1',
  'actions/setup-node': '8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce',
  'actions/upload-artifact': 'cf430e030ddbb5b0abf93d22962f4752f3646cd9',
  'actions/cache/restore': '55cc8345863c7cc4c66a329aec7e433d2d1c52a9',
  'actions/cache/save': '55cc8345863c7cc4c66a329aec7e433d2d1c52a9'
};
for (const [action, commit] of Object.entries(actionPins)) {
  assert(workflow.includes(`uses: ${action}@${commit}`), `${action} must use its reviewed immutable commit`);
}
/* It qualifies what it checked out and nothing else: it takes no input, holds no credential, and acts on no deployment or provider. */
assert.doesNotMatch(workflow, /^ +inputs:|\$\{\{\s*(?:secrets|vars|inputs)\.|^ +environment:/m, 'the qualification reaches a target, a secret or an input');

function job(name) {
  const marker = `\n  ${name}:\n`;
  const start = workflow.indexOf(marker);
  assert(start >= 0, `missing workflow job ${name}`);
  const contentStart = start + marker.length;
  const remainder = workflow.slice(contentStart);
  const next = remainder.search(/^  [a-zA-Z0-9_-]+:\n/m);
  return next < 0 ? remainder : remainder.slice(0, next);
}

const automated = job('automated');
assert(
  new RegExp(`uses: actions/checkout@${actionPins['actions/checkout']}[\\s\\S]*?fetch-depth:\\s*0`).test(automated),
  'automated continuity verification requires a full-history checkout'
);
for (const command of [
  'npm ci',
  'node scripts/resume-work.js --require-clean --json',
  'npm run check:syntax',
  'npm run check:secrets',
  /*
   * The production gate runs through a script rather than `npm audit
   * --audit-level=high` directly. npm's exit code cannot tell "a high
   * advisory exists" apart from "I could not reach the registry", and CI
   * failed on the second while reporting the first. The script keeps the
   * high/critical threshold and adds the outcome npm has no way to express:
   * an audit that could not be obtained fails the build as unavailable
   * rather than passing as clean.
  */
  'node scripts/audit-production.js',
  'node scripts/audit-production.js --include-dev --json',
  'npm run test:runtime:matrix'
]) assert(automated.includes(command), `automated job omits ${command}`);
/*
 * The checkout browser matrix is not in this job any more, and that is the
 * contract rather than an omission. Measured, the two browser matrices were
 * 93.5% of this job -- 14m06s for the checkout one and 15m11s for
 * build-and-qualify -- and running them one after the other in a single job
 * meant neither could start until the other finished. The checkout matrix is
 * a sibling job now, asserted below. Both still run on every pull request.
 */
assert(
  !automated.includes('npm run test:e2e'),
  'the checkout browser matrix belongs in its own job, not in front of the qualifier'
);
assert(
  !automated.includes('npm audit --json >'),
  'development audit must not bypass the bounded three-state gate'
);
const qualificationDocsCheck = automated.indexOf('npm run docs:check');
const qualificationPackage = automated.indexOf('npm run package:release');
assert(
  qualificationDocsCheck >= 0 && qualificationDocsCheck < qualificationPackage,
  'qualification must check generated documentation before package creation'
);
const playwrightCacheBinding = automated.indexOf('PLAYWRIGHT_BROWSERS_PATH=%s');
const playwrightInstall = automated.indexOf('bash ci/install-browser.sh');
const browserInstaller = fs.readFileSync(path.join(__dirname, '..', 'ci', 'install-browser.sh'), 'utf8');
assert(browserInstaller.includes('npx playwright install "${browsers[@]}"') && browserInstaller.includes('browsers=(chromium)'),
  'browser provisioning must install the pinned browser and its system dependencies');
/*
 * The system packages are Playwright's own list, installed under bounds of the
 * script's: apt gives up on a silent connection, every step that only reads
 * the network has a wall clock and is retried, dpkg is never the step a retry
 * cuts short, and Playwright's dry run must then report nothing missing.
 */
assert(browserInstaller.includes('Acquire::http::Timeout') && browserInstaller.includes('Acquire::https::Timeout'), 'apt must give up on a silent mirror');
assert(/bounded \d+ \d+ sudo apt-get update/.test(browserInstaller), "the index refresh must be bounded and retried");
assert(/bounded \d+ \d+ sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --download-only "\$\{packages\[@\]\}"/.test(browserInstaller),
  'the packages must be fetched, bounded and retried, before dpkg installs them');
/* A package the cache put back is held to the signed index before apt, which asks only its name and size, may install it. */
const [refreshed, heldToIndex, fetched] = ['sudo apt-get update\n', '|| sudo rm -f -- "${kept}"\n', '--download-only "${packages[@]}"'].map(text => browserInstaller.indexOf(text));
assert(refreshed >= 0 && refreshed < heldToIndex && heldToIndex < fetched, 'kept packages must be held to the index between its refresh and the install');
assert(/npx playwright install-deps --dry-run "\$\{browsers\[@\]\}"\n$/.test(browserInstaller), "the install must end with Playwright's dry run reporting nothing missing");
assert(!browserInstaller.includes('install --with-deps "'), "apt must not run under Playwright's installer, which bounds nothing");
/*
 * The runner's unused third-party repositories are excluded by name before the
 * index refresh, Microsoft's with Google's: on 13 December Microsoft refused two
 * runners its signed index and the refresh failed every attempt. Exclusion is
 * all it is: no verification option is relaxed in either provisioning script.
 */
const exclusion = /^sudo rm -f ((?:[^\n]*\\\n)*[^\n]*)$/m.exec(browserInstaller.split('bounded 3')[0]);
for (const listed of ['google-chrome.list', 'google-chrome.sources', 'microsoft-prod.list', 'microsoft-prod.sources']) {
  assert(exclusion && exclusion[1].split(/\s+/).includes(`/etc/apt/sources.list.d/${listed}`),
    `the unused ${listed} must be excluded before the index refresh, in its one-line and its deb822 form`);
}
const postgresInstaller = fs.readFileSync(path.join(__dirname, '..', 'ci', 'install-postgres-client.sh'), 'utf8');
/*
 * Compared with case, punctuation and spacing folded away, so a command-line
 * flag (--allow-unauthenticated), its configuration key
 * (APT::Get::AllowUnauthenticated) and an apt.conf line all read the same.
 */
const folded = text => text.toLowerCase().replace(/[^a-z0-9=]/g, '');
for (const weakening of ['trusted=yes', 'allowinsecure', 'allowdowngradetoinsecure', 'allowunauthenticated', 'allowweak',
  'checkvaliduntil', 'forceyes', 'verifypeer', 'verifyhost', 'nocheckcertificate']) {
  assert(!folded(browserInstaller).includes(weakening) && !folded(postgresInstaller).includes(weakening),
    `provisioning must not relax apt verification (${weakening})`);
}
assert(/\n\s+pgdg_only="\$\(mktemp -d\)"\n\s+sudo apt-get update -qq --error-on=any \\\n\s+-o Dir::Etc::SourceList=\/etc\/apt\/sources\.list\.d\/nebulavisory-pgdg\.list \\\n\s+-o Dir::Etc::SourceParts="\$\{pgdg_only\}" -o APT::Get::List-Cleanup=0\n/.test(postgresInstaller),
  "the PostgreSQL client's refresh must read its own repository only (an empty parts directory), keep the other indexes, and fail on any error of its own");
assert(postgresInstaller.includes('B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8') && postgresInstaller.includes('signed-by=/etc/apt/keyrings/nebulavisory-pgdg.gpg'),
  "the PostgreSQL repository must stay pinned to its signing key's fingerprint");
assert(automated.includes('bash ci/install-browser.sh chromium webkit'), 'the extracted candidate must have both browsers of the suite');
assert(!browserInstaller.includes('PLAYWRIGHT_BROWSERS_PATH='),
  'browser provisioning must inherit the cache shared with extracted-candidate qualification');
/*
 * One cache, one matrix, in this job. The binding still has to precede the
 * install and the install still has to precede the qualifier, because the
 * qualifier runs the browser suite inside the extracted candidate and needs
 * the browser the install put in that cache.
 *
 * What is gone is the clause about *both* matrices sharing it. The checkout
 * matrix runs on a different runner now and installs its own browser -- 21
 * seconds, measured, per shard -- which is what a sibling job costs and what
 * buys the fourteen minutes.
 */
const extractedCandidateQualifier = automated.indexOf('node scripts/qualify-candidate-archive.js');
assert(
  playwrightCacheBinding >= 0 &&
    playwrightCacheBinding < playwrightInstall &&
    playwrightInstall < extractedCandidateQualifier,
  'the candidate qualifier needs a Playwright cache bound before the browser is installed'
);
/* WebKit is installed for a run of it. It once was installed here and used by nothing: the journey that had it went with the pages that it was of. */
const inWebkit = automated.indexOf('npm run test:webkit');
assert(inWebkit > playwrightInstall && inWebkit < extractedCandidateQualifier, 'the pages are opened in WebKit where it is installed');
const { projects: engines, webServer: ownServer } = require('../playwright.webkit.config.js');
assert.deepStrictEqual(engines.map(one => one.use.defaultBrowserType), ['webkit', 'webkit'], 'and nowhere in another browser in its place');
assert(ownServer && !ownServer.reuseExistingServer, 'on files that the run has built itself');

/*
 * The checkout browser matrix, as its own sharded job. Asserted here so that
 * deleting it, unsharding it, or letting the shard count drift from the matrix
 * fails a test rather than quietly halving what a green tick covers.
 */
const browserMatrix = job('browser-matrix');
const shardCommand = /npx playwright test --shard=\$\{\{\s*matrix\.shard\s*\}\}\/(\d+)/.exec(browserMatrix);
assert(shardCommand, 'the browser-matrix job must run the suite with an explicit shard');
const declaredShards = /shard:\s*\[([^\]]+)\]/.exec(browserMatrix);
assert(declaredShards, 'the browser-matrix job declares no shard matrix');
assert.strictEqual(
  declaredShards[1].split(',').length,
  Number(shardCommand[1]),
  `the matrix declares ${declaredShards[1].split(',').length} shards but the command splits into ${shardCommand[1]}`
);
assert(Number(shardCommand[1]) >= 2, 'the browser suite must be split across more than one runner');
assert(/fail-fast:\s*false/.test(browserMatrix),
  'one failing shard must not cancel the others, which is how you tell a local break from a general one');
assert(browserMatrix.includes('bash ci/install-browser.sh'),
  'the browser-matrix job provisions its own browser, having no cache to share');
/*
 * Every browser install sits inside the package cache (ci/browser-packages.sh):
 * restored into apt's archive before it, collected and saved after it whether
 * or not it finished, under a key for its own set of browsers. A slow mirror
 * then costs only what changed since the last run.
 */
const browserPackages = fs.readFileSync(path.join(__dirname, '..', 'ci', 'browser-packages.sh'), 'utf8');
assert(browserPackages.includes('APT::Keep-Downloaded-Packages "true";'), 'apt must keep what it downloads for the browsers');
assert(browserPackages.includes('apt-get autoclean'), 'versions the index no longer offers must not be kept');
for (const [label, source] of [['standard CI', ciWorkflow], ['the qualification workflow', workflow]]) {
  const jobs = source.slice(source.indexOf('\njobs:\n')).split(/^  (?=[a-zA-Z0-9_-]+:\n)/m).slice(1);
  const installing = jobs.filter(text => text.includes('bash ci/install-browser.sh'));
  assert.strictEqual(installing.length, 2, `${label} installs browsers in two jobs`);
  for (const text of installing) {
    const name = text.slice(0, text.indexOf(':'));
    const set = /bash ci\/install-browser\.sh chromium webkit\n/.test(text) ? 'chromium-webkit' : 'chromium';
    const order = [
      'uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9',
      `key: browser-packages-ubuntu-24.04-${set}.\n`,
      'bash ci/browser-packages.sh restore "${RUNNER_TEMP}/browser-packages"',
      'bash ci/install-browser.sh',
      `bash ci/browser-packages.sh collect "\${RUNNER_TEMP}/browser-packages" browser-packages-ubuntu-24.04-${set}.\n`,
      'uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9'
    ].map(marker => text.indexOf(marker));
    assert(order.every((at, i) => at >= 0 && (i === 0 || at > order[i - 1])),
      `${label} ${name}: the browser install must sit between the package cache's restore and its keeping`);
    const collect = text.slice(text.lastIndexOf('- name:', order[4]), order[4]);
    assert(/if: always\(\)/.test(collect), `${label} ${name}: packages must be collected even when the install fails`);
  }
}
assert(
  automated.includes('playwright_browsers="${RUNNER_TEMP}/ms-playwright"') &&
    automated.includes('>> "${GITHUB_ENV}"'),
  'the automated job must persist an absolute runner-temp Playwright cache for subsequent isolated steps'
);
assert((automated.match(/npm run package:release/g) || []).length >= 2, 'candidate must be built twice');
assert(automated.includes('cmp '), 'double package bytes must be compared');
assert(
  automated.includes('node scripts/qualify-candidate-archive.js'),
  'the extracted candidate must own the qualification matrix execution'
);
for (const argument of [
  '--browser-report', '--evidence', '--source-commit', '--origin-id'
]) assert(automated.includes(argument), `candidate qualifier must bind ${argument}`);
assert(automated.includes('automated.json'), 'the exact candidate must emit an automated evidence envelope');
assert(
  !/NV_STAGING_SUBJECT_SHA256="\$\{subject_sha256\}" npm run test:public-alpha:matrix/.test(automated),
  'the checkout must not run the packaged-candidate matrix'
);

/*
 * A program that needs a service must have that service wherever it is run.
 *
 * The migration test applies the migrations to a real PostgreSQL. It was wired
 * into ci.yml, which provides one, and taught to the package contract as an
 * externally gated program -- and then the runtime matrix, which is a third
 * and independent discovery of every test program, ran it here without a
 * database and reported it as a failure. The qualification could not start,
 * and neither of the first two mechanisms had anything to say about it.
 *
 * So the rule is stated where it broke: a job that runs the matrix owes it the
 * database the matrix will look for.
 */
/*
 * Bound to the job, not to a step.
 *
 * Binding it to the matrix step alone was the first attempt, and it moved the
 * failure rather than fixing it: the matrix passed, and the packaging step --
 * which runs the same program again inside the extracted candidate, through a
 * qualifier that builds the candidate environment from its own -- failed with
 * exactly the same message one step later. Two steps need it, so the job owns
 * it.
 */
assert(
  /^  automated:\n(?:.*\n)*?    env:\n      NV_TEST_DATABASE_URL:/m.test(workflow),
  'the job running the runtime matrix must bind a database for every step that needs one'
);
assert(
  /services:\n\s+postgres:/.test(automated),
  'the job running the runtime matrix must provide the PostgreSQL service it binds'
);

// Retain evidence from failures at every browser execution boundary. The
// extracted candidate writes beneath its own root, not the checkout root.
for (const [name, source, artifactName, evidencePath] of [
  ['CI', ciWorkflow, 'ci-browser-failure-${{ github.event_name }}-${{ matrix.shard }}-${{ github.run_attempt }}', 'test-results/'],
  ['checkout shard', browserMatrix, 'alpha17-browser-failure-${{ matrix.shard }}-${{ github.run_attempt }}', 'test-results/'],
  ['extracted candidate', automated, 'alpha17-candidate-browser-failure-${{ github.run_attempt }}', '${{ runner.temp }}/candidate-extracted/*/test-results/']
]) {
  const failureUpload = source.match(/- name: Retain browser failure evidence\n([\s\S]*?)(?=\n      - |$)/);
  assert(failureUpload, `${name} must retain browser failure evidence`);
  assert(/if: failure\(\)/.test(failureUpload[1]), `${name} diagnostics must survive a failed test step`);
  assert(failureUpload[1].includes(`name: ${artifactName}`), `${name} artifact must have a run/shard-specific name`);
  assert(failureUpload[1].includes(evidencePath), `${name} must upload the directory where that browser ran`);
  assert(/retention-days: 3/.test(failureUpload[1]), `${name} diagnostics must expire after three days`);
  assert(/if-no-files-found: ignore/.test(failureUpload[1]), `${name} must tolerate failures before the browser starts`);
  assert(!failureUpload[1].includes('always()'), `${name} diagnostics must not become success evidence`);
}

/*
 * What GitHub fills in reaches a shell as a variable, never as text of the script: a value is then only ever a value. The
 * one exception is the number of a browser slice, which the workflow's own list gives. Every script of every workflow is
 * read, whether it is a block or stands on the line of its key.
 */
const SLICE_SCRIPT = `npx playwright test --shard=\${{ matrix.shard }}/${shardCommand[1]}`;
for (const file of fs.readdirSync(path.dirname(workflowPath))) {
  const source = fs.readFileSync(path.join(path.dirname(workflowPath), file), 'utf8');
  const scripts = [...source.matchAll(/^( +)(?:- )?run: (?:[|>][+-]?\n((?:(?:\1 +.*)?\n)+)|(.*)$)/gm)].map(([, , block, line]) => block ?? line);
  assert(scripts.length > 0, `${file} has a script`);
  /* However a script may be written down, the word stands before it: as many are read as there are words outside of comments. */
  assert.strictEqual(scripts.length, (source.replace(/^\s*#.*$/gm, '').match(/\brun:(?=\s)/g) || []).length, `every script of ${file} is read`);
  for (const script of scripts.filter(text => text !== SLICE_SCRIPT)) {
    assert(!/\$\{\{/.test(script), `${file} writes an expression into a script: ${(/.*\$\{\{.*/.exec(script) || [])[0]}`);
  }
}

for (const artifact of [
  'alpha17-automated-evidence',
  'alpha17-candidate'
]) assert(workflow.includes(`name: ${artifact}`), `missing sanitized artifact ${artifact}`);
assert(workflow.includes('scripts/check-secrets.js'));

const ciDocsCheck = ciWorkflow.indexOf('npm run docs:check');
const ciPackage = ciWorkflow.indexOf('npm run package:release');
assert(
  ciDocsCheck >= 0 && ciDocsCheck < ciPackage,
  'standard CI must check generated documentation before package creation'
);

/*
 * Both workflows type-check, and both do it before anything expensive. The
 * qualification workflow matters as much as standard CI here: it is the one
 * whose browser matrix takes the longest, so it is the one where finding a
 * type error late costs the most.
 */
/* Named `source`, not `workflow`: a loop variable of that name would shadow
   the file read above and leave it in the temporal dead zone while this very
   array is being evaluated. */
for (const [label, source, expensive] of [
  ['standard CI', ciWorkflow, ['npm run test:e2e', 'ci/install-browser.sh']],
  ['the qualification workflow', workflow, ['npx playwright test']]
]) {
  const typecheckAt = source.indexOf('npm run typecheck');
  assert(typecheckAt >= 0, `${label} must type-check`);
  for (const gate of expensive) {
    const gateAt = source.indexOf(gate);
    assert(
      gateAt === -1 || typecheckAt < gateAt,
      `${label} must type-check before ${gate}`
    );
  }
}

console.log('public alpha workflow contract tests passed');
