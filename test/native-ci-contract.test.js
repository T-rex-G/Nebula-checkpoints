'use strict';

/*
 * The native job of .github/workflows/ci.yml and its provisioning script,
 * ci/install-rust.sh, held to what ADR-106 asks of them: every native gate
 * runs, none can fail quietly, the run's verdict waits for them, and nothing
 * the job trusts is named rather than pinned. Each rule is also shown to
 * catch the weakening it is there for: a mutated copy of the files must be
 * refused, or the rule is decoration.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { GATES } = require('../ci/aggregate-gate');

const ROOT = path.join(__dirname, '..');
const WORKFLOW = fs.readFileSync(path.join(ROOT, '.github/workflows/ci.yml'), 'utf8');
const INSTALL = fs.readFileSync(path.join(ROOT, 'ci/install-rust.sh'), 'utf8');

/* The gates, in order, exactly as they must be run. */
const GATE_STEPS = [
  'bash ci/install-rust.sh',
  'cargo fmt --all --check',
  'cargo clippy --locked --workspace --all-targets -- -D warnings',
  'cargo test --locked --workspace',
  'cargo deny --locked check',
  'node ci/native-dependency-policy.js',
  'cargo build --release --locked -p nv-control-plane --bin nv-control-plane',
  'cargo build --release --locked -p nv-site-probe --bin nv-site-probe',
  'bash ci/install-nftables.sh',
  'node test/site-probe-namespace.test.js',
  'cargo build --release --locked -p nv-contracts --examples',
  'cargo build --release --locked -p nv-codeowners --examples',
  'node native/differential/codeowners.cjs --check-golden native/crates/nv-codeowners/tests/golden/codeowners.jsonl',
  'node native/differential/contracts.cjs',
  'npm ci --ignore-scripts',
  'node native/differential/authority.cjs',
  'sha256sum Cargo.lock target/release/nv-control-plane target/release/nv-site-probe target/release/examples/codeowners_jsonl target/release/examples/contracts_jsonl'
];
/* The prober's run under the kernel's rules is skipped where nobody asked for it; naming the program built above is what asks. */
const PROBER_ASKED = '      - run: node test/site-probe-namespace.test.js\n        env:\n          NV_SITE_PROBE_BINARY: target/release/nv-site-probe\n';
/* What the native slice must run, whatever else it does. */
const SLICE_STEPS = [
  'cargo build --release --locked -p nv-control-plane --bin nv-control-plane',
  'cargo build --release --locked -p nv-github-sim --bin nv-github-sim',
  'npm run build:web',
  'node native/slice/vertical-slice.cjs'
];
const CACHE_PATHS = ['~/.cargo/registry/index', '~/.cargo/registry/cache'];
const CACHE_KEY = "native-cargo-downloads-ubuntu-24.04-${{ hashFiles('Cargo.lock', 'rust-toolchain.toml', 'ci/install-rust.sh') }}";

function jobText(source, name) {
  const start = source.indexOf(`\n  ${name}:\n`);
  if (start < 0) return null;
  const rest = source.slice(start + name.length + 5);
  const next = rest.search(/^ {2}[a-zA-Z0-9_-]+:\n/m);
  return next === -1 ? rest : rest.slice(0, next);
}

function stepsOf(job) {
  const at = job.indexOf('\n    steps:\n');
  if (at < 0) return [];
  return job.slice(at + 12).split(/\n(?= {6}- )/).map(block => block.trim()).filter(Boolean);
}

/* Every problem with the native job and its script. Empty means the contract holds. */
function problems(workflow, install, gates = GATES) {
  const found = [];
  const job = jobText(workflow, 'native');
  if (!job) return ['the workflow has no native job'];

  const gate = jobText(workflow, 'ci-gate') || '';
  const needs = /^ {4}needs: \[([^\]]*)\]$/m.exec(gate);
  if (!needs || !needs[1].split(',').map(item => item.trim()).includes('native')) found.push('ci-gate does not wait for the native job');
  if (!gates.ci.jobs.native || gates.ci.jobs.native.when !== 'always') found.push('the aggregate gate does not require the native job to succeed');

  /* The local vertical slice (native/slice/vertical-slice.cjs): built for release, run, waited for, and never excused. */
  const slice = jobText(workflow, 'native-slice');
  if (!slice) found.push('the workflow has no native-slice job');
  else {
    if (!needs || !needs[1].split(',').map(item => item.trim()).includes('native-slice')) found.push('ci-gate does not wait for the native slice');
    if (!gates.ci.jobs['native-slice'] || gates.ci.jobs['native-slice'].when !== 'always') found.push('the aggregate gate does not require the native slice to succeed');
    if (/^ {4}(if|continue-on-error|permissions):/m.test(slice)) found.push('the native slice can be skipped, excused or widened as a whole');
    if (!/^ {4}services:\n {6}postgres:\n {8}image: postgres:17\n/m.test(slice)) found.push('the native slice has no PostgreSQL service');
    const sliceSteps = stepsOf(slice);
    const sliceRuns = sliceSteps.map(step => (/^- run: (.+)$/m.exec(step) || [])[1]).filter(Boolean).map(run => run.trim());
    for (const required of SLICE_STEPS) if (!sliceRuns.includes(required)) found.push(`the native slice does not run: ${required}`);
    for (const step of sliceSteps) {
      const excusable = /actions\/cache\/(restore|save)@|bash ci\/browser-packages\.sh/.test(step);
      if (/continue-on-error:|^ *if:/m.test(step) && !excusable) found.push(`a native slice step other than the browser packages may fail or be skipped: ${step.split('\n')[0]}`);
      if (/\|\||;\s*(true|:)\b|set \+e/.test(step) && !excusable) found.push(`a native slice step swallows its failure: ${step.split('\n')[0]}`);
    }
  }

  if (!/^permissions:\n {2}contents: read\n\n/m.test(workflow)) found.push('the workflow no longer grants contents: read and nothing else');
  if (/^ {4}permissions:/m.test(job)) found.push('the native job sets its own permissions');
  if (/^ {4}(if|continue-on-error):/m.test(job)) found.push('the native job can be skipped or excused as a whole');
  if (!/^ {4}timeout-minutes: \d+$/m.test(job)) found.push('the native job has no timeout');
  if (/secrets\.|github\.event|github\.head_ref/.test(job)) found.push('the native job reads credentials or event text');
  /* The authority store's tests (nv-authority-pg) read a PostgreSQL of their own; without one they fail, never skip. */
  if (!/^ {4}services:\n {6}postgres:\n {8}image: postgres:17\n/m.test(job)) found.push('the native job has no PostgreSQL service for the authority store tests');
  if (!/^ {4}env:\n {6}NV_TEST_DATABASE_URL: postgresql:\/\/\S+@localhost:5432\/postgres$/m.test(job)) found.push('the native job does not name its test database');

  const steps = stepsOf(job);
  const runs = [];
  for (const step of steps) {
    const uses = /uses: ([^\s#]+)/.exec(step);
    if (uses && !/^[a-z0-9-]+\/[a-z0-9/-]+@[0-9a-f]{40}$/.test(uses[1])) found.push(`an action is not pinned to a full commit: ${uses[1]}`);
    const isCache = Boolean(uses && /^actions\/cache\/(restore|save)@/.test(uses[1]));
    if (/continue-on-error:/.test(step) && !isCache) found.push(`a step other than the cache may fail without failing the job: ${step.split('\n')[0]}`);
    if (/^ *if:/m.test(step) && !isCache) found.push(`a step other than the cache runs conditionally: ${step.split('\n')[0]}`);
    if (/actions\/checkout@/.test(step) && !/persist-credentials: false/.test(step)) found.push('the checkout keeps its credentials');
    if (isCache) {
      if (/restore-keys:/.test(step)) found.push('the cache falls back to a key it was not asked for');
      const key = /key: (.+)$/m.exec(step);
      if (!key || key[1].trim() !== CACHE_KEY) found.push('the cache key does not name every input exactly');
      const paths = (/path: \|\n((?: {12}.+\n?)+)/.exec(step) || [, ''])[1].split('\n').map(line => line.trim()).filter(Boolean);
      if (JSON.stringify(paths) !== JSON.stringify(CACHE_PATHS)) found.push(`the cache holds more than the crates.io downloads: ${paths.join(', ')}`);
    }
    const run = /^- run: (.+)$/m.exec(step);
    if (run) {
      runs.push(run[1].trim());
      if (/\|\||;\s*(true|:)\b|set \+e|2>\s*\/dev\/null/.test(run[1])) found.push(`a gate's failure is swallowed: ${run[1]}`);
    }
  }
  if (JSON.stringify(runs) !== JSON.stringify(GATE_STEPS)) found.push(`the native gates are not the required ones in order: ${JSON.stringify(runs)}`);
  if (!job.includes(PROBER_ASKED)) found.push('the prober\'s run under the kernel\'s rules may be skipped');

  if (!/^set -euo pipefail$/m.test(install)) found.push('the install script does not stop at the first failure');
  if (!/^readonly RUSTUP_VERSION=\d+\.\d+\.\d+$/m.test(install)) found.push('rustup is not pinned to a version');
  if (!/^readonly RUSTUP_SHA256=[0-9a-f]{64}$/m.test(install)) found.push('rustup-init is not pinned to a SHA-256');
  if (!/sha256sum --check --strict/.test(install)) found.push('rustup-init is not checked before it runs');
  if (install.indexOf('sha256sum --check --strict') > install.indexOf('"${scratch}/rustup-init" -y')) found.push('rustup-init runs before it is checked');
  if (!/--proto '=https' --tlsv1\.2/.test(install) || /(^|\s)(-k|--insecure)(\s|$)/m.test(install)) found.push('rustup-init may be fetched without verified HTTPS');
  if (!/^rustup toolchain install --no-self-update$/m.test(install)) found.push('the toolchain is not the one rust-toolchain.toml names');
  if (!/^readonly CARGO_DENY_VERSION=\d+\.\d+\.\d+$/m.test(install) || !/cargo install --locked --force "cargo-deny@\$\{CARGO_DENY_VERSION\}"/.test(install)) found.push('cargo-deny is not built locked at a pinned version');
  return found;
}

/* The files as they are. */
assert.deepStrictEqual(problems(WORKFLOW, INSTALL), [], 'the native job and its script keep the contract');

/* Each weakening is caught. */
/* The native job's checkout, told apart from every other job's by the step after it. */
const NATIVE_CHECKOUT = "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0\n        with:\n          node-version: '26.15.1'\n      - name: Restore the crates.io downloads";
const replace = (text, from, to) => {
  assert(text.includes(from), `mutation anchor missing: ${from}`);
  return text.replace(from, to);
};
const workflowMutations = {
  'native dropped from ci-gate': text => replace(text, 'server-compiled, native, native-slice]', 'server-compiled, native-slice]'),
  'slice dropped from ci-gate': text => replace(text, 'server-compiled, native, native-slice]', 'server-compiled, native]'),
  'slice not run': text => replace(text, '      - run: node native/slice/vertical-slice.cjs\n', ''),
  'slice excused': text => replace(text, '      - run: node native/slice/vertical-slice.cjs\n', '      - run: node native/slice/vertical-slice.cjs\n        continue-on-error: true\n'),
  'slice swallowed': text => replace(text, 'run: node native/slice/vertical-slice.cjs', 'run: node native/slice/vertical-slice.cjs || true'),
  'slice without its simulator': text => replace(text, '      - run: cargo build --release --locked -p nv-github-sim --bin nv-github-sim\n', ''),
  'slice job removed': text => replace(text, '\n  native-slice:\n', '\n  native-slice-old:\n'),
  'deny step dropped': text => replace(text, '      - run: cargo deny --locked check\n', ''),
  'dependency policy dropped': text => replace(text, '      - run: node ci/native-dependency-policy.js\n', ''),
  'authority differential dropped': text => replace(text, '      - run: node native/differential/authority.cjs\n', ''),
  'install scripts run before the crate cache is saved': text => replace(text, '- run: npm ci --ignore-scripts\n', '- run: npm ci\n'),
  'prober not built': text => replace(text, '      - run: cargo build --release --locked -p nv-site-probe --bin nv-site-probe\n', ''),
  'prober\'s run free to skip': text => replace(text, PROBER_ASKED, '      - run: node test/site-probe-namespace.test.js\n'),
  'warnings allowed': text => replace(text, '--all-targets -- -D warnings', '--all-targets'),
  'differential excused': text => replace(text, 'run: node native/differential/contracts.cjs', 'run: node native/differential/contracts.cjs || true'),
  'golden check dropped': text => replace(text, 'codeowners.cjs --check-golden native/crates/nv-codeowners/tests/golden/codeowners.jsonl', 'codeowners.cjs'),
  'test excused': text => replace(text, '      - run: cargo test --locked --workspace\n', '      - run: cargo test --locked --workspace\n        continue-on-error: true\n'),
  'step made conditional': text => replace(text, '      - run: cargo fmt --all --check\n', '      - run: cargo fmt --all --check\n        if: false\n'),
  'lock not enforced': text => replace(text, 'cargo build --release --locked -p nv-control-plane', 'cargo build --release -p nv-control-plane'),
  'binary built with the examples': text => replace(text, '-p nv-control-plane --bin nv-control-plane', '-p nv-control-plane'),
  'action unpinned': text => replace(text, 'actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n        with:\n          path: |\n            ~/.cargo', 'actions/cache/restore@v4\n        with:\n          path: |\n            ~/.cargo'),
  'cache falls back': text => replace(text, "          key: native-cargo-downloads-ubuntu-24.04-${{ hashFiles('Cargo.lock', 'rust-toolchain.toml', 'ci/install-rust.sh') }}\n      - run: bash", "          key: native-cargo-downloads-ubuntu-24.04-${{ hashFiles('Cargo.lock', 'rust-toolchain.toml', 'ci/install-rust.sh') }}\n          restore-keys: native-cargo-downloads-\n      - run: bash"),
  'build output cached': text => replace(text, '            ~/.cargo/registry/cache\n          key: native-cargo-downloads-ubuntu-24.04-${{ hashFiles(\'Cargo.lock\', \'rust-toolchain.toml\', \'ci/install-rust.sh\') }}\n      - run: bash', '            ~/.cargo/registry/cache\n            target\n          key: native-cargo-downloads-ubuntu-24.04-${{ hashFiles(\'Cargo.lock\', \'rust-toolchain.toml\', \'ci/install-rust.sh\') }}\n      - run: bash'),
  'job given write access': text => replace(text, '  native:\n    runs-on: ubuntu-24.04\n', '  native:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n'),
  'job excused as a whole': text => replace(text, '  native:\n    runs-on: ubuntu-24.04\n', '  native:\n    runs-on: ubuntu-24.04\n    continue-on-error: true\n'),
  'checkout keeps credentials': text => replace(text, NATIVE_CHECKOUT, NATIVE_CHECKOUT.replace('        with:\n          persist-credentials: false\n', '')),
  'database removed': text => replace(text, "    # store's tests fail rather than skip.\n    services:\n      postgres:\n        image: postgres:17\n", "    # store's tests fail rather than skip.\n    services: {}\n    unused:\n      postgres:\n        image: postgres:17\n"),
  'database unnamed': text => replace(text, `          --health-retries 5\n    env:\n      NV_TEST_DATABASE_URL: postgresql://postgres:postgres@localhost:5432/postgres\n    steps:\n${NATIVE_CHECKOUT}`, `          --health-retries 5\n    steps:\n${NATIVE_CHECKOUT}`),
  'job removed': text => replace(text, '\n  native:\n', '\n  native-old:\n')
};
const installMutations = {
  'hash unpinned': text => text.replace(/^readonly RUSTUP_SHA256=.*$/m, 'readonly RUSTUP_SHA256=latest'),
  'hash not strict': text => replace(text, 'sha256sum --check --strict', 'sha256sum --check'),
  'TLS not verified': text => replace(text, "--proto '=https' --tlsv1.2 --fail", "--insecure --fail"),
  'toolchain named here': text => replace(text, 'rustup toolchain install --no-self-update', 'rustup toolchain install 1.100.0 --no-self-update'),
  'deny unlocked': text => replace(text, 'cargo install --locked --force', 'cargo install --force'),
  'errors ignored': text => replace(text, 'set -euo pipefail', 'set -uo pipefail')
};
for (const [name, mutate] of Object.entries(workflowMutations)) {
  assert(problems(mutate(WORKFLOW), INSTALL).length > 0, `the contract misses: ${name}`);
}
for (const [name, mutate] of Object.entries(installMutations)) {
  assert(problems(WORKFLOW, mutate(INSTALL)).length > 0, `the contract misses: ${name}`);
}
{
  const gates = { ci: { jobs: { ...GATES.ci.jobs } } };
  delete gates.ci.jobs.native;
  assert(problems(WORKFLOW, INSTALL, gates).length > 0, 'the contract misses: native dropped from the aggregate gate');
}
{
  const gates = { ci: { jobs: { ...GATES.ci.jobs } } };
  delete gates.ci.jobs['native-slice'];
  assert(problems(WORKFLOW, INSTALL, gates).length > 0, 'the contract misses: the native slice dropped from the aggregate gate');
}

/* The run's verdict: a native result other than success fails it, on every event the gate knows. */
{
  const { main } = require('../ci/aggregate-gate');
  const run = (native, event) => {
    const needs = Object.fromEntries(Object.keys(GATES.ci.jobs).map(job => [job, { result: job === 'native' ? native : 'success' }]));
    return main(['ci'], { NV_GATE_NEEDS: JSON.stringify(needs), NV_GATE_EVENT: event }, () => {});
  };
  for (const event of GATES.ci.events) {
    assert.strictEqual(run('success', event), 0, `every job succeeded on ${event}, and the verdict passes`);
    for (const result of ['failure', 'cancelled', 'skipped']) {
      assert.strictEqual(run(result, event), 1, `a native job that ended ${result} on ${event} fails the verdict`);
    }
  }
}

console.log(`native CI contract tests passed (${GATE_STEPS.length} gates; ${Object.keys(workflowMutations).length + Object.keys(installMutations).length + 1} weakenings caught)`);
