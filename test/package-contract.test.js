'use strict';

/*
 * The package: what it declares, what it runs on, what a release of it holds
 * and which programs its gates run.
 *
 *   - Every dependency is one exact version from the public registry, and the
 *     lockfile agrees.
 *   - One Node everywhere: in a checkout, in every workflow and in every image.
 *   - A release carries no secret, no build output, no other tool's state and
 *     no evidence.
 *   - Every test program on disk is run by the unit gate or by a named gate
 *     that CI runs.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { RUN_ELSEWHERE, unitPrograms } = require('../scripts/run-unit-tests');
const { shouldInclude } = require('../scripts/package-release');

const root = path.resolve(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const pkg = JSON.parse(read('package.json'));
const lock = JSON.parse(read('package-lock.json'));

/* ---- Dependencies ---------------------------------------------------------- */

/*
 * Every dependency is pinned to one exact version, and the lockfile must agree.
 *
 * A range is not made safe by the presence of a lockfile. `npm ci` honours the
 * lock, but `npm install` resolves the range again and silently rewrites it:
 * `express ^4.19.2` had already drifted to 4.22.2 and `pg ^8.11.5` to 8.22.0
 * without any deliberate upgrade. This project re-qualifies an exact archive
 * and compares byte-identical builds, so the declared tree must name the exact
 * versions rather than a set of versions that happen to resolve today.
 */
const declared = Object.entries({ ...pkg.dependencies, ...pkg.devDependencies });
assert(declared.length > 0, 'the dependency contract must cover a non-empty tree');
const EXACT_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
assert.deepStrictEqual(declared.filter(([, range]) => !EXACT_VERSION.test(range)), [], 'every dependency is pinned to an exact version');
for (const [name, version] of declared) {
  const locked = lock.packages[`node_modules/${name}`];
  assert(locked, `${name} must be present in the lockfile`);
  assert.strictEqual(locked.version, version, `${name} is declared ${version} but locked at ${locked.version}`);
}
const lockRoot = lock.packages[''];
assert.deepStrictEqual({ ...lockRoot.dependencies, ...lockRoot.devDependencies }, { ...pkg.dependencies, ...pkg.devDependencies },
  'the lockfile root must declare the same versions as package.json');
assert.deepStrictEqual([lock.version, lockRoot.version], [pkg.version, pkg.version]);
for (const [packagePath, entry] of Object.entries(lock.packages)) {
  if (entry.resolved) assert(String(entry.resolved).startsWith('https://registry.npmjs.org/'), `non-public registry URL for ${packagePath}: ${entry.resolved}`);
}
assert.strictEqual(lock.packages['node_modules/brace-expansion'].version, '5.0.12', 'the release packager dependency chain must include the brace-expansion DoS fixes');

/* The root package is not for the registry: npm refuses to publish a manifest marked private (EPRIVATE). No licence is declared here; that is the owner's decision. */
assert.strictEqual(pkg.private, true, 'the root package must stay private so it cannot be published to a registry by mistake');
assert.strictEqual(pkg.license, undefined, 'the repository licence is the owner\'s decision and is not declared in package.json');

/* ---- The runtime ----------------------------------------------------------- */

/*
 * One runtime everywhere: every setup-node step of every workflow names the version .nvmrc names, so no test runs on an
 * older release. The two aggregate gates set none up: they read the other jobs' results on the runner's own Node.
 */
const pinned = read('.nvmrc').trim();
assert.deepStrictEqual([pkg.engines.node, lockRoot.engines.node], [pinned, pinned]);
const workflows = fs.readdirSync(path.join(root, '.github', 'workflows')).filter(name => /\.ya?ml$/.test(name));
assert(workflows.length > 0, 'no workflow was found to check');
for (const name of workflows) {
  const text = read(`.github/workflows/${name}`);
  const steps = (text.match(/uses: actions\/setup-node@/g) || []).length;
  const versions = [...text.matchAll(/node-version:\s*['"]?([^'"\s]+)['"]?/g)].map(match => match[1]);
  assert.strictEqual(versions.length, steps, `${name}: every setup-node step must name its version (${steps} steps, ${versions.length} versions)`);
  for (const version of versions) assert.strictEqual(version, pinned, `${name} sets up Node ${version}, not the ${pinned} that .nvmrc names`);
}
/* And every image: what is deployed is the runtime that was tested, by one digest, and not the one a patch left behind. */
const digests = new Set();
for (const name of ['deploy/genesis/Dockerfile', 'deploy/vps/app-net.Dockerfile']) {
  const bases = [...read(name).matchAll(/^FROM node:(\S+)/gm)].map(match => match[1]);
  assert(bases.length > 0, `${name} names no Node image`);
  for (const base of bases) {
    const [, version, digest] = /^([\d.]+)-bookworm-slim@(sha256:[0-9a-f]{64})$/.exec(base) || [];
    assert.strictEqual(version, pinned, `${name} runs Node ${base}, not the ${pinned} that .nvmrc names`);
    digests.add(digest);
  }
}
assert.strictEqual(digests.size, 1, `the images run one build of Node, not ${[...digests].join(' and ')}`);
/* A digest cannot be read here, so the build of the main image asks its own Node, and the one digest speaks for the rest. */
assert.match(read('deploy/genesis/Dockerfile'), /\nRUN node -e ".*process\.versions\.node !== node\) throw /, 'the image refuses to be built on another Node');

/* ---- What a release holds -------------------------------------------------- */
const ignore = read('.gitignore').split('\n');
for (const value of ['node_modules', '.env', '*.log', '.DS_Store', '__MACOSX/', 'coverage/', 'tmp/', 'staging/evidence/']) {
  assert(ignore.includes(value), `.gitignore missing ${value}`);
}
for (const forbidden of [
  '.env', '.env.production', 'config/.env.example',
  '.git/config', '.hg/store/x', '.svn/wc.db', '.superpowers/review.md',
  '.agents/state.json', '.codex/state.json', '.cache/tool.bin', '.npm/cache.bin',
  /* Of .claude the skills at the root alone are the repository's: no setting, hook or agent, and no .claude further in. */
  '.claude/settings.json', '.claude/settings.local.json', '.claude/hooks/start.js', '.claude/agents/reviewer.md', '.claude/skills',
  'native/.claude/skills/verify/SKILL.md', '.claude/skills/verify/.claude/settings.json', '.claude/skills/verify/node_modules/x.js',
  '.impeccable/hook.cache.json', '.ruff_cache/0.1/x',
  '.yarn/cache/pkg.zip', '.pnpm-store/pkg', '.turbo/state', '.next/server.js',
  'node_modules/x.js', 'bower_components/x.js', 'coverage/index.html',
  'dist/server.js', 'build/server.js', 'out/server.js', 'tmp/upload.bin',
  '.tmp/upload.bin', 'temp/upload.bin', '.temp/upload.bin',
  'playwright-report/index.html', 'test-results/result.json',
  'debug.log', 'release.zip', 'release.zip.sha256',
  '.DS_Store', 'assets/._server.js', '__MACOSX/x',
  'staging/evidence/runtime.json',
  'evidence/Nebulavisory-v5.3.0-alpha.17.0-Public-Alpha-Qualification.json',
  'reports/Nebulavisory-v5.3.0-alpha.17.0-Public-Alpha-Closeout.md',
  'logs/provider-credential.log',
  'backups/db-backup-manifest.json'
]) assert.strictEqual(shouldInclude(forbidden), false, forbidden);
for (const allowed of [
  'apps/api/src/main.ts', '.env.example', '.gitignore', '.github/workflows/ci.yml', 'apps/web/src/account/account-main.ts', 'apps/web/account.html',
  'db/migrations/014_alpha_access.sql', 'CLAUDE.md', '.claude/skills/verify/SKILL.md'
]) assert.strictEqual(shouldInclude(allowed), true, allowed);

/* ---- The gates ------------------------------------------------------------- */

/*
 * The unit gate is the build verification, then the runner over every program
 * test/ holds (scripts/run-unit-tests.js). No hook around it runs programs of
 * its own: a program run only from a hook is one the runner cannot account for.
 */
assert.strictEqual(pkg.scripts['test:unit'], 'node scripts/verify.js && node scripts/run-unit-tests.js');
for (const hook of ['pretest:unit', 'posttest:unit', 'posttest']) {
  assert.strictEqual(pkg.scripts[hook], undefined, `${hook} runs programs outside the discovered unit gate`);
}
/*
 * A program may instead belong to a gate the unit suite cannot run, because it
 * needs something the unit suite deliberately does without: a live PostgreSQL.
 * Such a gate still has to be executed by the standard workflow, or the program
 * is orphaned exactly as this check exists to prevent. So the escape hatch is
 * paid for twice: the script must name the program (the runner refuses an
 * exclusion its script does not run), and CI must run the script.
 *
 * test:migrations applies them; test:multi-instance is what only the store or
 * two instances of the server can show; test:composition-postgres is the
 * composed server on a database of its own; test:database-resilience is
 * connections lost and found, and the upkeep.
 */
const externallyGatedScripts = ['test:migrations', 'test:database-resilience', 'test:multi-instance', 'test:composition-postgres'];
const workflow = read('.github/workflows/ci.yml');
for (const script of externallyGatedScripts) {
  assert(pkg.scripts[script], `externally gated script is missing: ${script}`);
  assert(workflow.includes(`npm run ${script}`), `CI does not run the externally gated script: ${script}`);
}
for (const [program, script] of Object.entries(RUN_ELSEWHERE)) {
  assert(externallyGatedScripts.includes(script), `${program} is left to ${script}, which is not a gate CI runs`);
}
const discovered = fs.readdirSync(path.join(root, 'test')).filter(name => name.endsWith('.test.js')).map(name => `test/${name}`).sort();
assert(discovered.length > 0, 'no test programs were discovered on disk');
assert.deepStrictEqual([...unitPrograms(root), ...Object.keys(RUN_ELSEWHERE)].sort(), discovered,
  'every discovered test program is run by the unit gate or left, by name, to a gate CI runs');
/* A script names files, and each it names is there. */
for (const [name, command] of Object.entries(pkg.scripts)) {
  for (const [file] of command.matchAll(/(?:apps|packages|scripts|src|test|ci)\/[\w./-]+\.(?:js|ts|json)/g)) assert(fs.existsSync(path.join(root, file)), `npm run ${name} names ${file}, which is not there`);
}

console.log('package contract tests passed');
