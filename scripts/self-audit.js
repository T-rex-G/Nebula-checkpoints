'use strict';

/*
 * Our own stack against what is publicly known of it: each component by name, what was asked about it, and what was not.
 *
 *   node scripts/self-audit.js          the table, for a person (and for the run's summary page, in CI)
 *   node scripts/self-audit.js --json   the same answer for a program
 *
 * CVE-2026-143945 stood four days while CI passed, for nothing asked about Node. The gate in CI (audit-production.js) asks
 * now, when something is pushed; an advisory that appears in a quiet week would still wait for the next push. This asks the
 * same, and of the Rust crates too, whenever it is run: every day once .github/workflows/self-audit.yml is on main, and by
 * hand until then (docs/operations/SELF_AUDIT.md).
 *
 * It exits 0 only when every required question was answered with nothing blocking, 1 when something is affected, and 2 when
 * a required question got no answer that can be trusted. What it prints and how it exits are made of the same rows by one
 * function, so neither can say more than the other. Components it has no source for are listed as unknown in every answer:
 * they never fail a run, and a run that passes says that nothing is said of them. The editions of outside standards are one
 * of these: which of them are due to be looked at again is told, and changes nothing.
 *
 * It reads the repository's pins. What a deployment runs is another matter, and is listed as unknown too.
 */

const { spawnSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { MAX_TOTAL_BUDGET_MS, REGISTRY, auditSettings, blockingCounts, countsText, obtain, runAudit, runControl, runtimeReport } = require('./audit-production.js');

const ROOT = path.resolve(__dirname, '..');
const DAY_MS = 86_400_000;
/* A source whose newest entry is older than this is an old copy: Node is released every few weeks, and RustSec's database changes weekly at least. */
const RELEASES_STALE_DAYS = 60;
const RUSTSEC_STALE_DAYS = 30;
/* RUSTSEC-2020-0071, for good: a published version does not change. */
const VULNERABLE_CRATE = 'time = "=0.1.43"';
/* Blocking is what CI's own gates refuse: high or critical for npm and Node, what deny.toml denies for a crate. Anything less is in the detail. */
const STATUS = Object.freeze({ none: 'nothing blocking', affected: 'AFFECTED', unknown: 'UNKNOWN' });

const read = file => fs.readFileSync(path.join(ROOT, file), 'utf8');
const digestOf = file => `sha256 ${crypto.createHash('sha256').update(read(file)).digest('hex').slice(0, 12)}`;
const daysSince = date => (Date.now() - Date.parse(date)) / DAY_MS;
/* What another service wrote, on one line and with nothing a table or a page could take for its own. */
const plain = text => String(text).replace(/[\r\n|<>`]+/g, ' ').slice(0, 300);

/* ---- The packages and the runtime, as the gate asks ------------------------------------------- */

/* The registry by its name, whatever the shell sets; and believed of the packages only when it knows what it must know of the runtime (`control`). */
function npmRow(component, includeDev, control, settings, deadline) {
  const lock = JSON.parse(read('package-lock.json'));
  const { report, failures } = control.report ? obtain(timeoutMs => runAudit({ cwd: ROOT, includeDev, registry: REGISTRY, timeoutMs }), settings, deadline) : control;
  const row = { component, required: true, identity: `package-lock.json, ${Object.keys(lock.packages).length - 1} packages in all, ${digestOf('package-lock.json')}`,
    source: 'npm registry advisories', asOf: 'asked now', scope: includeDev ? 'every package' : 'packages a deployment has', owner: 'repository owner' };
  if (!report) return { ...row, status: STATUS.unknown, detail: failures.at(-1), next: 'Run it again; an audit that cannot be read is not a pass.' };
  const affected = blockingCounts(report.counts).length > 0;
  const named = Object.entries(report.advisories).filter(([, entry]) => ['high', 'critical'].includes(entry?.severity)).map(([name, entry]) => `${name} (${entry.severity})`);
  return { ...row, status: affected ? STATUS.affected : STATUS.none, detail: affected ? named.join(', ') || countsText(report.counts) : countsText(report.counts) || 'nothing at any severity',
    next: affected ? 'Update the package in a pull request; CI holds the rest.' : 'None.' };
}

/* The places that name the runtime, and the version each gives. */
function nodePins() {
  const images = ['deploy/genesis/Dockerfile', 'deploy/vps/app-net.Dockerfile'].flatMap(file => [...read(file).matchAll(/^FROM node:(\d+\.\d+\.\d+)-/gm)].map(([, version]) => [file, version]));
  return [['package.json', JSON.parse(read('package.json')).engines.node], ['.nvmrc', read('.nvmrc').trim()], ...images];
}
function nodeRow(control, settings, deadline) {
  const pins = nodePins();
  const versions = [...new Set(pins.map(([, version]) => version))];
  const row = { component: 'Node runtime', required: true, identity: versions.join(' and '), source: 'npm registry advisories, and the release index of nodejs.org', asOf: 'unknown',
    scope: 'the pinned version', owner: 'repository owner: a new runtime moves the engine\'s digest, so it is approved by name' };
  if (versions.length !== 1) return { ...row, status: STATUS.unknown, detail: `the pins disagree: ${pins.map(pin => pin.join(' ')).join(', ')}`, next: 'Make every pin the same, then ask again.' };
  const { failures, counts, found, blocked, newest } = runtimeReport(settings, deadline, control);
  if (failures) return { ...row, status: STATUS.unknown, detail: failures.at(-1), next: 'Run it again; an audit that cannot be read is not a pass.' };
  /* One that is affected is said to be, however old the index. */
  if (blocked) return { ...row, asOf: newest ?? 'unknown', status: STATUS.affected, detail: found.join('; ') || countsText(counts), next: 'Pin the patched release: propose its digest to the owner.' };
  if (!(daysSince(newest) <= RELEASES_STALE_DAYS)) return { ...row, asOf: newest ?? 'unknown', status: STATUS.unknown, detail: `the release index is an old copy: its newest release is of ${newest ?? 'no known date'}`, next: 'Ask nodejs.org itself, without a mirror or a cache.' };
  return { ...row, asOf: `newest release ${newest}`, status: STATUS.none, detail: countsText(counts) || 'nothing at any severity, and no later security release', next: 'None.' };
}

/* ---- The Rust crates, as `cargo deny` in CI's native job asks ---------------------------------- */

/* A run that could not read the database exits 1, as one that found something does; only the second ends with its counts. */
function runDeny(cwd, args, timeoutMs) {
  const result = spawnSync('cargo', ['deny', '--format', 'json', ...args, 'check', 'advisories'], { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: timeoutMs });
  if (result.error) return { ok: false, reason: `cargo deny could not be run: ${result.error.code ?? result.error.message}` };
  const lines = `${result.stdout}\n${result.stderr}`.split('\n').flatMap(line => { try { return [JSON.parse(line)]; } catch { return []; } });
  const errors = lines.find(line => line.type === 'summary')?.fields?.advisories?.errors;
  if (!Number.isInteger(errors) || (errors > 0) !== (result.status !== 0)) {
    const said = lines.find(line => line.type === 'log' && line.fields?.level === 'ERROR')?.fields.message;
    return { ok: false, reason: `cargo deny gave no answer: ${plain(said ?? (result.stderr.trim() || `it exited with ${result.status}`))}` };
  }
  /* A warning to cargo deny, and half an answer here. */
  if (lines.some(line => line.fields?.code === 'index-failure')) return { ok: false, reason: 'cargo deny could not read whether a crate was withdrawn' };
  return { ok: true, errors, found: lines.filter(line => line.type === 'diagnostic' && line.fields?.severity === 'error').map(({ fields }) => `${fields.advisory?.id ?? fields.code}: ${fields.message}`) };
}
/* Whether the database, as cargo deny reads it here, knows of an advisory that is certainly in it. */
function runDenyControl(timeoutMs) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-crate-audit-'));
  try {
    fs.mkdirSync(path.join(directory, 'src'));
    fs.writeFileSync(path.join(directory, 'src', 'lib.rs'), '');
    /* Under the toolchain the crates are asked with: a machine may have no other. */
    fs.copyFileSync(path.join(ROOT, 'rust-toolchain.toml'), path.join(directory, 'rust-toolchain.toml'));
    fs.writeFileSync(path.join(directory, 'Cargo.toml'), `[package]\nname = "control"\nversion = "0.0.0"\nedition = "2021"\n[dependencies]\n${VULNERABLE_CRATE}\n`);
    const report = runDeny(directory, [], timeoutMs);
    return !report.ok || report.errors > 0 ? report : { ok: false, reason: 'cargo deny finds nothing in time 0.1.43, which has RUSTSEC-2020-0071, so its silence says nothing' };
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}
/* When the database last changed, by the copy cargo deny just fetched. */
function rustsecDate() {
  /* shortcut: Cargo's home where it is by default; with one set elsewhere the date is not found, and the crates read as unknown. */
  const home = path.join(os.homedir(), '.cargo', 'advisory-dbs');
  const copies = fs.existsSync(home) ? fs.readdirSync(home).filter(name => name.startsWith('advisory-db-')) : [];
  const dates = copies.map(name => String(spawnSync('git', ['-C', path.join(home, name), 'log', '-1', '--format=%cI'], { encoding: 'utf8' }).stdout).trim()).filter(date => Number.isFinite(Date.parse(date)));
  return dates.sort((a, b) => Date.parse(a) - Date.parse(b)).at(-1) ?? null;
}
function rustRow(settings, deadline) {
  const crates = read('Cargo.lock').match(/^\[\[package\]\]$/gm).length;
  const row = { component: 'Rust crates', required: true, identity: `Cargo.lock, ${crates} packages, ${digestOf('Cargo.lock')}`, source: 'RustSec advisory database, by cargo deny', asOf: 'unknown',
    scope: 'the locked graph: vulnerable, unsound and unmaintained crates (deny.toml); withdrawn ones only as this machine\'s copy of the index has them', owner: 'repository owner' };
  const [control, own] = [runDenyControl, timeoutMs => runDeny(ROOT, ['--locked'], timeoutMs)].map(look => obtain(look, settings, deadline));
  const missing = [control, own].find(answer => !answer.report);
  if (missing) return { ...row, status: STATUS.unknown, detail: missing.failures.at(-1), next: 'Install the toolchain (ci/install-rust.sh) or run it again; an audit that cannot be read is not a pass.' };
  const date = rustsecDate();
  if (own.report.errors) return { ...row, asOf: date ?? 'unknown', status: STATUS.affected, detail: own.report.found.join('; ') || `${own.report.errors} advisories`, next: 'Update the crate in a pull request; CI holds the rest.' };
  if (!(date && daysSince(date) <= RUSTSEC_STALE_DAYS)) return { ...row, asOf: date ?? 'unknown', status: STATUS.unknown, detail: `the database is an old copy, of ${date ?? 'no known date'}`, next: 'Let cargo deny fetch it again.' };
  return { ...row, asOf: `database of ${date.slice(0, 10)}`, status: STATUS.none, detail: 'nothing the policy blocks', next: 'None.' };
}

/* ---- What nothing here asks about ---------------------------------------------------------------- */

function notAsked() {
  const files = ['deploy/genesis/Dockerfile', 'deploy/vps/app-net.Dockerfile'];
  const bases = [...new Set(files.flatMap(file => [...read(file).matchAll(/^FROM (\S+)/gm)].map(([, image]) => image)))];
  const tags = [...read('deploy/vps/compose.yaml').matchAll(/^ {4}image: ((?:caddy|postgres):\S+)$/gm)].map(([, image]) => image);
  const workflows = fs.readdirSync(path.join(ROOT, '.github', 'workflows')).filter(name => name.endsWith('.yml'));
  const actions = new Set(workflows.flatMap(name => [...read(`.github/workflows/${name}`).matchAll(/uses: (\S+@[0-9a-f]{40})/g)].map(([, action]) => action)));
  const row = (component, identity, source, next) => ({ component, required: false, identity, source, asOf: 'never', scope: 'none', status: STATUS.unknown, detail: 'no source is asked', owner: 'repository owner', next });
  /* Which edition is current stands on a page that a person reads: all that is known here is how long ago somebody did. */
  const { standards } = JSON.parse(read('config/standards.json'));
  const due = standards.filter(({ checkedOn, reviewEveryDays }) => daysSince(checkedOn) > reviewEveryDays).map(({ id }) => id);
  return [
    row('Rust toolchain', /^channel = "([^"]+)"$/m.exec(read('rust-toolchain.toml'))[1], 'blog.rust-lang.org, security announcements', 'Read the announcements when the toolchain is next changed.'),
    row('Packages inside the base images', bases.join(', '), 'Debian security tracker, for bookworm', 'Before a deployment, compare each tag\'s digest with the pin: a newer one carries Debian\'s fixes.'),
    row('Caddy', `${tags.filter(tag => tag.startsWith('caddy')).join(', ')} (a tag, pinned on the machine)`, 'github.com/caddyserver/caddy, security advisories', 'Pin the digest when a machine is set up, and read its advisories then.'),
    row('PostgreSQL', `${tags.filter(tag => tag.startsWith('postgres')).join(', ')} (a tag); the hosted one is the provider's`, 'postgresql.org/support/security', 'Read it at each quarterly minor release.'),
    row('GitHub Actions', `${actions.size} actions, each by commit`, 'github.com/advisories, ecosystem Actions', 'Read an action\'s advisories when its pin is changed.'),
    {
      ...row('Editions of standards', `config/standards.json, ${standards.length} standards, ${digestOf('config/standards.json')}`, 'each publisher\'s own page, by a person', due.length ? 'Read their pages, then write down the day and what is current.' : 'None.'),
      asOf: `${standards.map(({ checkedOn }) => checkedOn).sort()[0]} or later`, scope: 'how long ago each page was read; not whether another edition is out',
      detail: due.length ? `${due.length} due to be read again: ${due.join(', ')}` : 'none is due to be read again'
    },
    row('What is deployed', 'not read here: these are the repository\'s pins', 'the deployment\'s own record of its commit and image digest', 'Compare it with the pins above; an old deployment is not made safe by a new pin.')
  ];
}

/* ---- The answer, and the exit that goes with it ------------------------------------------------- */

/* One judgement of the rows, for the words, the JSON and the exit alike. */
function verdictOf(components) {
  const affected = components.filter(({ status }) => status === STATUS.affected).map(({ component }) => component);
  const unanswered = components.filter(({ status, required }) => required && status !== STATUS.none && status !== STATUS.affected).map(({ component }) => component);
  const notCovered = components.filter(({ required }) => !required).map(({ component }) => component);
  const required = components.filter(one => one.required);
  const exit = affected.length ? 1 : unanswered.length || !required.length ? 2 : 0;
  return { exit, passed: exit === 0, affected, unanswered, notCovered };
}
function headline({ exit, affected, unanswered, notCovered }) {
  const rest = `Not covered, so nothing is said of them: ${notCovered.join(', ')}.`;
  const open = unanswered.length ? ` No answer that can be trusted for: ${unanswered.join(', ')}.` : '';
  if (exit === 1) return `FAILED. Affected: ${affected.join(', ')}.${open} ${rest}`;
  if (exit === 2) return `NOT KNOWN, which is not a pass.${open} ${rest}`;
  return `The required questions were answered, with nothing blocking. ${rest}`;
}
const COLUMNS = Object.freeze([['Component', 'component'], ['Status', 'status'], ['Identity', 'identity'], ['Asked', 'source'], ['As of', 'asOf'], ['Scope', 'scope'], ['Detail', 'detail'], ['Who', 'owner'], ['Next', 'next']]);
const table = components => [COLUMNS.map(([name]) => name), COLUMNS.map(() => '---'), ...components.map(one => COLUMNS.map(([, key]) => plain(one[key])))].map(cells => `| ${cells.join(' | ')} |`).join('\n');

function main(args = process.argv.slice(2), env = process.env) {
  if (args.some(arg => arg !== '--json') || args.length > 1) {
    process.stderr.write('usage: node scripts/self-audit.js [--json]\n');
    process.exitCode = 2;
    return;
  }
  const settings = auditSettings(env);
  const within = () => Date.now() + MAX_TOTAL_BUDGET_MS;
  const control = obtain(runControl, settings, within());
  const components = [
    nodeRow(control, settings, within()), npmRow('npm packages, production', false, control, settings, within()), npmRow('npm packages, development', true, control, settings, within()),
    rustRow(settings, within()), ...notAsked()
  ];
  const verdict = verdictOf(components);
  const checkedAt = new Date().toISOString();
  const text = `Self-audit of ${checkedAt}. ${headline(verdict)}\n\n${table(components)}\n`;
  process.stdout.write(args.length ? `${JSON.stringify({ version: 1, checkedAt, ...verdict, says: headline(verdict), components: components.map(one => ({ ...one, detail: plain(one.detail) })) }, null, 2)}\n` : text);
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, text);
  process.exitCode = verdict.exit;
}

/* What keeps it from asking at all is no advisory: it exits as a question with no answer does, and prints no table. */
if (require.main === module) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`self-audit could not run: ${error.message}\n`);
    process.exitCode = 2;
  }
}

module.exports = Object.freeze({ STATUS, verdictOf, headline });
