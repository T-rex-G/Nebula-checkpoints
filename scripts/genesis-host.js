#!/usr/bin/env node
'use strict';

/*
 * One host for a Genesis development deployment (NX-6): the Node server, the
 * native control plane and the scan worker, run as one service.
 *
 * The plane listens on loopback only, on a port of the host's choosing; the
 * server reaches it there (NV_NATIVE_ASSETS_URL) and is the only process
 * that listens on the service's public port (PORT). The worker reaches the
 * plane's broker on the same loopback address with a secret this host makes
 * at boot, unless one is given, and holds no provider credential.
 *
 * Each process is given only what it needs. The plane gets the GitHub App's
 * secrets and its two database roles; the server gets everything else but
 * those; the worker gets the broker's address and its secret, and nothing
 * more, and a bounded heap. Secrets are passed as files, never as values.
 *
 * A host that runs as root (deploy/genesis/Dockerfile) runs the three as three
 * users (USERS), so none may read another's environment (/proc/<pid>/environ),
 * signal it or open the copies of its secret files: each secret is a copy of
 * its own, 0400 and owned by the one process that reads it (custody), removed
 * when the host exits. The originals stay as the platform mounted them: one
 * that others, a group other than root's, or one of the three may read is logged
 * (host-secret-exposed), and in production with connected assets the host
 * refuses to start rather than leave it to the worker. A host that is not root cannot change users, and says so
 * (host-isolation); in production it refuses connected assets rather than run
 * the worker, which reads untrusted code, as the plane's and the server's own
 * user. The three still share one kernel and one network: the worker's egress
 * is not yet confined by the operating system.
 *
 * Until the deployment names the asset store's role
 * (NV_NATIVE_ASSETS_DATABASE_URL), the host runs accounts only: the plane
 * serves its authority role alone, the server is given no plane address (so
 * it offers no asset page and registers no asset route), and no worker runs.
 * With that role, NV_NATIVE_ASSETS_SERVES names the halves it serves
 * (packages/contracts/src/asset-halves.ts), both by default. Repositories need
 * the GitHub App, without which the plane refuses to start, and the scan
 * worker. Sites need neither: where they are served alone no worker runs, and
 * the App's files, if any are mounted, are neither read nor given to anyone.
 *
 * Public sites are read by none of these. Where an operator has approved
 * exact ones (NV_SITE_PROBE=public, ADR-121), a fourth process reads them, as
 * a fourth user, for the plane alone; it holds nothing but its secret and the
 * approval, and is started again like the worker if it ends. The images here
 * do not contain it, so the setting alone stops the host.
 *
 * Start-up is in order (prober, plane, server, worker), each waiting for the one
 * before to listen. If the plane or the server exits, the others are stopped
 * and the host exits non-zero, so the platform restarts the whole. The worker
 * reads untrusted code within a bounded heap, so one repository may end it:
 * it alone is started again, a second later and then twice as long each time
 * up to a minute, and accounts, findings and sites stay served meanwhile. A
 * worker that ran ten minutes starts from a second again. SIGTERM and SIGINT
 * stop them in reverse order, each given ten seconds.
 *
 * NV_HOST_MEASURE_MS, when set, logs each process's resident memory at that
 * interval, and the peaks when the host stops: the numbers a 512 MB
 * instance has to hold.
 */

const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { assetHalves } = require('../packages/contracts/src/asset-halves.ts');

const ROOT = path.resolve(__dirname, '..');
const GRACE_MS = 10_000;
/* Before a worker that ended is started again: the first wait, the longest, and how long a worker runs to be counted steady. */
const WORKER_RESTART_MS = 1_000;
const WORKER_RESTART_MAX_MS = 60_000;
const WORKER_STEADY_MS = 600_000;
const READY_MS = 60_000;
const POLL_MS = 200;
/* How often, and how many times, the worker's confinement is looked for before the host gives up: ten seconds. */
const EGRESS_LOOK_MS = 500;
const EGRESS_LOOKS = 20;
const SECRET_BYTES = 48;
/* Each process's user and group when the host is root: deploy/genesis/Dockerfile makes them. */
const USERS = { plane: 10001, server: 10002, worker: 10003, prober: 10004 };

/*
 * The plane's own variables: its listener and databases, the GitHub App, its origin and ruleset, whether it scans
 * repositories on its own (ADR-123: the operator's switch), the operator's own
 * files of advisories (ADR-125) and of the builders that are trusted (ADR-127), each read where it is,
 * whether it may look dependencies up (ADR-114: the deployment's opt-in, and a loopback base the plane itself refuses in
 * production, so a base set there by mistake stops the plane rather than being dropped unseen), and the probe its
 * site routes read through (mission section 6: a lab's fixture or loopback probe, which a production plane refuses
 * for the same reason; or `public`, whose settings are the plane's and the prober's alone). The push limit shares the
 * NV_NATIVE_ prefix but is the server's (server-settings.ts), so it stays with the server.
 */
const PLANE_ONLY = /^NV_(NATIVE_(?!PUSH_MAX_MB$)|GITHUB_|PUBLIC_ORIGIN$|SCAN_RULESET_DIGEST$|SCAN_SECRET_KEY_FILE$|AUTOMATIC_SCANS$|ADVISORY_FEED_FILE$|PROVENANCE_TRUST_FILE$|DEPENDENCY_LOOKUPS$|DEPENDENCY_LOOKUP_BASE$|SITE_PROBE(?:_LOOPBACK_PORT|_FIXTURES)?$|SITE_PUBLIC_(?:PORT|SECRET_FILE|APPROVAL_FILE)$|SITE_RESOLVER$)/;
/* What every process may keep from the host's environment: where programs and certificates are, and how to log. */
const COMMON = /^(PATH|HOME|LANG|LC_ALL|TZ|SSL_CERT_FILE|SSL_CERT_DIR|NODE_EXTRA_CA_CERTS|RUST_LOG)$/;

const log = (event, detail = {}) => process.stdout.write(`${JSON.stringify({ component: 'host', event, ...detail })}\n`);

function pick(env, keep) {
  return Object.fromEntries(Object.entries(env).filter(([name]) => COMMON.test(name) || keep(name)));
}

/* The halves of the connected assets the deployment serves: neither until it names the asset store's role. */
function serves(env) {
  return assetHalves(Boolean(env.NV_NATIVE_ASSETS_DATABASE_URL), env.NV_NATIVE_ASSETS_SERVES);
}

/*
 * What the plane is given from the host's environment: its own variables and NODE_ENV, which decides its production
 * posture (secure cookie, https origin, no loopback GitHub). The GitHub App's only where repositories are served, and
 * never the resolver, which is the prober's to ask.
 */
function planeEnvironment(env) {
  const { repositories } = serves(env);
  return pick(env, name => name !== 'NV_SITE_RESOLVER' && ((PLANE_ONLY.test(name) && (repositories || !name.startsWith('NV_GITHUB_'))) || name === 'NODE_ENV'));
}

/*
 * What the site prober is given (native/apps/nv-site-probe, ADR-121): its port, its copies of the secret and of the
 * approval, and the resolver the operator named. No database, provider, session or address of another process.
 */
function proberEnvironment(env, given) {
  return { ...pick(env, () => false), NV_SITE_RESOLVER: env.NV_SITE_RESOLVER, ...given };
}

/*
 * Why the public sites an operator approved may not be read here, or null. One setting never turns it on: the
 * deployment serves sites, the host is root and gives the prober a user of its own, the image contains the prober
 * (none here does), and the approval is a file only root may have written.
 */
function publicRefusal(env, { sites, root, binary }) {
  if (!sites) return 'NV_SITE_PROBE=public reads sites, and this deployment serves none';
  if (!root) return 'NV_SITE_PROBE=public needs a root host, to run the site prober as a user of its own';
  if (!fs.existsSync(binary)) return 'NV_SITE_PROBE=public needs the site prober, which this image does not contain';
  if (!net.isIPv4(env.NV_SITE_RESOLVER ?? '')) return 'NV_SITE_PROBE=public needs the DNS resolver NV_SITE_RESOLVER names, by its IPv4 address: it learns every name that is read';
  const file = env.NV_SITE_PUBLIC_APPROVAL_FILE;
  if (!file || !fs.existsSync(file)) return 'NV_SITE_PROBE=public needs an approval, the file NV_SITE_PUBLIC_APPROVAL_FILE names';
  const { uid, mode } = fs.statSync(file);
  return uid !== 0 || (mode & 0o022) ? 'NV_SITE_PUBLIC_APPROVAL_FILE may be written by others than root' : null;
}

/* What the worker is given: its name and NODE_ENV from the host's environment, the broker's loopback address and its secret's file. */
function workerEnvironment(env, plane, secretFile, memoryBytes = null) {
  /* The memory the whole host may use: the machine's, the operator's NV_SCAN_MEMORY_BYTES, or the smaller of the two. */
  const operator = Number(env.NV_SCAN_MEMORY_BYTES);
  const known = [memoryBytes, Number.isSafeInteger(operator) && operator > 0 ? operator : null].filter(Boolean);
  return {
    ...pick(env, name => name === 'NV_SCAN_WORKER_NAME' || name === 'NODE_ENV'), NV_SCAN_BROKER_URL: plane, NV_SCAN_WORKER_SECRET_FILE: secretFile,
    /* The worker sizes how far a scan may trace by it. */
    ...(known.length && { NV_SCAN_MEMORY_BYTES: String(Math.min(...known)) })
  };
}

/*
 * The memory limit of the cgroup this host runs in, in bytes, or null when there is none (cgroup v2's "max", v1's
 * near-2^63 default, or no cgroup file at all). v2 is read at the host's own cgroup, named on the "0::" line of
 * /proc/self/cgroup, and at each cgroup above it up to /sys/fs/cgroup: the smallest limit binds (a systemd unit's
 * MemoryMax, a container sharing the host's cgroup namespace). v1 is read at the memory controller's path, then at the
 * controller's root.
 */
const UNLIMITED_BYTES = 2 ** 60;
function memoryLimitBytes(read = file => fs.readFileSync(file, 'utf8')) {
  const bytes = text => {
    const value = Number(String(text).trim());
    return Number.isSafeInteger(value) && value > 0 && value < UNLIMITED_BYTES ? value : null;
  };
  const attempt = file => { try { return read(file); } catch { return null; } };
  const own = attempt('/proc/self/cgroup') || '';
  const unified = own.split('\n').find(entry => entry.startsWith('0::'));
  const nested = unified && unified.slice(3).trim().startsWith('/') && !unified.includes('/..') ? unified.slice(3).trim() : '/';
  const levels = [];
  for (let at = nested; ; at = at.slice(0, at.lastIndexOf('/')) || '/') { levels.push(at); if (at === '/') break; }
  const v2 = levels.map(at => attempt(`/sys/fs/cgroup${at === '/' ? '' : at}/memory.max`)).filter(text => text !== null);
  if (v2.length) {
    const limits = v2.map(bytes).filter(Boolean);
    return limits.length ? Math.min(...limits) : null;
  }
  /* A v1 line names its controllers then its path: "7:memory:/nv-a" matches; "0::/" (v2) does not. */
  const line = own.split('\n').find(entry => /^\d+:([^:]*,)?memory(,[^:]*)?:/.test(entry));
  const where = line ? line.slice(line.lastIndexOf(':') + 1) : '';
  const v1 = attempt(`/sys/fs/cgroup/memory${where === '/' ? '' : where}/memory.limit_in_bytes`) ?? attempt('/sys/fs/cgroup/memory/memory.limit_in_bytes');
  return v1 === null ? null : bytes(v1);
}

/* The memory the host may use: its cgroup's limit, never more than the machine has (a limit above RAM does not bind). */
function hostMemoryBytes(limit = memoryLimitBytes(), machine = os.totalmem()) {
  return Math.min(limit ?? machine, machine);
}

/*
 * The worker's own heap, bounded: a scan of d7191f85 (600 files, 6 MB) peaks at 22 MiB of heap on the worker's
 * main thread. The analysis runs on a thread the worker sizes to its own budget (scan-worker.ts, sizeAnalysisThreads).
 */
const WORKER_HEAP_MB = 128;
function workerArguments(root = ROOT) {
  return [`--max-old-space-size=${WORKER_HEAP_MB}`, path.join(root, 'apps', 'api', 'src', 'modules', 'uranus', 'application', 'scan-worker.ts')];
}

/* What the server is given: everything but the plane's and the host's own, and, only where assets are connected, the plane's address and the halves it serves. */
function serverEnvironment(env, plane) {
  const given = Object.fromEntries(Object.entries(env).filter(([name]) => !PLANE_ONLY.test(name) && !/^NV_(SCAN_|HOST_)/.test(name)));
  const { repositories, sites } = serves(env);
  const halves = [repositories && 'repositories', sites && 'sites'].filter(Boolean).join(',');
  return halves ? { ...given, NV_NATIVE_ASSETS_URL: plane, NV_NATIVE_ASSETS_SERVES: halves } : given;
}

/* A loopback port no one listens on, and none of `taken`: one given out before and not listened on yet is still free to the kernel, which may offer it again. */
async function freePort(...taken) {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => resolve(taken.includes(port) ? freePort(...taken) : port));
    });
  });
}

/* Ready when the port accepts a connection; refused when the process exits first or the time runs out. */
async function listening(port, child, what) {
  const until = Date.now() + READY_MS;
  while (Date.now() < until) {
    if (child.exitCode !== null || child.signalCode !== null) throw new Error(`${what} exited before it listened`);
    const open = await new Promise(resolve => {
      const socket = net.connect({ host: '127.0.0.1', port }, () => { socket.end(); resolve(true); });
      socket.once('error', () => resolve(false));
    });
    if (open) return;
    await new Promise(resolve => setTimeout(resolve, POLL_MS));
  }
  throw new Error(`${what} did not listen within ${READY_MS / 1000} s`);
}

/*
 * A secret in custody: written to <dir>/<owner>/<name>, mode 0400, and given to its process's user when the host is
 * root (chown), so no other process's user may open it. The directories stay root's and 0711: a process may reach its
 * own file by name, none may list what the others hold, and the host may remove them all without reading any.
 */
function custody(dir, owner, name, text, chown = null) {
  const home = path.join(dir, owner);
  fs.mkdirSync(home, { recursive: true });
  fs.chmodSync(home, 0o711);
  const file = path.join(home, name);
  fs.writeFileSync(file, text, { mode: 0o400, flag: 'wx' });
  if (chown) chown(file, USERS[owner], USERS[owner]);
  return file;
}

/*
 * Whether one of the host's processes may open a secret's original: its mode lets others read it, or a group that is
 * not root's, or it belongs to one of their users. Another owner is not refused: which one a platform gives is its own.
 */
function exposed(file) {
  const { mode, uid, gid } = fs.statSync(file);
  return Boolean(mode & 0o004) || (Boolean(mode & 0o040) && gid !== 0) || Object.values(USERS).includes(uid);
}

/* A process's lines on the host's own output, each marked with its name; run as the user given (uid and gid), if any. */
function start(name, command, args, env, run = spawn, user = {}) {
  const child = run(command, args, { env, stdio: ['ignore', 'pipe', 'pipe'], ...user });
  for (const stream of [child.stdout, child.stderr]) {
    let rest = '';
    stream.setEncoding('utf8');
    stream.on('data', chunk => {
      const lines = (rest + chunk).split('\n');
      rest = lines.pop();
      for (const line of lines) if (line) process.stdout.write(`[${name}] ${line}\n`);
    });
  }
  return child;
}

/* Resident and peak memory, in KiB, as Linux reports them; null where /proc is not there. */
function memoryOf(pid) {
  try {
    const status = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const read = key => Number((new RegExp(`^${key}:\\s+(\\d+) kB$`, 'm').exec(status) || [])[1]);
    return { rss: read('VmRSS'), peak: read('VmHWM') };
  } catch {
    return null;
  }
}

/*
 * Whether the worker's user is confined: a process of that user reaches the plane's port and is refused the server's.
 * The rules are the deployment's, loaded by another container (deploy/vps/worker-egress.nft), so they are looked for
 * and not assumed, and for a few seconds, because they may still be loading. This says how things are at start; after
 * it, the rules' own counter does.
 */
const EGRESS_LOOK = `const { connect } = require('node:net');
const reaches = port => new Promise(say => { const to = connect({ host: '127.0.0.1', port, timeout: 2000 }, () => { to.destroy(); say(true); });
  to.on('timeout', () => { to.destroy(); say(false); }).on('error', () => say(false)); });
Promise.all(process.argv.slice(1).map(Number).map(reaches)).then(([plane, server]) => { process.exitCode = plane && !server ? 0 : 1; });`;
async function workerConfined(planePort, serverPort, as, run, lookMs, over) {
  for (let look = 0; look < EGRESS_LOOKS && !over(); look += 1) {
    const asked = run(process.execPath, ['-e', EGRESS_LOOK, String(planePort), String(serverPort)], { env: {}, stdio: 'ignore', ...as });
    const code = await new Promise(resolve => { asked.once('exit', resolve); asked.once('error', () => resolve(null)); });
    if (code === 0) return true;
    await new Promise(resolve => setTimeout(resolve, lookMs));
  }
  return false;
}

async function main(env = process.env, { root = process.getuid() === 0, run = spawn, chown = fs.chownSync, restartMs = WORKER_RESTART_MS, lookMs = EGRESS_LOOK_MS } = {}) {
  const port = env.PORT;
  /* A TCP port as decimal digits, 1 to 65535: "10000" is one, "0", "65536" and "ten" are not. */
  if (!/^\d{1,5}$/.test(String(port ?? '')) || Number(port) < 1 || Number(port) > 65535) {
    throw new Error('PORT names the port the service listens on, 1 to 65535');
  }
  if (!env.NV_NATIVE_AUTHORITY_DATABASE_URL) {
    throw new Error('NV_NATIVE_AUTHORITY_DATABASE_URL names the plane\'s authority role');
  }
  /* Left out, it reads as off, and the server would serve the earlier profile: a GitHub token to sign in with, and no staging access asked for. */
  if (env.NODE_ENV === 'production' && String(env.NV_IDENTITY_PROVIDER || '').trim().toLowerCase() !== 'clerk') {
    throw new Error('NV_IDENTITY_PROVIDER must be clerk: a Genesis deployment signs accounts in');
  }
  const { repositories, sites } = serves(env);
  log('host-isolation', { users: root });
  /* The worker reads untrusted code; and, with or without one, the server faces the public while the plane holds the asset store's address. */
  if (!root && (repositories || sites) && env.NODE_ENV === 'production') {
    throw new Error('connected assets in production need a root host, to run the server, the plane and the worker each as a user of its own');
  }
  const as = name => (root ? { uid: USERS[name], gid: USERS[name] } : {});
  const planeBinary = env.NV_HOST_PLANE_BINARY || path.join(ROOT, 'bin', 'nv-control-plane');
  const planePort = Number(env.NV_HOST_PLANE_PORT) || await freePort(Number(port));
  const plane = `http://127.0.0.1:${planePort}`;
  /*
   * The plane's secret files and the worker's secret, each in custody: the GitHub App's files copied for the plane
   * alone, its paths rewritten to the copies; the worker's secret, the operator's or one made here, copied once for
   * the plane and once for the worker. The originals stay where the platform put them, so a root host checks that
   * neither others, nor a group other than root's, nor one of the three may read them: the copies protect nothing if
   * the worker may open one. All of them are the repositories': where those are not served, none is looked at.
   */
  const github = repositories ? Object.keys(env).filter(name => /^NV_GITHUB_\w+_FILE$/.test(name) && env[name]) : [];
  /* The scans' credential key is the plane's alone, and never made here: another key at each start would make every credential another finding (ADR-120). */
  const scanning = repositories ? ['NV_SCAN_WORKER_SECRET_FILE', 'NV_SCAN_SECRET_KEY_FILE'].filter(name => env[name]) : [];
  const originals = [...github, ...scanning];
  for (const name of root ? originals.filter(name => exposed(env[name])) : []) {
    log('host-secret-exposed', { name });
    if (env.NODE_ENV === 'production') throw new Error(`${name} may be read by others, by a group other than root's, or by one of the host's own processes: make it root's, 0400 or 0600`);
  }
  const probing = env.NV_SITE_PROBE === 'public';
  const proberBinary = env.NV_HOST_PROBER_BINARY || path.join(ROOT, 'bin', 'nv-site-probe');
  const refusal = probing ? publicRefusal(env, { sites, root, binary: proberBinary }) : null;
  if (refusal) throw new Error(refusal);
  const planeFiles = {};
  let workerSecret = null;
  let prober = null;
  let keep = null;
  if (repositories || probing) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-host-'));
    /* On stop, on a refusal, on any exit. */
    process.once('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
    fs.chmodSync(dir, 0o711);
    keep = (owner, name, text) => custody(dir, owner, name, text, root ? chown : null);
  }
  if (probing) {
    /* A secret of this start alone, whatever the host was given, and each side's own copy of it and of the approval. */
    const secret = crypto.randomBytes(SECRET_BYTES).toString('hex');
    const approval = fs.readFileSync(env.NV_SITE_PUBLIC_APPROVAL_FILE);
    const given = owner => ({ NV_SITE_PUBLIC_SECRET_FILE: keep(owner, 'site-secret', secret), NV_SITE_PUBLIC_APPROVAL_FILE: keep(owner, 'site-approval', approval) });
    const at = { NV_SITE_PUBLIC_PORT: String(await freePort(Number(port), planePort)) };
    prober = { ...at, ...given('prober') };
    Object.assign(planeFiles, at, given('plane'));
  }
  if (repositories) {
    for (const name of github) planeFiles[name] = keep('plane', name, fs.readFileSync(env[name]));
    const secret = env.NV_SCAN_WORKER_SECRET_FILE ? fs.readFileSync(env.NV_SCAN_WORKER_SECRET_FILE) : crypto.randomBytes(SECRET_BYTES).toString('hex');
    planeFiles.NV_SCAN_WORKER_SECRET_FILE = keep('plane', 'worker-secret', secret);
    workerSecret = keep('worker', 'worker-secret', secret);
    if (env.NV_SCAN_SECRET_KEY_FILE) planeFiles.NV_SCAN_SECRET_KEY_FILE = keep('plane', 'scan-secret-key', fs.readFileSync(env.NV_SCAN_SECRET_KEY_FILE));
  }

  const children = [];
  const peaks = new Map();
  let stopping = false;
  const stop = async code => {
    if (stopping) return;
    stopping = true;
    for (const { name, child } of [...children].reverse()) {
      if (child.exitCode !== null || child.signalCode !== null) continue;
      child.kill('SIGTERM');
      const ended = await Promise.race([
        new Promise(resolve => child.once('exit', () => resolve(true))),
        new Promise(resolve => setTimeout(() => resolve(false), GRACE_MS))
      ]);
      if (!ended) { log('host-kill', { process: name }); child.kill('SIGKILL'); }
    }
    if (peaks.size) log('host-memory-peak', { kib: Object.fromEntries(peaks) });
    process.exit(code);
  };
  /* A process that ends, or never started, ends the host, unless `then` says what follows instead. */
  const watch = (name, child, then = () => { void stop(1); }) => {
    const entry = { name, child };
    children.push(entry);
    const ended = facts => {
      if (!children.includes(entry)) return;
      if (stopping) return;
      children.splice(children.indexOf(entry), 1);
      log('host-process-exited', { process: name, ...facts });
      then();
    };
    child.once('exit', (code, signal) => ended({ code, signal }));
    child.once('error', error => ended({ code: error.code ?? null, signal: null }));
  };
  process.once('SIGTERM', () => { log('host-stopping', { signal: 'SIGTERM' }); void stop(0); });
  process.once('SIGINT', () => { log('host-stopping', { signal: 'SIGINT' }); void stop(0); });

  /* A process the others do without: when it ends it alone is started again, a little later each time. */
  const sustain = (name, launch, wait = restartMs) => {
    const began = Date.now();
    const child = launch();
    watch(name, child, () => {
      const next = Date.now() - began >= WORKER_STEADY_MS ? restartMs : wait;
      log(`host-${name}-restarts`, { inMs: next });
      setTimeout(() => { if (!stopping) sustain(name, launch, Math.min(next * 2, WORKER_RESTART_MAX_MS)); }, next);
    });
    return child;
  };

  if (prober) {
    const proberProcess = sustain('prober', () => start('prober', proberBinary, [], proberEnvironment(env, prober), run, as('prober')));
    await listening(Number(prober.NV_SITE_PUBLIC_PORT), proberProcess, 'the site prober');
  }

  const planeProcess = start('plane', planeBinary, [], { ...planeEnvironment(env), ...planeFiles, NV_NATIVE_LISTEN: `127.0.0.1:${planePort}` }, run, as('plane'));
  watch('plane', planeProcess);
  await listening(planePort, planeProcess, 'the control plane');

  /* The server as written, or the compiled one the deployment built (scripts/build-server.js). */
  const serverEntry = env.NV_HOST_SERVER_ENTRY || path.join(ROOT, 'apps', 'api', 'src', 'main.ts');
  const serverProcess = start('server', process.execPath, [serverEntry], serverEnvironment(env, plane), run, as('server'));
  watch('server', serverProcess);
  await listening(Number(port), serverProcess, 'the server');

  const confined = !repositories || env.NV_HOST_REQUIRE_WORKER_EGRESS !== '1' || await workerConfined(planePort, Number(port), as('worker'), run, lookMs, () => stopping);
  /* Stopping, the server is closed before the plane, and closed looks like refused: what a look says then is nothing, and no worker is started. */
  if (stopping) return;
  if (!confined) {
    log('host-worker-not-confined', { reason: 'the scan worker\'s user reaches more than the control plane, or not the control plane: load the egress rules (deploy/vps/worker-egress.nft)' });
    await stop(1);
    return;
  }
  if (repositories) {
    sustain('worker', () => start('worker', process.execPath, workerArguments(), workerEnvironment(env, plane, workerSecret, hostMemoryBytes()), run, as('worker')));
  }
  log('host-ready', { port: Number(port), plane: planePort, repositories, sites, publicSites: probing });

  const every = Number(env.NV_HOST_MEASURE_MS);
  if (every > 0) {
    setInterval(() => {
      const kib = {};
      for (const { name, child } of children) {
        const memory = child.pid ? memoryOf(child.pid) : null;
        if (!memory) continue;
        kib[name] = memory.rss;
        peaks.set(name, Math.max(peaks.get(name) || 0, memory.peak || 0));
      }
      const total = Object.values(kib).reduce((sum, value) => sum + (value || 0), 0);
      log('host-memory', { kib, totalKib: total });
    }, every).unref();
  }
}

if (require.main === module) {
  main().catch(error => { log('host-refused', { reason: String(error && error.message) }); process.exit(1); });
}

module.exports = { main, USERS, PLANE_ONLY, planeEnvironment, proberEnvironment, serverEnvironment, workerEnvironment, workerArguments, memoryLimitBytes, hostMemoryBytes, WORKER_HEAP_MB };
