'use strict';

/*
 * One server as a deployment runs it, for one-server.cjs: a scratch database, the GitHub simulator, and the host with its
 * plane, server and worker, from what the image holds and nothing beside it. Everything is on this machine and made here.
 * The product is driven over HTTP, as a page would.
 *
 * shortcut: `provision` is the slice's own (vertical-slice.cjs), which exports nothing; make one of the two when either changes.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { Client, Pool } = require('pg');
const { runMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');
const grantsTool = require('../../scripts/db-role-grants.js');
const { freePort } = require('../../test/helpers/free-port');
const { imageTree } = require('../../test/helpers/image-tree');

const ROOT = path.join(__dirname, '..', '..');
const ADMIN = process.env.NV_TEST_DATABASE_URL;
const BINARIES = process.env.NV_PERF_BINARIES || path.join(ROOT, 'target', process.env.NV_SLICE_PROFILE || 'release');
const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '::1', '[::1]']);
const ISSUER = 'https://fixture-perf.clerk.accounts.dev';
const PUBLISHABLE = `pk_test_${Buffer.from('fixture-perf.clerk.accounts.dev$').toString('base64')}`;
/* As long as a page waits for an answer (account-main.ts). */
const PAGE_WAITS_MS = 15_000;
const STOP_MS = 40_000;
/* An account has 300 questions a minute (rate-admission.ts), and a second for good measure. */
const COUNTED_MS = 61_000;
const RESTED = 40;
const MIB = 1 << 20;

const wait = ms => new Promise(resolve => { setTimeout(resolve, ms); });
async function until(what, look, ms = 60_000, every = 100) {
  for (const deadline = Date.now() + ms; ;) {
    const seen = await look();
    if (seen) return seen;
    if (Date.now() >= deadline) throw new Error(`${what}: not within ${ms / 1000} s`);
    await wait(every);
  }
}
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const secretOf = () => crypto.randomBytes(24).toString('hex');
const listens = port => new Promise(resolve => {
  const socket = net.connect(port, '127.0.0.1', () => { socket.end(); resolve(true); });
  socket.on('error', () => resolve(false));
});
async function on(url, work) {
  const client = new Client({ connectionString: url });
  await client.connect();
  try { return await work(client); } finally { await client.end(); }
}

/* A database of this run's own and the four roles of a deployment, each with what it holds there and no more. */
async function provision() {
  assert(ADMIN, 'NV_TEST_DATABASE_URL must name a disposable local PostgreSQL test service');
  assert(LOOPBACK_HOSTS.includes(new URL(ADMIN).hostname), 'NV_TEST_DATABASE_URL must name a loopback test server, never a real database');
  const tag = crypto.randomBytes(5).toString('hex');
  const name = `nv_perf_${tag}`;
  const roles = Object.fromEntries(['owner', 'runtime', 'reader', 'writer'].map(role => [role, `nv_perf_${role}_${tag}`]));
  const passwords = Object.fromEntries(Object.keys(roles).map(role => [role, secretOf()]));
  const urlAs = (user, password) => { const url = new URL(ADMIN); url.pathname = `/${name}`; url.username = user; url.password = password; url.searchParams.set('sslmode', 'disable'); return url.toString(); };
  const drop = () => on(ADMIN, async admin => {
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    for (const role of ['runtime', 'reader', 'writer', 'owner']) await admin.query(`DROP ROLE IF EXISTS ${roles[role]}`);
  });
  try {
    await on(ADMIN, async admin => {
      await admin.query(`CREATE ROLE ${roles.owner} LOGIN PASSWORD '${passwords.owner}' NOSUPERUSER CREATEROLE`);
      await admin.query(`CREATE DATABASE ${name} OWNER ${roles.owner}`);
    });
    await on(urlAs(roles.owner, passwords.owner), async owner => {
      await owner.query(`REVOKE TEMPORARY ON DATABASE ${name} FROM PUBLIC`);
      await runMigrations(owner, { directory: path.join(ROOT, 'db/migrations'), logger: null });
      await owner.query(`CREATE ROLE ${roles.runtime} LOGIN PASSWORD '${passwords.runtime}'`);
      for (const statement of (await grantsTool.main(['statements', roles.runtime, roles.owner, name])).statements) await owner.query(statement);
      for (const key of ['reader', 'writer']) await owner.query(`CREATE ROLE ${roles[key]} LOGIN PASSWORD '${passwords[key]}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`);
      for (const statement of (await grantsTool.main(['native', roles.reader, roles.writer])).statements) await owner.query(statement);
    });
  } catch (error) {
    await drop().catch(() => {});
    throw error;
  }
  const admin = new URL(ADMIN);
  return { name, roles, drop, as: role => urlAs(roles[role], passwords[role]), adminUrl: urlAs(admin.username, decodeURIComponent(admin.password)) };
}

/*
 * A memory limit as a container's: a cgroup beneath the one this process is in, so that it can only be narrower. The host
 * reads it as it does in a container and sizes the worker by it. Null where the machine allows none to be made.
 * shortcut: cgroup v1 alone, which is what this machine has; v2 needs memory.max and memory.events.
 */
function memoryGroup(limitMiB) {
  const own = /^\d+:(?:[^:]*,)?memory(?:,[^:]*)?:(.*)$/m.exec(fs.readFileSync('/proc/self/cgroup', 'utf8'));
  if (!own) return null;
  const folder = path.join('/sys/fs/cgroup/memory', own[1], `nv-perf-${process.pid}`);
  const read = name => fs.readFileSync(path.join(folder, name), 'utf8');
  try {
    fs.mkdirSync(folder);
    fs.writeFileSync(path.join(folder, 'memory.limit_in_bytes'), String(limitMiB * MIB));
  } catch { return null; }
  let last = null;
  return {
    entry: path.join(folder, 'cgroup.procs'),
    /* What was read last, once the group is gone. */
    told() {
      try { last = { limitMiB, peakMiB: Math.round(Number(read('memory.max_usage_in_bytes')) / MIB), timesAtTheLimit: Number(read('memory.failcnt')), killedForMemory: Number((/^oom_kill (\d+)$/m.exec(read('memory.oom_control')) || [])[1] ?? 0) }; } catch { /* put away */ }
      return last;
    },
    remove: () => fs.rmdirSync(folder)
  };
}

/* The installations and repositories GitHub is made to have. One person administers all of them, and each is of one workspace. */
function scenario(origin, clientSecret, workspaces) {
  return {
    app_id: 42, app_slug: 'nebulavisory-dev', client_id: 'Iv1simclient', client_secret: clientSecret, setup_url: `${origin}/api/assets/v1/connections/github/setup`,
    users: [{ id: 900, login: 'octo-owner', installations: workspaces.map(one => one.installation) }], install_as: { user: 900, installation: workspaces[0].installation },
    installations: workspaces.map(one => ({ id: one.installation, account: { id: 900, login: 'octo-owner', type: 'User' }, repository_selection: 'selected',
      permissions: { contents: 'read', metadata: 'read' }, suspended: false, repositories: one.repositories.map(({ id }) => id) })),
    repositories: workspaces.flatMap(one => one.repositories.map(({ id, fullName, files }) => ({ id, full_name: fullName, default_branch: 'main', private: true, files }))),
    token_overreach: false
  };
}

async function openLab({ workspaces, memoryMiB = null }) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-perf-'));
  const shared = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-perf-feed-'));
  let closing = null;
  const undo = [() => { for (const folder of [work, shared]) fs.rmSync(folder, { recursive: true, force: true }); }];
  const putAway = async () => { for (const one of undo.reverse()) await Promise.resolve().then(one).catch(error => console.error(`one-server: not put away: ${error.message}`)); };
  /* Once, whoever asks, and each waits until it is done. */
  const close = () => (closing ??= putAway());
  /* Interrupted, it puts away what it made before it goes. */
  for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, () => { console.error(`one-server: ${signal}, putting away`); void close().then(() => process.exit(1)); });
  try {
    fs.chmodSync(shared, 0o755);
    const advisories = path.join(shared, 'advisories.json');
    const file = (name, value) => { const where = path.join(work, name); fs.writeFileSync(where, value, { mode: 0o600 }); return where; };
    for (const name of ['nv-control-plane', 'nv-github-sim']) assert(fs.existsSync(path.join(BINARIES, name)), `${name} is not in ${BINARIES}: build it, or name its folder in NV_PERF_BINARIES`);
    const image = imageTree();
    undo.push(() => fs.rmSync(image, { recursive: true, force: true }));
    /* Where the image has it, and where the plane's own user may start it. */
    fs.mkdirSync(path.join(image, 'bin'), { recursive: true });
    fs.copyFileSync(path.join(BINARIES, 'nv-control-plane'), path.join(image, 'bin', 'nv-control-plane'));
    fs.chmodSync(path.join(image, 'bin', 'nv-control-plane'), 0o755);

    const database = await provision();
    undo.push(database.drop);
    /* This program's own look at the rows, beside what it measures and as the service's superuser: it is counted in none of the figures. */
    const admin = new Pool({ connectionString: database.adminUrl, max: 2 });
    admin.on('error', () => {});
    undo.push(() => admin.end());
    const rows = async (text, values) => (await admin.query(text, values)).rows;

    const group = memoryMiB ? memoryGroup(memoryMiB) : null;
    assert(!memoryMiB || group, 'no memory cgroup can be made beneath this one, so nothing runs under a limit here');
    if (group) undo.push(group.remove);

    const [simPort, serverPort, planePort] = [freePort(), freePort(), freePort()];
    const origin = `http://localhost:${serverPort}`;
    const github = `http://127.0.0.1:${simPort}`;
    const clientSecret = secretOf();
    const keyFile = file('app.pem', crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }));
    const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

    /* What each process said, line by line, and which ended without having been asked to. */
    const lines = [];
    const run = (name, command, args, env, cwd = ROOT) => {
      const child = spawn(command, args, { cwd, env: { PATH: process.env.PATH, HOME: process.env.HOME, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
      for (const stream of [child.stdout, child.stderr]) {
        let rest = '';
        stream.setEncoding('utf8').on('data', chunk => { const said = (rest + chunk).split('\n'); rest = said.pop(); lines.push(...said.filter(Boolean).map(line => `[${name}] ${line}`)); });
      }
      undo.push(async () => {
        if (child.exitCode !== null || child.signalCode !== null) return;
        child.kill('SIGTERM');
        await until(`${name} stops`, () => child.exitCode !== null || child.signalCode !== null, STOP_MS);
      });
      return child;
    };
    const sim = run('simulator', path.join(BINARIES, 'nv-github-sim'), [], {
      NV_SIM_LISTEN: `127.0.0.1:${simPort}`, NV_SIM_SCENARIO_FILE: file('scenario.json', JSON.stringify(scenario(origin, clientSecret, workspaces))), NV_SIM_APP_KEY_FILE: keyFile
    });
    await until('the simulator listens', async () => { assert.equal(sim.exitCode, null, lines.join('\n')); return listens(simPort); });

    const settings = {
      NV_HOST_PLANE_PORT: String(planePort), NV_SCAN_WORKER_NAME: 'perf-worker',
      NV_NATIVE_AUTHORITY_DATABASE_URL: database.as('reader'), NV_NATIVE_ASSETS_DATABASE_URL: database.as('writer'), DATABASE_URL: database.as('runtime'),
      NV_GITHUB_APP_ID: '42', NV_GITHUB_APP_SLUG: 'nebulavisory-dev', NV_GITHUB_CLIENT_ID: 'Iv1simclient',
      NV_GITHUB_CLIENT_SECRET_FILE: file('client-secret', clientSecret), NV_GITHUB_PRIVATE_KEY_FILE: keyFile, NV_GITHUB_WEBHOOK_SECRET_FILE: file('webhook-secret', secretOf()),
      NV_GITHUB_API_BASE: github, NV_GITHUB_WEB_BASE: github, NV_GITHUB_ALLOW_LOOPBACK_HTTP: '1', NV_PUBLIC_ORIGIN: origin,
      NODE_ENV: 'test', PORT: String(serverPort), SESSION_SECRET: crypto.randomBytes(40).toString('hex'), NV_DB_INSECURE: '1', NV_DATABASE_MIGRATION_MODE: 'verify', NV_DEPLOYMENT_PROFILE: 'local',
      NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: origin, NV_CLERK_PUBLISHABLE_KEY: PUBLISHABLE,
      NV_CLERK_JWKS: JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_perf', alg: 'RS256', use: 'sig' }] }),
      /* This program stands where the proxy does and says which network each account comes from, so each is counted as its own (DEPLOY_VPS.md). */
      NV_TRUSTED_PROXIES: '127.0.0.1,::1', NV_ADVISORY_FEED_FILE: advisories
    };
    const command = [process.execPath, path.join(image, 'scripts', 'genesis-host.js')];
    /* Into its limit before anything of it runs: a shell that is put there becomes the host. */
    const host = group ? run('host', '/bin/sh', ['-c', 'echo $$ > "$0" && exec "$@"', group.entry, ...command], settings, image) : run('host', command[0], command.slice(1), settings, image);
    /* Settled only when the host ends before it is asked to: nothing that waits for the product would ever be answered then. */
    const over = new Promise((_, reject) => { host.once('exit', (code, signal) => { if (!closing) reject(new Error(`the host ended by itself (${signal ?? code})`)); }); });
    over.catch(() => {});
    await until('the server and its worker start', async () => {
      assert(host.exitCode === null && host.signalCode === null, `the host ended:\n${lines.slice(-40).join('\n')}`);
      return lines.some(line => line.includes('"host-ready"')) && listens(serverPort);
    }, 90_000);

    /* Each account comes from an address of its own, of those kept for documents (RFC 5737), and when it asked is kept as the server counts it. */
    let accounts = 0;
    const lately = new Map();
    const note = ({ address }) => { lately.set(address, [...(lately.get(address) ?? []).filter(at => at > Date.now() - COUNTED_MS), Date.now()]); };
    /* Until hardly anything is left in the minute of any account, so that no part spends what the next is allowed. */
    const rest = () => until('the accounts have rested', () => [...lately.values()].every(times => times.filter(at => at > Date.now() - COUNTED_MS).length < RESTED), 2 * COUNTED_MS, 500);
    const ask = async (route, { account, method = 'GET', body, key } = {}) => {
      if (account) note(account);
      const headers = { 'x-nv': '1', ...(account ? { cookie: account.cookie, 'x-forwarded-for': account.address } : {}), ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...(key ? { 'idempotency-key': key } : {}) };
      const from = performance.now();
      const answer = await fetch(`${origin}${route}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(PAGE_WAITS_MS) });
      const text = await answer.text();
      const endedAt = performance.now();
      let parsed = null;
      try { parsed = JSON.parse(text); } catch { /* not JSON */ }
      return { status: answer.status, body: parsed, text, endedAt, took: endedAt - from, retryAfter: Number(answer.headers.get('retry-after')) || null, setCookie: answer.headers.getSetCookie() };
    };
    const well = async (route, options, status = 200) => {
      const answer = await ask(route, options);
      assert.equal(answer.status, status, `${options?.method ?? 'GET'} ${route}: ${answer.status} ${answer.text.slice(0, 300)}`);
      return answer.body;
    };
    /* A session of an account: a token signed by this run's own issuer, taken by the server for its cookie. */
    const signIn = async (sub, held) => {
      const now = Math.floor(Date.now() / 1000);
      const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_perf' })}.${encode({ iss: ISSUER, azp: origin, sub: `user_${sub}`, sid: `sess_${secretOf()}`, iat: now - 1, nbf: now - 10, exp: now + 59, v: 2, jti: secretOf() })}`;
      const token = `${head}.${crypto.sign('sha256', Buffer.from(head), signing.privateKey).toString('base64url')}`;
      const address = held?.address ?? `198.51.100.${accounts += 1}`;
      const answer = await ask('/api/account/session', { method: 'POST', body: { token }, account: { cookie: '', address } });
      assert.equal(answer.status, 200, answer.text);
      const cookie = answer.setCookie[0].split(';')[0];
      const account = await well('/api/account', { account: { cookie, address } });
      return { cookie, address, state: { kind: 'signed-in', email: `${sub}@example.test`, body: account }, workspace: account.workspace.id };
    };
    /* Through the simulator's install and authorize pages, which send the browser on at once. GitHub names the installation in its answer, and here it is the workspace's own. */
    const connect = async (account, installation) => {
      let where = (await well('/api/assets/v1/connections/github/start', { method: 'POST', account })).location;
      for (let hop = 0; hop < 8 && !/[?&]connection=/.test(where); hop += 1) {
        const answer = await fetch(where, { redirect: 'manual', headers: where.startsWith(origin) ? { cookie: account.cookie } : {}, signal: AbortSignal.timeout(PAGE_WAITS_MS) });
        await answer.arrayBuffer();
        const next = answer.headers.get('location');
        assert(next, `${new URL(where).pathname} answered ${answer.status} and sent the browser nowhere`);
        where = new URL(next, where).href.replace(/([?&]installation_id=)\d+/, `$1${installation}`);
      }
      assert.equal(new URL(where).searchParams.get('connection'), 'connected');
    };
    /* The simulator answers the next `count` requests under a path this much later: how a scan is held in the middle. */
    const slow = async (prefix, delayMs, count) => {
      const answer = await fetch(`${github}/_sim/faults`, { method: 'POST', body: JSON.stringify({ path_prefix: prefix, delay_ms: delayMs, count }) });
      assert.equal(answer.status, 204, await answer.text());
    };
    return { origin, database, rows, advisories, lines, host, group, over, note, rest, ask, well, signIn, connect, slow, close };
  } catch (error) {
    await close();
    throw error;
  }
}

module.exports = { ISSUER, PAGE_WAITS_MS, ROOT, openLab, until, wait };
