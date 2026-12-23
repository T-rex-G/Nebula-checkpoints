'use strict';
/*
 * The product as a deployment runs it (scripts/genesis-host.js: plane, server
 * and worker), from whichever checkout is named, against one GitHub simulator
 * and one set of keys: so a release and the one before it can be run in turn
 * on the same origin, with the same accounts.
 *
 * It is driven over HTTP, as a page would. Nothing here needs the network.
 * Run as root on a machine with nft, the processes have a user of their own,
 * and the kernel refuses and counts whatever that user sends anywhere but
 * loopback: `outside()` is that count. Without them it is null: not looked at.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFileSync, spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { freePort } = require('./free-port');

const ISSUER = 'https://fixture-recovery.clerk.accounts.dev';
const PUBLISHABLE = `pk_test_${Buffer.from('fixture-recovery.clerk.accounts.dev$').toString('base64')}`;
const REPOSITORY = 'octo-owner/alpha';
/* A user no account of a machine has: the lab's processes, and nothing else, run as it. */
const LAB_USER = 61042;
/* A synthetic repository the engine finds a command injection in; no customer source. */
const VULNERABLE = ["const { exec } = require('child_process');", "const app = require('express')();", "app.get('/run', (req, res) => {",
  '  exec(req.query.cmd, (error, out) => res.send(out));', '});', ''].join('\n');

const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

async function until(what, look, ms = 60_000) {
  for (const deadline = Date.now() + ms; ;) {
    const seen = await look();
    if (seen) return seen;
    if (Date.now() >= deadline) throw new Error(`${what}: not within ${ms / 1000} s`);
    await wait(100);
  }
}

const listens = port => new Promise(resolve => {
  const socket = net.connect(port, '127.0.0.1', () => { socket.end(); resolve(true); });
  socket.on('error', () => resolve(false));
});

/* The user the lab's processes run as, with a rule of this lab's own that refuses and counts what they send off this machine. */
function confined() {
  if (process.getuid() !== 0 || spawnSync('nft', ['--version']).status !== 0) return { as: {}, outside: () => null, release() {} };
  const table = `nv_lab_${crypto.randomBytes(4).toString('hex')}`;
  execFileSync('nft', [`add table inet ${table}; add counter inet ${table} outside; add chain inet ${table} out { type filter hook output priority 0; policy accept; };
    add rule inet ${table} out meta skuid ${LAB_USER} oifname != "lo" counter name outside reject`]);
  const as = { uid: LAB_USER, gid: LAB_USER };
  const counted = () => Number(/packets (\d+)/.exec(execFileSync('nft', ['list', 'counter', 'inet', table, 'outside'], { encoding: 'utf8' }))[1]);
  const release = () => execFileSync('nft', ['delete', 'table', 'inet', table]);
  /* A nought says something only of a rule that counts: one try at a documentation address (RFC 5737), refused before it leaves. */
  spawnSync(process.execPath, ['-e', `require('net').connect(9, '192.0.2.1').on('error', () => {})`], { ...as, timeout: 10_000 });
  const tried = counted();
  if (tried < 1) { release(); throw new Error('the rule that counts what leaves this machine counted nothing'); }
  return { as, outside: () => counted() - tried, release };
}

async function genesisLab({ work, simulator }) {
  const user = confined();
  const children = [];
  const start = (name, command, args, env) => {
    const child = spawn(command, args, { env: { PATH: process.env.PATH, HOME: work, ...env }, stdio: ['ignore', 'pipe', 'pipe'], ...user.as });
    const said = { name, child, text: '' };
    for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { said.text += chunk; });
    children.push(said);
    return said;
  };
  const stop = async said => {
    if (said.child.exitCode === null && said.child.signalCode === null) {
      said.child.kill('SIGTERM');
      await until(`${said.name} stops`, () => said.child.exitCode !== null || said.child.signalCode !== null, 40_000);
    }
  };
  const release = async () => {
    try { for (const said of [...children].reverse()) await stop(said); } finally { user.release(); }
  };
  try {
    const file = (name, value) => {
      const where = path.join(work, name);
      fs.writeFileSync(where, value, { mode: 0o600 });
      if (user.as.uid) fs.chownSync(where, user.as.uid, user.as.gid);
      return where;
    };
    if (user.as.uid) fs.chownSync(work, user.as.uid, user.as.gid);
    const [simPort, serverPort] = [freePort(), freePort()];
    const origin = `http://localhost:${serverPort}`;
    const github = `http://127.0.0.1:${simPort}`;
    const secretOf = () => crypto.randomBytes(24).toString('hex');
    const [clientSecret, webhookSecret, sessionSecret] = [secretOf(), secretOf(), crypto.randomBytes(40).toString('hex')];
    const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const files = {
      NV_GITHUB_CLIENT_SECRET_FILE: file('client-secret', clientSecret),
      NV_GITHUB_PRIVATE_KEY_FILE: file('app.pem', crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' })),
      NV_GITHUB_WEBHOOK_SECRET_FILE: file('webhook-secret', webhookSecret)
    };
    const scenario = {
      app_id: 42, app_slug: 'nebulavisory-dev', client_id: 'Iv1simclient', client_secret: clientSecret, setup_url: `${origin}/api/assets/v1/connections/github/setup`,
      users: [{ id: 900, login: 'octo-owner', installations: [7] }], install_as: { user: 900, installation: 7 },
      installations: [{ id: 7, account: { id: 900, login: 'octo-owner', type: 'User' }, repository_selection: 'selected',
        permissions: { contents: 'read', metadata: 'read' }, suspended: false, repositories: [101] }],
      repositories: [{ id: 101, full_name: REPOSITORY, default_branch: 'main', private: true,
        files: [{ path: 'README.md', content: '# alpha\n' }, { path: 'src/run.js', content: VULNERABLE }] }],
      token_overreach: false
    };
    const sim = start('simulator', simulator, [], { NV_SIM_LISTEN: `127.0.0.1:${simPort}`, NV_SIM_SCENARIO_FILE: file('scenario.json', JSON.stringify(scenario)), NV_SIM_APP_KEY_FILE: files.NV_GITHUB_PRIVATE_KEY_FILE });
    await until('the simulator listens', () => listens(simPort));

    /* What the processes are given, beside their database addresses. The backup's key is none of it. */
    const given = {
      NV_SCAN_WORKER_NAME: 'recovery-worker', NV_GITHUB_APP_ID: '42', NV_GITHUB_APP_SLUG: 'nebulavisory-dev', NV_GITHUB_CLIENT_ID: 'Iv1simclient', ...files,
      NV_GITHUB_API_BASE: github, NV_GITHUB_WEB_BASE: github, NV_GITHUB_ALLOW_LOOPBACK_HTTP: '1', NV_PUBLIC_ORIGIN: origin,
      NODE_ENV: 'test', PORT: String(serverPort), SESSION_SECRET: sessionSecret, NV_DB_INSECURE: '1', NV_ALPHA_ACCESS_MODE: 'off',
      NV_DATABASE_MIGRATION_MODE: 'verify', NV_DEPLOYMENT_PROFILE: 'local', NV_GOVERNANCE_RUNTIME_FAILURE_MODE: 'warn',
      NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: origin, NV_CLERK_PUBLISHABLE_KEY: PUBLISHABLE,
      NV_CLERK_JWKS: JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_recovery', alg: 'RS256', use: 'sig' }] })
    };

    const ask = async (route, { cookie, method = 'GET', body } = {}) => {
      const headers = { 'x-nv': '1', ...(cookie ? { cookie } : {}), ...(body === undefined ? {} : { 'content-type': 'application/json' }) };
      const response = await fetch(`${origin}${route}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(20_000) });
      const text = await response.text();
      let parsed = text;
      try { parsed = JSON.parse(text); } catch { /* not JSON */ }
      return { status: response.status, body: parsed, setCookie: response.headers.getSetCookie() };
    };
    const well = (answer, what, status = 200) => { assert.equal(answer.status, status, `${what}: ${answer.status} ${JSON.stringify(answer.body).slice(0, 400)}`); return answer.body; };

    return {
      origin, ask, well, release, outside: user.outside, environment: Object.keys(given),
      /* A checkout's stack on the databases these addresses name: { ready } once the server answers, or { refused } with what it said as it stopped. */
      async run(root, addresses) {
        const planePort = freePort();
        /* The engine this checkout's plane is told to accept is its own, as the runbook asks: with another's, the release before stops the whole service. */
        const [, ruleset] = /RULESET_DIGEST = '([0-9a-f]{64})'/.exec(fs.readFileSync(path.join(root, 'apps/api/src/modules/uranus/domain/uranus-ruleset.ts'), 'utf8'));
        const host = start('the stack', process.execPath, [path.join(root, 'scripts', 'genesis-host.js')], {
          ...given, NV_SCAN_RULESET_DIGEST: ruleset, NV_HOST_PLANE_BINARY: path.join(root, 'target', 'release', 'nv-control-plane'), NV_HOST_PLANE_PORT: String(planePort),
          NV_NATIVE_AUTHORITY_DATABASE_URL: addresses.reader, NV_NATIVE_ASSETS_DATABASE_URL: addresses.writer, DATABASE_URL: addresses.runtime
        });
        const over = () => host.child.exitCode !== null || host.child.signalCode !== null;
        await until('the stack starts or stops', async () => over() || (host.text.includes('"host-ready"') && await listens(serverPort)), 90_000);
        const stopped = { said: () => host.text, stop: () => stop(host) };
        if (over()) return { refused: true, ...stopped };
        return { refused: false, ready: await ask('/readyz'), ...stopped };
      },
      /* An account's session: a token signed by this lab's issuer, taken by the server for its own cookie. */
      async signIn(sub) {
        const now = Math.floor(Date.now() / 1000);
        const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_recovery' })}.${encode({ iss: ISSUER, azp: origin, sub, sid: `sess_${crypto.randomBytes(8).toString('hex')}`,
          iat: now - 1, nbf: now - 10, exp: now + 59, v: 2, jti: crypto.randomBytes(8).toString('hex') })}`;
        const answer = await ask('/api/account/session', { method: 'POST', body: { token: `${head}.${crypto.sign('sha256', Buffer.from(head), signing.privateKey).toString('base64url')}` } });
        well(answer, 'a sign-in');
        return answer.setCookie[0].split(';')[0];
      },
      /* Connect through the simulator's install and authorize pages, which send the browser on at once, and select the repository. Its asset id. */
      async connect(cookie) {
        let where = well(await ask('/api/assets/v1/connections/github/start', { method: 'POST', cookie }), 'a connection starts').location;
        for (let hop = 0; hop < 8 && !/[?&]connection=/.test(where); hop += 1) {
          const response = await fetch(where, { redirect: 'manual', headers: where.startsWith(origin) ? { cookie } : {}, signal: AbortSignal.timeout(20_000) });
          await response.arrayBuffer();
          const next = response.headers.get('location');
          assert(next, `${new URL(where).pathname} answered ${response.status} and sent the browser nowhere`);
          where = new URL(next, where).href;
        }
        assert.equal(new URL(where).searchParams.get('connection'), 'connected');
        const listed = JSON.stringify(well(await ask('/api/assets/v1/overview', { cookie }), 'the assets'));
        const asset = (/"assetId":"([0-9a-f-]{36})"/.exec(listed) || [])[1];
        assert(asset, `the repository is listed: ${listed.slice(0, 400)}`);
        well(await ask(`/api/assets/v1/repositories/${asset}/select`, { method: 'POST', cookie }), 'the repository is selected');
        return asset;
      },
      /* A scan asked for and waited for, to its result. */
      async scan(cookie, assetId) {
        const asked = await ask('/api/code-security/v1/scans', { method: 'POST', cookie, body: { assetId, idempotencyKey: `rehearsal-${crypto.randomBytes(8).toString('hex')}` } });
        assert([200, 201, 202].includes(asked.status), `a scan is admitted: ${asked.status} ${JSON.stringify(asked.body).slice(0, 400)}`);
        const [, scanId] = /"scanId":"([0-9a-f-]{36})"/.exec(JSON.stringify(asked.body));
        return until('the scan ends', async () => {
          const read = well(await ask(`/api/code-security/v1/scans/${scanId}`, { cookie }), 'the scan');
          return /"state":"(succeeded|failed|cancelled)"/.test(JSON.stringify(read)) && read;
        }, 90_000);
      },
      sim
    };
  } catch (error) {
    await release();
    throw error;
  }
}

module.exports = { genesisLab, REPOSITORY };
