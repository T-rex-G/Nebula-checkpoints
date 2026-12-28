'use strict';

/*
 * The VPS profile (deploy/vps) on a real Docker daemon, brought up as docs/operations/DEPLOY_VPS.md says and then
 * broken on purpose. test/vps-deployment.test.js reads the files; this runs them.
 *
 *   npm run test:vps-compose            builds both images from this checkout, then qualifies
 *   ... -- --images-ready               uses nebulavisory-genesis:${NV_IMAGE_TAG:-local} and nebulavisory-app-net:local
 *                                       as they are; the code in the first must be this checkout's
 *
 * It works on a copy of deploy/vps with throwaway secrets, under a project name of its own, and removes that project
 * and its volumes. Two things differ from the committed profile, and are said here: the proxy's port is a free one on
 * loopback, and the identity provider is a fixture. No GitHub, identity provider or other host is asked for anything.
 * The profile's network has a fixed range (172.30.250.0/24), so no other copy of the profile can be up on the daemon.
 *
 *   NV_VPS_RESTART_DAEMON="<command>"   a command that restarts the daemon, as a stand-in for a reboot. Name one only
 *                                       for a daemon that runs nothing else. Without it that part says "not run".
 *
 * Needs Linux with the daemon on this machine, root, Docker Compose, pg_dump 17, openssl and age. Without a daemon it
 * says BLOCKED and exits 2: that is never a pass. What it cannot show: a real reboot, the provider's firewall, SSH, a
 * public certificate, copies kept off the host, and the performance of the machine that is bought.
 */
const assert = require('node:assert/strict');
const { execFile, execFileSync, spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const { Client } = require('pg');
const grantsTool = require('../../scripts/db-role-grants.js');
const { USERS } = require('../../scripts/genesis-host.js');
const { RULESET_DIGEST } = require('../../apps/api/src/modules/uranus/domain/uranus-ruleset.ts');
const { loadBaseline, loadMigrations } = require('../../apps/api/src/platform/persistence/migrations.ts');
const { freePort } = require('../helpers/free-port');
const { END_SESSIONS } = require('../helpers/populated-042');

const ROOT = path.resolve(__dirname, '../..');
const PROJECT = `nvq${crypto.randomBytes(4).toString('hex')}`;
const execute = promisify(execFile);
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const secretOf = () => crypto.randomBytes(32).toString('hex');

async function until(what, look, ms = 120_000) {
  let last = '';
  for (const deadline = Date.now() + ms; Date.now() < deadline; await wait(500)) {
    try { const seen = await look(); if (seen) return seen; } catch (error) { last = String(error.message).slice(0, 600); }
  }
  throw new Error(`${what}: not within ${ms / 1000} s ${last}`);
}

const daemon = spawnSync('docker', ['info', '--format', '{{.ServerVersion}} {{.CgroupVersion}}'], { encoding: 'utf8' });
if (daemon.status !== 0) {
  console.log(JSON.stringify({ ok: false, result: 'BLOCKED', missing: 'a Docker daemon this user may use', run: 'npm run test:vps-compose, as root, on a machine with one' }));
  process.exit(2);
}

async function main() {
  assert.equal(process.getuid(), 0, 'run as root: the profile\'s secrets are root\'s');
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-vps-'));
  const profile = path.join(work, 'vps');
  fs.cpSync(path.join(ROOT, 'deploy', 'vps'), profile, { recursive: true, filter: from => !/(?:^|\/)(?:secrets|app\.env|\.env)$/.test(path.relative(path.join(ROOT, 'deploy', 'vps'), from)) });
  const port = freePort();
  const origin = `https://localhost:${port}`;
  const tag = process.env.NV_IMAGE_TAG || 'local';
  const files = ['-f', 'compose.yaml', '-f', 'lab.yaml'];
  const env = { ...process.env, COMPOSE_PROJECT_NAME: PROJECT, NV_IMAGE_TAG: tag, NV_SITE_ADDRESS: 'localhost' };
  const docker = async (args, { input } = {}) => {
    const running = execute('docker', args, { cwd: profile, env, maxBuffer: 16 * 1024 * 1024, timeout: 300_000 });
    running.child.stdin.end(input);
    return (await running).stdout.trim();
  };
  const compose = (args, options, extra = []) => docker(['compose', ...files, ...extra, ...args], options);
  const container = service => `${PROJECT}-${service}-1`;
  const inspect = async (service, format) => docker(['inspect', '-f', format, container(service)]);
  /* Asked as a user of the container: the status it ended with, and what it wrote. */
  const as = async (uid, service, ...command) => {
    try { return { code: 0, out: await docker(['exec', '-u', String(uid), container(service), ...command]) }; } catch (error) { return { code: error.code, out: `${error.stdout || ''}${error.stderr || ''}` }; }
  };
  const superuser = sql => compose(['exec', '-T', 'postgres', 'psql', '-U', 'postgres', '-v', 'ON_ERROR_STOP=1', '-At', ...(sql.database ? ['-d', sql.database] : []), ...(sql.whole ? ['--single-transaction'] : [])], { input: sql.text });
  const done = [];
  const check = async (what, run) => { const seen = await run(); done.push(seen === undefined ? what : `${what}: ${seen}`); process.stderr.write(`vps: ${done.at(-1)}\n`); };
  let forward;
  try {
    /* ---- What an operator makes: secrets, settings, a CA, roles' passwords ---- */
    const secrets = path.join(profile, 'secrets');
    for (const directory of ['env', 'github', 'scan']) fs.mkdirSync(path.join(secrets, directory), { recursive: true, mode: 0o700 });
    const secret = (name, value) => fs.writeFileSync(path.join(secrets, name), value, { mode: 0o600 });
    const passwords = Object.fromEntries(['owner', 'runtime', 'reader', 'writer'].map(role => [role, secretOf()]));
    const urlAs = (role, address, password = passwords[role]) => Object.assign(new URL(address), { username: `nv_${role}`, password }).toString();
    const urlFor = role => urlAs(role, 'postgresql://postgres:5432/nebulavisory?sslmode=verify-full&sslrootcert=/etc/nv/pg-ca.crt');
    secret('env/SESSION_SECRET', secretOf());
    secret('env/NV_SNAPSHOT_SIGNING_SECRET', secretOf());
    secret('scan/secret-key', secretOf());
    secret('pg_superuser_password', secretOf());
    secret('github/client-secret', secretOf());
    secret('github/webhook-secret', secretOf());
    secret('github/private-key.pem', crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }));
    secret('env/DATABASE_URL', urlFor('runtime'));
    secret('env/NV_NATIVE_AUTHORITY_DATABASE_URL', urlFor('reader'));
    secret('env/NV_NATIVE_ASSETS_DATABASE_URL', urlFor('writer'));
    const openssl = (...args) => execFileSync('openssl', args, { cwd: work, stdio: 'ignore' });
    for (const name of ['pg-ca', 'other-ca']) {
      openssl('req', '-x509', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=Nebulavisory PostgreSQL CA', '-keyout', `${name}.key`, '-out', `${name}.crt`,
        '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
    }
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=postgres', '-keyout', path.join(secrets, 'pg_server_key'), '-out', 'pg-server.csr');
    fs.writeFileSync(path.join(work, 'pg-server.ext'), 'subjectAltName=DNS:postgres,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n');
    openssl('x509', '-req', '-in', 'pg-server.csr', '-CA', 'pg-ca.crt', '-CAkey', 'pg-ca.key', '-CAcreateserial', '-days', '1', '-extfile', 'pg-server.ext', '-out', path.join(secrets, 'pg-server.crt'));
    fs.copyFileSync(path.join(work, 'pg-ca.crt'), path.join(secrets, 'pg-ca.crt'));
    for (const name of ['pg_superuser_password', 'pg_server_key']) { fs.chownSync(path.join(secrets, name), 999, 999); fs.chmodSync(path.join(secrets, name), 0o600); }
    for (const name of ['pg-server.crt', 'pg-ca.crt']) fs.chmodSync(path.join(secrets, name), 0o644);
    /* The operator's credential for a site that is closed to everybody else (DEPLOY_RENDER_NEON.md, "Staging access boundary"): the service is given its digest. */
    const issued = execFileSync(process.execPath, [path.join(ROOT, 'scripts/staging-access.js'), 'issue', '--key-id', 'vpslab', '--scope', 'full', '--days', '1', '--out', path.join(work, 'staging-credential')], { encoding: 'utf8' });
    const credential = fs.readFileSync(path.join(work, 'staging-credential'), 'utf8').trim();
    const admitted = /^vpslab\/full\/\S+/m.exec(issued)[0];
    assert(!issued.includes(credential));
    const issuer = 'fixture-vps.clerk.accounts.dev';
    const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    fs.writeFileSync(path.join(profile, 'app.env'), Object.entries({
      NV_PUBLIC_ORIGIN: origin, NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: `https://${issuer}`, NV_CLERK_AUTHORIZED_PARTIES: origin,
      NV_CLERK_PUBLISHABLE_KEY: `pk_test_${Buffer.from(`${issuer}$`).toString('base64')}`, NV_CLERK_JWKS: JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'ins_vps', alg: 'RS256', use: 'sig' }] }),
      NV_SNAPSHOT_SIGNING_KEY_ID: 'vps-lab-1', NV_STAGING_ACCESS: admitted,NV_ALPHA_ACCESS_MODE: 'off', NV_GITHUB_APP_ID: '42', NV_GITHUB_APP_SLUG: 'nebulavisory-lab', NV_GITHUB_CLIENT_ID: 'Iv1labclient',
      NV_SCAN_RULESET_DIGEST: RULESET_DIGEST
    }).map(([name, value]) => `${name}=${value}\n`).join(''));
    /* The guide has an operator copy the example: with another build's digest in it, every scan of theirs is refused. Said, because this run does not use it. */
    if (!fs.readFileSync(path.join(profile, 'app.env.example'), 'utf8').includes(`NV_SCAN_RULESET_DIGEST=${RULESET_DIGEST}\n`)) done.push(`NOT as the guide says: app.env.example names another ruleset than this build's ${RULESET_DIGEST}`);
    fs.writeFileSync(path.join(profile, 'lab.yaml'), `services:\n  proxy:\n    ports: !override\n      - "127.0.0.1:${port}:443"\n`);

    /* ---- The images ---- */
    if (!process.argv.includes('--images-ready')) {
      await docker(['build', '-f', path.join(ROOT, 'deploy/genesis/Dockerfile'), '-t', `nebulavisory-genesis:${tag}`, ROOT]);
      await docker(['build', '-f', path.join(profile, 'app-net.Dockerfile'), '-t', 'nebulavisory-app-net:local', profile]);
    }
    const images = {};
    for (const image of [`nebulavisory-genesis:${tag}`, 'nebulavisory-app-net:local', 'postgres:17', 'caddy:2']) {
      if (/^(postgres|caddy):/.test(image)) await docker(['pull', '-q', image]);
      images[image] = await docker(['image', 'inspect', '-f', '{{.Id}}', image]);
    }
    const held = ['scripts/genesis-host.js', 'package.json', 'scripts/db-role-grants.js', 'db/migrations/060_told_advisories.sql'];
    const inImage = (await docker(['run', '--rm', '--network', 'none', '--entrypoint', 'sha256sum', `nebulavisory-genesis:${tag}`, ...held])).split('\n').map(line => line.split(' ')[0]);
    assert.deepEqual(inImage, held.map(file => crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, file))).digest('hex')), 'the image is this checkout\'s: build it again');

    /* ---- First install, in the guide's order (sections 1 and 8) ---- */
    await compose(['up', '-d', '--no-build', 'postgres', 'app-net']);
    await until('the database is healthy', async () => await inspect('postgres', '{{.State.Health.Status}}') === 'healthy');
    await superuser({ text: `${Object.entries(passwords).map(([role, password]) =>
      `CREATE ROLE nv_${role} LOGIN PASSWORD '${password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;`).join('\n')}\nCREATE DATABASE nebulavisory OWNER nv_owner;` });
    /* The operator's tunnel: a port of this machine to the database's address on the data network, whose certificate names localhost. */
    let address = await inspect('postgres', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}');
    forward = net.createServer(here => { const there = net.connect(5432, address); for (const [one, other] of [[here, there], [there, here]]) one.pipe(other).on('error', () => {}) && one.on('error', () => other.destroy()); });
    await new Promise(resolve => forward.listen(0, '127.0.0.1', resolve));
    const tunnelled = (role, ca = 'pg-ca.crt', database = 'nebulavisory') => ({ connectionString: urlAs(role, `postgresql://localhost:${forward.address().port}/${database}`), ssl: { ca: fs.readFileSync(path.join(work, ca), 'utf8'), servername: 'localhost' }, connectionTimeoutMillis: 5000 });
    const on = async (settings, run) => { const client = new Client(settings); client.on('error', () => {}); await client.connect(); try { return await run(client); } finally { await client.end(); } };
    await check('the database takes TLS 1.3 with a verified certificate, and no plain connection, other CA or wrong password', async () => {
      const version = await on(tunnelled('owner'), async client => (await client.query('SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()')).rows[0].version);
      assert.equal(version, 'TLSv1.3');
      await assert.rejects(on({ ...tunnelled('owner'), ssl: false }, () => {}), /no encryption/);
      await assert.rejects(on(tunnelled('owner', 'other-ca.crt'), () => {}), /certificate|signature/i);
      await assert.rejects(on({ ...tunnelled('owner'), connectionString: urlAs('owner', tunnelled('owner').connectionString, 'wrong') }, () => {}), /password authentication failed/);
    });
    const operator = { PATH: process.env.PATH, PGSSLROOTCERT: path.join(work, 'pg-ca.crt'), NV_BACKUP_KEY_BASE64: crypto.randomBytes(32).toString('base64'), DATABASE_URL: `${tunnelled('owner').connectionString}?sslmode=verify-full` };
    const alphaDb = async (...args) => {
      try { return JSON.parse((await execute(process.execPath, [path.join(ROOT, 'scripts/alpha-db.js'), ...args], { cwd: ROOT, env: operator, timeout: 120_000 })).stdout); } catch (error) { throw new Error(error.stderr || error.message); }
    };
    const latest = loadMigrations(path.join(ROOT, 'db/migrations')).at(-1).id;
    /* Steps 5 and 6: the three roles' grants, and the runtime role's check with the service's own credential. */
    const grant = async database => {
      await superuser({ text: (await grantsTool.main(['sql', 'nv_runtime', 'nv_owner', database])).sql, database, whole: true });
      await on(tunnelled('owner', 'pg-ca.crt', database), async client => { for (const statement of (await grantsTool.main(['native', 'nv_reader', 'nv_writer'])).statements) await client.query(statement); });
      const held = JSON.parse(await compose(['run', '--rm', '--no-deps', '-T', '--entrypoint', 'sh', 'app', '-c', 'DATABASE_URL="$(cat /run/secrets/env/DATABASE_URL)" exec node scripts/db-role-grants.js check']));
      assert.deepEqual([held.ok, held.excess, held.missing], [true, [], []]);
    };
    await check('first install: a backup of the empty database, the migrations behind it, three roles\' grants', async () => {
      const backup = await alphaDb('backup', '--output-dir', path.join(work, 'first'));
      assert.equal(backup.schemaVersion, '000_empty');
      const migrated = await alphaDb('migrate', '--backup-manifest', backup.manifestPath);
      assert.equal(migrated.migration, latest);
      await grant('nebulavisory');
      return latest;
    });

    /* ---- A secret others may open stops the start, before anything runs ---- */
    await check('a secret file that others may open stops the app\'s start, and is not written out', async () => {
      fs.chmodSync(path.join(secrets, 'env/SESSION_SECRET'), 0o644);
      const refused = await compose(['run', '--rm', '--no-deps', '-T', 'app']).then(() => assert.fail('it started'), error => `${error.stdout}${error.stderr}`);
      fs.chmodSync(path.join(secrets, 'env/SESSION_SECRET'), 0o600);
      assert.match(refused, /SESSION_SECRET may be opened by others than root/);
      assert(!refused.includes(fs.readFileSync(path.join(secrets, 'env/SESSION_SECRET'), 'utf8')));
    });

    /* ---- Without the worker's rules there is no worker ---- */
    await check('without the egress rules the host starts no worker and stops', async () => {
      fs.writeFileSync(path.join(profile, 'no-rules.yaml'), 'services:\n  app-net:\n    command: !override\n      - sleep\n      - infinity\n    healthcheck: !override\n      test:\n        - CMD\n        - "true"\n      interval: 1s\n  app:\n    restart: !override "no"\n');
      await compose(['up', '-d', '--no-build', 'app'], {}, ['-f', 'no-rules.yaml']);
      await until('the host stops', async () => await inspect('app', '{{.State.Status}}') === 'exited');
      const said = await docker(['logs', container('app')]);
      assert.match(said, /host-worker-not-confined/);
      assert.doesNotMatch(said, /scan-worker-started/);
      assert.notEqual(await inspect('app', '{{.State.ExitCode}}'), '0');
      await compose(['rm', '-sf', 'app', 'app-net']);
    });

    /* ---- The deployment ---- */
    await compose(['up', '-d', '--no-build']);
    const services = ['proxy', 'app-net', 'app', 'postgres'];
    let authority = '';
    const get = (route, given = {}) => new Promise((resolve, reject) => {
      https.get(`${origin}${route}`, { ca: authority, timeout: 10_000, ...given }, response => { let body = ''; response.on('data', chunk => { body += chunk; }).on('end', () => resolve({ status: response.statusCode, body })); })
        .on('timeout', function late() { this.destroy(new Error('no answer')); }).on('error', reject);
    });
    const serving = async () => {
      authority = await docker(['exec', container('proxy'), 'cat', '/data/caddy/pki/authorities/local/root.crt']);
      const [health, ready] = [await get('/healthz'), await get('/readyz', { headers: { 'x-nv-staging-token': credential } })];
      assert.deepEqual([health.status, ready.status], [200, 200], ready.body.slice(0, 300));
      return JSON.parse(ready.body).migration === latest;
    };
    const healthy = () => until('every service is up and the site answers', async () => {
      for (const service of services) assert.match(await inspect(service, '{{.State.Status}}'), /running/, service);
      return serving();
    }, 180_000);
    await healthy();
    await until('every service with a health check passes it', async () => (await Promise.all(['app-net', 'app', 'postgres'].map(service => inspect(service, '{{.State.Health.Status}}')))).every(state => state === 'healthy'));
    await check('through the proxy, with its certificate verified: /healthz 200, and /readyz at the newest migration for the operator\'s credential alone', async () => {
      assert.equal(await serving(), true);
      for (const route of ['/readyz', '/', '/api/config']) assert.equal((await get(route)).status, 401, `${route} without the credential`);
    });

    const processes = async () => {
      const read = await as(0, 'app', 'sh', '-c', 'for p in /proc/[0-9]*; do tr "\\0" " " < $p/cmdline 2>/dev/null | head -c 160; echo "|$(grep -E "^(Pid|Uid|CapEff|CapPrm|NoNewPrivs|Seccomp):" $p/status 2>/dev/null | tr "\\t\\n" "  ")"; done');
      const found = {};
      for (const line of read.out.split('\n')) {
        const [command, status = ''] = line.split('|');
        const name = /nv-control-plane/.test(command) ? 'plane' : /scan-worker/.test(command) ? 'worker' : /src\/main\.(ts|js)/.test(command) ? 'server' : /genesis-host/.test(command) ? 'host' : null;
        if (name) found[name] = { pid: Number(/Pid: +(\d+)/.exec(status)[1]), uid: Number(/Uid: +(\d+)/.exec(status)[1]), effective: /CapEff: +([0-9a-f]+)/.exec(status)[1], alone: /NoNewPrivs: +1/.test(status), seccomp: /Seccomp: +2/.test(status) };
      }
      return found;
    };
    await check('three users, none with a capability, none able to gain one; the host has its four', async () => {
      const found = await until('the four processes run', async () => { const now = await processes(); return Object.keys(now).length === 4 && now; });
      assert.deepEqual(Object.fromEntries(['plane', 'server', 'worker'].map(name => [name, found[name].uid])), { plane: USERS.plane, server: USERS.server, worker: USERS.worker });
      for (const name of ['plane', 'server', 'worker']) assert.deepEqual([found[name].effective, found[name].alone], ['0000000000000000', true], name);
      /* CHOWN 0, KILL 5, SETGID 6, SETUID 7. */
      assert.deepEqual([found.host.uid, Number.parseInt(found.host.effective, 16), found.host.alone], [0, (1 << 0) | (1 << 5) | (1 << 6) | (1 << 7), true]);
      return found.worker.seccomp ? 'and Docker\'s seccomp filter is on' : 'no seccomp filter on this daemon';
    });
    await check('no process may write the code, open another\'s secrets or environment, or find a Docker socket', async () => {
      const found = await processes();
      for (const uid of [USERS.plane, USERS.server, USERS.worker]) {
        const writable = await as(uid, 'app', 'sh', '-c', 'find /app /etc /usr -writable ! -type l 2>/dev/null | head -5; find / -name docker.sock 2>/dev/null | head -1');
        assert.equal(writable.out.trim(), '', `uid ${uid} may write ${writable.out}`);
        for (const file of ['/run/secrets/env/DATABASE_URL', '/run/secrets/github/private-key.pem', '/run/secrets/scan/secret-key', `/proc/${found.host.pid}/environ`]) {
          assert.match((await as(uid, 'app', 'cat', file)).out, /Permission denied/, `uid ${uid} reads ${file}`);
        }
        for (const [name, { pid }] of Object.entries(found)) if (USERS[name] && USERS[name] !== uid) assert.match((await as(uid, 'app', 'cat', `/proc/${pid}/environ`)).out, /Permission denied/, `uid ${uid} reads the ${name}'s environment`);
      }
      const copies = (await as(0, 'app', 'sh', '-c', 'find /tmp/nv-host-* -type f -printf "%U %m %p\\n"')).out.split('\n').filter(Boolean);
      assert(copies.length >= 5 && copies.every(line => /^1000[13] 400 /.test(line)), copies.join('; '));
      assert.match((await as(USERS.worker, 'app', 'sh', '-c', `cat ${copies.find(line => line.includes('PRIVATE_KEY')).split(' ')[2]}`)).out, /Permission denied/);
      return `${copies.length} copies of secrets, each its reader's alone`;
    });

    /* A connection from inside the app's namespace, as a user: what became of it. */
    const reach = async (uid, host, to) => (await as(uid, 'app', 'node', '-e', `const s = require('net').connect({ host: '${host}', port: ${to}, timeout: 4000 }, () => { console.log('open'); s.destroy(); }); s.on('timeout', () => { console.log('silent'); s.destroy(); }).on('error', e => console.log(e.code))`)).out;
    const refusedCount = async () => Number(/packets (\d+)/.exec(await docker(['exec', container('app-net'), 'nft', 'list', 'table', 'inet', 'nv_worker_egress']))[1]);
    const confined = async () => {
      const [before, database] = [await refusedCount(), await docker(['exec', container('app'), 'node', '-e', 'require("dns").lookup("postgres", (e, a) => console.log(a || ""))'])];
      assert.equal(await reach(USERS.worker, '127.0.0.1', 7810), 'open', 'the worker reaches the plane');
      for (const [host, to] of [['127.0.0.1', 10000], [database || '127.0.0.2', 5432], ['169.254.169.254', 80], ['192.0.2.1', 443], ['::1', 10000]]) assert.notEqual(await reach(USERS.worker, host, to), 'open', `the worker reaches ${host}:${to}`);
      assert((await refusedCount()) > before, 'and the refusals are counted');
      assert.equal(await reach(USERS.server, 'postgres', 5432), 'open', 'the server reaches the database');
    };
    await check('the worker\'s user reaches the plane and nothing else, and each refusal is counted', confined);
    await check('the worker is at work on the plane, and connected to nothing else', async () => {
      await until('a connection of the worker\'s', async () => {
        const rows = (await as(0, 'app', 'cat', '/proc/net/tcp')).out.split('\n').slice(1).map(line => line.trim().split(/\s+/)).filter(row => Number(row[7]) === USERS.worker);
        assert(rows.every(row => row[2].endsWith(`:${(7810).toString(16).toUpperCase().padStart(4, '0')}`)), 'a connection of the worker\'s to another port');
        return rows.length > 0;
      });
      const said = await docker(['logs', container('app')]);
      assert.match(said, /scan-worker-started/);
      assert.doesNotMatch(said, /host-worker-restarts|scan-worker-refused/);
    });
    await check('only the proxy publishes, and the database\'s network leads nowhere', async () => {
      for (const service of ['app-net', 'app', 'postgres']) assert.equal(await inspect(service, '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{.HostPort}}{{end}}{{end}}'), '', service);
      assert.equal(await docker(['network', 'inspect', '-f', '{{.Internal}}', `${PROJECT}_data`]), 'true');
      assert.notEqual((await as(999, 'postgres', 'bash', '-c', 'exec 3<>/dev/tcp/192.0.2.1/443')).code, 0);
    });
    await check('the limits are the kernel\'s', async () => {
      const [memory, pids, cpus] = (await inspect('app', '{{.HostConfig.Memory}} {{.HostConfig.PidsLimit}} {{.HostConfig.NanoCpus}}')).split(' ').map(Number);
      assert.deepEqual([memory, pids, cpus], [4 * 1024 ** 3, 512, 2e9]);
      const seen = (await as(0, 'app', 'sh', '-c', 'cat /sys/fs/cgroup/memory.max 2>/dev/null || cat /sys/fs/cgroup/memory/memory.limit_in_bytes')).out;
      assert.equal(Number(seen), memory);
      /* Enforced, not only written down: a program of the same image that asks for more than it may have is killed. */
      const greedy = await docker(['run', '--rm', '--network', 'none', '--memory', '64m', '--memory-swap', '64m', '--entrypoint', 'node', `nebulavisory-genesis:${tag}`, '-e', 'const held = []; for (;;) held.push(Buffer.alloc(8 << 20, 1));']).then(() => 0, error => error.code);
      assert.equal(greedy, 137);
      return 'app 4 GiB, 512 processes, 2 CPUs';
    });

    /*
     * ---- A feed of advisories (section 6) ----
     * The guide's own file and commands, taken from its page. In the place of the source's archives stand one made
     * record and the list of it. The package it is about is written into the list that the program gave out, since no
     * repository is connected here.
     */
    await check('a feed of advisories as the guide says: made by the app\'s own program or carried in, taken by the plane, and closed to the server and the worker', async () => {
      const guide = fs.readFileSync(path.join(ROOT, 'docs/operations/DEPLOY_VPS.md'), 'utf8');
      const [, name, text] = /Write\s+`(compose\.advisories\.yaml)`[^]*?```yaml\n([^]*?)```/.exec(guide);
      fs.writeFileSync(path.join(profile, name), text.replace(/^ {3}/gm, ''));
      files.push('-f', name);
      await compose(['up', '-d', '--no-build', 'app']);
      await healthy();
      const inApp = (script, input) => compose(['exec', '-T', 'app', 'sh', '-c', script], { input });
      await inApp(/chown root:10001 \S+ && chmod 0750 [^\s']+/.exec(guide)[0]);
      const [program] = /export NV_NATIVE_ASSETS_DATABASE_URL="[^\n]*"\n\s*exec bin\/nv-control-plane advisories/.exec(guide);
      const list = await inApp(`${program} packages`);
      assert.match(list, /^# list [0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/, 'a list of no package is given out where no repository is connected');
      const [feed, made, modified] = ['/var/lib/nv-advisories/feed.json', '/tmp/made', new Date(Date.now() - 7_200_000).toISOString()];
      await inApp(`mkdir -p ${made}/npm && printf '%s\\n' '${list}' '1 npm/lodash' > ${made}/packages.txt && echo '${modified},GHSA-made-0001' > ${made}/npm/modified_id.csv && cat > ${made}/npm/GHSA-made-0001.json`, JSON.stringify({
        schema_version: '1.6.0', id: 'GHSA-made-0001', modified, summary: 'Synthetic: lodash',
        affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }]
      }));
      const told = await inApp(`${program} import --first --from ${made} --loose --as-of ${new Date(Date.now() - 3_600_000).toISOString()} --ecosystem npm --packages ${made}/packages.txt --out ${feed}`);
      assert.match(told, /feed\.json: 1 advisories in \d+ bytes, as of \S+, made \S+, 1 covered/);
      await until('the plane takes it', async () => await superuser({ text: "SELECT name || ', ' || (SELECT count(*) FROM nv_advisories) FROM nv_advisory_feed WHERE problem IS NULL;", database: 'nebulavisory' }) === 'OSV.dev, 1');
      const isClosed = async how => {
        assert.equal((await as(USERS.plane, 'app', 'cat', feed)).code, 0, `${how}: the plane cannot read it`);
        for (const uid of [USERS.server, USERS.worker]) assert.match((await as(uid, 'app', 'cat', feed)).out, /Permission denied/, `${how}: uid ${uid} reads what every workspace names`);
        assert.notEqual((await as(USERS.plane, 'app', 'sh', '-c', `echo >> ${feed}`)).code, 0, `${how}: the plane may change what it judges by`);
      };
      await isClosed('made there');
      /* The way for a host that may not reach out: the file is carried in, by a shell and not by the program. */
      const [, carryIn] = /exec -T app sh -c '\n([^']*feed\.new[^']*)' < feed\.json/.exec(guide);
      const carried = await inApp(`cat ${feed}`);
      await inApp(carryIn, carried);
      assert.equal(await inApp(`cat ${feed}`), carried);
      await isClosed('carried in');
    });

    /* ---- Killed one at a time, and the daemon with them ---- */
    const kill = async service => {
      const before = await inspect(service, '{{.State.StartedAt}}');
      process.kill(Number(await inspect(service, '{{.State.Pid}}')), 'SIGKILL');
      await until(`${service} is started again`, async () => await inspect(service, '{{.State.Status}} {{.State.StartedAt}}') !== `running ${before}` && await inspect(service, '{{.State.Status}}') === 'running');
    };
    const took = async run => { const from = Date.now(); await run(); return `${Math.round((Date.now() - from) / 1000)} s`; };
    for (const service of ['app', 'postgres', 'proxy']) {
      await check(`${service} killed: Docker starts it, the site answers again and the worker is confined`, () => took(async () => { await kill(service); await healthy(); await confined(); }));
    }
    await check('app-net killed', async () => {
      await kill('app-net');
      const back = await healthy().then(() => true, () => false);
      if (!back) {
        /* The app keeps the namespace that ended: closed, and only made whole by an operator. */
        assert.notEqual((await get('/healthz').catch(() => ({ status: 502 }))).status, 200);
        assert.deepEqual([await reach(USERS.worker, '127.0.0.1', 7810), await reach(USERS.server, '127.0.0.1', 10000)], ['open', 'open']);
        for (const [host, to] of [['127.0.0.1', 10000], ['192.0.2.1', 443]]) assert.notEqual(await reach(USERS.worker, host, to), 'open', `the worker reaches ${host}:${to} with app-net gone`);
        await compose(['up', '-d', '--no-build', '--force-recreate', 'app-net', 'app']);
        await healthy();
      }
      await confined();
      return back ? 'the app came back by itself' : 'the site stays down (502) until `docker compose up -d --force-recreate app-net app`';
    });
    if (process.env.NV_VPS_RESTART_DAEMON) {
      await check('the daemon restarted, as a machine does: all four are back with no operator, and the worker is confined', () => took(async () => {
        execFileSync('sh', ['-c', process.env.NV_VPS_RESTART_DAEMON], { stdio: 'ignore', timeout: 120_000 });
        await until('the daemon answers', () => docker(['info']));
        await healthy();
        await confined();
      }));
    } else done.push('the daemon restarted, as a machine does: not run (NV_VPS_RESTART_DAEMON)');
    address = await inspect('postgres', '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}');

    /* ---- Backup, and its restore on another server (section 5) ---- */
    const into = path.join(work, 'backups');
    /* The operator's own command: the one file it adds, and how that is opened. */
    const backUp = (...database) => {
      const before = fs.readdirSync(into);
      const printed = execFileSync('bash', [path.join(profile, 'nv-backup.sh'), profile, into, path.join(work, 'recipients.txt'), ...database], { env, encoding: 'utf8' });
      const [file, ...rest] = fs.readdirSync(into).filter(name => !before.includes(name)).map(name => path.join(into, name));
      assert(printed.startsWith(file) && rest.length === 0);
      return { file, open: identity => spawnSync('age', ['-d', '-i', path.join(work, `${identity}-identity.txt`), file], { maxBuffer: 256 * 1024 * 1024 }) };
    };
    const counts = `SELECT string_agg(line, ',' ORDER BY line) FROM (SELECT c.relname || '=' || (xpath('/row/n/text()', query_to_xml('SELECT count(*) AS n FROM ' || quote_ident(c.relname), false, true, '')))[1]::text AS line
      FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' AND c.relname NOT IN ('nv_rate_limit_buckets', 'nv_security_state')) held;`;
    await check('the backup: encrypted before it is written, opened by the offline key alone, restored whole elsewhere', async () => {
      for (const name of ['backup', 'other']) execFileSync('age-keygen', ['-o', path.join(work, `${name}-identity.txt`)], { stdio: 'ignore' });
      fs.writeFileSync(path.join(work, 'recipients.txt'), execFileSync('age-keygen', ['-y', path.join(work, 'backup-identity.txt')]));
      fs.mkdirSync(into);
      const { file, open } = backUp();
      assert.deepEqual([fs.statSync(file).mode & 0o777, fs.readFileSync(file).subarray(0, 21).toString()], [0o600, 'age-encryption.org/v1']);
      assert.notEqual(open('other').status, 0);
      const elsewhere = `${PROJECT}-restore`;
      await docker(['run', '-d', '--rm', '--name', elsewhere, '--network', 'none', '-e', `POSTGRES_PASSWORD=${secretOf()}`, 'postgres:17']);
      try {
        const there = (args, options) => docker(['exec', '-i', elsewhere, ...args], options);
        await until('the other server takes connections', () => there(['psql', '-U', 'postgres', '-h', '127.0.0.1', '-Atc', 'SELECT 1']).catch(() => there(['pg_isready', '-U', 'postgres', '-h', '127.0.0.1'])));
        await there(['createdb', '-U', 'postgres', 'nebulavisory']);
        await there(['pg_restore', '-U', 'postgres', '-d', 'nebulavisory', '--no-owner', '--exit-on-error'], { input: open('backup').stdout });
        const [restored, original] = [await there(['psql', '-U', 'postgres', '-d', 'nebulavisory', '-At'], { input: counts }), await superuser({ text: counts, database: 'nebulavisory' })];
        assert.equal(restored, original);
        assert(restored.includes(`nv_schema_migrations=${loadBaseline(path.join(ROOT, 'db/migrations')).length}`));
        return `${restored.split(',').length} tables, ${fs.statSync(file).size} bytes`;
      } finally { await docker(['stop', elsewhere]).catch(() => {}); }
    });

    /*
     * ---- The way back on this machine (section 8, "Going back") ----
     * With this release's own schema and image: test/integration/recovery-rehearsal.js is what goes back to the release before.
     */
    await check('the way back: the stopped app\'s backup in a new database beside the first, its owner\'s, and the app on it alone', () => took(async () => {
      const back = 'nebulavisory_back';
      await compose(['stop', 'app']);
      const before = await superuser({ text: counts, database: 'nebulavisory' });
      const { open } = backUp();
      await superuser({ text: 'INSERT INTO nv_identity_principals(principal_id) VALUES (gen_random_uuid());', database: 'nebulavisory' });
      await superuser({ text: `CREATE DATABASE ${back} OWNER nv_owner;` });
      await docker(['exec', '-i', container('postgres'), 'pg_restore', '-U', 'postgres', '--role=nv_owner', '-d', back, '--no-owner', '--no-privileges', '--single-transaction', '--exit-on-error'], { input: open('backup').stdout });
      assert.equal(await superuser({ text: counts, database: back }), before, 'what the backup held, and not what was written after it');
      assert.equal(await superuser({ text: `SELECT DISTINCT pg_get_userbyid(relowner) FROM pg_class WHERE relnamespace = 'public'::regnamespace;`, database: back }), 'nv_owner');
      /* As an editor does it: a new file in the old one's place. */
      for (const name of ['DATABASE_URL', 'NV_NATIVE_AUTHORITY_DATABASE_URL', 'NV_NATIVE_ASSETS_DATABASE_URL']) {
        secret(`env/${name}.new`, fs.readFileSync(path.join(secrets, 'env', name), 'utf8').replace('/nebulavisory?', `/${back}?`));
        fs.renameSync(path.join(secrets, 'env', `${name}.new`), path.join(secrets, 'env', name));
      }
      await grant(back);
      await on(tunnelled('owner', 'pg-ca.crt', back), async client => { for (const statement of END_SESSIONS) await client.query(statement); });
      /*
       * What is opened from here on. When app-net was killed above, the app's connections of then went with its network
       * and no word reached the database, which keeps such a session until TCP misses its answer, two hours by default.
       */
      const from = await superuser({ text: 'SELECT clock_timestamp();' });
      await compose(['up', '-d', '--no-build', 'app']);
      await healthy();
      assert.equal(await superuser({ text: `SELECT DISTINCT datname FROM pg_stat_activity WHERE usename IN ('nv_runtime', 'nv_reader', 'nv_writer') AND backend_start > '${from}';` }), back);
      const listed = spawnSync('docker', ['exec', '-i', container('postgres'), 'pg_restore', '-l'], { input: backUp(back).open('backup').stdout, encoding: 'utf8' });
      assert.match(listed.stdout, new RegExp(`dbname: ${back}\\n`), 'the backup names the database it is given');
    }));

    console.log(JSON.stringify({ ok: true, docker: daemon.stdout.trim().split(' ')[0], cgroups: daemon.stdout.trim().split(' ')[1], images, checks: done,
      notShown: ['a real reboot', 'the provider\'s firewall', 'SSH', 'a public certificate', 'copies kept off the host', 'the performance of the machine that is bought'] }, null, 2));
  } catch (error) {
    for (const service of ['app', 'app-net', 'postgres', 'proxy']) process.stderr.write(`---- ${service}\n${await docker(['logs', '--tail', '25', container(service)]).catch(() => '(no container)')}\n`);
    throw error;
  } finally {
    if (forward) forward.close();
    await compose(['down', '-v', '--remove-orphans', '-t', '5']).catch(error => process.stderr.write(`${error.message}\n`));
    fs.rmSync(work, { recursive: true, force: true });
  }
}

main().then(() => process.exit(0), error => { console.error(error); process.exit(1); });
