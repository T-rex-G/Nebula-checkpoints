'use strict';

/*
 * The Genesis development host (scripts/genesis-host.js). Here: what each
 * process is given and what the host refuses to start without. The vertical
 * slice (native/slice/vertical-slice.cjs) runs the whole stack through it.
 */
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { main, USERS, PLANE_ONLY, planeEnvironment, proberEnvironment, serverEnvironment, workerEnvironment, workerArguments, memoryLimitBytes, hostMemoryBytes, WORKER_HEAP_MB } = require('../scripts/genesis-host.js');

/* The plane's own variables, kept from the server and the worker. */
for (const name of ['NV_NATIVE_AUTHORITY_DATABASE_URL', 'NV_NATIVE_ASSETS_DATABASE_URL', 'NV_GITHUB_PRIVATE_KEY_FILE', 'NV_GITHUB_WEBHOOK_SECRET_FILE',
  'NV_GITHUB_CLIENT_SECRET_FILE', 'NV_PUBLIC_ORIGIN', 'NV_SCAN_RULESET_DIGEST', 'NV_AUTOMATIC_SCANS', 'NV_ADVISORY_FEED_FILE', 'NV_DEPENDENCY_LOOKUPS',
  'NV_DEPENDENCY_LOOKUP_BASE']) {
  assert(PLANE_ONLY.test(name), `${name} is the plane's alone`);
}
/* The operator's switch for automatic scans reaches the plane as it is set, a misspelt one too, which the plane refuses to start on. */
for (const value of ['0', '1', 'off', '']) {
  assert.equal(planeEnvironment({ NODE_ENV: 'production', NV_AUTOMATIC_SCANS: value }).NV_AUTOMATIC_SCANS, value);
}
/* The server's, kept from the plane. (NV_NATIVE_ASSETS_URL is the host's to set for the server, to the plane's loopback address.) */
for (const name of ['DATABASE_URL', 'SESSION_SECRET', 'NV_CLERK_ISSUER', 'NV_IDENTITY_PROVIDER', 'NV_PUBLIC_ORIGIN_EXTRA', 'NV_NATIVE_PUSH_MAX_MB']) {
  assert(!PLANE_ONLY.test(name), `${name} is not the plane's`);
}
/* The plane runs in production when the host does: NODE_ENV reaches it, and nothing of the server's does. */
{
  const given = planeEnvironment({ NODE_ENV: 'production', PATH: '/usr/bin', NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://a', SESSION_SECRET: 's', DATABASE_URL: 'postgresql://b' });
  assert.deepEqual(Object.keys(given).sort(), ['NODE_ENV', 'NV_NATIVE_ASSETS_DATABASE_URL', 'PATH']);
}
/*
 * The deployment's dependency-lookup opt-in reaches the plane, which reads it (native lookups.rs configured: unset is
 * off, only '1' is on, anything else refuses to start), and a test-only base reaches it too, so that a production
 * plane refuses it instead of the host dropping it unseen. Neither reaches the server or the worker.
 */
for (const value of ['1', '0', 'yes', '']) {
  const env = { NODE_ENV: 'production', PATH: '/usr/bin', NV_DEPENDENCY_LOOKUPS: value, NV_DEPENDENCY_LOOKUP_BASE: 'http://127.0.0.1:9', DATABASE_URL: 'postgresql://r', NV_SCAN_WORKER_NAME: 'w' };
  const plane = planeEnvironment(env);
  assert.equal(plane.NV_DEPENDENCY_LOOKUPS, value, `the plane is given the opt-in as set (${JSON.stringify(value)}) and judges it itself`);
  assert.equal(plane.NV_DEPENDENCY_LOOKUP_BASE, 'http://127.0.0.1:9', 'and the base, which a production plane refuses');
  for (const [who, given] of [['server', serverEnvironment(env, 'http://127.0.0.1:7810')], ['worker', workerEnvironment(env, 'http://127.0.0.1:7810', '/s')]]) {
    assert(!Object.keys(given).some(name => name.startsWith('NV_DEPENDENCY_')), `the ${who} is given no dependency-lookup setting`);
  }
}
assert(!('NV_DEPENDENCY_LOOKUPS' in planeEnvironment({ NODE_ENV: 'production', PATH: '/usr/bin' })), 'unset stays unset: lookups are off');
/*
 * The site probe's mode reaches the plane as set, which judges it itself (native sites.rs configured: unset is
 * disabled, and a production plane refuses fixture and loopback); neither the server nor the worker sees it.
 */
for (const [mode, port] of [['fixture', '9'], ['loopback', '65535'], ['disabled', '0'], ['', ''], ['DNS', '-1'], ['loopback', '65536']]) {
  const env = { NODE_ENV: 'production', PATH: '/usr/bin', NV_SITE_PROBE: mode, NV_SITE_PROBE_FIXTURES: '/f.json', NV_SITE_PROBE_LOOPBACK_PORT: port, DATABASE_URL: 'postgresql://r' };
  const plane = planeEnvironment(env);
  assert.deepEqual([plane.NV_SITE_PROBE, plane.NV_SITE_PROBE_FIXTURES, plane.NV_SITE_PROBE_LOOPBACK_PORT], [mode, '/f.json', port],
    `the plane is given the probe settings as set (${JSON.stringify([mode, port])}) and judges them itself`);
  for (const [who, given] of [['server', serverEnvironment(env, 'http://127.0.0.1:7810')], ['worker', workerEnvironment(env, 'http://127.0.0.1:7810', '/s')]]) {
    assert(!Object.keys(given).some(name => name.startsWith('NV_SITE_')), `the ${who} is given no site-probe setting`);
  }
}
assert(!Object.keys(planeEnvironment({ NODE_ENV: 'production', PATH: '/usr/bin' })).some(name => name.startsWith('NV_SITE_')),
  'unset stays unset: the probe is disabled');
for (const name of ['NV_SITE_PROBE_OTHER', 'NV_SITE_PROBES', 'NV_SITE_PROBE_FIXTURES_DIR', 'NV_SITE', 'NV_SITE_PUBLIC', 'NV_SITE_PUBLIC_PORTS', 'NV_SITE_RESOLVERS']) {
  assert(!PLANE_ONLY.test(name), `${name} is not one of the named settings`);
}
/* The public site prober's settings go to the plane and the prober, each its own, and to nobody else. */
{
  const env = { PATH: '/usr/bin', NODE_ENV: 'production', DATABASE_URL: 'postgresql://r', SESSION_SECRET: 's', NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://a', NV_GITHUB_APP_ID: '1',
    NV_SITE_PROBE: 'public', NV_SITE_PUBLIC_PORT: '1', NV_SITE_PUBLIC_SECRET_FILE: '/s', NV_SITE_PUBLIC_APPROVAL_FILE: '/a', NV_SITE_RESOLVER: '9.9.9.9' };
  const named = given => Object.keys(given).filter(name => name.startsWith('NV_SITE_')).sort();
  assert.deepEqual(named(planeEnvironment(env)), ['NV_SITE_PROBE', 'NV_SITE_PUBLIC_APPROVAL_FILE', 'NV_SITE_PUBLIC_PORT', 'NV_SITE_PUBLIC_SECRET_FILE']);
  assert.deepEqual([...named(serverEnvironment(env, 'http://127.0.0.1:7810')), ...named(workerEnvironment(env, 'http://127.0.0.1:7810', '/s'))], []);
  assert.deepEqual(proberEnvironment(env, { NV_SITE_PUBLIC_PORT: '7820' }), { PATH: '/usr/bin', NV_SITE_RESOLVER: '9.9.9.9', NV_SITE_PUBLIC_PORT: '7820' });
}

/*
 * The four deployments: without the asset store's role the server is given no plane address, so it offers no asset
 * page; with it, the plane's loopback address and the halves it serves, by the host's word alone. The GitHub App's
 * settings reach the plane only where repositories are served. The server never sees the plane's roles or the host's own.
 */
{
  const plane = 'http://127.0.0.1:7810';
  const base = { NODE_ENV: 'production', DATABASE_URL: 'postgresql://r', NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://a', NV_HOST_MEASURE_MS: '1000',
    NV_GITHUB_APP_ID: '1', NV_GITHUB_PRIVATE_KEY_FILE: '/run/secrets/key' };
  const github = env => Object.keys(planeEnvironment(env)).filter(name => name.startsWith('NV_GITHUB_')).length;
  assert.deepEqual(Object.keys(serverEnvironment(base, plane)).sort(), ['DATABASE_URL', 'NODE_ENV']);
  assert.equal(github(base), 0, 'accounts alone have no use for the App');
  for (const [named, given, app] of [[undefined, 'repositories,sites', 2], ['repositories,sites', 'repositories,sites', 2], ['repositories', 'repositories', 2], ['sites', 'sites', 0]]) {
    const env = { ...base, NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://w', ...(named !== undefined && { NV_NATIVE_ASSETS_SERVES: named }) };
    const connected = serverEnvironment(env, plane);
    assert.deepEqual(Object.keys(connected).sort(), ['DATABASE_URL', 'NODE_ENV', 'NV_NATIVE_ASSETS_SERVES', 'NV_NATIVE_ASSETS_URL']);
    assert.deepEqual([connected.NV_NATIVE_ASSETS_URL, connected.NV_NATIVE_ASSETS_SERVES, github(env)], [plane, given, app], `${named}`);
    assert.equal(planeEnvironment(env).NV_NATIVE_ASSETS_SERVES, named, 'the plane is given the setting as it is, and reads it itself');
  }
  for (const named of ['', 'Sites', 'sites,', 'sites,repositories', 'all', 'constructor']) {
    assert.throws(() => serverEnvironment({ ...base, NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://w', NV_NATIVE_ASSETS_SERVES: named }, plane), /must be sites, repositories/, named);
  }
  assert.throws(() => serverEnvironment({ ...base, NV_NATIVE_ASSETS_SERVES: 'sites' }, plane), /none are connected/);
}

/*
 * The worker is given its name, NODE_ENV, the broker's loopback address and its secret's file, and nothing else: no
 * database, no session secret, none of the plane's, the GitHub App's or the snapshot store's, none of the host's own.
 */
{
  const plane = 'http://127.0.0.1:7810';
  const everything = {
    PATH: '/usr/bin', HOME: '/home/node', NODE_ENV: 'production', NV_SCAN_WORKER_NAME: 'worker-1', PORT: '10000',
    DATABASE_URL: 'postgresql://r', SESSION_SECRET: 's', NV_CLERK_ISSUER: 'https://clerk.example', NODE_OPTIONS: '--max-old-space-size=4096',
    NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://a', NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://w', NV_NATIVE_PUSH_MAX_MB: '25',
    NV_GITHUB_APP_ID: '1', NV_GITHUB_PRIVATE_KEY_FILE: '/run/secrets/key', NV_GITHUB_WEBHOOK_SECRET_FILE: '/run/secrets/hook',
    NV_SNAPSHOT_BUCKET: 'b', NV_SNAPSHOT_ACCESS_KEY: 'k', NV_PUBLIC_ORIGIN: 'https://nebula.example', NV_SCAN_RULESET_DIGEST: 'd'.repeat(64),
    NV_SCAN_BROKER_URL: 'http://127.0.0.1:1', NV_SCAN_WORKER_SECRET_FILE: '/elsewhere', NV_HOST_MEASURE_MS: '1000', NV_HOST_PLANE_BINARY: '/bin/plane'
  };
  const given = workerEnvironment(everything, plane, '/tmp/nv-host-x/worker-secret');
  assert.deepEqual(Object.keys(given).sort(), ['HOME', 'NODE_ENV', 'NV_SCAN_BROKER_URL', 'NV_SCAN_WORKER_NAME', 'NV_SCAN_WORKER_SECRET_FILE', 'PATH']);
  assert.equal(given.NV_SCAN_BROKER_URL, plane, 'the broker is the plane on loopback, whatever the host was given');
  assert.equal(given.NV_SCAN_WORKER_SECRET_FILE, '/tmp/nv-host-x/worker-secret', 'and the secret is the host\'s file');
  for (const name of Object.keys(given)) {
    assert(!/^(DATABASE_URL|SESSION_SECRET|NODE_OPTIONS|NV_NATIVE_|NV_GITHUB_|NV_SNAPSHOT_|NV_HOST_|NV_CLERK_)/.test(name), `${name} never reaches the worker`);
  }
  /* The machine's memory, when known, is the one more thing the worker is told. */
  const sized = workerEnvironment(everything, plane, '/tmp/nv-host-x/worker-secret', 536870912);
  assert.deepEqual(Object.keys(sized).sort(), ['HOME', 'NODE_ENV', 'NV_SCAN_BROKER_URL', 'NV_SCAN_MEMORY_BYTES', 'NV_SCAN_WORKER_NAME', 'NV_SCAN_WORKER_SECRET_FILE', 'PATH']);
  assert.equal(sized.NV_SCAN_MEMORY_BYTES, '536870912');
  /* Read from cgroup v2, else v1 by the memory controller's path; "max" and v1's unlimited default are no limit. */
  const files = map => file => { if (Object.hasOwn(map, file)) return map[file]; throw new Error('ENOENT'); };
  assert.equal(memoryLimitBytes(files({ '/sys/fs/cgroup/memory.max': '536870912\n' })), 536870912);
  assert.equal(memoryLimitBytes(files({ '/sys/fs/cgroup/memory.max': 'max\n' })), null);
  assert.equal(memoryLimitBytes(files({ '/proc/self/cgroup': '9:cpu:/x\n7:memory:/nv-a\n', '/sys/fs/cgroup/memory/nv-a/memory.limit_in_bytes': '1073741824' })), 1073741824);
  assert.equal(memoryLimitBytes(files({ '/proc/self/cgroup': '7:memory:/\n', '/sys/fs/cgroup/memory/memory.limit_in_bytes': '9223372036854771712' })), null);
  assert.equal(memoryLimitBytes(files({})), null, 'no cgroup at all: no limit');
  /* v2 without a cgroup namespace: the host's own cgroup, then each above it; the smallest limit binds. */
  const unit = '0::/system.slice/nebula.service\n';
  assert.equal(memoryLimitBytes(files({ '/proc/self/cgroup': unit, '/sys/fs/cgroup/system.slice/nebula.service/memory.max': '536870912\n' })), 536870912);
  assert.equal(memoryLimitBytes(files({ '/proc/self/cgroup': unit, '/sys/fs/cgroup/system.slice/nebula.service/memory.max': 'max\n', '/sys/fs/cgroup/system.slice/memory.max': '1073741824\n' })), 1073741824);
  assert.equal(memoryLimitBytes(files({ '/proc/self/cgroup': unit, '/sys/fs/cgroup/system.slice/nebula.service/memory.max': '2147483648\n', '/sys/fs/cgroup/system.slice/memory.max': '1073741824\n' })), 1073741824);
  assert.equal(memoryLimitBytes(files({ '/proc/self/cgroup': unit, '/sys/fs/cgroup/system.slice/nebula.service/memory.max': 'max\n' })), null);
  assert.equal(memoryLimitBytes(files({ '/proc/self/cgroup': '0::/../x\n', '/sys/fs/cgroup/memory.max': '536870912' })), 536870912, 'a path that climbs is read as the root');
  /* The operator's NV_SCAN_MEMORY_BYTES reaches the worker; with the machine's, the smaller wins; a malformed one is dropped. */
  assert.equal(workerEnvironment({ NV_SCAN_MEMORY_BYTES: '536870912' }, plane, '/s').NV_SCAN_MEMORY_BYTES, '536870912');
  assert.equal(workerEnvironment({ NV_SCAN_MEMORY_BYTES: '536870912' }, plane, '/s', 1073741824).NV_SCAN_MEMORY_BYTES, '536870912');
  assert.equal(workerEnvironment({ NV_SCAN_MEMORY_BYTES: '2147483648' }, plane, '/s', 1073741824).NV_SCAN_MEMORY_BYTES, '1073741824');
  assert.equal(Object.hasOwn(workerEnvironment({ NV_SCAN_MEMORY_BYTES: 'half' }, plane, '/s'), 'NV_SCAN_MEMORY_BYTES'), false);
  /* The machine bounds the host: a cgroup limit above its memory does not bind, and no limit at all is the machine's. */
  assert.equal(hostMemoryBytes(1073741824, 536870912), 536870912, 'a 1 GiB unit on a 512 MiB machine is 512 MiB');
  assert.equal(hostMemoryBytes(536870912, 8589934592), 536870912);
  assert.equal(hostMemoryBytes(null, 8589934592), 8589934592, 'no cgroup limit: the machine');
  /* A bounded heap for the worker, the scan worker as written as its program. */
  const [heap, program] = workerArguments();
  assert.equal(heap, `--max-old-space-size=${WORKER_HEAP_MB}`);
  assert.equal(WORKER_HEAP_MB, 128);
  assert.equal(path.relative(path.resolve(__dirname, '..'), program), path.join('apps', 'api', 'src', 'modules', 'uranus', 'application', 'scan-worker.ts'));
}

(async () => {
  await assert.rejects(main({}), /PORT/, 'no port, no host');
  for (const port of ['', 'ten', '0', '65536', '99999', '-1', '10000 ']) {
    await assert.rejects(main({ PORT: port }), /PORT/, `PORT ${JSON.stringify(port)} is refused`);
  }
  await assert.rejects(main({ PORT: '10000' }), /authority role/, 'the plane needs its authority role');
  await assert.rejects(main({ PORT: '10000', NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://b' }), /authority role/, 'assets without the authority role are refused');
  /* Without its identity provider a production server would serve the earlier profile, which asks for a GitHub token and for no staging access. */
  for (const provider of [undefined, '', 'off', ' OFF ', 'clerck']) {
    await assert.rejects(main({ PORT: '10000', NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://a', NODE_ENV: 'production', NV_IDENTITY_PROVIDER: provider }),
      /NV_IDENTITY_PROVIDER must be clerk/, `NV_IDENTITY_PROVIDER ${JSON.stringify(provider)} is refused`);
  }
  /* With assets connected and no worker secret mounted, the host writes one to a private temporary directory: if that cannot be made, it refuses before starting anything. */
  const tmp = process.env.TMPDIR;
  process.env.TMPDIR = '/nonexistent-nv-host-tmp';
  try {
    await assert.rejects(main({ PORT: '10000', NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://a', NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://b' }),
      /ENOENT/, 'an unwritable temporary directory refuses the host');
  } finally {
    if (tmp === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = tmp;
  }

  const free = () => new Promise(resolve => { const probe = net.createServer().listen(0, '127.0.0.1', () => { const { port } = probe.address(); probe.close(() => resolve(port)); }); });

  /*
   * Three users and secrets in custody, with the spawn and the chown injected. A root host runs the plane, the server
   * and the worker each as its own user, and gives each its own copy of its secrets: the GitHub App's files to the plane
   * alone, its paths rewritten; the worker's secret once for the plane and once for the worker. A host that is not root
   * runs them as itself, and in production refuses connected assets rather than run the worker as the others' user.
   */
  {
    const servers = [];
    const fake = calls => (command, args, options) => {
      calls.push(options);
      const port = options.env.NV_NATIVE_LISTEN ? options.env.NV_NATIVE_LISTEN.split(':')[1] : options.env.PORT ?? options.env.NV_SITE_PUBLIC_PORT;
      if (port) servers.push(net.createServer(socket => socket.end()).listen(Number(port), '127.0.0.1'));
      return Object.assign(new EventEmitter(), { stdout: new PassThrough(), stderr: new PassThrough(), exitCode: null, signalCode: null, kill() {} });
    };
    const originals = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-host-test-'));
    const key = path.join(originals, 'key.pem');
    fs.writeFileSync(key, 'PRIVATE KEY', { mode: 0o600 });
    const env = async () => ({ PORT: String(await free()), NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://a', NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://w', NV_GITHUB_APP_ID: '1',
      NV_GITHUB_PRIVATE_KEY_FILE: key, NODE_ENV: 'production', NV_IDENTITY_PROVIDER: 'clerk', DATABASE_URL: 'postgresql://r' });
    try {
      const calls = [];
      const owned = [];
      await main(await env(), { root: true, run: fake(calls), chown: (file, uid, gid) => owned.push([file, uid, gid]) });
      assert.deepEqual(calls.map(({ uid, gid }) => [uid, gid]), [[10001, 10001], [10002, 10002], [10003, 10003]], 'plane, server and worker, each its own user');
      assert.deepEqual(USERS, { plane: 10001, server: 10002, worker: 10003, prober: 10004 });
      const [plane, server, worker] = calls.map(options => options.env);
      const copy = plane.NV_GITHUB_PRIVATE_KEY_FILE;
      assert.notEqual(copy, key, 'the plane reads a copy of the GitHub App\'s key, not the original');
      assert.equal(fs.readFileSync(copy, 'utf8'), 'PRIVATE KEY');
      const dir = path.dirname(path.dirname(copy));
      assert.equal(path.dirname(copy), path.join(dir, 'plane'));
      assert.equal(path.dirname(plane.NV_SCAN_WORKER_SECRET_FILE), path.join(dir, 'plane'));
      assert.equal(path.dirname(worker.NV_SCAN_WORKER_SECRET_FILE), path.join(dir, 'worker'), 'the worker\'s copy of its secret is not the plane\'s');
      assert.equal(fs.readFileSync(worker.NV_SCAN_WORKER_SECRET_FILE, 'utf8'), fs.readFileSync(plane.NV_SCAN_WORKER_SECRET_FILE, 'utf8'));
      assert.match(fs.readFileSync(worker.NV_SCAN_WORKER_SECRET_FILE, 'utf8'), /^[0-9a-f]{96}$/);
      for (const file of [copy, plane.NV_SCAN_WORKER_SECRET_FILE, worker.NV_SCAN_WORKER_SECRET_FILE]) assert.equal(fs.statSync(file).mode & 0o777, 0o400, file);
      for (const at of [dir, path.join(dir, 'plane'), path.join(dir, 'worker')]) assert.equal(fs.statSync(at).mode & 0o777, 0o711, `${at}: passable, not listable`);
      assert.deepEqual(owned, [[copy, 10001, 10001], [plane.NV_SCAN_WORKER_SECRET_FILE, 10001, 10001], [worker.NV_SCAN_WORKER_SECRET_FILE, 10003, 10003]], 'each copy is its reader\'s');
      assert(!Object.keys(server).some(name => name.endsWith('_FILE')), 'the server is given no secret file');
      assert(!Object.keys(worker).some(name => name.startsWith('NV_GITHUB_')), 'nor is the worker the GitHub App\'s');
      assert.equal(plane.NV_SCAN_SECRET_KEY_FILE, undefined, 'a credential key nobody gave is not made up: it must outlive the host (ADR-120)');

      /* The key the scans' credential fingerprints are made under: the plane's own copy, and nobody else's. */
      {
        const master = path.join(originals, 'scan-secret-key');
        fs.writeFileSync(master, 'k'.repeat(64), { mode: 0o600 });
        const given = [];
        await main({ ...(await env()), NV_SCAN_SECRET_KEY_FILE: master }, { root: true, run: fake(given), chown: () => {} });
        const [keyed, ...others] = given.map(options => options.env);
        assert.equal(path.basename(path.dirname(keyed.NV_SCAN_SECRET_KEY_FILE)), 'plane');
        assert.equal(fs.readFileSync(keyed.NV_SCAN_SECRET_KEY_FILE, 'utf8'), 'k'.repeat(64));
        assert.equal(fs.statSync(keyed.NV_SCAN_SECRET_KEY_FILE).mode & 0o777, 0o400);
        for (const other of others) assert(!JSON.stringify(other).includes('SCAN_SECRET_KEY'), 'neither the server nor the worker is told of it');
        fs.chmodSync(master, 0o644);
        await assert.rejects(main({ ...(await env()), NV_SCAN_SECRET_KEY_FILE: master }, { root: true, run: fake([]), chown: () => {} }), /NV_SCAN_SECRET_KEY_FILE may be read/);
      }

      /*
       * Public sites (ADR-121): the setting alone stops the host, whatever else is missing, in production or not. With
       * an approval only root may have written and a prober in the image, a fourth process is started first, as a user
       * of its own, with its own copies of a secret made at this start and of the approval, and nothing of the others'.
       */
      {
        const approval = path.join(originals, 'approval.json');
        const prober = path.join(originals, 'nv-site-probe');
        const asked = async more => ({ ...(await env()), NV_NATIVE_ASSETS_SERVES: 'sites', NV_SITE_PROBE: 'public', NV_SITE_RESOLVER: '9.9.9.9', ...more });
        const refused = async (more, says, root = true) => {
          const nothing = [];
          await assert.rejects(main(await asked(more), { root, run: fake(nothing), chown: () => {} }), says);
          assert.equal(nothing.length, 0, 'nothing was started');
        };
        const whole = { NV_HOST_PROBER_BINARY: prober, NV_SITE_PUBLIC_APPROVAL_FILE: approval };
        for (const mode of ['production', 'development']) {
          await refused({ NODE_ENV: mode }, /does not contain/);
          await refused({ NODE_ENV: mode, ...whole }, /does not contain/);
        }
        fs.writeFileSync(prober, '');
        await refused({ NV_HOST_PROBER_BINARY: prober }, /needs an approval/);
        await refused(whole, /needs an approval/);
        for (const resolver of ['', 'dns.example', '2620:fe::fe']) await refused({ ...whole, NV_SITE_RESOLVER: resolver }, /needs the DNS resolver/);
        fs.writeFileSync(approval, '{"version":1}', { mode: 0o644 });
        await refused({ ...whole, NODE_ENV: 'development' }, /needs a root host/, false);
        await refused({ ...whole, NV_NATIVE_ASSETS_SERVES: 'repositories' }, /serves none/);
        /* Who owns the approval is the test's to say, whoever runs it: its mode is its own, so each of the two is refused on its own account. */
        const { statSync } = fs;
        const ownedBy = uid => { fs.statSync = (file, ...rest) => (file === approval ? { mode: statSync(file).mode, uid } : statSync(file, ...rest)); };
        try {
          ownedBy(0);
          for (const mode of [0o664, 0o646, 0o666]) {
            fs.chmodSync(approval, mode);
            await refused(whole, /written by others/);
          }
          fs.chmodSync(approval, 0o644);
          ownedBy(1000);
          await refused(whole, /written by others/);
          ownedBy(0);
          const given = [];
          const made = [];
          const run = fake(given);
          await main(await asked({ ...whole, NV_SITE_PUBLIC_SECRET_FILE: '/elsewhere', NV_SITE_PUBLIC_PORT: '1' }),
            { root: true, run: (command, ...rest) => { made.push(command); return run(command, ...rest); }, chown: () => {} });
          assert.deepEqual(given.map(options => options.uid), [USERS.prober, USERS.plane, USERS.server]);
          assert.equal(made[0], prober);
          const [first, second, third] = given.map(options => options.env);
          assert.deepEqual(Object.keys(first).filter(name => name.startsWith('NV_') || name === 'DATABASE_URL').sort(),
            ['NV_SITE_PUBLIC_APPROVAL_FILE', 'NV_SITE_PUBLIC_PORT', 'NV_SITE_PUBLIC_SECRET_FILE', 'NV_SITE_RESOLVER']);
          assert.equal(first.NV_SITE_PUBLIC_PORT, second.NV_SITE_PUBLIC_PORT);
          assert.notEqual(first.NV_SITE_PUBLIC_PORT, '1');
          for (const name of ['NV_SITE_PUBLIC_SECRET_FILE', 'NV_SITE_PUBLIC_APPROVAL_FILE']) {
            const copies = [first[name], second[name]];
            assert.deepEqual(copies.map(file => path.basename(path.dirname(file))), ['prober', 'plane'], name);
            assert.equal(fs.readFileSync(copies[0], 'utf8'), fs.readFileSync(copies[1], 'utf8'));
            for (const file of copies) assert.equal(fs.statSync(file).mode & 0o777, 0o400);
          }
          assert.match(fs.readFileSync(first.NV_SITE_PUBLIC_SECRET_FILE, 'utf8'), /^[0-9a-f]{96}$/);
          assert(!Object.keys(third).some(name => name.startsWith('NV_SITE_')), 'the server is told of none of it');

          /* A port drawn and not listened on yet is still free to the kernel, which may offer it again: the host takes neither its own port nor the plane's a second time. */
          const probes = await Promise.all([0, 0, 0].map(() => new Promise(resolve => { const probe = net.createServer().listen(0, '127.0.0.1', () => resolve(probe)); })));
          const [own, planes, probers] = probes.map(probe => probe.address().port);
          await Promise.all(probes.map(probe => new Promise(resolve => probe.close(resolve))));
          const settings = await asked({ ...whole, PORT: String(own) });
          const offers = [own, planes, own, planes, probers];
          const drawn = [];
          const { listen } = net.Server.prototype;
          net.Server.prototype.listen = function (port, ...rest) { return listen.call(this, port === 0 ? offers.shift() : port, ...rest); };
          try {
            await main(settings, { root: true, run: fake(drawn), chown: () => {} });
          } finally {
            net.Server.prototype.listen = listen;
          }
          assert.deepEqual([drawn[0].env.NV_SITE_PUBLIC_PORT, drawn[1].env.NV_NATIVE_LISTEN, drawn[2].env.PORT, offers], [String(probers), `127.0.0.1:${planes}`, String(own), []]);
        } finally {
          fs.statSync = statSync;
        }
      }

      /*
       * A worker that ends, however it ends, is started again alone, waiting twice as long each time, with the same
       * secret and as its own user. The plane and the server are not touched. Either of those ending ends the host.
       */
      {
        const made = [];
        const starts = [];
        const running = fake(starts);
        const lines = [];
        const { write } = process.stdout;
        const { exit } = process;
        process.stdout.write = chunk => { lines.push(String(chunk)); return true; };
        const exited = new Promise(resolve => { process.exit = resolve; });
        const until = async (what, met) => {
          for (let turn = 0; turn < 400 && !met(); turn += 1) await new Promise(resolve => setTimeout(resolve, 5));
          assert(met(), what);
        };
        try {
          await main(await env(), { root: true, run: (...given) => { const child = running(...given); made.push(child); return child; }, chown: () => {}, restartMs: 5 });
          const end = (child, code, signal) => { child.exitCode = code; child.signalCode = signal; child.emit('exit', code, signal); };
          end(made[2], null, 'SIGKILL');
          await until('the worker is started again', () => made.length === 4);
          end(made[3], 1, null);
          await until('and again', () => made.length === 5);
          made[4].emit('error', Object.assign(new Error('spawn ENOMEM'), { code: 'ENOMEM' }));
          await until('one that could not be started is tried again', () => made.length === 6);
          assert.deepEqual(starts.slice(3).map(options => [options.uid, options.env.NV_SCAN_WORKER_SECRET_FILE]),
            [3, 4, 5].map(() => [USERS.worker, starts[2].env.NV_SCAN_WORKER_SECRET_FILE]));
          const events = () => lines.filter(line => line.startsWith('{"component":"host"')).map(line => JSON.parse(line));
          assert.deepEqual(events().filter(entry => entry.event === 'host-worker-restarts').map(entry => entry.inMs), [5, 10, 20]);
          assert.deepEqual(events().filter(entry => entry.event === 'host-process-exited').map(({ process: name, code, signal }) => [name, code, signal]),
            [['worker', null, 'SIGKILL'], ['worker', 1, null], ['worker', 'ENOMEM', null]]);
          /* The server ends: the plane and the worker are stopped, and the host with them. */
          for (const child of [made[0], made[5]]) child.kill = () => { setImmediate(() => end(child, 0, null)); };
          end(made[1], 1, null);
          assert.equal(await exited, 1);
          await new Promise(resolve => setTimeout(resolve, 60));
          assert.equal(made.length, 6, 'a worker the host stops is not started again');
        } finally {
          process.stdout.write = write;
          process.exit = exit;
        }
      }

      /*
       * Where the deployment requires the worker's egress to be confined, a process of the worker's own user looks, with
       * nothing in its environment, before any worker is started. Rules that load late are waited for; rules that never
       * come stop the host, with no worker started. Where it is not required, nothing looks.
       */
      for (const [answers, comes] of [[[0], true], [[1, 1, 0], true], [[], false]]) {
        const starts = [];
        const looks = [];
        const running = fake(starts);
        const lines = [];
        const { write } = process.stdout;
        const { exit } = process;
        process.stdout.write = chunk => { lines.push(String(chunk)); return true; };
        const exits = [];
        process.exit = code => { exits.push(code); };
        try {
          const given = await env();
          await main({ ...given, NV_HOST_REQUIRE_WORKER_EGRESS: '1' }, { root: true, chown: () => {}, lookMs: 1, run: (command, args, options) => {
            if (args[0] !== '-e') {
              const child = running(command, args, options);
              child.kill = () => { setImmediate(() => { child.exitCode = 0; child.emit('exit', 0, null); }); };
              return child;
            }
            looks.push([command, args.length, args.at(-1), options]);
            const child = new EventEmitter();
            const code = answers[looks.length - 1] ?? 1;
            setImmediate(() => child.emit('exit', code));
            return child;
          } });
          assert.deepEqual(looks[0], [process.execPath, 4, given.PORT, { env: {}, stdio: 'ignore', uid: USERS.worker, gid: USERS.worker }]);
          assert.equal(looks.length, comes ? answers.length : 20);
          assert.deepEqual(starts.map(options => options.uid), comes ? [USERS.plane, USERS.server, USERS.worker] : [USERS.plane, USERS.server]);
          assert.deepEqual([exits, lines.some(line => line.includes('host-worker-not-confined'))], comes ? [[], false] : [[1], true]);
        } finally {
          process.stdout.write = write;
          process.exit = exit;
        }
      }

      /*
       * Told to stop while it looks: the server is closed before the plane, which from the worker's side is just what the
       * rules look like. No worker is started then, whatever the look says.
       */
      {
        const starts = [];
        const running = fake(starts);
        const { write } = process.stdout;
        const { exit } = process;
        process.stdout.write = () => true;
        const exited = new Promise(resolve => { process.exit = resolve; });
        /* The hosts of the cases before listen for the signal too: it is this one's alone. */
        const others = process.listeners('SIGTERM');
        process.removeAllListeners('SIGTERM');
        try {
          await main({ ...(await env()), NV_HOST_REQUIRE_WORKER_EGRESS: '1' }, { root: true, chown: () => {}, lookMs: 1, run: (command, args, options) => {
            const child = args[0] === '-e' ? new EventEmitter() : running(command, args, options);
            if (args[0] === '-e') { process.emit('SIGTERM'); setImmediate(() => child.emit('exit', 0)); }
            else child.kill = () => { setImmediate(() => { child.exitCode = 0; child.emit('exit', 0, null); }); };
            return child;
          } });
          assert.equal(await exited, 0);
          assert.deepEqual(starts.map(options => options.uid), [USERS.plane, USERS.server]);
        } finally {
          for (const listener of others) process.on('SIGTERM', listener);
          process.stdout.write = write;
          process.exit = exit;
        }
      }

      /*
       * Sites alone: the plane and the server, and no worker, whose secret is not made. The App's files are mounted all
       * the same (deploy/vps names them always), missing or open to all, and nothing looks at them or is told of them.
       */
      {
        const alone = [];
        const said = [];
        const { write } = process.stdout;
        process.stdout.write = chunk => { said.push(String(chunk)); return true; };
        try {
          fs.chmodSync(key, 0o644);
          await main({ ...(await env()), NV_NATIVE_ASSETS_SERVES: 'sites', NV_GITHUB_WEBHOOK_SECRET_FILE: '/nonexistent/hook', NV_SCAN_SECRET_KEY_FILE: '/nonexistent/scan' },
            { root: true, run: fake(alone), chown: () => assert.fail('no copy is made') });
        } finally {
          process.stdout.write = write;
          fs.chmodSync(key, 0o600);
        }
        assert.deepEqual(alone.map(options => options.uid), [USERS.plane, USERS.server], 'no worker runs');
        assert(!Object.keys(alone[0].env).some(name => /^NV_GITHUB_|WORKER_SECRET/.test(name)), 'the plane is told of no App and no worker');
        assert.deepEqual(JSON.parse(said.find(line => line.includes('host-ready'))).sites, true);
        assert(!said.some(line => line.includes('host-secret-exposed')));
      }

      /* Not root: the processes run as the host, no copy changes hands; in production, connected assets are refused, either half. */
      const mine = [];
      await assert.rejects(main({ ...(await env()), NV_NATIVE_ASSETS_SERVES: 'sites' }, { root: false, run: fake(mine), chown: () => assert.fail('no chown') }), /root host/);
      await assert.rejects(main(await env(), { root: false, run: fake(mine), chown: () => assert.fail('no chown') }), /root host/);
      assert.equal(mine.length, 0, 'refused before anything starts');
      await main({ ...(await env()), NODE_ENV: 'test' }, { root: false, run: fake(mine), chown: () => assert.fail('no chown') });
      assert.deepEqual(mine.map(options => [options.uid, options.gid]), [[undefined, undefined], [undefined, undefined], [undefined, undefined]]);

      /*
       * The originals stay as mounted, so a root host checks them: one that others, or a group other than root's, may read is logged,
       * and in production with connected assets refused before anything starts, since the worker's user could open it.
       */
      const secret = path.join(originals, 'worker-secret');
      fs.writeFileSync(secret, 'a'.repeat(96), { mode: 0o644 });
      fs.chmodSync(key, 0o644);
      const heard = [];
      const write = process.stdout.write;
      process.stdout.write = chunk => { heard.push(String(chunk)); return true; };
      try {
        const refused = [];
        await assert.rejects(main(await env(), { root: true, run: fake(refused), chown: () => {} }), /NV_GITHUB_PRIVATE_KEY_FILE may be read by others/);
        assert.equal(refused.length, 0, 'refused before anything starts');
        const started = [];
        await main({ ...(await env()), NODE_ENV: 'test' }, { root: true, run: fake(started), chown: () => {} });
        assert.equal(started.length, 3, 'outside production it is logged, and the host starts');
        fs.chmodSync(key, 0o600);
        await assert.rejects(main({ ...(await env()), NV_SCAN_WORKER_SECRET_FILE: secret }, { root: true, run: fake(refused), chown: () => {} }),
          /NV_SCAN_WORKER_SECRET_FILE may be read/, 'the operator\'s worker secret is checked too');
        /* A file the worker's user owns is the worker's to read, whatever its mode; one another account owns is the platform's affair. */
        const { statSync } = fs;
        const ownedBy = uid => { fs.statSync = (file, ...rest) => (file === key ? { mode: 0o100600, uid, gid: 0 } : statSync(file, ...rest)); };
        try {
          ownedBy(USERS.worker);
          await assert.rejects(main(await env(), { root: true, run: fake(refused), chown: () => {} }), /NV_GITHUB_PRIVATE_KEY_FILE may be read by .*one of the host's own processes/);
          assert.equal(refused.length, 0);
          ownedBy(1000);
          await main(await env(), { root: true, run: fake(started), chown: () => {} });
          assert.equal(started.length, 6);
        } finally { fs.statSync = statSync; }
      } finally {
        process.stdout.write = write;
      }
      const exposed = heard.filter(line => line.startsWith('{"component":"host"')).map(line => JSON.parse(line)).filter(entry => entry.event === 'host-secret-exposed').map(entry => entry.name);
      assert.deepEqual(exposed, ['NV_GITHUB_PRIVATE_KEY_FILE', 'NV_GITHUB_PRIVATE_KEY_FILE', 'NV_SCAN_WORKER_SECRET_FILE', 'NV_GITHUB_PRIVATE_KEY_FILE']);
    } finally {
      for (const server of servers) server.close();
      fs.rmSync(originals, { recursive: true, force: true });
    }
  }

  /*
   * The same on real files and real users, where the tests run as root (CI's runner is not: there this case is
   * skipped, and says so). The host runs as root, with root's HOME as in the image; its plane is a stub that prints
   * what it was given and listens, and its server a stub that listens, so the host starts the real worker. The plane
   * runs as its own user; the worker's user cannot open the plane's secrets, read its environment or signal it, and can
   * open its own copy; the server and the worker run as theirs, as the kernel reports them; SIGTERM stops the host, and
   * the copies go with it. The server and the worker run this Node: where its path is closed to the three users (a
   * private install), the plane's stub waits instead of listening, so neither starts, and the case says so.
   */
  if (process.getuid() !== 0) {
    console.log('genesis host: the case on real users needs root, and is skipped');
  } else {
    const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-host-test-'));
    let host = null;
    try {
      fs.chmodSync(bin, 0o755);
      const shared = spawnSync(process.execPath, ['-e', ''], { uid: USERS.worker, gid: USERS.worker }).status === 0;
      if (!shared) console.log('genesis host: this Node is not executable by the three users, so the real server and worker are not started');
      const listen = `exec "${process.execPath}" -e "require('node:net').createServer(socket => socket.end()).listen(Number(process.env.NV_NATIVE_LISTEN.split(':')[1]), '127.0.0.1')"`;
      const stub = path.join(bin, 'plane');
      fs.writeFileSync(stub, `#!/bin/sh\necho "pid=$$ uid=$(id -u) key=$NV_GITHUB_PRIVATE_KEY_FILE secret=$NV_SCAN_WORKER_SECRET_FILE"\n${shared ? listen : 'exec sleep 60'}\n`, { mode: 0o755 });
      const server = path.join(bin, 'server.js');
      fs.writeFileSync(server, "require('node:net').createServer(socket => socket.end()).listen(Number(process.env.PORT), '127.0.0.1');\n", { mode: 0o644 });
      const key = path.join(bin, 'key.pem');
      fs.writeFileSync(key, 'PRIVATE KEY', { mode: 0o600 });
      host = spawn(process.execPath, [path.join(__dirname, '..', 'scripts', 'genesis-host.js')], { stdio: ['ignore', 'pipe', 'inherit'], env: {
        PATH: '/usr/bin:/bin', HOME: '/root', PORT: String(await free()), NV_HOST_PLANE_BINARY: stub, NV_HOST_SERVER_ENTRY: server,
        NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://plane:authority@db/nv',
        NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://plane:assets@db/nv', NV_GITHUB_PRIVATE_KEY_FILE: key, NODE_ENV: 'production', NV_IDENTITY_PROVIDER: 'clerk' } });
      let out = '';
      host.stdout.on('data', chunk => { out += chunk; });
      /* What the host has said, once it says it; refused if the host exits first. */
      const heard = pattern => new Promise((resolve, reject) => {
        const check = () => { const match = pattern.exec(out); if (match) { host.stdout.off('data', check); host.off('exit', early); resolve(match[1]); } };
        const early = code => reject(new Error(`the host exited (${code}) before it said ${pattern}: ${out}`));
        host.stdout.on('data', check);
        host.once('exit', early);
        check();
      });
      const said = await heard(/\[plane\] (pid=.*)\n/);
      const given = Object.fromEntries(said.split(' ').map(pair => pair.split('=')));
      assert.equal(given.uid, String(USERS.plane), 'the plane runs as its own user');
      const as = (who, command) => spawnSync('/bin/sh', ['-c', command], { uid: USERS[who], gid: USERS[who], encoding: 'utf8' });
      const denied = (who, command, what) => {
        const tried = as(who, command);
        assert.notEqual(tried.status, 0, `${what}: ${tried.stdout}`);
        assert.match(tried.stderr, /Permission denied|Operation not permitted/, what);
      };
      denied('worker', `cat ${given.key}`, 'the worker cannot open the GitHub App\'s key');
      denied('worker', `cat ${given.secret}`, 'nor the plane\'s copy of the broker secret');
      denied('worker', `cat /proc/${given.pid}/environ`, 'nor read the plane\'s environment');
      denied('worker', `kill -0 ${given.pid}`, 'nor signal it');
      denied('server', `cat /proc/${given.pid}/environ`, 'nor may the server');
      const dir = path.dirname(path.dirname(given.key));
      denied('worker', `ls ${dir} ${dir}/plane`, 'nor list what the others hold');
      /* The user the public site prober would run as, which no deployment starts: it is kept out of all of it too. */
      for (const [command, what] of [[`cat ${given.key}`, 'the key'], [`cat ${dir}/worker/worker-secret`, 'the worker\'s secret'], [`cat /proc/${given.pid}/environ`, 'the plane\'s environment'], [`kill -0 ${given.pid}`, 'the plane\'s process']]) {
        denied('prober', command, `the prober's user and ${what}`);
      }
      const own = as('worker', `cat ${path.join(dir, 'worker', 'worker-secret')}`);
      assert.equal(own.status, 0, own.stderr);
      assert.equal(own.stdout, as('plane', `cat ${given.secret}`).stdout, 'each reads its own copy of the one secret');
      assert.match(as('plane', `tr '\\0' '\\n' < /proc/${given.pid}/environ`).stdout, /^NV_NATIVE_AUTHORITY_DATABASE_URL=postgresql:\/\/plane:authority@db\/nv$/m, 'the plane itself may');
      assert.equal(fs.statSync(given.key).uid, USERS.plane);
      if (shared) {
        /* The real worker says it started once it has read its own copy of the secret; then each child's uids, as the kernel holds them. */
        await heard(/\[worker\] (\{"event":"scan-worker-started")/);
        const uids = {};
        for (const pid of fs.readdirSync('/proc').filter(entry => /^\d+$/.test(entry))) {
          try {
            const status = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
            if (!new RegExp(`^PPid:\\t${host.pid}$`, 'm').test(status)) continue;
            const command = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8');
            const who = command.includes('scan-worker.ts') ? 'worker' : command.includes(server) ? 'server' : 'plane';
            uids[who] = /^Uid:\t(\d+)\t(\d+)\t(\d+)\t(\d+)$/m.exec(status).slice(1).map(Number);
          } catch { /* gone between the listing and the read */ }
        }
        const four = uid => [uid, uid, uid, uid];
        assert.deepEqual(uids, { plane: four(USERS.plane), server: four(USERS.server), worker: four(USERS.worker) }, 'real, effective, saved and file-system uid of each');
      }
      host.kill('SIGTERM');
      assert.equal(await new Promise(resolve => host.once('exit', resolve)), 0);
      assert(!fs.existsSync(dir), 'stopped, the host leaves no secret behind');
    } finally {
      /* A failed case still stops the host, so that it stops the plane and removes its copies. */
      if (host && host.exitCode === null) host.kill('SIGTERM');
      fs.rmSync(bin, { recursive: true, force: true });
    }
  }
  console.log('genesis host tests passed');
})().catch(error => { console.error(error); process.exit(1); });
