'use strict';

/*
 * The Genesis development host (scripts/genesis-host.js). Here: what each
 * process is given and what the host refuses to start without. The vertical
 * slice (native/slice/vertical-slice.cjs) runs the whole stack through it.
 */
const assert = require('node:assert/strict');
const path = require('node:path');
const { main, PLANE_ONLY, planeEnvironment, serverEnvironment, workerEnvironment, workerArguments, memoryLimitBytes, hostMemoryBytes, WORKER_HEAP_MB } = require('../scripts/genesis-host.js');

/* The plane's own variables, kept from the server and the worker. */
for (const name of ['NV_NATIVE_AUTHORITY_DATABASE_URL', 'NV_NATIVE_ASSETS_DATABASE_URL', 'NV_GITHUB_PRIVATE_KEY_FILE', 'NV_GITHUB_WEBHOOK_SECRET_FILE',
  'NV_GITHUB_CLIENT_SECRET_FILE', 'NV_PUBLIC_ORIGIN', 'NV_SCAN_RULESET_DIGEST', 'NV_DEPENDENCY_LOOKUPS', 'NV_DEPENDENCY_LOOKUP_BASE']) {
  assert(PLANE_ONLY.test(name), `${name} is the plane's alone`);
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
 * Assets wait for the GitHub App: without the asset store's role the server is given no plane address, so it offers
 * no asset page; with it, the plane's loopback address. The server never sees the plane's roles or the host's own.
 */
{
  const plane = 'http://127.0.0.1:7810';
  const base = { NODE_ENV: 'production', DATABASE_URL: 'postgresql://r', NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://a', NV_HOST_MEASURE_MS: '1000' };
  assert.deepEqual(Object.keys(serverEnvironment(base, plane)).sort(), ['DATABASE_URL', 'NODE_ENV']);
  const connected = serverEnvironment({ ...base, NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://w', NV_GITHUB_APP_ID: '1' }, plane);
  assert.deepEqual(Object.keys(connected).sort(), ['DATABASE_URL', 'NODE_ENV', 'NV_NATIVE_ASSETS_URL']);
  assert.equal(connected.NV_NATIVE_ASSETS_URL, plane);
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
  /* With assets connected and no worker secret mounted, the host writes one to a private temporary directory: if that cannot be made, it refuses before starting anything. */
  const tmp = process.env.TMPDIR;
  process.env.TMPDIR = '/nonexistent-nv-host-tmp';
  try {
    await assert.rejects(main({ PORT: '10000', NV_NATIVE_AUTHORITY_DATABASE_URL: 'postgresql://a', NV_NATIVE_ASSETS_DATABASE_URL: 'postgresql://b' }),
      /ENOENT/, 'an unwritable temporary directory refuses the host');
  } finally {
    if (tmp === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = tmp;
  }
  console.log('genesis host tests passed');
})().catch(error => { console.error(error); process.exit(1); });
