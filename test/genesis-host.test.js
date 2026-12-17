'use strict';

/*
 * The Genesis development host (scripts/genesis-host.js). Here: what each
 * process is given and what the host refuses to start without. The vertical
 * slice (native/slice/vertical-slice.cjs) runs the whole stack through it.
 */
const assert = require('node:assert/strict');
const { main, PLANE_ONLY, planeEnvironment, serverEnvironment } = require('../scripts/genesis-host.js');

/* The plane's own variables, kept from the server and the worker. */
for (const name of ['NV_NATIVE_AUTHORITY_DATABASE_URL', 'NV_NATIVE_ASSETS_DATABASE_URL', 'NV_GITHUB_PRIVATE_KEY_FILE', 'NV_GITHUB_WEBHOOK_SECRET_FILE',
  'NV_GITHUB_CLIENT_SECRET_FILE', 'NV_PUBLIC_ORIGIN', 'NV_SCAN_RULESET_DIGEST']) {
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
