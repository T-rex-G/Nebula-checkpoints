'use strict';
const { serverEntry } = require('./helpers/server-entry');
const assert = require('assert');
const path = require('path');
const { spawn } = require('child_process');

/* What stops a server at its start, before it listens: each refusal said by the setting it is about, with a non-zero exit. */
const { normalizeDatabaseUrl } = require('../apps/api/src/platform/config/config.ts');

assert.strictEqual(normalizeDatabaseUrl(''), '');
assert.throws(() => normalizeDatabaseUrl('https://example.com/db'), /postgres/);
assert.throws(() => normalizeDatabaseUrl('not-a-url'), /valid PostgreSQL URL/);
assert.throws(() => normalizeDatabaseUrl('postgresql://u:p@example.com/db?sslmode=disable', { production: true }), /cannot disable TLS/);
const strictUrl = new URL(normalizeDatabaseUrl('postgresql://u:p@example.com/db?sslmode=require', { production: true }));
assert.strictEqual(strictUrl.searchParams.get('sslmode'), 'verify-full');

assert.strictEqual(new URL(normalizeDatabaseUrl('postgresql://u:p@example.com/db')).searchParams.get('sslmode'), 'verify-full', 'a URL that says nothing of TLS asks for all of it');
assert.match(normalizeDatabaseUrl('postgresql://u:p@example.com/db?sslmode=require&channel_binding=require', { production: true }), /channel_binding=require/, 'and what else it says is kept');
assert.match(normalizeDatabaseUrl('postgresql://u:p@localhost/db?sslmode=disable', { production: true, insecure: true }), /sslmode=disable/, 'an operator who names the opt-out is taken at their word');

const child = spawn(process.execPath, [serverEntry()], {
  cwd: path.resolve(__dirname, '..'),
  env: { ...process.env, NODE_ENV: 'production', NV_IDENTITY_PROVIDER: 'clerk', SESSION_SECRET: 'short', DATABASE_URL: '', PORT: '28991' },
  stdio: ['ignore', 'pipe', 'pipe']
});
let output = '';
child.stdout.on('data', c => { output += c.toString(); });
child.stderr.on('data', c => { output += c.toString(); });
/* Against a server that never ends, and no measure of how fast this one starts: 5 seconds were too few on a busy machine, and what was killed read as a refusal without a word. */
const timer = setTimeout(() => child.kill('SIGKILL'), 30_000);
child.on('exit', (code, signal) => {
  clearTimeout(timer);
  try {
    assert.strictEqual(signal, null, `it had not ended after 30 seconds:\n${output}`);
    assert.notStrictEqual(code, 0);
    assert.match(output, /at least 32 bytes/);
    console.log('production configuration tests passed');
  } catch (error) {
    console.error(error.stack || error);
    process.exitCode = 1;
  }
});
