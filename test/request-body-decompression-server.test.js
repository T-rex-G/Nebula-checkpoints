'use strict';
/*
 * A compressed request body is refused, whatever it was compressed with, and
 * cannot take the server down.
 *
 * Bodies are read before any route or session check runs, and nothing that
 * calls this server compresses one. A parser that opens them hands a decoder
 * to anybody who can connect: in body-parser before 1.20.9 one valid gzip
 * frame followed by trailing bytes ended the process (GHSA-27r3-jxmh-p828).
 * Both parsers the server mounts are driven: the JSON parser every route
 * stands behind, on the sign-in with the app header an attacker can send as
 * easily as the page does and on a path outside the API, and the raw parser of
 * GitHub's deliveries. After each, the same process must still answer.
 */
const { serverEntry } = require('./helpers/server-entry');
const { freePort } = require('./helpers/free-port');
const { accountSettings } = require('./helpers/account-settings');
const { disposableDatabase } = require('./helpers/disposable-database');

const assert = require('assert');
const http = require('http');
const path = require('path');
const zlib = require('zlib');
const { spawn } = require('child_process');

const root = path.resolve(__dirname, '..');
const port = freePort();
let child;
let logs = '';
/* A plane that is not there: a delivery's body is read whole before anything is asked of it. */
function startServer(databaseUrl) {
  child = spawn(process.execPath, [serverEntry()], {
    cwd: root, env: { ...process.env, ...accountSettings({ port, databaseUrl }), NV_NATIVE_ASSETS_URL: 'http://127.0.0.1:9' }, stdio: ['ignore', 'pipe', 'pipe']
  });
  child.stdout.on('data', chunk => { logs += chunk.toString(); });
  child.stderr.on('data', chunk => { logs += chunk.toString(); });
}

/*
 * One request on its own connection, its body written in parts with a pause
 * between them, answered with its status or the error that ended it. The
 * pause is what the attack needs: the decoder finishes on the first part, and
 * only then do the bytes after it arrive.
 */
function post(pathname, headers, parts) {
  const length = parts.reduce((total, part) => total + part.length, 0);
  return new Promise(resolve => {
    let settled = false;
    const done = outcome => { if (!settled) { settled = true; resolve(outcome); } };
    const request = http.request({ host: '127.0.0.1', port, path: pathname, method: 'POST', headers: { ...headers, 'content-length': length, connection: 'close' } }, response => {
      response.resume();
      response.on('end', () => done({ status: response.statusCode }));
    });
    request.on('error', error => done({ error: error.code || error.message }));
    (async () => {
      for (const [index, part] of parts.entries()) {
        if (index) await new Promise(next => setTimeout(next, 250));
        if (!request.destroyed) request.write(part);
      }
      request.end();
    })();
  });
}

async function healthy() {
  try {
    return (await fetch(`http://127.0.0.1:${port}/healthz`)).ok;
  } catch {
    return false;
  }
}

async function waitForServer() {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Server exited early\n${logs}`);
    /* Ready, not only up: the sign-in's body is read once the database can count its sender. */
    if ((await fetch(`http://127.0.0.1:${port}/readyz`).catch(() => null))?.ok) return;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Server did not become ready\n${logs}`);
}

/*
 * A valid gzip frame of a small JSON body, a zero byte that ends the gzip
 * member, then 100 KB that arrive in later segments, after a decoder has
 * finished: the shape that ended the process before body-parser 1.20.9.
 */
const plain = Buffer.from('{"probe":true}');
const COMPRESSED = { gzip: zlib.gzipSync(plain), deflate: zlib.deflateSync(plain), br: zlib.brotliCompressSync(plain), zstd: zlib.zstdCompressSync(plain) };
const frame = COMPRESSED.gzip;
const payload = [Buffer.concat([frame, Buffer.from([0x00]), Buffer.alloc(100 * 1024, 0x58)])];

(async () => {
  const database = await disposableDatabase('body_decompression');
  try {
    startServer(database.url);
    await waitForServer();
    for (const [label, pathname, extra] of [
      ['the JSON parser behind the API', '/api/account/session', { 'x-nv': '1' }],
      ['the JSON parser outside the API', '/request-body-probe', {}],
      ['the webhook parser', '/integrations/github/webhook', { 'x-github-event': 'ping', 'x-github-hook-id': '1' }]
    ]) {
      for (const [encoding, body] of Object.entries(COMPRESSED)) {
        assert.deepStrictEqual(await post(pathname, { 'content-type': 'application/json', 'content-encoding': encoding, ...extra }, [body]), { status: 415 }, `${label}: a body in ${encoding}`);
      }
      const answer = await post(pathname, { 'content-type': 'application/json', 'content-encoding': 'gzip', ...extra }, payload);
      /* Whatever the request is answered with, the process that answered it must still be there. */
      await new Promise(resolve => setTimeout(resolve, 300));
      assert.strictEqual(child.exitCode, null, `${label}: a compressed body with trailing bytes ended the server (${JSON.stringify(answer)})\n${logs}`);
      assert(await healthy(), `${label}: the server stopped answering after a compressed body with trailing bytes\n${logs}`);
    }
    /* The same body as it is, and called what it is, is read. */
    for (const extra of [{}, { 'content-encoding': 'identity' }]) {
      const read = await post('/api/account/session', { 'content-type': 'application/json', 'x-nv': '1', ...extra }, [plain]);
      assert.deepStrictEqual(read, { status: 400 }, 'a body that is not compressed is read, and refused for naming no token');
    }
    console.log('request body decompression server tests passed');
  } catch (error) {
    console.error(error.stack || error);
    process.exitCode = 1;
  } finally {
    if (child.exitCode === null) { child.kill('SIGTERM'); await new Promise(resolve => child.once('exit', resolve)); }
    await database.drop();
  }
})();
