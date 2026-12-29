'use strict';
/*
 * What the composed server writes of an API request, asked of the application it listens with. An operator is given a
 * support reference and looks for its line (DEPLOY_VPS.md, section 6), so there is one for every request that was counted
 * in, whichever step or route answered it, and none of them holds what the request held.
 */
const assert = require('node:assert/strict');
const { CORRELATION_HEADER } = require('../packages/contracts/src/api-envelope.ts');
const { accountSettings } = require('./helpers/account-settings');
const { composedApplication } = require('./helpers/composed-application');
const { disposableDatabase } = require('./helpers/disposable-database');
const { failedRequest } = require('../apps/api/src/http/pipeline/index.ts');

const OURS = Object.freeze({ 'x-nv': '1' });
const JSON_BODY = Object.freeze({ ...OURS, 'content-type': 'application/json' });

/* Everything the server says while this runs, on both streams. */
async function said(work) {
  const lines = [];
  const own = { log: console.log, error: console.error };
  for (const name of Object.keys(own)) console[name] = (...words) => { lines.push(words.map(word => (word instanceof Error ? word.stack : String(word))).join(' ')); };
  try { return { answer: await work(), lines }; } finally { Object.assign(console, own); }
}
const requestsOf = lines => lines.filter(line => line.startsWith('{')).map(line => JSON.parse(line)).filter(entry => typeof entry.p === 'string');

process.exitCode = 1;
(async () => {
  const database = await disposableDatabase('request_log');
  const { answer: application } = await said(() => composedApplication(accountSettings({ databaseUrl: database.url })));
  /* Made ready first, as the server's start does: what it says of that is not of a request. */
  assert.equal((await said(application.core.database.ready)).answer, true);
  const ask = async (path, init) => said(async () => {
    const response = await fetch(`${application.url}${path}`, init);
    const text = await response.text();
    /* The line is written once the exchange is over, which the server knows a moment after the one who asked. */
    await new Promise(resolve => { setTimeout(resolve, 50); });
    return { status: response.status, reference: response.headers.get(CORRELATION_HEADER), type: response.headers.get('content-type'), text };
  });
  try {
    /* ---- One line each, under the reference and the path that was asked for, whoever answered ---- */
    for (const [what, path, init, status] of [
      ['a route', '/api/version', {}, 200],
      /* A step mounted on /api answers with that much of the path cut off the request. */
      ['the route policy', '/api/never/registered', { method: 'POST', headers: JSON_BODY, body: '{}' }, 404],
      ['a guard', '/api/account', { headers: OURS }, 401]
    ]) {
      const { answer, lines } = await ask(path, init);
      const requests = requestsOf(lines);
      assert.equal(answer.status, status, `${what}: ${answer.text.slice(0, 120)}`);
      assert.deepEqual(requests.map(({ correlationId, m, p, s, cut }) => ({ correlationId, m, p, s, cut })), [{ correlationId: answer.reference, m: init.method ?? 'GET', p: path, s: status, cut: undefined }], what);
    }

    /* ---- A path is the sender's word, and only so much of it is kept ---- */
    const long = await ask(`/api/${'x'.repeat(5_000)}?token=held-in-the-query`, {});
    assert.equal(requestsOf(long.lines)[0].p.length, 200);
    assert(!long.lines.join().includes('held'), 'no line has the query');

    /* ---- What is answered before anything is counted has no line of its own: another site's request, and an address of the earlier product ---- */
    for (const [path, init, status] of [['/api/account/session', { method: 'POST', body: '{}' }, 403], ['/api/repos', { method: 'POST', headers: JSON_BODY, body: '{}' }, 410], ['/api/me', {}, 410]]) {
      const { answer, lines } = await ask(path, init);
      assert.deepEqual([answer.status, lines], [status, []], path);
    }

    /* ---- What a body held is written nowhere, though it is no JSON and its parser says why ---- */
    for (const [body, type] of [['{"token":held-in-the-body}', 'application/json'], ['held', 'application/json'], ['{}', 'application/json; charset=held']]) {
      const { answer, lines } = await ask('/api/account/session', { method: 'POST', headers: { ...OURS, 'content-type': type }, body });
      assert(answer.status >= 400 && answer.status < 500, `${body}: ${answer.status}`);
      assert.match(answer.type, /^application\/json/, 'it is answered as every failure is');
      assert.deepEqual([JSON.parse(answer.text).correlationId, answer.text.includes('held')], [answer.reference, false]);
      assert.deepEqual([requestsOf(lines).length, lines.length, lines.join().includes('held')], [1, 1, false], lines.join('\n'));
    }

    /* ---- A part of a built file that is not there, or a version that is not: the refusal is no such file, and nobody keeps it for the year that the file is kept ---- */
    const [file] = (await (await fetch(`${application.url}/`)).text()).match(/\/build\/[^"]+\.js/);
    for (const [headers, status] of [[{}, 200], [{ range: 'bytes=99999999-' }, 416], [{ 'if-match': '"nope"' }, 412]]) {
      const { answer: response } = await said(() => fetch(`${application.url}${file}`, { headers }));
      const told = Object.fromEntries(['content-type', 'cache-control', 'etag', 'last-modified', 'content-range'].map(name => [name, response.headers.get(name)]));
      assert.equal(response.status, status);
      if (status === 200) { assert.match(told['cache-control'], /immutable/); await response.text(); continue; }
      assert.deepEqual([told['cache-control'], told['last-modified'], (await response.json()).correlationId.length > 0], ['no-store', null, true], JSON.stringify(told));
      assert.match(told['content-type'], /^application\/json/);
      assert.equal(Boolean(told['content-range']), status === 416, 'how long the file is, where a part of it was asked for');
    }
  } finally {
    await said(application.close);
    await database.drop();
  }

  /* ---- A failure of the server's own is a line that says where, and not in its words ---- */
  const lines = [];
  const step = failedRequest(line => lines.push(JSON.parse(line)));
  const responder = () => {
    const answered = { headersSent: false, destroyed: false, locals: { correlationId: 'nvx-00000000000000aa' }, headers: {} };
    return Object.assign(answered, {
      destroy() { answered.destroyed = true; }, setHeader(name, value) { answered.headers[name] = value; }, removeHeader(name) { delete answered.headers[name]; },
      status(code) { answered.code = code; return answered; }, json(body) { answered.body = body; return answered; }
    });
  };
  function broken() { throw Object.assign(new TypeError('held in a message\n    at held (held.js:1:1)'), { code: 'ERR_BROKEN' }); }
  const own = responder();
  try { broken(); } catch (error) { step(error, {}, own, () => {}); }
  assert.deepEqual([own.code, own.body.correlationId], [500, 'nvx-00000000000000aa']);
  assert.equal(lines.length, 1);
  assert.deepEqual([lines[0].event, lines[0].correlationId, lines[0].kind, lines[0].code], ['request-failed', 'nvx-00000000000000aa', 'TypeError', 'ERR_BROKEN']);
  assert.match(lines[0].at[0], /^at broken \(.*request-log-server\.test\.js:\d+:\d+\)$/);
  assert(!JSON.stringify(lines).includes('held'), JSON.stringify(lines));
  /* One that is the request's fault is not written; what its answer has to say in its head is kept; and one that is no error is still an answer. */
  const ranged = responder();
  step(Object.assign(new Error('Range Not Satisfiable'), { status: 416, headers: { 'Content-Range': 'bytes */10' } }), {}, ranged, () => {});
  assert.deepEqual([ranged.code, ranged.headers['Content-Range'], lines.length], [416, 'bytes */10', 1]);
  const thrown = responder();
  step('a text', {}, thrown, () => {});
  assert.deepEqual([thrown.code, lines[1].kind, lines[1].at], [500, 'string', []]);

  console.log('request log tests passed');
  process.exitCode = 0;
})();
