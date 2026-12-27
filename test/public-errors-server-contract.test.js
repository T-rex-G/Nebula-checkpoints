'use strict';

const assert = require('assert');
const path = require('path');
const { EventEmitter } = require('events');
const { correlationId, structuredLogging } = require('../apps/api/src/http/pipeline/index.ts');
const { currentRoutePolicy } = require('./oracles/current-route-policy');

const root = path.join(__dirname, '..');
/*
 * The central failure answer is the HTTP layer's (apps/api/src/http/errors.ts):
 * it answers with the public error body, never an error's raw words
 * (test/github-rest.test.js). That the composed server answers a failure under
 * any module's route with it is test/composition.test.js's; that the
 * composition root hands every route that takes a failure answer this one,
 * and no other, is test/composition-root.test.js's, over the root's syntax
 * tree.
 */

/* A request as the pipeline sees it, and a response that records what it was told. */
function exchange(headers = {}) {
  const res = new EventEmitter();
  res.headers = {};
  res.locals = {};
  res.statusCode = 200;
  res.setHeader = (name, value) => { res.headers[name.toLowerCase()] = value; };
  res.getHeader = name => res.headers[name.toLowerCase()];
  return { req: { headers, method: 'GET', path: '/api/version' }, res };
}
function run(step, req, res) {
  let passed = false;
  step(req, res, () => { passed = true; });
  assert(passed, 'a pipeline step must pass the request on');
}

/* Every answer carries one safe identity, and the logs and errors read the same one. */
{
  const { req, res } = exchange();
  run(correlationId(), req, res);
  assert.match(res.headers['x-nebulaverse-correlation-id'], /^nvx-[0-9a-f]{16}$/);
  assert.strictEqual(res.locals.correlationId, res.headers['x-nebulaverse-correlation-id']);
}
/* A well-formed identity a caller supplies is kept, so a support reference survives a retry. */
{
  const { req, res } = exchange({ 'x-nebulaverse-correlation-id': 'nvx-0123456789abcdef' });
  run(correlationId(), req, res);
  assert.strictEqual(res.locals.correlationId, 'nvx-0123456789abcdef');
}
/* Anything else is replaced, never echoed: the header is not a channel into the logs. */
for (const supplied of ['nvx-0123456789ABCDEF', 'nvx-0123', 'x'.repeat(40), 'nvx-0123456789abcdef\r\nSet-Cookie: a=b']) {
  const { req, res } = exchange({ 'x-nebulaverse-correlation-id': supplied });
  run(correlationId(), req, res);
  assert.notStrictEqual(res.locals.correlationId, supplied);
  assert.match(res.locals.correlationId, /^nvx-[0-9a-f]{16}$/);
}
/*
 * What the log says of GitHub's deliveries, whose route has a limiter of its own, and of what was refused before it was
 * counted in. What it says of an API request is asked of the composed server (test/request-log-server.test.js).
 */
const WEBHOOK = '/integrations/github/webhook';
async function logged(path, { status = 202, isAnswered = true, isWhole = isAnswered, times = 1, countedMs } = {}) {
  const lines = [];
  const step = structuredLogging({ deliveries: [WEBHOOK], write: line => lines.push(JSON.parse(line)), ...(countedMs ? { countedMs } : {}) });
  for (let nth = 0; nth < times; nth += 1) {
    const { req, res } = exchange();
    req.path = path;
    run(correlationId(), req, res);
    run(step, req, res);
    Object.assign(res, { statusCode: status, headersSent: isAnswered, writableFinished: isWhole });
    res.emit('close');
  }
  if (countedMs) await new Promise(resolve => { setTimeout(resolve, countedMs * 4); });
  return lines;
}
(async () => {
  const [taken] = await logged(WEBHOOK);
  assert.deepStrictEqual([taken.m, taken.p, taken.s, taken.cut], ['GET', WEBHOOK, 202, undefined]);
  assert.match(taken.correlationId, /^nvx-[0-9a-f]{16}$/);
  /* One that was cut before it was answered did arrive, and is a line that says so. */
  const [cut] = await logged(WEBHOOK, { isAnswered: false });
  assert.deepStrictEqual([cut.p, cut.s, cut.cut], [WEBHOOK, null, true]);
  /* An answer that did not go out whole is told by its status, and that it was cut. */
  const [part] = await logged(WEBHOOK, { isWhole: false });
  assert.deepStrictEqual([part.s, part.cut], [202, true]);
  /* Any other address is none of these, however long it is: the path is a stranger's word, and nothing counts who asks for it. */
  for (const path of [`${WEBHOOK}/`, `/integrations/${'x'.repeat(16_000)}`, '/assets/app.js', '/apis/x', '/']) assert.deepStrictEqual(await logged(path), [], path.slice(0, 40));
  /* What the limiter refused, and an API request that nothing let through, are told together once a minute as numbers. */
  for (const [path, how, statuses] of [
    [WEBHOOK, { status: 429, times: 500 }, { 429: 500 }], ['/api/version', { status: 403, times: 3 }, { 403: 3 }], ['/api/version', { isAnswered: false }, { cut: 1 }]
  ]) {
    const lines = await logged(path, { ...how, countedMs: 20 });
    assert.deepStrictEqual(lines.map(({ event, statuses: told }) => [event, told]), [['requests-refused', statuses]], path);
  }
  console.log('public error server contract tests passed');
  process.exitCode = 0;
})();
/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;

/* And the server installs the identity before the logging that reads it. */
const steps = currentRoutePolicy(root).sequence.filter(entry => entry.kind === 'middleware').map(entry => entry.label);
assert(steps.indexOf('correlation-id') > -1 && steps.indexOf('correlation-id') < steps.indexOf('structured-logging'),
  'correlation middleware must run before request logging');
