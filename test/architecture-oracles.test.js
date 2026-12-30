'use strict';
/*
 * The server's HTTP surface, held to its record on every run
 * (test/oracles/route-policy.json): every setting, middleware and route, in
 * the order Express runs them, with each route's guard chain.
 *
 * The record was taken when the earlier product's routes went (NX-9). A change
 * to it is a change to the security surface: it must be intended, and written
 * with --write, so that the diff shows it to whoever reviews it. What each
 * route answers a caller who should be refused is asked of a running server by
 * test/account-route-policy-server.test.js.
 *
 * `node test/architecture-oracles.test.js --write` records the current server.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { routePolicy } = require('./oracles/route-policy');

const RECORD = path.join(__dirname, 'oracles', 'route-policy.json');
const policy = routePolicy(path.resolve(__dirname, '..'));
if (process.argv.includes('--write')) fs.writeFileSync(RECORD, `${JSON.stringify(policy, null, 1)}\n`);
assert.deepEqual(policy, JSON.parse(fs.readFileSync(RECORD, 'utf8')), 'the route policy differs from its record');

/*
 * What the order is for, said once, so that a new record cannot quietly give it
 * up: a refusal stands before whatever it keeps a request from reaching.
 */
const at = label => {
  const found = policy.sequence.flatMap((entry, index) => (entry.kind === 'middleware' && entry.label === label ? [index] : []));
  assert.equal(found.length, 1, `${label} is installed once`);
  return found[0];
};
const route = name => {
  const index = policy.sequence.findIndex(entry => entry.kind === 'route' && `${entry.method} ${entry.path}` === name);
  assert(index >= 0, `${name} is registered`);
  return index;
};
const before = (first, second, why) => assert(first < second, why);
before(at('structured-logging'), at('staging-access'), 'a request the staging boundary refuses is in the request log');
before(at('security-headers'), at('staging-access'), 'and its answer carries the security headers');
const firstRoute = policy.sequence.findIndex(entry => entry.kind === 'route');
before(at('staging-access'), firstRoute, 'the staging boundary stands before every route');
before(at('staging-access'), at('static-files'), 'and before every file');
before(at('api-no-store'), at('api-same-origin'), 'no API answer is stored, a refusal\'s among them');
before(at('api-same-origin'), at('retired-route'), 'a request from another site is refused before anything of the API answers');
before(at('retired-route'), at('api-rate-admission'), 'a retired address is answered before admission asks whose session a request carries');
before(at('api-rate-admission'), at('account-route-policy'), 'a request for an unknown route is counted before it is refused');
before(at('account-route-policy'), at('json-body'), 'and refused before a body is read');
before(route('POST /integrations/github/webhook'), at('json-body'), 'a delivery is read raw, for its signature');
before(at('api-maintenance'), at('api-database-readiness'), 'maintenance is said before the database is asked');
const apiRoutes = policy.sequence.flatMap((entry, index) => (entry.kind === 'route' && entry.path.startsWith('/api/') ? [index] : []));
assert(apiRoutes.length > 0 && apiRoutes.every(index => index > at('api-database-readiness')), 'every API route stands behind the whole pipeline');
assert.equal(at('failed-request'), policy.sequence.length - 1, 'what answers for a route that threw is last');

console.log(`route policy: ${policy.routes} routes and ${policy.sequence.length - policy.routes} pipeline steps in recorded order`);
