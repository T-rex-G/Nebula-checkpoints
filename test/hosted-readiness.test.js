'use strict';

const assert = require('assert');
const {
  loadHostedAlphaLimits,
  databaseReadiness
} = require('../apps/api/src/platform/persistence/hosted-readiness.ts');

const expectedLimits = {
  liveClientsPerRepo: 2,
  liveClientsTotal: 10
};

assert.deepStrictEqual(loadHostedAlphaLimits({}), expectedLimits);
assert(Object.isFrozen(loadHostedAlphaLimits({})));
assert.strictEqual(loadHostedAlphaLimits({ NV_LIVE_CLIENTS_PER_REPO: '1' }).liveClientsPerRepo, 1);
/*
 * Raising past the hosted default is the case this used to forbid. The default
 * and the maximum were one number, so 3 threw "between 1 and 2" -- and an
 * operator who set a larger value from the documented range took the service
 * down at the next deploy. The default is still 2; the bound is the same one
 * the self-hosted path clamps to.
 */
assert.strictEqual(loadHostedAlphaLimits({ NV_LIVE_CLIENTS_PER_REPO: '3' }).liveClientsPerRepo, 3);
assert.strictEqual(loadHostedAlphaLimits({ NV_LIVE_CLIENTS_PER_REPO: '20' }).liveClientsPerRepo, 20);
assert.throws(
  () => loadHostedAlphaLimits({ NV_LIVE_CLIENTS_PER_REPO: '21' }),
  /between 1 and 20/
);
assert.strictEqual(loadHostedAlphaLimits({ NV_LIVE_CLIENTS_TOTAL: '100' }).liveClientsTotal, 100);
assert.throws(
  () => loadHostedAlphaLimits({ NV_LIVE_CLIENTS_TOTAL: '501' }),
  /between 1 and 500/
);
assert.throws(
  () => loadHostedAlphaLimits({ NV_LIVE_CLIENTS_TOTAL: '25.5' }),
  /must be an integer/
);

const readinessCases = [
  [{ connected: true, waking: false, migrationMatch: true, quotaWarning: false },
    { state: 'connected', ok: true, retryable: false, message: 'Database is connected.' }],
  [{ connected: false, waking: true, migrationMatch: true, quotaWarning: false },
    { state: 'waking', ok: false, retryable: true, message: 'Database is waking; retry shortly.' }],
  [{ connected: true, waking: false, migrationMatch: true, quotaWarning: true },
    { state: 'quota-warning', ok: true, retryable: false, message: 'Database is connected with a quota warning.' }],
  [{ connected: false, waking: false, migrationMatch: true, quotaWarning: false },
    { state: 'unavailable', ok: false, retryable: true, message: 'Database is unavailable.' }],
  [{ connected: true, waking: false, migrationMatch: false, quotaWarning: false },
    { state: 'migration-mismatch', ok: false, retryable: false, message: 'Database migration state does not match this release.' }],
  [{ connected: true, waking: false, migrationMatch: true, roleExcess: true, quotaWarning: false },
    { state: 'role-excess', ok: false, retryable: false, message: 'Database role holds privileges beyond the runtime role\'s.' }],
  [{ connected: true, waking: false, migrationMatch: false, roleExcess: true, quotaWarning: false },
    { state: 'migration-mismatch', ok: false, retryable: false, message: 'Database migration state does not match this release.' }]
];

for (const [input, expected] of readinessCases) {
  assert.deepStrictEqual(databaseReadiness(input), expected);
  assert(Object.isFrozen(databaseReadiness(input)));
}

console.log('hosted readiness model tests passed');
