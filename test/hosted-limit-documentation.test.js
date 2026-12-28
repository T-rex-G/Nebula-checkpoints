'use strict';

/*
 * The hosted profile's ceilings and what tells an operator what to set must
 * agree, and the agreement has to be derived rather than maintained by hand.
 *
 * What happened without this: a limit's documented range was wider than what
 * the hosted profile accepted, and the registry called the setting "ignored".
 * Someone set it from the documented range, the value sat there harmlessly
 * until the next deploy, and then five consecutive deploys of unrelated
 * commits died at boot. The build succeeded every time, the previous instance
 * kept serving, and nothing said a word.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { loadHostedAlphaLimits, hostedAlphaLimitBounds } = require('../apps/api/src/platform/persistence/hosted-readiness.ts');
const { loadServerSettings } = require('../apps/api/src/platform/config/server-settings.ts');
const { accountSettings } = require('./helpers/account-settings');
const { ENTRIES } = require('../src/config-registry');

const root = path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');

/*
 * The ceilings, taken from the module that enforces them by asking it what it
 * accepts rather than by re-reading its table. A copy of the numbers here would
 * be the same second source of truth that caused this.
 */
const bounds = hostedAlphaLimitBounds();
const defaults = loadHostedAlphaLimits({});

/*
 * Nothing is enumerated here. A limit added to the table is covered the moment
 * it exists, which is the only way this stays true without being maintained.
 */
assert.deepStrictEqual(bounds.map(b => b.property).sort(), Object.keys(defaults).sort(),
  'the exported bounds and the loaded limits disagree about which limits exist');

/*
 * The contract each limit keeps. The default must be reachable and the maximum
 * must be higher than it, or the limit cannot be raised -- which is the defect
 * this file exists for. Above the maximum the profile refuses and names itself,
 * so the reason reaches the deploy log instead of a bare stack trace.
 */
let raisable = 0;
for (const { property, key, fallback, maximum } of bounds) {
  assert.strictEqual(defaults[property], fallback, `${key} does not default to its declared fallback`);
  assert(Number.isSafeInteger(maximum) && maximum >= fallback,
    `${key} has a maximum below its own default`);
  if (maximum > fallback) raisable += 1;

  assert.doesNotThrow(() => loadHostedAlphaLimits({ [key]: String(maximum) }),
    `${key} must accept its own maximum`);
  assert.strictEqual(loadHostedAlphaLimits({ [key]: String(maximum) })[property], maximum,
    `${key} must honour a raised value rather than clamping it back`);
  assert.throws(() => loadHostedAlphaLimits({ [key]: String(maximum + 1) }),
    error => error instanceof RangeError && error.message.includes(key),
    `${key} must refuse a value above its maximum, naming itself`);
  assert.throws(() => loadHostedAlphaLimits({ [key]: '0' }), RangeError, `${key} must refuse zero`);
  assert.throws(() => loadHostedAlphaLimits({ [key]: '1.5' }), TypeError, `${key} must refuse a fraction`);
}
assert.strictEqual(raisable, bounds.length,
  'every hosted limit must be raisable; one whose maximum equals its default can only be lowered');

/*
 * The registry is what the doctor prints and what an operator reads: the range
 * it gives a limit is the range the server holds it to. Outside a hosted
 * deployment a value beyond the range is brought back to its end; a hosted one
 * refuses it, and takes a default of its own.
 */
const local = env => loadServerSettings({ ...accountSettings(), ...env }, { hostingProfile: 'local' });
for (const { property, key, fallback, maximum } of bounds) {
  const entry = ENTRIES.find(one => one.name === key);
  assert(entry, `${key} is missing from the configuration registry`);
  const stated = /^integer(?: days)?, (\d+) to (\d+); a hosted deployment refuses more and defaults to (\d+)$/.exec(entry.format);
  assert(stated, `the registry gives ${key} its range and what a hosted deployment does: ${entry.format}`);
  const [least, most, hosted] = stated.slice(1).map(Number);
  assert.deepStrictEqual([most, hosted], [maximum, fallback], `the registry's ${key} is the hosted profile's`);
  assert.deepStrictEqual([local({})[property], local({ [key]: '1000000' })[property], local({ [key]: '-1' })[property]], [Number(entry.fallback), most, least],
    `and what a server outside it does with ${key}`);
}

/* The guides are where the values are copied from: every one they print must be one the hosted profile accepts. */
const guides = fs.readdirSync(path.join(root, 'docs/operations'), { recursive: true }).filter(name => name.endsWith('.md'));
assert(guides.length > 10, 'the operations guides are found');
for (const guide of guides) {
  for (const { key } of bounds) {
    for (const [, stated] of read(path.join('docs/operations', guide)).matchAll(new RegExp(`^${key}=(\\d+)$`, 'gm'))) {
      assert.doesNotThrow(() => loadHostedAlphaLimits({ [key]: stated }), `${guide} tells an operator to set ${key}=${stated}, which the hosted profile refuses`);
    }
  }
}

console.log(`hosted limit documentation tests passed (${bounds.length} limits, all raisable, every documented value accepted)`);
