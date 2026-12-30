'use strict';

/*
 * The release's name, version and runtime, said alike wherever the tree says
 * them. What a running server says of itself is test/server-smoke.test.js's.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
assert.strictEqual(pkg.name, 'nebulavisory');
assert.strictEqual(pkg.version, '5.3.0-alpha.17.0');
assert.strictEqual(pkg.engines.node, '26.15.1');
assert.strictEqual(fs.readFileSync(path.join(root, '.nvmrc'), 'utf8'), '26.15.1\n');

assert.deepStrictEqual({ ...require('../apps/api/src/platform/release/version.ts') }, { APP_VERSION: pkg.version, PRODUCT_NAME: 'Nebulavisory' },
  'no asset stamp is derived from the version: the build names files by their content');
console.log('release contract tests passed');
