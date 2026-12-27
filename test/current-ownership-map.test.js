'use strict';

/*
 * docs/current/OWNERSHIP_MAP.md (NX-3, audit R2) stays a current map, not a
 * snapshot that drifts:
 *
 *   - every path it names in code spans exists in the checkout;
 *   - every tracked top-level area, server module, native crate and root src/
 *     module is named, so a new one cannot appear unmapped;
 *   - every migration a family names exists, and the two identity families
 *     name disjoint tables.
 *
 * Each rule is shown to bite on a mutated copy.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { trackedPaths } = require('./helpers/tracked-paths');

const root = path.join(__dirname, '..');
const MAP = 'docs/current/OWNERSHIP_MAP.md';
const text = fs.readFileSync(path.join(root, MAP), 'utf8');
/* From git in a checkout, from the release files in an extracted candidate (test/helpers/tracked-paths.js). */
const { source, paths: tracked } = trackedPaths(root);
/* Named because the map describes them as excluded: they need not exist here. */
const EXCLUDED = new Set(['dist/', 'target/', 'node_modules/', '.claude/', '.cto-toolkit/', '.harnesskit/', '.serena/', '.graph-indexer/', '.impeccable/', '.ruff_cache/', 'receipts/', 'review-receipts/']);

const exists = name => {
  const bare = name.replace(/\/$/, '');
  return tracked.includes(bare) || tracked.some(file => file.startsWith(`${bare}/`)) || fs.existsSync(path.join(root, bare));
};
const pathsIn = source => [...source.matchAll(/`([^`\s]+)`/g)].map(match => match[1])
  .filter(name => /^[.A-Za-z0-9_-]+(?:\/[.A-Za-z0-9_-]*)*$/.test(name) && (name.includes('/') || name.includes('.')))
  .filter(name => !/^[a-z_]+\(\)$/.test(name));

function problems(source) {
  const found = [];
  for (const name of pathsIn(source)) {
    if (EXCLUDED.has(name)) continue;
    /* Table names and lint block names are not paths. */
    if (/^nv_[a-z_]+$/.test(name) || name.startsWith('nebulavisory/')) continue;
    if (!exists(name)) found.push(`${name} is named but does not exist`);
  }
  const named = new Set(pathsIn(source).map(name => name.replace(/\/$/, '')));
  const topLevel = [...new Set(tracked.map(file => file.split('/')[0]))];
  for (const area of topLevel) if (!named.has(area)) found.push(`the top-level ${area} is not named`);
  for (const [base, depth] of [['apps/api/src/modules', 1], ['native/crates', 1], ['native/apps', 1], ['src', 1]]) {
    const children = [...new Set(tracked.filter(file => file.startsWith(`${base}/`)).map(file => file.split('/').slice(0, base.split('/').length + depth).join('/')))];
    for (const child of children) if (!named.has(child)) found.push(`${child} is not named`);
  }
  const familyTables = source.split('\n').filter(line => /^\| (Personal workspaces|Identity directory and accounts) \|/.test(line))
    .map(line => new Set([...line.matchAll(/`(nv_[a-z_]+)`/g)].map(match => match[1])));
  if (familyTables.length !== 2) found.push('the two identity families are not both named');
  else if ([...familyTables[0]].some(table => familyTables[1].has(table))) found.push('the two identity families share a table');
  return found;
}

assert.deepStrictEqual(problems(text), [], `${MAP} names what exists and maps every area`);

const mutations = {
  'a path that does not exist': source => source.replace('`apps/api/src/modules/pulsar/`', '`apps/api/src/modules/pulsar-old/`'),
  'a module left unnamed': source => source.replace('| Posture | `apps/api/src/modules/posture/` | The repository security posture |\n', ''),
  'a crate left unnamed': source => source.replace('| Authority store | `native/crates/nv-authority-pg/` |', '| Authority store | the store |'),
  'a top-level area left unnamed': source => source.replace(/`db\/`/g, 'the database folder'),
  'a root src module left unnamed': source => source.replace('| `src/config-registry.js` |', '| the configuration registry |'),
  'the families sharing a table': source => source.replace('`nv_workspace_sessions` |', '`nv_workspace_sessions`, `nv_account_sessions` |')
};
for (const [name, mutate] of Object.entries(mutations)) {
  const mutated = mutate(text);
  assert.notStrictEqual(mutated, text, `the mutation applies: ${name}`);
  assert(problems(mutated).length > 0, `the map's rules miss: ${name}`);
}

console.log(`current ownership map tests passed (${pathsIn(text).length} paths named over ${tracked.length} tracked paths from ${source}; ${Object.keys(mutations).length} weakenings caught)`);
