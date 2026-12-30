'use strict';

/*
 * The repository's own CODEOWNERS (NX-3, audit R1), read by the product's own
 * parser (packages/contracts/src/codeowners.ts), as GitHub would read it:
 *
 *   - it is the one file at a location GitHub reads, and every line parses;
 *   - it names only principals the owner has confirmed (today, the owner);
 *   - every pattern names something tracked, so no line protects nothing;
 *   - every tracked path has an owner, the file itself included, and each
 *     boundary it names is owned by the confirmed principal;
 *   - requiring a code owner's review stays a hosted rule the owner decides:
 *     this file does not turn it on.
 *
 * Each rule is also shown to bite, on a mutated copy.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { trackedPaths } = require('./helpers/tracked-paths');
const { LOCATIONS, ownersOf, parse } = require('../packages/contracts/src/codeowners.ts');

const root = path.join(__dirname, '..');
const CONFIRMED = Object.freeze(['@T-rex-G']);
const BOUNDARIES = Object.freeze([
  '.github/CODEOWNERS', '.github/workflows/ci.yml', 'config/github-main-ruleset.json', 'CLAUDE.md', '.claude/skills/verify/SKILL.md',
  'apps/api/src/modules/identity-access/index.ts', 'db/migrations/036_account_workspaces.sql',
  'native/crates/nv-authority/src/session.rs', 'ci/native-dependency-policy.js', 'Cargo.lock', 'deny.toml',
  'scripts/package-release.js', 'apps/api/src/platform/release/release-fingerprint.ts',
  'apps/api/src/http/pipeline/account-route-policy.ts', 'apps/api/src/composition/withdrawn-capabilities.ts',
  'packages/contracts/src/capability.ts', 'config/public-alpha-capabilities.json', 'src/capability-registry.js',
  'apps/api/src/modules/corona/http/recovery-routes.ts'
]);

/* From git in a checkout, from the release files in an extracted candidate (test/helpers/tracked-paths.js). */
const { source, paths: tracked } = trackedPaths(root);
const withSelf = tracked.includes('.github/CODEOWNERS') ? tracked : [...tracked, '.github/CODEOWNERS'];

/* Every problem with a CODEOWNERS text against the tracked paths. Empty means it holds. */
function problems(text, paths) {
  const found = [];
  const lines = text.split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith('#'));
  const rules = parse(text);
  if (rules.length !== lines.length) found.push(`${lines.length - rules.length} line(s) do not parse`);
  for (const rule of rules) {
    if (!rule.owners.length) found.push(`${rule.pattern} names no owner`);
    for (const owner of rule.owners) if (!CONFIRMED.includes(owner)) found.push(`${rule.pattern} names ${owner}, who is not confirmed`);
    if (!paths.some(file => rule.regex.test(file))) found.push(`${rule.pattern} matches nothing tracked`);
  }
  const unowned = paths.filter(file => ownersOf(rules, file).length === 0);
  if (unowned.length) found.push(`${unowned.length} tracked path(s) have no owner, first ${unowned[0]}`);
  /* A boundary is named by a line of its own, so a second principal is added there and not by rewriting the default. */
  const named = rules.filter(rule => rule.pattern !== '*');
  for (const boundary of BOUNDARIES) {
    if (JSON.stringify(ownersOf(rules, boundary)) !== JSON.stringify(CONFIRMED)) found.push(`${boundary} is not owned by the confirmed principal`);
    if (!named.some(rule => rule.regex.test(boundary))) found.push(`${boundary} is left to the default line`);
  }
  return found;
}

const present = LOCATIONS.filter(location => fs.existsSync(path.join(root, location)));
assert.deepStrictEqual(present, ['.github/CODEOWNERS'], 'one CODEOWNERS, at the location GitHub reads first');
for (const boundary of BOUNDARIES) assert(withSelf.includes(boundary), `a boundary the test names is tracked: ${boundary}`);
const text = fs.readFileSync(path.join(root, '.github/CODEOWNERS'), 'utf8');
assert.deepStrictEqual(problems(text, withSelf), [], 'the repository CODEOWNERS holds');

const ruleset = JSON.parse(fs.readFileSync(path.join(root, 'config/github-main-ruleset.json'), 'utf8'));
assert.strictEqual(JSON.stringify(ruleset).includes('"require_code_owner_review":false'), true,
  'requiring a code owner\'s review is the owner\'s hosted decision; this change does not make it');

/* Each rule bites. */
const mutations = {
  'an unconfirmed handle': source => source.replace('/native/                                            @T-rex-G', '/native/ @someone-else'),
  'a team nobody confirmed': source => `${source}\n/docs/ @T-rex-G/maintainers\n`,
  'a line that protects nothing': source => `${source}\n/no-such-directory/ @T-rex-G\n`,
  'a line without an owner': source => `${source}\n/docs/\n`,
  'a line that does not parse': source => `${source}\n[abc] @T-rex-G\n`,
  'no default owner': source => source.replace(/^\*\s+@T-rex-G$/m, ''),
  'a boundary handed elsewhere': source => `${source}\n/db/migrations/ @someone-else\n`,
  'a boundary left to the default line': source => source.replace(/^\/apps\/api\/src\/composition\/\s+@T-rex-G$/m, '')
};
for (const [name, mutate] of Object.entries(mutations)) {
  const mutated = mutate(text);
  assert.notStrictEqual(mutated, text, `the mutation applies: ${name}`);
  assert(problems(mutated, withSelf).length > 0, `the rules miss: ${name}`);
}

console.log(`repository CODEOWNERS tests passed (${parse(text).length} rules over ${withSelf.length} tracked paths from ${source}; ${Object.keys(mutations).length} weakenings caught)`);
