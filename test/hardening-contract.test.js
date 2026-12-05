'use strict';
/*
 * The hardening contract, now the page's half alone. The server's half --
 * once read from its source -- is asked of the code that does it:
 *   - webhook risk scored against the identity's protected paths, matched in
 *     any case, and a failed read of them the caller's failure
 *     (test/pulsar-webhook-intake.test.js, test/corona-safety-state.test.js);
 *   - a delivery retried after its evidence was missed is streamed, and
 *     evidence appended once whatever the retries
 *     (test/pulsar-webhook-intake.test.js, test/corona-evidence-chain.test.js);
 *   - a provider session kept in the database fails closed: never written to
 *     the cookie while the store is down, a carried session refused, a
 *     sign-out during an outage not pretended (test/provider-sessions.test.js);
 *     a refusal answered with its own status (test/request-guards.test.js); and
 *     every account route that writes or ends the session answers the store's
 *     refusal (test/identity-account-routes.test.js);
 *   - snapshots: refs read as the provider's reference shapes, an unavailable
 *     tag inventory disclosed, the evidence export with its records, a path
 *     restore checked at every path it writes (test/corona-routes.test.js);
 *     only the product's own snapshot kinds recovered, a preview that grants
 *     nothing while read-only mode or a protected path is on, a grant spent
 *     once and awaited, and a stale preview refused (test/corona-recovery.test.js);
 *     snapshots kept to the deployment's count, and stored events paged without
 *     repeat or gap (test/composition-postgres.test.js);
 *   - a folder move checked at both ends (test/workbench-collaboration-routes.test.js);
 *     no vendor route, so nothing is fetched from a CDN on a visitor's behalf
 *     (test/platform-routes.test.js);
 *     the scanner status served (test/identity-security-routes.test.js);
 *   - and no control byte in the server's code: the release scan refuses one
 *     (test/secret-scanner.test.js).
 * What is left reads the page's source, which Phase E dissolves, and the
 * migrations' schema.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const schema = fs.readdirSync(path.join(root, 'db', 'migrations')).filter(name => name.endsWith('.sql')).sort().map(name => fs.readFileSync(path.join(root, 'db', 'migrations', name), 'utf8')).join('\n');
assert(schema.includes('identity_keys text[]') && schema.includes('nv_sessions_identity_keys_idx'), 'Session containment must index identity ownership instead of scanning an arbitrary global window');
/* That an identity's sessions are listed to each other, and another person's are not, is test/composition-postgres.test.js's. */

/* The neural map catching up its persisted event history from the cursor, a page at a time, when its stream reconnects: test/page-neural-reading.test.js and test/pulsar-reliability.test.js. */
/* The Emergency Shield's signed server-side containment transaction (emergency-manifest) is test/corona-emergency.test.js's. */
/* That the map reads the access surface and the upload scanner's posture among its twelve readings is test/page-neural-reading.test.js's. */
/* What the map makes of the readings is its graph model's: asked, not read. */
const neuralGraph = require('../apps/web/src/features/neural/graph-model.ts');
const graphOf = data => neuralGraph.buildGraph(data, { work: { owner: 'o', repo: 'r', branch: 'main' }, me: null, now: 0, ruleLabel: String, dispositionWords: {} });
assert(/^Upload malware gate/.test(graphOf({ scanner: { builtin: { available: true } } }).nodes.find(n => n.id === 'scan:upload-gate').label), 'Neural dependency/security view must expose upload scanner posture');
/*
 * The activity export offers CSV, its cells defused for a spreadsheet, and the
 * security scan says an unreachable OSV check as incomplete and discloses the
 * upload gate: features/safeguards/repository-exports.ts and security-scan.ts,
 * asked in test/page-exports.test.js.
 */
{
  const { activityCsv } = require('../apps/web/src/features/workbench/export-safety.ts');
  assert(activityCsv({ commits: [{ sha: 'a', message: '=1+1' }] }).includes('"\'=1+1"'), 'Activity export must support CSV');
}
/*
 * Recovery accepts a signed emergency manifest as well as a snapshot, compares
 * and previews before anything moves, and restores with only the preview's
 * authorization and the typed confirmation: features/safeguards/snapshot-recovery.ts,
 * asked in test/page-recovery.test.js.
 */
assert(graphOf({ deps: { scanned: 9, vulnerable: [], osv: { available: false } } }).nodes.some(n => n.id === 'scan:unavailable')
  && !graphOf({ deps: { scanned: 9, vulnerable: [], osv: { available: false } } }).nodes.some(n => n.id === 'scan:clean'), 'Neural graph must distinguish an unavailable vulnerability scan from a clean result');
{
  const scan = require('../apps/web/src/features/safeguards/security-scan.ts');
  const offline = scan.scanReport({ scanned: 9, vulnerable: [], osv: { available: false } }, scan.scannerUnknown(new Error('Forbidden')));
  assert(offline.title === 'Dependency scan incomplete', 'Dependency scan dialog must not report a clean result when OSV is unavailable');
  assert(/Upload malware gate[\s\S]*unavailable[\s\S]*YARA adapter: <b>not configured<\/b> \u2014 Forbidden/.test(offline.bodyHTML), 'Security scan dialog must disclose built-in and optional YARA upload protection');
}
/* What the account boundary lets go of is features/access/account-boundary.ts's, asked in test/page-session.test.js. */
{
  const { isPrivateStorageKey } = require('../apps/web/src/features/access/account-boundary.ts');
  assert(isPrivateStorageKey('nv_draft:o/r:f') && isPrivateStorageKey('nv_recent:o/r'), 'Sign-out/account switching must clear repository drafts and recent-file history');
}
/*
 * A label's colour is the issue list's to constrain (features/workbench/issue-list.ts), its rows drawn with it in test/page-issue-list.test.js.
 * An avatar is a quoted attribute wherever one is drawn, its address kept inside it, each held by its own module's test:
 * an account's (test/page-accounts.test.js), a commit's (test/page-commit-list.test.js), a comment's
 * (test/page-issue-detail.test.js) and the GitHub App's, which draws only an https address (test/page-settings.test.js).
 */
{
  const { labelColor } = require('../apps/web/src/features/workbench/issue-list.ts');
  const constrained = ['"><script>', 'red;background:url(x)', '#12345g'].every(value => labelColor(value) === '8a8fa8') && labelColor('#D73A4A') === 'D73A4A';
  assert(constrained, 'Provider-controlled label colors must be constrained before HTML insertion');
}
/*
 * The zip reader's refusals -- a split archive by any of its counts, an entry
 * encrypted by either flag in its record or its local header -- and names that
 * are an object's own words read as files like any other, are
 * features/workbench/zip-intake.ts's, asked in test/page-zip-intake.test.js.
 */
/* A hidden neural tab closes its live stream: test/pulsar-reliability.test.js. */

console.log('hardening contract tests passed');
