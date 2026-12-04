'use strict';

/*
 * The neural map's actions, asked directly (features/neural/neural-actions.ts):
 * the read-only switch, a recovery snapshot captured and its impact previewed,
 * every other session revoked, the verified live events connected or let go
 * of, what a node's card offers, and a branch chosen from the map. The
 * Emergency Shield's own checks are test/corona-emergency.test.js's.
 */

const assert = require('assert');
const { createNeuralActions, markup, count } = require('../apps/web/src/features/neural/neural-actions.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const settle = async () => { for (let i = 0; i < 5; i += 1) await new Promise(setImmediate); };

/* A page: the repository open, what the map read, and everything asked, said, kept and opened. */
function page({ work = { owner: 'o w', repo: 'r&d', branch: 'main' }, reading = {}, answers = {}, modal = true, storage = 'ok', options = ['main'], expanded = false } = {}) {
  const log = [];
  const state = { work, uiEpoch: 0 };
  const kept = new Map();
  const select = { value: 'main', options: options.map(value => ({ value })), dispatchEvent: event => { log.push(['change', event.type, event.bubbles, select.value]); return true; } };
  const answer = async (key, url) => {
    const got = answers[key];
    if (got instanceof Error) throw got;
    return typeof got === 'function' ? got(url) : got;
  };
  const actions = createNeuralActions({
    state,
    reading: () => reading,
    api: async (url, init) => {
      log.push(['api', url, init && init.method || 'GET', init && init.body]);
      const key = Object.keys(answers).find(name => url.includes(name));
      return key ? answer(key, url) : {};
    },
    stepUp: async (action, scope, url, init, label) => { log.push(['stepUp', action, url, label, init]); return answer('stepUp', url); },
    setSafety: async patch => { log.push(['setSafety', patch]); return answer('safety'); },
    modal: async request => { log.push(['modal', request.title, request.bodyHTML]); return typeof modal === 'function' ? modal(request) : modal; },
    toast: (message, kind) => log.push(['toast', message, kind]),
    find: id => (id === 'branchSelect' ? select : null),
    mark: (name, on) => log.push(['mark', name, on]),
    storage: () => ({ setItem(key, value) {
      if (storage === 'full' || (storage === 'big' && value.length > 150)) throw new Error('full');
      kept.set(key, JSON.parse(value));
    } }),
    download: name => log.push(['download', name]),
    purge: async full => log.push(['purge', full]),
    reload: () => log.push(['reload']),
    now: () => 1,
    iso: () => '2026-01-01T00:00:00.000Z',
    load: async force => log.push(['load', force]),
    closeLiveStream: () => log.push(['closeLiveStream']),
    setStream: (label, live) => log.push(['setStream', label, live]),
    openFile: path => log.push(['openFile', path]),
    switchTab: tab => log.push(['switchTab', tab]),
    securityScan: () => log.push(['securityScan']),
    recovery: () => log.push(['recovery']),
    safeguards: () => log.push(['safeguards']),
    stageExpanded: () => expanded,
    collapseStage: () => log.push(['collapseStage']),
    explain: () => log.push(['explain']),
    open: url => log.push(['open', url])
  });
  const of = kind => log.filter(entry => entry[0] === kind);
  return { actions, log, of, kept, state, select };
}

check('text and counts as they may stand in markup', () => {
  assert.strictEqual(markup(`<a href="x">'&'</a>`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;');
  assert.strictEqual(markup(null), '');
  assert.deepStrictEqual([count('3'), count(2.6), count('x<b>'), count(undefined), count(Infinity)], [3, 3, 0, 0, 0]);
});

check('the read-only switch asks for the opposite of what was read, says so, and reads the map again', async () => {
  const on = page({ reading: { safety: { readOnly: false } } });
  await on.actions.toggleReadOnly();
  assert.deepStrictEqual(on.log, [['setSafety', { readOnly: true }], ['toast', 'Read-only containment enabled', 'ok'], ['load', true]]);
  const off = page({ reading: { safety: { readOnly: true } } });
  await off.actions.toggleReadOnly();
  assert.deepStrictEqual(off.of('setSafety')[0][1], { readOnly: false });
  assert.deepStrictEqual(off.of('toast')[0].slice(1), ['Read-only mode disabled', 'ok']);
  const refused = page({ reading: { safety: { readOnly: false } }, answers: { safety: new Error('Locked by policy') } });
  await refused.actions.toggleReadOnly();
  assert.deepStrictEqual(refused.log.slice(1), [['toast', 'Locked by policy', 'err']], 'a refusal is said, and the map is not read again');
  const unread = page({ reading: null });
  await unread.actions.toggleReadOnly();
  assert.deepStrictEqual(unread.log, [], 'nothing is switched before the map has been read');
});

check('a recovery preview asks of the snapshot kept, signed first, and changes nothing', async () => {
  const none = page({ reading: { signedSnapshots: { snapshots: [] }, storedSnapshot: null } });
  await none.actions.previewRecovery();
  assert.deepStrictEqual(none.log, [['toast', 'Capture a recovery snapshot first', 'err']]);
  const signed = { refs: ['signed'] };
  const both = page({ reading: { signedSnapshots: { snapshots: [{ snapshot: signed }] }, storedSnapshot: { refs: ['local'] } },
    answers: { 'restore-preview': { counts: { refsToMove: '1.6', refsToRecreate: 'x<b>', newerRefsPreserved: 1.4, filesModified: 3, filesToRestore: null, newerFilesPreserved: 5 }, warnings: ['<img src=x>'] } } });
  await both.actions.previewRecovery();
  assert.deepStrictEqual(both.of('api')[0], ['api', '/api/repo/o%20w/r%26d/restore-preview', 'POST', { snapshot: signed }]);
  const [, title, body] = both.of('modal')[0];
  assert.strictEqual(title, 'Recovery impact preview');
  assert.ok(body.includes('No repository changes were made.'));
  assert.ok(body.includes('2 branch(es) would move, 0 would be recreated and 1 newer branch(es)'), 'counts are numbers, whatever the response held');
  assert.ok(body.includes('3 modified, 0 missing from the current tree, 5 newer file(s)'));
  assert.ok(body.includes('&lt;img src=x&gt;') && !body.includes('<img'), 'a warning is text');
  const local = page({ reading: { signedSnapshots: null, storedSnapshot: { refs: ['local'] } } });
  await local.actions.previewRecovery();
  assert.deepStrictEqual(local.of('api')[0][3], { snapshot: { refs: ['local'] } }, 'the snapshot kept in this browser when none is signed');
  const failed = page({ reading: { storedSnapshot: { refs: [] } }, answers: { 'restore-preview': new Error('Preview unavailable') } });
  await failed.actions.previewRecovery();
  assert.deepStrictEqual(failed.of('toast'), [['toast', 'Preview unavailable', 'err']]);
  assert.deepStrictEqual(failed.of('modal'), []);
});

check('a snapshot is captured signed where the server signs it, kept for its repository, and said', async () => {
  const snapshot = { refs: [1, 2], manifest: { branch: 'main', truncated: false, files: ['a', 'b', 'c'] } };
  const signed = page({ answers: { 'signed-snapshot': { snapshot } } });
  assert.deepStrictEqual(await signed.actions.captureSnapshot(false), snapshot);
  assert.deepStrictEqual(signed.of('api').map(entry => entry.slice(1, 4)), [['/api/repo/o%20w/r%26d/signed-snapshot', 'POST', { manifest: true }]]);
  assert.deepStrictEqual(signed.kept.get('nv_snap_o w/r&d'), snapshot);
  assert.deepStrictEqual(signed.of('toast').map(entry => entry[1]), ['Capturing branch refs and repository manifest\u2026', '2 refs captured and cryptographically signed for recovery']);
  const unsigned = page({ answers: { 'signed-snapshot': new Error('no signer'), 'refs-snapshot': { refs: [1] } } });
  await unsigned.actions.captureSnapshot(false);
  assert.deepStrictEqual(unsigned.of('api').map(entry => entry[1]), ['/api/repo/o%20w/r%26d/signed-snapshot', '/api/repo/o%20w/r%26d/refs-snapshot?manifest=1']);
  assert.strictEqual(unsigned.of('toast')[1][1], '1 refs captured for recovery', 'an unsigned snapshot does not claim a signature');
  const big = page({ storage: 'big', answers: { 'signed-snapshot': { snapshot: { refs: [1], manifest: { branch: 'main', truncated: true, files: Array(50).fill('file') } } } } });
  await big.actions.captureSnapshot(true);
  assert.deepStrictEqual(big.kept.get('nv_snap_o w/r&d'), { refs: [1], manifest: { branch: 'main', truncated: true, fileCount: 50 } }, 'too big to keep whole, its manifest is kept as a count');
  assert.deepStrictEqual(big.of('toast'), [], 'a silent capture says nothing');
  const full = page({ storage: 'full', answers: { 'signed-snapshot': { snapshot: { refs: [] } } } });
  assert.deepStrictEqual(await full.actions.captureSnapshot(true), { refs: [] }, 'kept nowhere, the snapshot is still returned');
  const failed = page({ answers: { 'signed-snapshot': new Error('x'), 'refs-snapshot': new Error('Repository unavailable') } });
  await assert.rejects(failed.actions.captureSnapshot(false), /Repository unavailable/);
  assert.deepStrictEqual(failed.of('toast')[1], ['toast', 'Repository unavailable', 'err']);
  const closed = page({ work: null });
  assert.strictEqual(await closed.actions.captureSnapshot(false), null);
  assert.deepStrictEqual(closed.log, []);
});

check('every other session is revoked through step-up, and the result said as text', async () => {
  const done = page({ answers: { stepUp: { available: true, revoked: '3', login: '<b>op</b>' } } });
  assert.deepStrictEqual(await done.actions.revokeOtherSessions(true), { available: true, revoked: '3', login: '<b>op</b>' });
  assert.deepStrictEqual(done.of('stepUp')[0], ['stepUp', 'sessions.revoke-others', '/api/security/revoke-others', 'Revoke every other active session', { method: 'POST', body: { confirm: true } }]);
  const body = done.of('modal')[0][2];
  assert.ok(body.includes('<b>3</b> other session(s) revoked for <span class="mono">&lt;b&gt;op&lt;/b&gt;</span>'));
  const cookie = page({ answers: { stepUp: { available: false } } });
  await cookie.actions.revokeOtherSessions(true);
  assert.ok(cookie.of('modal')[0][2].includes('cookie-only sessions'));
  const cancelled = page({ answers: { stepUp: null } });
  assert.deepStrictEqual(await cancelled.actions.revokeOtherSessions(true), { available: false, revoked: 0, cancelled: true });
  assert.deepStrictEqual(cancelled.of('modal'), []);
  const quiet = page({ answers: { stepUp: { available: true, revoked: 1 } } });
  await quiet.actions.revokeOtherSessions(false);
  assert.deepStrictEqual(quiet.of('modal'), [], 'asked by the shield, nothing is shown');
  const refused = page({ answers: { stepUp: new Error('Step-up refused') } });
  assert.deepStrictEqual(await refused.actions.revokeOtherSessions(true), { available: false, revoked: 0, error: 'Step-up refused' });
  assert.deepStrictEqual(refused.of('toast'), [['toast', 'Step-up refused', 'err']]);
  const silent = page({ answers: { stepUp: new Error('Step-up refused') } });
  await silent.actions.revokeOtherSessions(false);
  assert.deepStrictEqual(silent.of('toast'), []);
});

check('the verified live events are connected, or let go of, only when asked and only where offered', async () => {
  const unavailable = page({ reading: { live: { available: false, reason: 'Needs Neon' } } });
  await unavailable.actions.liveConnection();
  assert.deepStrictEqual(unavailable.log, [['toast', 'Needs Neon', 'err']]);
  const unread = page({ reading: null });
  await unread.actions.liveConnection();
  assert.deepStrictEqual(unread.log, [['toast', 'Verified live events require Neon and a GitHub repository', 'err']]);
  const connected = page({ reading: { live: { available: true, connected: true } } });
  await connected.actions.liveConnection();
  assert.deepStrictEqual(connected.log.map(entry => entry.slice(0, 3)), [['modal', 'Disconnect verified live events?', connected.log[0][2]], ['api', '/api/repo/o%20w/r%26d/live-events', 'DELETE'],
    ['closeLiveStream'], ['toast', 'Verified live events disconnected', 'ok'], ['load', true]]);
  const kept = page({ reading: { live: { available: true, connected: true } }, modal: false });
  await kept.actions.liveConnection();
  assert.deepStrictEqual(kept.log.map(entry => entry[0]), ['modal'], 'declined, nothing is disconnected');
  const offered = page({ reading: { live: { available: true, connected: false } } });
  await offered.actions.liveConnection();
  assert.deepStrictEqual(offered.log.map(entry => entry.slice(0, 3)).slice(1), [['api', '/api/repo/o%20w/r%26d/live-events/connect', 'POST'], ['toast', 'Verified live events connected', 'ok'], ['load', true]]);
  assert.strictEqual(offered.of('modal')[0][1], 'Connect verified live events');
  const declined = page({ reading: { live: { available: true, connected: false } }, modal: false });
  await declined.actions.liveConnection();
  assert.deepStrictEqual(declined.log.map(entry => entry[0]), ['modal'], 'declined, no webhook is created');
  const refused = page({ reading: { live: { available: true } }, answers: { 'live-events/connect': new Error('Webhooks: write is required') } });
  await refused.actions.liveConnection();
  assert.deepStrictEqual(refused.of('toast'), [['toast', 'Webhooks: write is required', 'err']]);
  assert.deepStrictEqual(refused.of('load'), []);
});

check('a card leads where it says: a file, a branch, a screen, a scan, a snapshot, recovery, a revocation or a web address', async () => {
  const run = async (request, options) => { const p = page(options); await p.actions.cardAction(request); await settle(); return p.log; };
  assert.deepStrictEqual(await run({ action: 'open-file', path: 'src/a.js' }), [['switchTab', 'editor'], ['openFile', 'src/a.js']]);
  for (const tab of ['commits', 'pulls', 'issues', 'actions']) assert.deepStrictEqual(await run({ action: tab }), [['switchTab', tab]]);
  assert.deepStrictEqual(await run({ action: 'security-scan' }), [['securityScan']]);
  assert.deepStrictEqual(await run({ action: 'recovery' }), [['recovery']]);
  assert.deepStrictEqual(await run({ action: 'safeguards' }), [['safeguards']]);
  assert.deepStrictEqual(await run({ action: 'exposure' }, { expanded: true }), [['collapseStage'], ['switchTab', 'exposure']], 'the enlarged stage gives way first');
  assert.deepStrictEqual(await run({ action: 'exposure' }), [['switchTab', 'exposure']]);
  assert.deepStrictEqual(await run({ action: 'external-url', url: 'https://github.com/o/r' }), [['open', 'https://github.com/o/r']]);
  for (const url of ['http://github.com/o/r', 'javascript:alert(1)', undefined]) assert.deepStrictEqual(await run({ action: 'external-url', url }), [], `${url} is not followed`);
  assert.deepStrictEqual(await run({ action: 'explain' }), [['explain']]);
  assert.deepStrictEqual(await run({ action: 'refresh' }), [['load', true]]);
  const snapshot = await run({ action: 'snapshot' }, { answers: { 'signed-snapshot': { snapshot: { refs: [] } } } });
  assert.deepStrictEqual(snapshot.map(entry => entry[0]), ['toast', 'api', 'toast', 'load'], 'a snapshot is captured, then the map read again');
  assert.deepStrictEqual((await run({ action: 'revoke' }, { answers: { stepUp: null } })).map(entry => entry[0]), ['stepUp']);
  assert.deepStrictEqual((await run({ action: 'revoke' }, { answers: { stepUp: { available: true, revoked: 1 } } })).map(entry => entry.slice(0, 2)), [['stepUp', 'sessions.revoke-others'], ['modal', 'Session containment']],
    'revoked from a card, the result is shown');
  assert.deepStrictEqual((await run({ action: 'recovery-preview' }, { reading: {} })).map(entry => entry[1]), ['Capture a recovery snapshot first']);
  for (const action of ['unknown', 'nothing', 'editor', 'delete']) assert.deepStrictEqual(await run({ action }), [], `${action} is not a card's action`);
});

check('a branch chosen from the map is one the selector offers, chosen there, and the editor shown', async () => {
  const p = page({ options: ['main', 'feat/x'] });
  p.actions.switchBranch('feat/x');
  assert.strictEqual(p.select.value, 'feat/x');
  assert.deepStrictEqual(p.log, [['change', 'change', true, 'feat/x'], ['switchTab', 'editor']]);
  const gone = page({ options: ['main'] });
  gone.actions.switchBranch('deleted');
  assert.strictEqual(gone.select.value, 'main');
  assert.deepStrictEqual(gone.log, [['toast', 'Branch is not available in the current selector', 'err']]);
  const card = page({ options: ['main', 'feat/x'] });
  await card.actions.cardAction({ action: 'branch', branch: 'feat/x' });
  assert.deepStrictEqual(card.log.map(entry => entry[0]), ['change', 'switchTab']);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page neural actions: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
