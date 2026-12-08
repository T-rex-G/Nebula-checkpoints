'use strict';

/*
 * What the neural map does to the repository it shows, pressed where a reader
 * presses it: the read-only switch, offered only where the deployment leaves
 * it to the reader; a recovery snapshot captured and its impact previewed;
 * the verified live events let go of only when confirmed; the Emergency
 * Shield, refused where the deployment owns its controls, and otherwise asked
 * through step-up, its evidence kept and handed over before the session is
 * reloaded; every other session revoked from a node's card; and a branch or
 * a protected file opened from the map.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });
test.beforeEach(async ({ page }) => { await ui.underHarness(page); });

const now = Date.now();
const iso = ms => new Date(now - ms).toISOString();
const json = body => route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
const at = suffix => url => new URL(url).pathname === `/api/repo/sandbox/demo/${suffix}`;
const toast = (page, kind, text) => page.locator(`.toast.${kind}`).filter({ hasText: text });

/*
 * The map of sandbox/demo, its safety as the test says: the hosted alpha's,
 * where the deployment owns the global switches, unless `controls` hands them
 * to the reader. Every request the page makes is counted by path and method.
 */
async function openGraph(page, { controls = false, readOnly = false, extra = async () => {} } = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  const asked = [];
  page.on('request', request => { const url = new URL(request.url()); if (url.pathname.startsWith('/api/')) asked.push(`${request.method()} ${url.pathname}`); });
  const safety = { readOnly, freezeSync: false, protected: { 'sandbox/demo': ['deploy/key.yml'] }, globalControls: controls };
  await page.route(url => new URL(url).pathname === '/api/safety', route => (route.request().method() === 'GET'
    ? route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(safety) })
    : route.fallback()));
  await page.route(at('refs-snapshot'), json({
    defaultBranch: 'main',
    refs: [{ name: 'main', sha: 'a'.repeat(40), protected: true }, { name: 'release', sha: 'b'.repeat(40), protected: true }, { name: 'feature/x', sha: 'c'.repeat(40) }],
    tags: []
  }));
  await page.route(at('activity'), json({
    commits: Array.from({ length: 6 }, (_, i) => ({ sha: String(i).padStart(40, 'f'), message: `Commit number ${i}`, author: 'alpha-tester', date: iso((i + 1) * 3600e3) })),
    pulls: [], issues: [], releases: []
  }));
  await extra(page);
  await page.goto('/#/sandbox/demo@main/neural');
  await page.locator('#neuralCanvas').waitFor({ state: 'visible' });
  await expect.poll(() => page.evaluate(() => (window.__NV_PROBE__.read('neural') || { nodes: [] }).nodes.filter(n => n.visible).length)).toBeGreaterThan(5);
  return { asked, readings: () => asked.filter(entry => entry === 'GET /api/repo/sandbox/demo/refs-snapshot').length };
}

/* A node's card, opened by searching for its name. */
async function card(page, name) {
  const search = page.locator('#neuralSearch');
  await search.fill('');
  await search.fill(name);
  await expect(page.locator('#neuralCardTitle')).toContainText(name);
  return page.locator('#neuralCard');
}

/* The step-up the page asks for before a sensitive action, answered. */
async function stepUp(page) {
  const dialog = ui.dialog(page, 'Verify sensitive action');
  await ui.field(dialog, /Type the active account login/).fill('alpha-tester');
  await ui.secretField(dialog, /Re-enter the current provider token/).fill('provider-token-value');
  await ui.button(dialog, 'Authorize once').click();
}

test('where the deployment owns read-only, the map does not offer to switch it', async ({ page }) => {
  await openGraph(page);
  const control = page.locator('#neuralReadOnlyBtn');
  await expect(control).toHaveText('Enable read-only');
  await expect(control).toBeDisabled();
  await expect(control).toHaveAttribute('title', 'Set by the deployment in the hosted alpha');
});

test('the read-only switch asks the server, says so, and reads the map again', async ({ page }) => {
  const sent = [];
  const graph = await openGraph(page, { controls: true, extra: p => p.route(url => new URL(url).pathname === '/api/safety', route => {
    if (route.request().method() !== 'POST') return route.fallback();
    sent.push(route.request().postDataJSON());
    return route.fulfill({ json: { readOnly: true, freezeSync: false, protected: {}, globalControls: true } });
  }) });
  const control = page.locator('#neuralReadOnlyBtn');
  await expect(control).toBeEnabled();
  await expect(control).not.toHaveAttribute('title', /./);
  const before = graph.readings();
  await control.click();
  await expect.poll(() => sent).toEqual([{ readOnly: true }]);
  await expect(toast(page, 'ok', 'Read-only containment enabled')).toBeVisible();
  await expect.poll(() => graph.readings()).toBe(before + 1);
});

test('a recovery snapshot is captured signed, kept for its repository, and the map read again', async ({ page }) => {
  const snapshot = { kind: 'nebulaverse-snapshot', capturedAt: iso(30e3), refs: [{ name: 'main' }, { name: 'release' }, { name: 'feature/x' }], manifest: { branch: 'main', truncated: false, files: ['a.js'] } };
  const graph = await openGraph(page, { extra: p => p.route(at('signed-snapshot'), route => route.fulfill({ json: { snapshot } })) });
  const before = graph.readings();
  await page.locator('#neuralSnapshotBtn').click();
  await expect(toast(page, 'ok', '3 refs captured and cryptographically signed for recovery')).toBeVisible();
  expect(await page.evaluate(() => JSON.parse(localStorage.getItem('nv_snap_sandbox/demo')))).toEqual(snapshot);
  await expect.poll(() => graph.readings()).toBe(before + 1);
  expect(graph.asked.filter(entry => entry === 'POST /api/repo/sandbox/demo/signed-snapshot')).toHaveLength(1);
  /* Read again, the map counts the snapshot this browser kept. */
  await expect(page.locator('#neuralRecoveryState')).toHaveText('Captured');
  await expect(page.locator('#neuralRecoveryHint')).toHaveText(/^Local snapshot /);
});

test('a snapshot\'s card previews the impact of a recovery, and changes nothing', async ({ page }) => {
  const kept = { refs: [{ name: 'main', sha: 'a'.repeat(40) }] };
  const previews = [];
  await openGraph(page, { extra: async p => {
    await p.route(at('signed-snapshots'), json({ available: true, snapshots: [{ id: 's1', snapshot: kept, signatureValid: true, createdAt: iso(60e3) }] }));
    await p.route(at('restore-preview'), route => { previews.push(route.request().postDataJSON()); return route.fulfill({ json: { counts: { refsToMove: 1, refsToRecreate: 0, newerRefsPreserved: 2, filesModified: 3, filesToRestore: 0, newerFilesPreserved: 0 }, warnings: ['<b>main</b> moved since'] } }); });
  } });
  const node = await card(page, 'Signed recovery evidence');
  await node.locator('[data-neural-action="recovery-preview"]').click();
  const dialog = ui.dialog(page, 'Recovery impact preview');
  await expect(dialog).toContainText('No repository changes were made.');
  await expect(dialog).toContainText('1 branch(es) would move, 0 would be recreated and 2 newer branch(es) would be preserved.');
  await expect(dialog).toContainText('<b>main</b> moved since');
  expect(previews).toEqual([{ snapshot: kept }]);
});

test('the verified live events are let go of only when the reader confirms', async ({ page }) => {
  const graph = await openGraph(page, { extra: p => p.route(at('live-events'), route => route.fulfill({ json: { ok: true } })) });
  const live = page.locator('#neuralLiveBtn');
  await expect(live.locator('.nh-long')).toHaveText('Disconnect verified live events');
  await live.click();
  let dialog = ui.dialog(page, 'Disconnect verified live events?');
  await ui.button(dialog, 'Cancel').click();
  await expect(dialog).toBeHidden();
  expect(graph.asked.filter(entry => entry.startsWith('DELETE'))).toEqual([]);
  const before = graph.readings();
  await live.click();
  dialog = ui.dialog(page, 'Disconnect verified live events?');
  await ui.button(dialog, 'Disconnect').click();
  await expect(toast(page, 'ok', 'Verified live events disconnected')).toBeVisible();
  expect(graph.asked.filter(entry => entry.startsWith('DELETE'))).toEqual(['DELETE /api/repo/sandbox/demo/live-events']);
  await expect.poll(() => graph.readings()).toBe(before + 1);
});

test('where the deployment owns the global controls, the Emergency Shield says so and asks nothing', async ({ page }) => {
  const graph = await openGraph(page);
  const before = graph.asked.length;
  await page.locator('#neuralEmergencyBtn').click();
  await expect(toast(page, 'err', 'Identity-wide Emergency Shield is unavailable in hosted alpha')).toBeVisible();
  await expect(page.locator('#modalTitle')).toBeHidden();
  expect(graph.asked.slice(before).filter(entry => !entry.startsWith('GET'))).toEqual([]);
});

/* The containment as the server answers it: both controls on, two sessions revoked. */
const CONTAINMENT = {
  manifestId: 'incident-1', signature: 'sig', persisted: false, evidence: { id: 'e1' },
  manifest: { refs: [{ name: 'main', sha: 'a'.repeat(40) }], controls: { readOnly: true, freezeSync: true, sessionRevocationAvailable: true, sessionsRevoked: 2 } }
};

test('the Emergency Shield is not raised unless FREEZE is typed', async ({ page }) => {
  const graph = await openGraph(page, { controls: true });
  await page.locator('#neuralEmergencyBtn').click();
  const dialog = ui.dialog(page, 'Activate Emergency Shield');
  await ui.field(dialog, 'Type FREEZE to confirm').fill('freeze it');
  await ui.button(dialog, 'Contain incident').click();
  await expect(toast(page, 'err', 'Emergency confirmation did not match')).toBeVisible();
  expect(graph.asked.filter(entry => /emergency-manifest|step-up/.test(entry))).toEqual([]);
  await expect(page.locator('#neuralEmergencyBtn')).toBeEnabled();
});

test('the Emergency Shield contains the incident through step-up, hands over its evidence and reloads the session', async ({ page }) => {
  const contained = [];
  const graph = await openGraph(page, { controls: true, extra: async p => {
    await p.route('**/api/security/step-up', route => route.fulfill({ json: { grant: 'single-use-grant' } }));
    await p.route(at('emergency-manifest'), route => { contained.push([route.request().postDataJSON(), route.request().headers()]); return route.fulfill({ json: CONTAINMENT }); });
  } });
  await page.locator('#neuralEmergencyBtn').click();
  const confirm = ui.dialog(page, 'Activate Emergency Shield');
  await expect(confirm).toContainText('Activate containment for sandbox/demo.');
  await ui.field(confirm, 'Type FREEZE to confirm').fill(' freeze ');
  await ui.button(confirm, 'Contain incident').click();
  const download = page.waitForEvent('download');
  await stepUp(page);
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/^nebulavisory-emergency-sandbox-demo-\d+\.json$/);
  const report = ui.dialog(page, 'Emergency containment active');
  await expect(report).toContainText('Read-only mode and synchronization freeze are active. 2 other session(s) were revoked.');
  await expect(report).toContainText('download requested');
  expect(contained).toHaveLength(1);
  expect(contained[0][0]).toEqual({ confirm: 'FREEZE' });
  await expect(page.locator('body')).toHaveClass(/\bneural-emergency-active\b/);
  const incident = await page.evaluate(() => JSON.parse(localStorage.getItem('nv_incident_sandbox/demo')));
  expect([incident.repository, incident.branch, incident.manifestId, incident.controls.freezeSync]).toEqual(['sandbox/demo', 'main', 'incident-1', true]);
  expect(graph.asked).toContain('GET /api/repo/sandbox/demo/activity');
  const reloaded = page.waitForEvent('load');
  await ui.button(report, 'Reload current session').click();
  await reloaded;
});

test('a user\'s card revokes every other session through step-up, and says how many', async ({ page }) => {
  const revoked = [];
  await openGraph(page, { extra: async p => {
    await p.route('**/api/security/step-up', route => route.fulfill({ json: { grant: 'single-use-grant' } }));
    await p.route('**/api/security/revoke-others', route => { revoked.push(route.request().postDataJSON()); return route.fulfill({ json: { available: true, revoked: 2, login: 'alpha-tester' } }); });
  } });
  const node = await card(page, 'alpha-tester');
  await node.locator('[data-neural-action="revoke"]').click();
  await stepUp(page);
  const dialog = ui.dialog(page, 'Session containment');
  await expect(dialog).toContainText('2 other session(s) revoked for alpha-tester.');
  expect(revoked).toEqual([{ confirm: true }]);
});

test('a branch\'s card chooses it where the selector offers it, and says when it does not', async ({ page }) => {
  await openGraph(page, { extra: p => p.route(url => new URL(url).pathname === '/api/repo/sandbox/demo', route => (route.request().method() === 'GET'
    ? route.fulfill({ json: { full_name: 'sandbox/demo', private: true, default_branch: 'main', homepage: null,
      branches: [{ name: 'main', protected: true, sha: 'a'.repeat(40) }, { name: 'feature/x', protected: false, sha: 'c'.repeat(40) }] } })
    : route.fallback())) });
  let node = await card(page, 'release');
  await node.locator('[data-neural-action="branch"]').click();
  await expect(toast(page, 'err', 'Branch is not available in the current selector')).toBeVisible();
  await expect(page.locator('#branchSelect')).toHaveValue('main');
  node = await card(page, 'feature/x');
  await node.locator('[data-neural-action="branch"]').click();
  await expect(page.locator('#branchSelect')).toHaveValue('feature/x');
  await expect(page).toHaveURL(/@feature%2Fx\/editor$/);
});

test('a protected file\'s card opens it in the editor', async ({ page }) => {
  const graph = await openGraph(page);
  const node = await card(page, 'deploy/key.yml');
  await node.locator('[data-neural-action="open-file"]').click();
  await expect(page).toHaveURL(/\/editor$/);
  await expect.poll(() => graph.asked.some(entry => decodeURIComponent(entry).includes('deploy/key.yml'))
    || page.evaluate(() => performance.getEntriesByType('resource').some(e => decodeURIComponent(e.name).includes('deploy/key.yml')))).toBe(true);
});

test('an Emergency Shield whose step-up is cancelled says so, and contains nothing', async ({ page }) => {
  const graph = await openGraph(page, { controls: true });
  /* What the status line says, every word of it, kept: the map's own status follows soon after. */
  await page.evaluate(() => {
    const label = document.getElementById('neuralStreamLabel');
    window.__said = [];
    new MutationObserver(() => window.__said.push(label.textContent)).observe(label, { childList: true, characterData: true, subtree: true });
  });
  await page.locator('#neuralEmergencyBtn').click();
  const confirm = ui.dialog(page, 'Activate Emergency Shield');
  await ui.field(confirm, 'Type FREEZE to confirm').fill('FREEZE');
  await ui.button(confirm, 'Contain incident').click();
  const verify = ui.dialog(page, 'Verify sensitive action');
  await ui.button(verify, 'Cancel').click();
  await expect.poll(() => page.evaluate(() => window.__said)).toEqual(expect.arrayContaining(['CONTAINING INCIDENT', 'AUTHORIZATION CANCELLED']));
  await expect(page.locator('#neuralEmergencyBtn')).toBeEnabled();
  expect(graph.asked.filter(entry => /emergency-manifest|step-up/.test(entry))).toEqual([]);
  expect(await page.evaluate(() => localStorage.getItem('nv_incident_sandbox/demo'))).toBeNull();
});

/* The rail's modes, reached where the stage keeps them in a panel on a narrow screen. */
async function mode(page, name) {
  const list = page.locator('#neuralModeList');
  if (!(await list.isVisible())) {
    await page.locator('#neuralExpandBtn').click();
    const stage = page.locator('#neuralStage');
    if (!(await stage.evaluate(node => node.classList.contains('panel-open')))) await page.locator('#neuralPanelBtn').click();
  }
  await list.locator(`[data-neural-mode="${name}"]`).click();
}

test('a repository\'s card opens its safeguards', async ({ page }) => {
  await openGraph(page);
  const node = await card(page, 'sandbox/demo');
  await node.locator('[data-neural-action="safeguards"]').click();
  await expect(page).toHaveURL(/\/safeguards$/);
});

test('a snapshot\'s card opens the recovery workflow', async ({ page }) => {
  await openGraph(page, { extra: p => p.route(at('signed-snapshots'), json({ available: true, snapshots: [{ id: 's1', snapshot: { refs: [] }, signatureValid: true, createdAt: iso(60e3) }] })) });
  const node = await card(page, 'Signed recovery evidence');
  await node.locator('[data-neural-action="recovery"]').click();
  await expect(ui.dialog(page, 'Verified recovery workflow')).toBeVisible();
});

test('the upload scanner\'s card runs the dependency scan', async ({ page }) => {
  await openGraph(page);
  await mode(page, 'dependencies');
  const node = await card(page, 'Upload malware gate');
  await node.locator('[data-neural-action="security-scan"]').click();
  await expect(toast(page, 'ok', 'Scanning dependencies and checking upload defenses')).toBeVisible();
});

test('a finding\'s card leaves the enlarged stage for the Exposure screen', async ({ page }) => {
  await openGraph(page, { extra: p => p.route(at('exposure/findings'), json({ findings: [{ fingerprint: 'f1', rule: 'aws-access-key', displayPath: 'config/keys.env', disposition: 'open', narration: { severity: 'critical' }, inTree: true, occurrences: [{ line: 3 }] }], verifications: {} })) });
  await page.locator('#neuralExpandBtn').click();
  await expect(page.locator('body')).toHaveClass(/\bneural-stage-expanded\b/);
  const node = await card(page, 'keys.env');
  await node.locator('[data-neural-action="exposure"]').click();
  await expect(page).toHaveURL(/\/exposure$/);
  await expect(page.locator('body')).not.toHaveClass(/\bneural-stage-expanded\b/);
});
