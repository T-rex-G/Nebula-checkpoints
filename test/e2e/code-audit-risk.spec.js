'use strict';

/*
 * Dependency risk: a vulnerable package is placed by whether it is being
 * exploited in the wild, how likely it is to be, and how close it sits to
 * the code that runs. The result comes from the real engine
 * (code-audit-risk-fixture.js).
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const { riskyResult } = require('./code-audit-risk-fixture');

test.use({ serviceWorkers: 'block' });

const AUDIT = /\/api\/repo\/sandbox\/demo\/code-audit(\?|$)/;

async function audited(page, result = riskyResult()) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.route(AUDIT, route => (new URL(route.request().url()).searchParams.get('run') ? route.fulfill({ status: 200, json: result }) : route.fallback()));
  await page.goto('/#/sandbox/demo@main/audit');
  const pane = page.locator('#tab-audit');
  await pane.getByRole('button', { name: 'Audit this branch' }).click();
  await expect(pane.locator('.audit-grade')).toHaveAttribute('aria-label', /^Grade /, { timeout: 15000 });
  return pane;
}

test('path groups keep their own page and release a finding opened from Fix first', async ({ page }) => {
  const result = riskyResult();
  const { category, rule, severity } = result.findings[0];
  result.findings = Array.from({ length: 86 }, (_, index) => ({
    id: `file-${index}`, path: `${index < 43 ? 'src' : 'tests'}/file-${index}.js`,
    title: `File finding ${index}`, category, rule, severity, verdict: 'confirmed'
  }));
  result.priorities = ['file-42'];
  const pane = await audited(page, result);
  const paths = pane.getByRole('group', { name: 'Show by file path' });
  const supporting = paths.getByRole('button', { name: /Examples, assets and tests/ });
  const all = paths.getByRole('button', { name: /All paths/ });
  const rows = pane.locator('.audit-findings details[data-finding-id]');
  const more = pane.locator('.audit-findings .audit-more');

  await more.click();
  await expect(rows).toHaveCount(80);
  await supporting.click();
  await expect(rows).toHaveCount(40);
  await expect(rows.first()).toHaveAttribute('data-finding-id', 'file-43');
  await more.click();
  await expect(rows).toHaveCount(43);
  await expect(supporting).toHaveAttribute('aria-pressed', 'true');

  await pane.locator('.audit-first-btn').click();
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await expect(pane.locator('[data-finding-id="file-42"] > summary')).toBeFocused();

  await supporting.click();
  await pane.locator(`[data-family="${category}"].audit-category-btn`).click();
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await expect(rows).toHaveCount(40);
  await supporting.click();
  await pane.getByRole('button', { name: 'Audit again' }).click();
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await expect(rows.first()).toHaveAttribute('data-finding-id', 'file-0');
});

test('vulnerable packages are ranked by exploitation and reach, and the grade is held by what is exploited', async ({ page }) => {
  const pane = await audited(page);
  await expect(pane).toContainText('Held below 50 while a vulnerability CISA lists as exploited in the wild ships with the code.');

  /* Fix first leads with the exploited package the page imports, though its advisory is only moderate. */
  const first = pane.locator('.audit-first-btn').first();
  await expect(first).toContainText('jquery 3.4.1 → 3.5.0');
  await expect(first.locator('.audit-kev')).toHaveText('Exploited');
  await expect(first).toHaveAccessibleName(/exploited in the wild/);

  const risk = pane.locator('.audit-risk');
  await expect(risk.getByRole('heading', { name: 'Dependency risk' })).toBeVisible();
  const rows = risk.locator('.audit-risk-row');
  await expect(rows).toHaveCount(4);
  await expect(rows.nth(0)).toContainText('jquery');
  await expect(rows.nth(0)).toHaveAttribute('data-band', 'urgent');
  await expect(rows.nth(0).locator('.audit-kev')).toHaveAttribute('data-beam', 'on');
  await expect(rows.nth(0)).toContainText('EPSS 85%');
  await expect(rows.nth(0)).toContainText('Imported by main.js');
  /* qs is not imported; Express brings it, and the server imports Express. */
  const qs = rows.filter({ hasText: 'qs' });
  await expect(qs).toContainText('Via express');
  await expect(qs).toContainText('Comes with express, which the code imports');
  /* Exploited too, but only a development tool: listed, not beamed, and not what holds the grade. */
  const tool = rows.filter({ hasText: 'systeminformation' });
  await expect(tool.locator('.audit-kev')).toBeVisible();
  await expect(tool.locator('.audit-kev')).not.toHaveAttribute('data-beam', 'on');
  await expect(tool).toContainText('Dev only');
  /* A production dependency only a test imports is still listed as one, never "unused", and nobody saw it installed. */
  const lodash = rows.filter({ hasText: 'lodash' });
  await expect(lodash).toContainText('Listed for production; only tests import it');
  await expect(lodash).not.toContainText('nstalled');
  await expect(risk.locator('.audit-risk-stats')).toContainText('1 exploited in the wild');
  await expect(risk.locator('.audit-risk-note')).toContainText('CISA’s Known Exploited Vulnerabilities catalog 2026.09.27 (1,728 CVEs)');

  /* A row opens its finding, whose facts say where each came from. */
  await rows.nth(0).locator('.audit-risk-btn').click();
  const finding = pane.locator('.audit-item', { hasText: 'jquery 3.4.1' });
  await expect(finding.locator('details')).toHaveAttribute('open', '');
  const intel = finding.locator('.audit-intel');
  await expect(intel).toContainText('CISA lists CVE-2020-11023 as exploited in the wild, added 2025-01-23; US federal agencies had to fix it by 2025-02-13.');
  await expect(intel.getByRole('link', { name: /CISA KEV/ })).toHaveAttribute('href', /known-exploited-vulnerabilities-catalog\?search_api_fulltext=CVE-2020-11023$/);
  await expect(intel).toContainText('EPSS: a 85% chance CVE-2020-11023 is exploited in the next 30 days, higher than 99.7% of scored CVEs (FIRST, 2026-09-28).');
  await expect(intel.getByRole('button', { name: 'Open web/main.js' })).toBeVisible();
  await expect(finding.locator('.audit-adv-kev')).toHaveText('KEV');

  const chain = pane.locator('.audit-item', { hasText: 'qs 6.7.0' }).locator('.audit-intel-chain');
  await expect(chain).toHaveAttribute('aria-label', 'Dependency path: express, then qs');
});

test('the exploited filter narrows the findings, and the exports carry the same facts', async ({ page }) => {
  const pane = await audited(page);
  const toggle = pane.locator('.audit-risk-stats').getByRole('button', { name: /exploited in the wild/ });
  await expect(toggle.locator('..')).toHaveAttribute('role', 'listitem');
  await expect(toggle).not.toHaveAttribute('role', 'listitem');
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-pressed', 'true');
  await expect(pane.locator('.audit-exploits').getByRole('button', { name: /^Exploited/ })).toHaveAttribute('aria-pressed', 'true');
  const items = pane.locator('.audit-findings .audit-item');
  await expect(items).toHaveCount(1);
  await expect(items.first()).toContainText('jquery');
  await pane.locator('.audit-exploits').getByRole('button', { name: /^Any/ }).click();
  await expect(items).not.toHaveCount(1);
  await pane.getByRole('searchbox', { name: 'Search findings' }).fill('kev');
  await expect(items).toHaveCount(2);

  /* A risk row whose finding the search is hiding brings it back, rather than doing nothing. */
  await pane.getByRole('searchbox', { name: 'Search findings' }).fill('lodash');
  await expect(items).toHaveCount(1);
  await pane.locator('.audit-risk-row', { hasText: 'jquery' }).locator('.audit-risk-btn').click();
  await expect(pane.getByRole('searchbox', { name: 'Search findings' })).toHaveValue('');
  await expect(pane.locator('.audit-item', { hasText: 'jquery 3.4.1' }).locator('details')).toHaveAttribute('open', '');

  await pane.getByRole('button', { name: /^Export/ }).click();
  const [brief] = await Promise.all([page.waitForEvent('download'), page.getByRole('menuitem', { name: 'Export developer brief' }).click()]);
  const text = require('fs').readFileSync(await brief.path(), 'utf8');
  expect(text).toContain('(held below 50 by a vulnerability exploited in the wild)');
  expect(text).toContain('## Dependency risk');
  expect(text).toMatch(/\| \d+ urgent \| jquery 3\.4\.1 \| yes — CVE-2020-11023 \| 85% \(CVE-2020-11023\) \| Imported \|/);
  expect(text).toContain('- **Exploited in the wild:** CVE-2020-11023, in CISA’s catalog since 2025-01-23');
  expect(text).toContain('- **Reach:** Not imported itself; it comes with express, which the code imports. Path: express → qs.');

  await pane.getByRole('button', { name: /^Export/ }).click();
  const [sarifFile] = await Promise.all([page.waitForEvent('download'), page.getByRole('menuitem', { name: /SARIF/ }).click()]);
  const sarif = JSON.parse(require('fs').readFileSync(await sarifFile.path(), 'utf8'));
  const jquery = sarif.runs[0].results.find(result => result.message.text && result.properties && result.properties.epssCve === 'CVE-2020-11023');
  expect(jquery.properties.knownExploited).toBe(true);
  expect(jquery.properties.dependencyReach).toBe('imported');
  expect(jquery.properties['security-severity']).toBe('6.1');
  expect(sarif.runs[0].properties.capReason).toBe('exploited');

  /* The bill of materials downloads in both formats, named for the repository and the day. */
  await pane.getByRole('button', { name: /^Export/ }).click();
  const [cdxFile] = await Promise.all([page.waitForEvent('download'), page.getByRole('menuitem', { name: 'Export CycloneDX SBOM' }).click()]);
  expect(cdxFile.suggestedFilename()).toMatch(/^demo-sbom-\d{4}-\d{2}-\d{2}\.cdx\.json$/);
  const bom = JSON.parse(require('fs').readFileSync(await cdxFile.path(), 'utf8'));
  expect(bom.specVersion).toBe('1.5');
  expect(bom.metadata.component.name).toBe('sandbox/demo');
  expect(bom.vulnerabilities.find(vulnerability => vulnerability.id === 'GHSA-jpcq-cgw6-v4j6').affects).toEqual([{ ref: 'pkg:npm/jquery@3.4.1' }]);
  await pane.getByRole('button', { name: /^Export/ }).click();
  const [spdxFile] = await Promise.all([page.waitForEvent('download'), page.getByRole('menuitem', { name: 'Export SPDX SBOM' }).click()]);
  expect(spdxFile.suggestedFilename()).toMatch(/^demo-sbom-\d{4}-\d{2}-\d{2}\.spdx\.json$/);
  const spdx = JSON.parse(require('fs').readFileSync(await spdxFile.path(), 'utf8'));
  expect(spdx.spdxVersion).toBe('SPDX-2.3');
  expect(spdx.packages.map(item => item.name)).toContain('qs');
});

/*
 * A vulnerable version declared in two manifests is one thing to upgrade:
 * one row, which says where else it is declared. The count belongs to the
 * reading. It used to be kept beside the finding and grew by one with every
 * drawing of the screen and every brief written, so a filter pressed three
 * times said five places.
 */
test('a version declared in two places is one row that says two, however often the screen is drawn', async ({ page }) => {
  const result = riskyResult();
  const jquery = result.findings.find(finding => finding.detail && finding.detail.package === 'jquery');
  result.findings.push({ ...jquery, id: `${jquery.id}-site`, path: 'site/package-lock.json' });
  const pane = await audited(page, result);
  const rows = pane.locator('.audit-risk-row');
  await expect(rows).toHaveCount(4);
  const places = rows.filter({ hasText: 'jquery' }).locator('.audit-risk-places');
  const said = 'Declared in 2 places; the finding below each one says where.';
  await expect(places).toHaveText(said);
  await expect(rows.filter({ hasText: 'lodash' }).locator('.audit-risk-places')).toHaveCount(0);
  const toggle = pane.locator('.audit-risk-stats').getByRole('button', { name: /exploited in the wild/ });
  for (const pressed of ['true', 'false', 'true']) {
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-pressed', pressed);
  }
  await expect(places).toHaveText(said);
  await pane.getByRole('button', { name: /^Export/ }).click();
  const [brief] = await Promise.all([page.waitForEvent('download'), page.getByRole('menuitem', { name: 'Export developer brief' }).click()]);
  expect(require('fs').readFileSync(await brief.path(), 'utf8').match(/^\| \d+ urgent \| jquery 3\.4\.1 \|/gm)).toHaveLength(1);
  await toggle.click();
  await expect(toggle).toHaveAttribute('aria-pressed', 'false');
  await expect(places).toHaveText(said);
});

test('the team’s decisions and the code’s waivers each stay as the reader left them while the list is drawn again', async ({ page }) => {
  const result = riskyResult();
  const [first, second] = result.findings;
  result.suppressed = [
    { ...first, id: 'decided-1', suppression: { triage: { findingId: 'decided-1', rule: first.rule, disposition: 'false-positive', reason: 'validated', decidedBy: 'ada', decidedAt: '2026-09-20T09:00:00.000Z' } } },
    { ...second, id: 'waived-1', suppression: { reason: 'pinned by the vendor until the next release' } }
  ];
  const pane = await audited(page, result);
  const decided = pane.locator('details.audit-triaged');
  const waived = pane.locator('details.audit-waived:not(.audit-triaged)');
  await expect(decided.locator('.audit-waived-title')).toHaveText('Triaged by the team');
  await expect(waived.locator('.audit-waived-title')).toHaveText('Waived in code');
  await waived.locator('summary').click();
  await expect(waived).toHaveAttribute('open', '');
  /* Each press below draws the list again: what the reader opened stays open, and what they did not stays shut. */
  const search = pane.getByRole('searchbox', { name: 'Search findings' });
  await search.fill('jquery');
  await expect(pane.locator('.audit-findings .audit-item')).not.toHaveCount(result.findings.length);
  await search.press('Escape');
  await expect(waived).toHaveAttribute('open', '');
  await expect(decided).not.toHaveAttribute('open', /.*/);
  await decided.locator('summary').click();
  await waived.locator('summary').click();
  await pane.getByRole('group', { name: 'Show by severity' }).getByRole('button', { name: /^Serious/ }).click();
  await expect(decided).toHaveAttribute('open', '');
  await expect(waived).not.toHaveAttribute('open', /.*/);
});
