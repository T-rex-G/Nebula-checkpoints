'use strict';

/*
 * The overview is what a signed-in tester sees first, and it now carries two
 * figures the reference design asked for. The unit tests prove the model never
 * overstates; these prove the screen shows what the model computed -- including
 * the components behind the score, so the number can be argued with rather than
 * merely believed.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const { pressOn, installClock, heldReading } = require('./press');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

async function signIn(page, answer = {}, routes = async () => {}) {
  await mockPublicAlphaApi(page, {
    access: 'required',
    ready: 'ready',
    provider: 'github',
    repositoryState: 'current'
  });
  /* Registered after the fixture's routes, so each is asked first. */
  for (const [route, body] of Object.entries(answer)) await page.route(`**${route}`, request => request.fulfill({ json: body }));
  await routes();
  await page.goto('/');
  await ui.secretField(page, 'One-time invitation').fill('fixture-invitation');
  await ui.checkbox(page, /I accept/).check();
  await ui.button(ui.screen(page, 'access'), 'Continue').click();
  await ui.secretField(page, 'GitHub Personal Access Token').fill('fixture-provider-credential');
  await ui.button(ui.screen(page, 'login'), 'Enter orbit').click();
}

test('a signed-in session lands on the overview and reports a trust score it can justify', async ({ page }) => {
  await signIn(page);

  const overview = ui.screen(page, 'overview');
  await expect(overview).toBeVisible();

  const trust = page.getByRole('article', { name: 'Trust score' });
  await expect(trust).toBeVisible();

  /*
   * Every component that fed the score is named on screen. This is the property
   * that keeps the figure honest: a bare number could be anything, but a number
   * shown beside its inputs can be checked.
   */
  for (const label of [
    'Leaked credentials', 'Provider evidence', 'Upload scanning', 'Recovery points',
    'Credential reach', 'Private repositories'
  ]) {
    await expect(trust).toContainText(label);
  }

  /*
   * Each reading comes from the posture the server reported, not from what
   * the provider could offer: the credential is described as the token it
   * is, and recovery counts the recovery point that exists.
   */
  await expect(trust).toContainText('Fine-grained token limited to the repositories chosen for it');
  await expect(trust).toContainText('The connected repository has a recovery point');
  await expect(trust).toContainText('No open leaked credentials; the connected repository was scanned');
  await expect(trust.locator('.wp-grade')).toHaveAttribute('aria-label', /^Grade [A-F]$/);

  /*
   * State never rides on colour alone: each component carries a word for its
   * reading, so the card survives a mono print and forced-colours mode.
   */
  await expect(trust.locator('.wp-mark-word').first()).toBeVisible();

  /* The underlying numbers are reachable as a table, not only as bars. */
  const numbers = trust.getByRole('group').first();
  await (await ui.settle(numbers.getByText('Show the numbers'))).click();
  await expect(trust.getByRole('table', { name: /Trust score components/i })).toBeVisible();
  /*
   * And they stay open. The card is rebuilt whenever a reading it shows
   * arrives; the disclosure used to be rebuilt closed, so a reader who had
   * just opened it lost it the moment the next signal landed.
   */
  await page.locator('#ovHomeBtn').click();
  await expect(trust.getByRole('table', { name: /Trust score components/i })).toBeVisible();

  const signals = page.getByRole('article', { name: 'Capabilities' });
  await expect(signals).toBeVisible();
  /* Only what is Supported is offered, so the card counts what is offered, by its evidence. */
  await expect(signals).toContainText('capabilities offered, by the evidence behind each');
  await expect(signals).toContainText('Provider-verified in the registry');
  await expect(signals).not.toContainText('Experimental');
  await expect(signals).toContainText('CAPABILITIES');

  /* Nothing on the overview claims more than the session established. */
  await expect(page.locator('#ovCoreLive')).toHaveText('Connected');
  await expect(page.locator('#ovCoreLine')).toHaveText(/^Grade [A-F] \u00b7 \d{1,3}\/100 \u00b7 /);
  await expect(page.locator('#navBoundary')).toHaveAttribute('data-state', 'online');
  await expect(page.locator('#navBoundary')).toContainText('Boundary online');
  await expect(page.locator('#ovPulseGrid')).toContainText('Provider-verified');
  await expect(page.locator('#ovPulseGrid')).not.toContainText('Live signals');

  await expect(page.getByRole('article', { name: 'Repository activity' })).toBeVisible();
});

test('a reading that lands as the numbers are opened leaves them open', async ({ page }) => {
  await mockPublicAlphaApi(page, { access: 'active' });
  await page.goto('/#/overview');
  const trust = page.getByRole('article', { name: 'Trust score' });
  await expect(trust.locator('.wp-numbers summary').first()).toBeVisible();
  /*
   * The press and the rebuild share one task, so the rebuild runs before the
   * details element's toggle event: the choice has to be kept on the press.
   */
  const open = await page.evaluate(() => {
    const host = document.querySelector('#wpTrust');
    host.querySelector('.wp-numbers summary').click();
    /* Returning to the overview in the same task rebuilds the card, ahead of the toggle event. */
    document.getElementById('ovHomeBtn').click();
    return host.querySelector('.wp-numbers').open;
  });
  expect(open).toBe(true);
  await expect(trust.getByRole('table', { name: /Trust score components/i })).toBeVisible();
});

/*
 * A reading can land while the reader is pressing "Show the numbers". The
 * card used to be rebuilt under the press: the pointer went down on the old
 * summary and came up on its replacement, so the browser delivered no click
 * and the numbers stayed shut. The repaint now waits for the press.
 */
test('a reading that lands during the press on the numbers does not swallow it', async ({ page }) => {
  await installClock(page);
  await mockPublicAlphaApi(page, { access: 'active' });
  const reading = await heldReading(page);
  await page.goto('/#/overview');
  const trust = page.getByRole('article', { name: 'Trust score' });
  const summary = trust.locator('.wp-numbers summary').first();
  await expect(summary).toBeVisible();
  await reading.start();
  await pressOn(page, summary);
  await reading.land();
  await page.mouse.up();
  await expect(trust.getByRole('table', { name: /Trust score components/i })).toBeVisible();
  /* The reading that waited is drawn once the press is over, and the numbers stay open in it. */
  await expect(trust).toContainText('Private repositories');
  await expect(trust.locator('.wp-numbers').first()).toHaveJSProperty('open', true);
});

/*
 * Upload scanning is asked once the overview is shown. A refusal is an
 * answer, but a request that never reached the server is not one: it is asked
 * again the next time the overview is shown. It used to be asked once per
 * page, and the lost request counted as the answer for the rest of it.
 */
test('upload scanning lost to the network is asked again when the overview is next shown', async ({ page }) => {
  let asked = 0;
  await signIn(page, {}, () => page.route('**/api/security/scanner-status', route => {
    asked += 1;
    return asked === 1 ? route.abort('internetdisconnected') : route.fallback();
  }));
  const trust = page.getByRole('article', { name: 'Trust score' });
  await expect(trust).toContainText('Scanner status has not loaded.');
  await expect.poll(() => asked).toBe(1);
  await page.locator('#ovGoRepos').click();
  await expect(ui.screen(page, 'repos')).toBeVisible();
  const rail = page.locator('.nv-rail-item[data-rail="overview"]');
  if (!(await rail.isVisible())) await page.locator('.page.active .nav-menu-btn').click();
  await rail.click();
  await expect(ui.screen(page, 'overview')).toBeVisible();
  await expect.poll(() => asked).toBe(2);
  await expect(trust).not.toContainText('Scanner status has not loaded.');
});

/*
 * The row above the cards marks a measure it could not take: the cell says
 * so in its class, a dash stands for the figure and the note says "Not
 * measured". A measured nought is a reading and is drawn as one.
 */
test('the row above the cards marks what it could not measure, and draws a measured nought as a nought', async ({ page }) => {
  await signIn(page, {}, async () => {
    for (const path of ['**/api/capabilities*', '**/api/account/capabilities*']) {
      await page.route(path, route => route.fulfill({ status: 503, json: { error: 'Capabilities are unavailable', code: 'OPERATION_FAILED' } }));
    }
    await page.route('**/api/repos*', route => (route.request().method() === 'GET'
      ? route.fulfill({ json: [{ full_name: 'sandbox/demo', name: 'demo', owner: 'sandbox', private: false, language: 'JavaScript', stars: 0, forks: 0, pushed_at: new Date().toISOString() }] })
      : route.fallback()));
  });
  const row = page.locator('#ovPulse');
  await expect(row).toBeVisible();
  const cell = label => page.locator('#ovPulseGrid .gx-pulse-cell').filter({ has: page.locator('dt', { hasText: new RegExp(`^${label}$`) }) });
  await expect(cell('Galaxies').locator('.gx-pulse-value')).toHaveText('1');
  await expect(cell('Private').locator('.gx-pulse-value')).toHaveText('0');
  await expect(cell('Private')).not.toHaveClass(/is-unmeasured/);
  await expect(cell('Provider-verified')).toHaveClass(/is-unmeasured/);
  await expect(cell('Provider-verified').locator('.gx-pulse-value')).toHaveText('\u2014');
  await expect(cell('Provider-verified').locator('.gx-pulse-note')).toHaveText('Not measured');
});

/*
 * The row is drawn again when a reading lands, but not under a press on the
 * Overview: a row that changes height moves what was pressed. It waits for
 * the press to end, like the cards below it.
 */
test('the row waits for a press on the Overview to end before it is drawn again', async ({ page }) => {
  await installClock(page);
  await mockPublicAlphaApi(page, { access: 'active' });
  let holding = false;
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let asked = 0;
  await page.route('**/api/workspace/posture', async route => {
    if (!holding) return route.fallback();
    asked += 1;
    await held;
    /* The posture changed meanwhile: a critical leak is open, which caps the score. */
    return route.fulfill({ json: {
      credential: { kind: 'fine-grained', rating: 0.9, scopes: [], expiresAt: '2026-12-31T00:00:00.000Z', detail: 'Fine-grained token.' },
      recovery: { available: true, repositories: [{ owner: 'sandbox', repo: 'demo', latestAt: new Date(Date.now() - 86400000).toISOString(), points: 1 }] },
      exposure: { available: true, repositories: [{ owner: 'sandbox', repo: 'demo', scannedAt: new Date(Date.now() - 3600000).toISOString(), partial: false, open: { critical: 1, serious: 0, warning: 0 } }] },
      boundary: { state: 'online', database: 'ready', maintenance: false }
    } });
  });
  await page.goto('/#/overview');
  const trust = page.getByRole('article', { name: 'Trust score' });
  const summary = trust.locator('.wp-numbers summary').first();
  await expect(summary).toBeVisible();
  const score = page.locator('#ovPulseGrid .gx-pulse-cell').filter({ has: page.locator('dt', { hasText: /^Trust score$/ }) }).locator('.gx-pulse-value');
  await expect(score).toHaveText(/^\d{1,3}$/);
  await page.waitForLoadState('networkidle');
  const before = await score.textContent();
  holding = true;
  await page.clock.fastForward(61000);
  await page.locator('#ovHomeBtn').click();
  await expect.poll(() => asked).toBeGreaterThan(0);
  await pressOn(page, summary);
  const landed = page.waitForResponse(response => new URL(response.url()).pathname === '/api/workspace/posture');
  release();
  await landed;
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(score, 'the row is not drawn again under the press').toHaveText(before);
  await page.mouse.up();
  await expect(score).not.toHaveText(before);
});

test('an open critical leak caps the score and says why', async ({ page }) => {
  await mockPublicAlphaApi(page, {
    access: 'required', ready: 'ready', provider: 'github', repositoryState: 'current', postureState: 'critical-leak'
  });
  await page.goto('/');
  await ui.secretField(page, 'One-time invitation').fill('fixture-invitation');
  await ui.checkbox(page, /I accept/).check();
  await ui.button(ui.screen(page, 'access'), 'Continue').click();
  await ui.secretField(page, 'GitHub Personal Access Token').fill('fixture-provider-credential');
  await ui.button(ui.screen(page, 'login'), 'Enter orbit').click();

  const trust = page.getByRole('article', { name: 'Trust score' });
  await expect(trust).toContainText('1 leaked credential still exposed (1 critical)');
  await expect(trust.getByText('Held below 50 while a critical leaked credential is still exposed')).toBeVisible();
  const figure = Number((await trust.locator('.wp-dial .wp-gauge-figure').first().textContent()).trim());
  expect(figure).toBeLessThanOrEqual(49);
  await expect(trust.locator('.wp-grade')).toHaveAttribute('aria-label', 'Grade F');
  await expect(page.locator('#ovCoreLine')).toContainText('capped by a critical leak');
});

test('the overview never invents a figure it could not measure', async ({ page }) => {
  await signIn(page);
  const trust = page.getByRole('article', { name: 'Trust score' });
  await expect(trust).toBeVisible();

  /*
   * Whatever the fixture provides, the card must never print a bare zero for a
   * signal it could not read -- "not measured" and "measured and failing" are
   * different claims, and only one of them is an accusation.
   */
  const figure = trust.locator('.wp-dial .wp-gauge-figure').first();
  const shown = (await figure.textContent()).trim();
  /*
   * The score is drawn inside its own dial now. An unmeasured score shows an em
   * dash rather than a zero, and the arc that would carry a reading is not
   * drawn at all -- a zero-length arc is a reading of zero, and "not measured"
   * is not zero.
   */
  expect(shown === '\u2014' || /^\d{1,3}$/.test(shown)).toBeTruthy();
  const arcs = await trust.locator('.wp-dial .wp-gauge-arc').count();
  if (shown === '\u2014') {
    expect(arcs).toBe(0);
  } else {
    expect(Number(shown)).toBeGreaterThan(0);
    expect(Number(shown)).toBeLessThanOrEqual(100);
    expect(arcs).toBe(1);
  }
});

/*
 * A signal with nothing to report is drawn as not measured: its dial keeps
 * its track and draws no arc, and a dash stands where its figure goes. A
 * zero-length arc would be a reading of zero, and "not measured" is not zero.
 */
test('a signal with nothing to report draws its track and no arc', async ({ page }) => {
  /* A deployment without a database scans nothing, so leaked credentials are not measured. */
  await signIn(page, {
    '/api/workspace/posture': {
      credential: { kind: 'fine-grained', rating: 0.9, scopes: [], detail: 'Fine-grained token limited to the repositories chosen for it.' },
      recovery: { available: false, repositories: [] },
      exposure: { available: false, repositories: [] },
      boundary: { state: 'online', database: 'unavailable', maintenance: false }
    }
  });
  const trust = page.getByRole('article', { name: 'Trust score' });
  await expect(trust.locator('.wp-component').filter({ hasText: 'Leaked credentials' })).toContainText('needs the server database');
  const dials = await trust.locator('.wp-components .wp-gauge').evaluateAll(gauges => gauges.map(gauge => ({
    status: gauge.dataset.status,
    arcs: gauge.querySelectorAll('.wp-gauge-arc').length,
    tracks: gauge.querySelectorAll('.wp-gauge-track').length,
    figure: gauge.querySelector('.wp-gauge-figure').textContent.trim(),
    empty: gauge.querySelector('.wp-gauge-figure').classList.contains('wp-gauge-empty')
  })));
  expect(dials).toHaveLength(6);
  expect(dials.some(dial => dial.status === 'unknown'), 'a signal is left unmeasured').toBe(true);
  expect(dials.some(dial => dial.status !== 'unknown'), 'and another is measured').toBe(true);
  for (const dial of dials) {
    expect(dial.tracks).toBe(1);
    if (dial.status === 'unknown') expect(dial).toMatchObject({ arcs: 0, figure: '\u2014', empty: true });
    else {
      expect(dial).toMatchObject({ arcs: 1, empty: false });
      expect(dial.figure).toMatch(/^\d{1,3}$/);
    }
  }
});

/*
 * Every reading on this page is an arc now, and an arc is stroked, not filled.
 * The state classes the legend swatches use also set `fill`, and a class rule
 * outranks a presentation attribute -- so reusing them on the ring turned each
 * arc into a filled disc and the donut rendered solid. This reads the computed
 * fill rather than the markup, because the markup said fill="none" the whole
 * time it was wrong.
 */
test('every reading is drawn as a stroked arc, never a filled disc', async ({ page }) => {
  await signIn(page);
  /*
   * The cards paint from a model that is assembled after the inventory and the
   * scanner posture land, so counting straight after sign-in counts nothing and
   * the check passes an empty page as clean. Wait for the reading to exist
   * before asserting anything about how it is drawn.
   */
  await expect(page.getByRole('article', { name: 'Trust score' })).toBeVisible();
  const arcs = page.locator('.wp-gauge-arc, .wp-gauge-track, .wp-donut-arc, .wp-donut-track');
  await expect(arcs.first()).toBeAttached();
  const count = await arcs.count();
  expect(count).toBeGreaterThan(3);
  for (let index = 0; index < count; index += 1) {
    const painted = await arcs.nth(index).evaluate(node => {
      const style = getComputedStyle(node);
      return { fill: style.fill, stroke: style.stroke, width: parseFloat(style.strokeWidth) };
    });
    expect(painted.fill).toMatch(/^(none|rgba\(0, 0, 0, 0\))$/);
    expect(painted.stroke).not.toBe('none');
    expect(painted.width).toBeGreaterThan(0);
  }
});

/*
 * The activity plot is drawn into a card that clips its overflow. A series that
 * is mostly zero with one recent push -- the ordinary case for a session with a
 * single repository -- laid its baseline on the bottom of the frame and its
 * spike on the right edge, so the whole reading disappeared into the border and
 * left one stray vertical line behind. The guard is geometric: every plotted
 * point has to sit inside the frame, not on it.
 */
test('the activity plot is drawn inside its frame, not along the edges', async ({ page }) => {
  await signIn(page);
  const activity = page.getByRole('article', { name: 'Repository activity' });
  await expect(activity).toBeVisible();

  const chart = activity.locator('svg.wp-area');
  await expect(chart).toBeVisible();

  const box = await chart.evaluate(node => {
    const view = node.getAttribute('viewBox').split(/\s+/).map(Number);
    /*
     * Sampled along the rendered curve rather than read off its control
     * points. The series is a path now, and a curve can leave the interval
     * its endpoints define -- so checking the points it was built from would
     * be checking the one part of the shape that cannot be wrong.
     */
    const line = node.querySelector('path.wp-area-line');
    const total = line.getTotalLength();
    const points = [];
    for (let at = 0; at <= total; at += total / 240) {
      const point = line.getPointAtLength(at);
      points.push({ x: point.x, y: point.y });
    }
    return { width: view[2], height: view[3], points };
  });

  expect(box.points.length).toBeGreaterThan(1);
  for (const point of box.points) {
    expect(point.x).toBeGreaterThan(0);
    expect(point.x).toBeLessThan(box.width);
    expect(point.y).toBeGreaterThan(0);
    expect(point.y).toBeLessThan(box.height);
  }

  /* And it has to use the height it was given, not collapse onto one level.
     Rounded, because sampling a curve returns fractional positions that would
     make a flat line look like hundreds of distinct levels. */
  const levels = new Set(box.points.map(point => Math.round(point.y)));
  expect(levels.size).toBeGreaterThan(1);

  /*
   * The frame itself has to be inside the card. It was pinned to the bottom of
   * a positioned body element rather than the card, which put it above the
   * card's top edge and ran its line through the caption -- a chart that is
   * geometrically correct and still drawn in the wrong place.
   */
  const card = await activity.boundingBox();
  const plot = await chart.boundingBox();
  expect(plot.y).toBeGreaterThanOrEqual(card.y);
  expect(plot.y + plot.height).toBeLessThanOrEqual(card.y + card.height + 1);
  expect(plot.height).toBeGreaterThan(40);
});

/*
 * A recovery point held only in this browser is one: the overview reads this
 * browser's references beside the server's, and says which it found where.
 */
test('a recovery point held only in this browser is counted, and said to be held here', async ({ page }) => {
  await signIn(page, {
    '/api/workspace/posture': {
      credential: { kind: 'fine-grained', rating: 0.9, scopes: [], detail: 'Fine-grained token.' },
      recovery: { available: true, repositories: [] },
      exposure: { available: false, repositories: [] },
      boundary: { state: 'online', database: 'ready', maintenance: false }
    }
  });
  const recovery = page.getByRole('article', { name: 'Trust score' }).locator('.wp-component').filter({ hasText: 'Recovery points' });
  await expect(recovery).toContainText('The connected repository has no recovery point.');
  await page.evaluate(() => localStorage.setItem('nv_snap_sandbox/demo', JSON.stringify({ sha: 'a'.repeat(40), at: new Date().toISOString() })));
  await page.reload();
  await expect(recovery).toContainText('The connected repository has a recovery point; 1 held only in this browser.');
});
