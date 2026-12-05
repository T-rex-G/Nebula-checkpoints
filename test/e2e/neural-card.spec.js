'use strict';

/*
 * Pressing a node explains it where it is.
 *
 * The graph is a hub and one panel per group, each node a row in its group's
 * panel. The details used to fill a panel beside the graph -- below it on
 * anything narrower than a wide desktop, often off screen -- so what was
 * pressed and what it meant were in two different places. The card now opens
 * beside the node's panel, joined to its row, and moves with it; on a phone it
 * is a sheet over the page. These press real rows on the real canvas and read
 * what opened.
 */

const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });
/* The graph's state is read through the read-only probe, which the harness marker asks for (ADR-092). */
test.beforeEach(async ({ page }) => { await ui.underHarness(page); });

async function openGraph(page, { runs, refs } = {}) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  if (runs) {
    await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/actions', route =>
      route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(runs) }));
  }
  if (refs) {
    await page.route(url => new URL(url).pathname === '/api/repo/sandbox/demo/refs-snapshot', route =>
      route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(refs) }));
  }
  await page.goto('/#/sandbox/demo@main/neural');
  await page.locator('#neuralCanvas').waitFor({ state: 'visible' });
  await expect.poll(() => page.evaluate(() => (window.__NV_PROBE__.read('neural') || { nodes: [] }).nodes.filter(n => n.visible).length)).toBeGreaterThan(2);
  await page.locator('#neuralStage').scrollIntoViewIfNeeded();
  /* Let the layout finish easing so a node is where the test aims. */
  await page.waitForTimeout(900);
}

/* Where a node is on the page right now, in CSS pixels: the first matching
 * node that has a row of its own (not folded into "+ n more") and is on
 * screen, so a press lands on the canvas rather than on the page around it. */
async function nodePoint(page, predicate) {
  return page.evaluate(source => {
    const s = window.__NV_PROBE__.read('neural');
    const test = new Function('n', `return (${source})(n);`);
    const rect = document.getElementById('neuralCanvas').getBoundingClientRect();
    for (const node of s.nodes) {
      if (!node.visible || node.folded || !test(node)) continue;
      const x = s.width / 2 + s.panX + node.x * s.zoom, y = s.height / 2 + s.panY + node.y * s.zoom;
      if (x < 24 || y < 24 || x > s.width - 90 || y > s.height - 24) continue;
      const px = rect.left + x, py = rect.top + y;
      if (py < 10 || py > window.innerHeight - 10 || document.elementFromPoint(px, py) !== document.getElementById('neuralCanvas')) continue;
      return { id: node.id, label: node.label, x: px, y: py };
    }
    return null;
  }, predicate.toString());
}

/* The groups list: in the rail on a wide screen, in the enlarged view's panel
 * on a phone. */
async function openGroups(page) {
  if (await page.locator('#neuralLegend').isVisible()) return;
  await page.locator('#neuralExpandBtn').click();
  const stage = page.locator('#neuralStage');
  if (!(await stage.evaluate(node => node.classList.contains('panel-open')))) await page.locator('#neuralPanelBtn').click();
  await expect(page.locator('#neuralLegend')).toBeVisible();
}

/* Where a panel's footer control is on the page: dx from the panel's left
 * edge, or from its right edge when negative. */
async function footerPoint(page, type, dx) {
  return page.evaluate(([kind, offset]) => {
    const s = window.__NV_PROBE__.read('neural');
    const panel = s.panels.find(p => p.type === kind);
    if (!panel || panel.moreY == null) return null;
    const rect = document.getElementById('neuralCanvas').getBoundingClientRect();
    const x = offset < 0 ? panel.x + panel.w + offset : panel.x + offset;
    return { x: rect.left + s.width / 2 + s.panX + x * s.zoom, y: rect.top + s.height / 2 + s.panY + panel.moreY * s.zoom };
  }, [type, dx]);
}
/*
 * Brings a panel to the middle of the stage the way a reader does, by
 * dragging empty ground (test set-up: on a phone the enlarged graph opens at
 * the top of a long column). A drag moves the camera by exactly the distance
 * the pointer travels, so the distance is covered in strokes that each start
 * on empty ground and end on the screen. A panel already wholly where a press
 * reaches it -- on screen, clear of the stage's edges and of the controls
 * along them -- is left where it is: a reader does not drag what they can
 * already press.
 */
async function centrePanel(page, type) {
  const clamp = (value, low, high) => Math.max(low, Math.min(high, value));
  for (let stroke = 0; stroke < 12; stroke += 1) {
    await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').camTarget)).toBeNull();
    const off = await page.evaluate(kind => {
      const s = window.__NV_PROBE__.read('neural');
      const panel = s.panels.find(p => p.type === kind);
      const rect = document.getElementById('neuralCanvas').getBoundingClientRect();
      const left = s.width / 2 + s.panX + panel.x * s.zoom, top = s.height / 2 + s.panY + panel.y * s.zoom;
      const right = left + panel.w * s.zoom, bottom = top + panel.h * s.zoom;
      /* The same ground emptyPoint looks in, and on the screen as well as on the canvas. */
      const reachable = left >= 40 && right <= s.width - 90 && top >= 120 && bottom <= s.height - 60 &&
        rect.top + top >= 10 && rect.top + bottom <= window.innerHeight - 10;
      return { reachable, dx: -(panel.x + panel.w / 2) * s.zoom - s.panX, dy: -(panel.y + panel.h / 2) * s.zoom - s.panY };
    }, type);
    if (off.reachable || (Math.abs(off.dx) < 1 && Math.abs(off.dy) < 1)) return;
    const from = await dragPoint(page);
    expect(from, 'there is somewhere to drag the graph by').not.toBeNull();
    const { width, height } = page.viewportSize();
    const to = { x: clamp(from.x + off.dx, 4, width - 4), y: clamp(from.y + off.dy, 4, height - 4) };
    await page.mouse.move(from.x, from.y);
    await page.mouse.down();
    await page.mouse.move(to.x, to.y, { steps: 8 });
    await page.mouse.up();
  }
  throw new Error(`the ${type} panel did not reach the middle of the stage`);
}
/*
 * Where a drag of the graph starts: empty ground where there is some, and
 * otherwise a panel's body or one of its rows. A drag moves the camera from
 * anywhere but a panel's header, which moves the panel, and it starts clear
 * of a footer's controls. On a phone an opened group fills the stage and a
 * reader drags it by its rows. Never under anything drawn over the canvas.
 */
async function dragPoint(page) {
  const empty = await emptyPoint(page);
  if (empty) return empty;
  return page.evaluate(() => {
    /* A panel's header is 56 units tall; its footer row is 44, centred on moreY. */
    const HEAD = 56, FOOT = 44;
    const s = window.__NV_PROBE__.read('neural');
    const canvas = document.getElementById('neuralCanvas');
    const rect = canvas.getBoundingClientRect();
    const toWorld = (x, y) => ({ x: (x - s.width / 2 - s.panX) / s.zoom, y: (y - s.height / 2 - s.panY) / s.zoom });
    for (let y = 60; y < s.height - 40; y += 19) {
      for (let x = 24; x < s.width - 24; x += 23) {
        const top = rect.top + y;
        if (top < 10 || top > window.innerHeight - 10) continue;
        const w = toWorld(x, y);
        const handle = (s.panels || []).some(panel => w.x >= panel.x - 4 && w.x <= panel.x + panel.w + 4 && (
          (w.y >= panel.y - 4 && w.y <= panel.y + HEAD + 4) ||
          (panel.moreY != null && Math.abs(w.y - panel.moreY) <= FOOT / 2 + 4)));
        if (!handle && document.elementFromPoint(rect.left + x, top) === canvas) return { x: rect.left + x, y: top };
      }
    }
    return null;
  });
}
const workflowRuns = count => Array.from({ length: count }, (_, i) => ({
  id: 700 + i, name: `Pipeline ${String(i + 1).padStart(2, '0')}`, number: i + 1, status: 'completed', conclusion: 'success',
  branch: 'main', event: 'push', created_at: new Date(Date.now() - i * 60000).toISOString()
}));

/* A point on the canvas with nothing under it: no node, no panel, nothing
 * painted over the canvas. */
async function emptyPoint(page) {
  /* Wait for the camera to settle, or the point is where empty ground was. */
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').camTarget)).toBeNull();
  return page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    const rect = document.getElementById('neuralCanvas').getBoundingClientRect();
    const toScreen = (x, y) => ({ x: s.width / 2 + s.panX + x * s.zoom, y: s.height / 2 + s.panY + y * s.zoom });
    const panels = (s.panels || []).map(panel => {
      const a = toScreen(panel.x, panel.y), b = toScreen(panel.x + panel.w, panel.y + panel.h);
      return { l: a.x - 12, t: a.y - 12, r: b.x + 12, b: b.y + 12 };
    });
    for (let y = 120; y < s.height - 60; y += 23) {
      for (let x = 40; x < s.width - 90; x += 29) {
        const onScreen = rect.top + y > 10 && rect.top + y < window.innerHeight - 10;
        const clear = s.nodes.every(n => {
          if (!n.visible) return true;
          const p = toScreen(n.x, n.y);
          return Math.hypot(p.x - x, p.y - y) > (n.type === 'repo' ? 110 : 48);
        }) && panels.every(p => x < p.l || x > p.r || y < p.t || y > p.b);
        const top = onScreen && document.elementFromPoint(rect.left + x, rect.top + y);
        if (onScreen && clear && top === document.getElementById('neuralCanvas')) return { x: rect.left + x, y: rect.top + y };
      }
    }
    return null;
  });
}

test('pressing a node opens its card, named for it, with its connections', async ({ page }) => {
  await openGraph(page);
  const target = await nodePoint(page, n => n.type !== 'repo');
  expect(target).not.toBeNull();
  await page.mouse.click(target.x, target.y);

  const card = page.locator('#neuralCard');
  await expect(card).toBeVisible();
  await expect(card.locator('#neuralCardTitle')).toHaveText(target.label);
  await expect(card).toHaveAttribute('role', 'dialog');
  await expect(card.locator('.neural-card-links button').first()).toBeVisible();

  /* A connection is a way to move: pressing it selects that node instead. */
  const next = await card.locator('.neural-card-links button').first().getAttribute('data-neural-goto');
  await card.locator('.neural-card-links button').first().click();
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').selected && window.__NV_PROBE__.read('neural').selected.id)).toBe(next);

  /* And the card goes away the way a card should. */
  await card.locator('[data-neural-card-close]').click();
  await expect(card).toBeHidden();
  expect(await page.evaluate(() => window.__NV_PROBE__.read('neural').selected)).toBeNull();
});

/* The map is read again every two minutes, on a live event and on Refresh;
 * each time the graph is built anew, and the reader must not see it. */
test('a refresh leaves every node where it was, drawn whole, and the reader\'s card open on its node', async ({ page }) => {
  await openGraph(page);
  const target = await nodePoint(page, n => n.type !== 'repo');
  expect(target).not.toBeNull();
  await page.mouse.click(target.x, target.y);
  const card = page.locator('#neuralCard');
  await expect(card.locator('#neuralCardTitle')).toHaveText(target.label);

  /* Every node at rest: where the layout put it, and fully drawn. */
  const resting = () => page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    const shown = s.nodes.filter(n => n.visible);
    return shown.every(n => n.x === n.tx && n.y === n.ty && (n.appear ?? 1) === 1)
      ? Object.fromEntries(shown.map(n => [n.id, [n.x, n.y]])) : null;
  });
  await expect.poll(resting).not.toBeNull();
  const before = await resting();

  /* Each frame from the press until the map has been read again: the least
   * drawn any node was. The status says SYNCING while the map is read -- a
   * read already under way when Refresh is pressed is the one it waits for. */
  await page.evaluate(() => {
    const label = document.getElementById('neuralStreamLabel');
    const watch = window.__refreshWatch = { least: 1, syncing: label.textContent === 'SYNCING', synced: false, stop: false };
    new MutationObserver(() => {
      if (label.textContent === 'SYNCING') watch.syncing = true;
      else if (watch.syncing) watch.synced = true;
    }).observe(label, { childList: true, characterData: true, subtree: true });
    const frame = () => {
      for (const n of window.__NV_PROBE__.read('neural').nodes) if (n.visible) watch.least = Math.min(watch.least, n.appear ?? 1);
      if (!watch.stop) requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  });
  /* Sent to the control, as the live stream's and the timer's refreshes run: no press lands on the page. */
  await page.locator('#neuralRefreshBtn').dispatchEvent('click');
  await expect.poll(() => page.evaluate(() => window.__refreshWatch.synced)).toBe(true);
  /* Longer than a node takes to grow in, were it drawn again from nothing. */
  await page.waitForTimeout(500);
  const after = await page.evaluate(() => {
    window.__refreshWatch.stop = true;
    const s = window.__NV_PROBE__.read('neural');
    return {
      least: window.__refreshWatch.least,
      nodes: Object.fromEntries(s.nodes.filter(n => n.visible).map(n => [n.id, [n.x, n.y]])),
      selected: s.selected && s.selected.id
    };
  });

  expect(after.least).toBe(1);
  expect(Object.keys(after.nodes).sort()).toEqual(Object.keys(before).sort());
  for (const [id, [x, y]] of Object.entries(before)) expect(after.nodes[id], id).toEqual([x, y]);
  expect(after.selected).toBe(target.id);
  await expect(card).toBeVisible();
  await expect(card.locator('#neuralCardTitle')).toHaveText(target.label);
});

test('dragging from a row moves the stage, keeps the node in its row, and opens nothing', async ({ page }) => {
  await openGraph(page);
  const target = await nodePoint(page, n => n.type !== 'repo');
  expect(target).not.toBeNull();
  const read = () => page.evaluate(id => {
    const s = window.__NV_PROBE__.read('neural');
    const n = s.nodes.find(x => x.id === id);
    return { node: [n.x, n.y], pan: [s.panX, s.panY] };
  }, target.id);
  const before = await read();
  await page.mouse.move(target.x, target.y);
  await page.mouse.down();
  await page.mouse.move(target.x + 50, target.y + 35, { steps: 8 });
  await page.mouse.up();
  const after = await read();
  expect(after.node).toEqual(before.node);
  expect(after.pan[0] - before.pan[0]).toBeGreaterThan(20);
  await expect(page.locator('#neuralCard')).toBeHidden();
});

test('a group panel folds past six rows and opens on "+ n more"', async ({ page }) => {
  await openGraph(page, { runs: workflowRuns(9) });
  await expect.poll(() => page.evaluate(() => {
    const panel = (window.__NV_PROBE__.read('neural').panels || []).find(p => p.type === 'workflow');
    return panel ? panel.members.length : 0;
  })).toBe(9);
  const folded = await page.evaluate(() => {
    const panel = window.__NV_PROBE__.read('neural').panels.find(p => p.type === 'workflow');
    return { type: panel.type, total: panel.members.length, shown: panel.shown.length };
  });
  /* Five rows and a sixth that says how many more there are. */
  expect(folded.shown).toBe(5);
  const more = await page.evaluate(type => {
    const s = window.__NV_PROBE__.read('neural');
    const panel = s.panels.find(p => p.type === type);
    const rect = document.getElementById('neuralCanvas').getBoundingClientRect();
    return {
      x: rect.left + s.width / 2 + s.panX + (panel.x + panel.w / 2) * s.zoom,
      y: rect.top + s.height / 2 + s.panY + panel.moreY * s.zoom
    };
  }, folded.type);
  await page.mouse.click(more.x, more.y);
  await expect.poll(() => page.evaluate(type => window.__NV_PROBE__.read('neural').panels.find(p => p.type === type).shown.length, folded.type)).toBe(folded.total);
});

test('a drag on empty ground pans rather than selecting anything', async ({ page }) => {
  await openGraph(page);
  const empty = await emptyPoint(page);
  expect(empty).not.toBeNull();
  const before = await page.evaluate(() => [window.__NV_PROBE__.read('neural').panX, window.__NV_PROBE__.read('neural').panY]);
  await page.mouse.move(empty.x, empty.y);
  await page.mouse.down();
  await page.mouse.move(empty.x + 40, empty.y + 25, { steps: 8 });
  await page.mouse.up();
  const after = await page.evaluate(() => [window.__NV_PROBE__.read('neural').panX, window.__NV_PROBE__.read('neural').panY]);
  expect(after[0] - before[0]).toBeGreaterThan(20);
  await expect(page.locator('#neuralCard')).toBeHidden();
});

/* A double press on empty ground frames the whole graph again and hands the camera back. */
test('a double press on empty ground frames the whole graph again', async ({ page }) => {
  await openGraph(page);
  const held = () => page.evaluate(() => window.__NV_PROBE__.read('neural').userCamera);
  await page.locator('#neuralCanvas').focus();
  await page.keyboard.press('+');
  await expect.poll(held).toBe(true);
  const empty = await emptyPoint(page);
  expect(empty).not.toBeNull();
  await page.mouse.dblclick(empty.x, empty.y);
  await expect.poll(held).toBe(false);
});

/* On the page a finger belongs to the page. What reaches the graph of a
 * one-finger drag before the page takes it over (the browser then cancels the
 * press) moves nothing, and a note says how to move the graph instead. */
test('a finger dragged on the page leaves the graph where it is and says how to move it', async ({ page }) => {
  await openGraph(page);
  const empty = await emptyPoint(page);
  expect(empty).not.toBeNull();
  const camera = () => page.evaluate(() => { const s = window.__NV_PROBE__.read('neural'); return [s.panX, s.panY]; });
  const before = await camera();
  await page.locator('#neuralCanvas').evaluate((canvas, at) => {
    const finger = (type, dx) => canvas.dispatchEvent(new PointerEvent(type, { pointerId: 7, pointerType: 'touch', isPrimary: true, clientX: at.x + dx, clientY: at.y, bubbles: true }));
    finger('pointerdown', 0);
    for (let step = 1; step <= 4; step += 1) finger('pointermove', step * 10);
    finger('pointercancel', 40);
  }, empty);
  expect(await camera()).toEqual(before);
  await expect(page.locator('#neuralGestureHint')).toBeVisible();
  await expect(page.locator('#neuralGestureHint')).toContainText('Two fingers move the graph');
});

test('the keyboard walks the graph and every step is announced', async ({ page }) => {
  await openGraph(page);
  await page.locator('#neuralCanvas').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#neuralCard')).toBeVisible();
  const first = await page.evaluate(() => window.__NV_PROBE__.read('neural').selected.id);
  expect(first).toBe('repo:current');

  for (const key of ['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp']) {
    await page.keyboard.press(key);
    const moved = await page.evaluate(() => window.__NV_PROBE__.read('neural').selected && window.__NV_PROBE__.read('neural').selected.id);
    if (moved && moved !== first) break;
  }
  const selected = await page.evaluate(() => window.__NV_PROBE__.read('neural').selected);
  expect(selected && selected.id).not.toBe(first);
  await expect(page.locator('#neuralLive')).toContainText(selected.label);

  await page.keyboard.press('Escape');
  await expect(page.locator('#neuralCard')).toBeHidden();
});

/* From the hub, each arrow goes the way it points -- to the nearest node that way -- and stays put only where nothing lies that way. */
test('each arrow key goes the way it points', async ({ page }) => {
  await openGraph(page);
  await page.locator('#neuralCanvas').focus();
  const ways = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] };
  let moved = 0;
  for (const [key, way] of Object.entries(ways)) {
    await page.keyboard.press('Escape');
    await page.keyboard.press('Enter');
    await expect.poll(() => page.evaluate(() => (window.__NV_PROBE__.read('neural').selected || {}).id)).toBe('repo:current');
    await page.keyboard.press(key);
    const step = await page.evaluate(([dx, dy]) => {
      const s = window.__NV_PROBE__.read('neural');
      const hub = s.nodes.find(n => n.type === 'repo');
      const along = n => (n.tx - hub.tx) * dx + (n.ty - hub.ty) * dy;
      return {
        id: s.selected && s.selected.id, along: s.selected ? along(s.selected) : 0,
        ahead: s.nodes.filter(n => n.visible && !n.folded && n !== hub && n.id !== hub.id && along(n) > 1).length
      };
    }, way);
    if (step.id === 'repo:current') { expect(step.ahead, `${key}: nothing lies that way`).toBe(0); continue; }
    expect(step.along, `${key} went that way`).toBeGreaterThan(1);
    moved += 1;
  }
  expect(moved).toBeGreaterThanOrEqual(2);
});

test('each group chip names a group on screen and lights it when pressed', async ({ page }) => {
  await openGraph(page);
  const panel = page.locator('#neuralStage');
  if (!(await page.locator('#neuralLegend').isVisible())) {
    /* On a phone the chips live in the enlarged view's panel, like the filters. */
    await page.locator('#neuralExpandBtn').click();
    if (!(await panel.evaluate(node => node.classList.contains('panel-open')))) await page.locator('#neuralPanelBtn').click();
  }
  const chips = page.locator('#neuralLegend .neural-chip');
  await expect(chips.first()).toBeVisible();
  const counts = await page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    const byType = {};
    for (const n of s.nodes) if (n.visible && n.type !== 'repo') byType[n.type] = (byType[n.type] || 0) + 1;
    return byType;
  });
  const chipTypes = await chips.evaluateAll(nodes => nodes.map(node => [node.dataset.neuralGroup, Number(node.querySelector('b').textContent)]));
  expect(Object.fromEntries(chipTypes)).toEqual(counts);

  const chip = chips.first();
  await chip.click();
  await expect(page.locator(`#neuralLegend .neural-chip[data-neural-group="${chipTypes[0][0]}"]`)).toHaveAttribute('aria-pressed', 'true');
  expect(await page.evaluate(() => window.__NV_PROBE__.read('neural').focusGroup)).toBe(chipTypes[0][0]);
});

test('pressing a panel header lights that group, and empty ground lets it go', async ({ page }) => {
  await openGraph(page);
  const header = await page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    const rect = document.getElementById('neuralCanvas').getBoundingClientRect();
    for (const panel of s.panels || []) {
      const x = rect.left + s.width / 2 + s.panX + (panel.x + panel.w / 2) * s.zoom;
      const y = rect.top + s.height / 2 + s.panY + (panel.y + 26) * s.zoom;
      if (y > 10 && y < window.innerHeight - 10 && document.elementFromPoint(x, y) === document.getElementById('neuralCanvas')) return { type: panel.type, x, y };
    }
    return null;
  });
  expect(header).not.toBeNull();
  await page.mouse.click(header.x, header.y);
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').focusGroup)).toBe(header.type);
  await expect(page.locator('#neuralCard')).toBeHidden();
  const empty = await emptyPoint(page);
  expect(empty).not.toBeNull();
  await page.mouse.click(empty.x, empty.y);
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').focusGroup)).toBeNull();
});

test('on a phone the card is a sheet over the page, not a strip inside the graph', async ({ page }) => {
  test.skip((page.viewportSize() || {}).width >= 720, 'the sheet is the narrow-screen form');
  await openGraph(page);
  const target = await nodePoint(page, n => n.type !== 'repo');
  expect(target).not.toBeNull();
  await page.mouse.click(target.x, target.y);
  const card = page.locator('#neuralCard');
  await expect(card).toBeVisible();
  await expect(card).toHaveClass(/is-sheet/);
  /* Measure where the sheet rests, not where its entrance starts: it slides
   * up 24px as it opens, and a slow machine can read it mid-slide. */
  await expect.poll(() => card.evaluate(el => el.getAnimations().filter(a => a.playState === 'running').length)).toBe(0);
  const box = await card.boundingBox();
  const viewport = page.viewportSize();
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(viewport.width + 1);
  expect(box.y + box.height).toBeLessThanOrEqual(viewport.height + 1);
  /* Escape closes it from anywhere, not only from inside the canvas. */
  await page.evaluate(() => document.activeElement && document.activeElement.blur());
  await page.keyboard.press('Escape');
  await expect(card).toBeHidden();
});

/* The card goes with the map. On a phone it is a sheet on the page's own
 * body, which no screen hides: it stayed over the next screen, and kept that
 * screen's floating actions hidden. The node stays chosen, so coming back
 * shows its card again. */
test('the card leaves with the map and comes back with it, on the node still chosen', async ({ page }) => {
  await openGraph(page);
  const target = await nodePoint(page, n => n.type !== 'repo');
  expect(target).not.toBeNull();
  await page.mouse.click(target.x, target.y);
  const card = page.locator('#neuralCard');
  await expect(card).toBeVisible();
  await expect(card).toContainText(target.label);
  const phone = (page.viewportSize() || {}).width < 720;
  if (phone) await expect(card).toHaveClass(/is-sheet/);

  /* The rail, the way a phone leaves with the card open: the sheet stands in the bottom bar's place. */
  await ui.rail(page, 'governance');
  await expect(page.locator('.main-pane')).toHaveAttribute('data-tab', 'governance');
  await expect(card).toBeHidden();
  await expect(page.locator('#neuralCard.is-sheet')).toHaveCount(0);

  /* On a phone the rail is a drawer: let it finish closing before it is opened again. */
  if (phone) await expect(page.locator('#navRail [data-rail="neural"]')).toBeHidden();
  await ui.rail(page, 'neural');
  await expect(page.locator('.main-pane')).toHaveAttribute('data-tab', 'neural');
  await expect(card).toBeVisible();
  await expect(card).toContainText(target.label);
  if (phone) {
    await expect(card).toHaveClass(/is-sheet/);
    await expect.poll(() => card.evaluate(el => el.getAnimations().filter(a => a.playState === 'running').length)).toBe(0);
    const box = await card.boundingBox();
    const viewport = page.viewportSize();
    expect(box.y + box.height).toBeLessThanOrEqual(viewport.height + 1);
  } else {
    expect(await card.evaluate(el => !!el.closest('#neuralStage'))).toBe(true);
  }
});

test('an opened group pages ten rows at a time, and a node on another page opens that page', async ({ page }) => {
  const refs = { defaultBranch: 'main', refs: [{ name: 'main', sha: 'c'.repeat(40), protected: false }], tags: [] };
  await openGraph(page, { runs: workflowRuns(14), refs });
  /* Enlarged, the whole stage is on screen, footer controls included. The
   * enlarged stage re-lays the graph for its new shape; wait for that. */
  await page.locator('#neuralExpandBtn').click();
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').width > window.innerWidth * .95)).toBe(true);
  /* The re-layout runs a moment after the resize settles. */
  await page.waitForTimeout(300);
  await expect.poll(() => page.evaluate(() => (window.__NV_PROBE__.read('neural').panels.find(p => p.type === 'workflow') || { members: [] }).members.length)).toBe(14);
  const read = () => page.evaluate(() => {
    const p = window.__NV_PROBE__.read('neural').panels.find(q => q.type === 'workflow');
    return { footer: p.footer, page: p.page, pages: p.pages, shown: p.shown.map(n => n.label), h: p.h };
  });
  expect((await read()).footer).toBe('more');
  await centrePanel(page, 'workflow');
  const more = await footerPoint(page, 'workflow', 60);
  await page.mouse.click(more.x, more.y);
  await expect.poll(async () => (await read()).pages).toBe(2);
  const first = await read();
  expect(first.shown).toHaveLength(10);
  /* Newest first: the runs keep the order the provider gave them. */
  expect(first.shown[0]).toBe('Pipeline 01');
  expect(first.shown[9]).toBe('Pipeline 10');
  await centrePanel(page, 'workflow');
  const next = await footerPoint(page, 'workflow', -26);
  await page.mouse.click(next.x, next.y);
  await expect.poll(async () => (await read()).page).toBe(1);
  const second = await read();
  expect(second.shown).toEqual(['Pipeline 11', 'Pipeline 12', 'Pipeline 13', 'Pipeline 14']);
  /* A short last page is as tall as the first, so nothing below it moves. */
  expect(second.h).toBe(first.h);
  await expect(page.locator('#neuralLive')).toContainText('11 to 14 of 14');

  /* A connection to a run on the other page turns to it. */
  await centrePanel(page, 'branch');
  const main = await nodePoint(page, n => n.id === 'branch:main');
  expect(main).not.toBeNull();
  await page.mouse.click(main.x, main.y);
  const link = page.locator('#neuralCard [data-neural-goto="workflow:702"]');
  await expect(link).toBeVisible();
  await link.click();
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').selected && window.__NV_PROBE__.read('neural').selected.id)).toBe('workflow:702');
  expect((await read()).page).toBe(0);

  /* Page Down turns the selected node's group, and the selection keeps its row. */
  await page.locator('#neuralCanvas').focus();
  await page.keyboard.press('PageDown');
  await expect.poll(async () => (await read()).page).toBe(1);
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').selected && window.__NV_PROBE__.read('neural').selected.label)).toBe('Pipeline 13');
  /* Page Up turns it back, the selection again keeping its row. */
  await page.keyboard.press('PageUp');
  await expect.poll(async () => (await read()).page).toBe(0);
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').selected && window.__NV_PROBE__.read('neural').selected.label)).toBe('Pipeline 03');
});

test('the eye hides a group from the graph and the list keeps it to bring back', async ({ page }) => {
  await openGraph(page);
  await openGroups(page);
  const visibleTypes = () => page.evaluate(() => window.__NV_PROBE__.read('neural').panels.map(p => p.type));
  const type = (await visibleTypes())[0];
  const eye = page.locator(`#neuralLegend [data-neural-toggle="${type}"]`);
  await expect(eye).toHaveAttribute('aria-pressed', 'true');
  await eye.click();
  await expect.poll(visibleTypes).not.toContain(type);
  expect(await page.evaluate(t => window.__NV_PROBE__.read('neural').nodes.some(n => n.type === t && n.visible), type)).toBe(false);
  await expect(page.locator(`#neuralLegend [data-neural-toggle="${type}"]`)).toHaveAttribute('aria-pressed', 'false');
  await expect(page.locator(`#neuralLegend .neural-group-row.is-hidden [data-neural-group="${type}"]`)).toBeVisible();
  /* Remembered in this browser: the page opened again keeps it hidden. */
  expect(await page.evaluate(() => JSON.parse(localStorage.getItem('nv_neural_hidden_groups')))).toEqual([type]);
  await page.reload();
  await page.locator('#neuralCanvas').waitFor({ state: 'visible' });
  /* The graph read again, with the hidden group's nodes in it but not shown. */
  await expect.poll(() => page.evaluate(t => (window.__NV_PROBE__.read('neural') || { nodes: [] }).nodes.some(n => n.type === t), type)).toBe(true);
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').panels.length)).toBeGreaterThan(0);
  expect(await visibleTypes()).not.toContain(type);
  expect(await page.evaluate(t => window.__NV_PROBE__.read('neural').nodes.some(n => n.type === t && n.visible), type)).toBe(false);
  await openGroups(page);
  await expect(page.locator(`#neuralLegend [data-neural-toggle="${type}"]`)).toHaveAttribute('aria-pressed', 'false');
  /* And "Show all" undoes it. */
  await page.locator('#neuralLegend [data-neural-groups="show"]').click();
  await expect.poll(visibleTypes).toContain(type);
  expect(await page.evaluate(() => localStorage.getItem('nv_neural_hidden_groups'))).toBeNull();
});

/* A node the reader chose can leave the graph: a branch deleted before the
 * next reading, or a group the reader hides. Its card goes with it, rather
 * than describing a node that is no longer on the stage. */
test('a refresh that no longer has the chosen node lets its card go', async ({ page }) => {
  const refs = { defaultBranch: 'main', refs: [{ name: 'main', sha: 'a'.repeat(40), protected: false }, { name: 'feature/gone', sha: 'c'.repeat(40), protected: false }], tags: [] };
  await openGraph(page, { refs });
  const target = await nodePoint(page, n => n.type === 'branch' && n.label === 'feature/gone');
  expect(target).not.toBeNull();
  await page.mouse.click(target.x, target.y);
  const card = page.locator('#neuralCard');
  await expect(card).toBeVisible();
  await expect(page.locator('#neuralCardTitle')).toHaveText('feature/gone');
  refs.refs = refs.refs.filter(ref => ref.name !== 'feature/gone');
  await page.locator('#neuralRefreshBtn').click();
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').nodes.some(n => n.label === 'feature/gone'))).toBe(false);
  await expect(card).toBeHidden();
  expect(await page.evaluate(() => window.__NV_PROBE__.read('neural').selected)).toBeNull();
});

test('hiding the chosen node\'s group lets its card go', async ({ page }) => {
  test.skip((page.viewportSize() || {}).width < 900, 'on a narrow screen the groups list is a panel over the graph');
  await openGraph(page);
  await openGroups(page);
  const target = await nodePoint(page, n => n.type !== 'repo');
  expect(target).not.toBeNull();
  await page.mouse.click(target.x, target.y);
  const card = page.locator('#neuralCard');
  await expect(card).toBeVisible();
  const type = await page.evaluate(() => window.__NV_PROBE__.read('neural').selected.type);
  await page.locator(`#neuralLegend [data-neural-toggle="${type}"]`).click();
  await expect(card).toBeHidden();
  expect(await page.evaluate(() => window.__NV_PROBE__.read('neural').selected)).toBeNull();
});

/* A node behind its group's "+ n more", chosen from a card's connections,
 * opens the group, so the card stands beside a row on the stage. */
test('a folded node chosen from a card opens its group', async ({ page }) => {
  const names = Array.from({ length: 12 }, (_, i) => `feature/${String(i).padStart(2, '0')}`);
  const refs = { defaultBranch: 'main', refs: [{ name: 'main', sha: 'a'.repeat(40), protected: false }, ...names.map(name => ({ name, sha: 'c'.repeat(40), protected: false }))], tags: [] };
  await openGraph(page, { refs });
  const folded = () => page.evaluate(() => window.__NV_PROBE__.read('neural').nodes.filter(n => n.type === 'branch' && n.folded).map(n => n.label));
  const behind = await folded();
  expect(behind.length).toBeGreaterThan(0);
  /* The hub's card, opened from the keyboard, lists its first eight connections; one of them is behind "+ n more". */
  await page.locator('#neuralCanvas').focus();
  await page.keyboard.press('Enter');
  const card = page.locator('#neuralCard');
  await expect(card).toBeVisible();
  const listed = await card.locator('.neural-card-links button b').allTextContents();
  const name = listed.find(label => behind.includes(label));
  expect(name, 'the hub card lists a folded branch').toBeTruthy();
  await card.locator('.neural-card-links button').filter({ has: page.getByText(name, { exact: true }) }).click();
  await expect(page.locator('#neuralCardTitle')).toHaveText(name);
  await expect.poll(() => page.evaluate(n => window.__NV_PROBE__.read('neural').nodes.find(x => x.label === n).folded, name)).toBe(false);
});

test('a repository with more branches than the graph holds says so', async ({ page }) => {
  const names = Array.from({ length: 80 }, (_, i) => `feature/${String(i).padStart(3, '0')}`);
  const refs = {
    defaultBranch: 'main',
    refs: [...names.map(name => ({ name, sha: 'a'.repeat(40) })), { name: 'main', sha: 'b'.repeat(40), protected: true }],
    tags: []
  };
  await openGraph(page, { refs });
  await expect.poll(() => page.evaluate(() => {
    const p = window.__NV_PROBE__.read('neural').panels.find(q => q.type === 'branch');
    return p ? [p.members.length, p.total] : null;
  })).toEqual([60, 81]);
  /* The default branch leads, however the provider sorted the list. */
  expect(await page.evaluate(() => window.__NV_PROBE__.read('neural').panels.find(q => q.type === 'branch').members[0].label)).toBe('main');
  await openGroups(page);
  await expect(page.locator('#neuralLegend [data-neural-group="branch"] small')).toHaveText('of 81');
});

test('a resting graph is not redrawn, and the effects layer never takes a press', async ({ page }) => {
  await openGraph(page);
  await page.locator('#neuralPlayBtn').click();
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').paused)).toBe(true);
  /* Let anything still easing finish, then watch. */
  await expect.poll(() => page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    return !s.camTarget && s.nodes.every(n => !n.visible || (Math.abs(n.tx - n.x) <= .25 && Math.abs(n.ty - n.y) <= .25 && (n.appear ?? 1) >= 1));
  })).toBe(true);
  await page.waitForTimeout(200);
  const before = await page.evaluate(() => window.__NV_PROBE__.read('neural').frames);
  await page.waitForTimeout(700);
  expect(await page.evaluate(() => window.__NV_PROBE__.read('neural').frames)).toBe(before);
  const fx = await page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    const r = document.getElementById('neuralCanvas').getBoundingClientRect();
    const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    return { pointer: getComputedStyle(document.getElementById('neuralFx')).pointerEvents, hitIsFx: hit && hit.id === 'neuralFx' };
  });
  expect(fx).toEqual({ pointer: 'none', hitIsFx: false });
});

test('zoomed in, a minimap shows the whole graph and moves the stage when pressed', async ({ page }) => {
  test.skip((page.viewportSize() || {}).width < 720, 'the minimap is for stages wide enough to hold it');
  await openGraph(page);
  await page.locator('#neuralExpandBtn').click();
  const minimap = page.locator('#neuralMinimap');
  for (let i = 0; i < 4; i++) await page.locator('#neuralZoomInBtn').click();
  await expect(minimap).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').camTarget)).toBeNull();
  const before = await page.evaluate(() => [window.__NV_PROBE__.read('neural').panX, window.__NV_PROBE__.read('neural').panY]);
  const box = await minimap.boundingBox();
  await page.mouse.click(box.x + 8, box.y + 8);
  const after = await page.evaluate(() => [window.__NV_PROBE__.read('neural').panX, window.__NV_PROBE__.read('neural').panY]);
  expect(after).not.toEqual(before);
  /* Back to the whole picture, the minimap has nothing to add and goes. */
  await page.locator('#neuralFitBtn').click();
  await expect(minimap).toBeHidden();
});

test('a search keeps the hub in view and selects the first match', async ({ page }) => {
  await openGraph(page, { runs: workflowRuns(14) });
  await page.locator('#neuralSearch').fill('Pipeline 12');
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').selected && window.__NV_PROBE__.read('neural').selected.id)).toBe('workflow:711');
  const state = await page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    return { hub: s.nodes.some(n => n.type === 'repo' && n.visible), others: s.nodes.filter(n => n.visible && n.type !== 'repo').map(n => n.label) };
  });
  expect(state).toEqual({ hub: true, others: ['Pipeline 12'] });
  await page.locator('#neuralSearch').fill('');
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').nodes.filter(n => n.visible && n.type === 'workflow').length)).toBe(14);
});

/* On a phone the card is a sheet over the lower part of the screen: a node chosen low on the stage is brought up above it. */
test('on a phone a node chosen low on the stage is brought up above the card', async ({ page }) => {
  test.skip((page.viewportSize() || {}).width >= 720, 'the card is a sheet on a phone');
  await openGraph(page);
  const low = await page.evaluate(() => {
    const s = window.__NV_PROBE__.read('neural');
    const canvas = document.getElementById('neuralCanvas');
    const rect = canvas.getBoundingClientRect();
    for (const node of s.nodes) {
      if (!node.visible || node.folded || node.type === 'repo') continue;
      const x = s.width / 2 + s.panX + node.x * s.zoom, y = s.height / 2 + s.panY + node.y * s.zoom;
      if (y < s.height * .55 || y > s.height - 24 || x < 24 || x > s.width - 24) continue;
      if (document.elementFromPoint(rect.left + x, rect.top + y) !== canvas) continue;
      return { id: node.id, x: rect.left + x, y: rect.top + y };
    }
    return null;
  });
  expect(low, 'a node in the lower part of the stage').not.toBeNull();
  await page.mouse.click(low.x, low.y);
  await expect.poll(() => page.evaluate(() => (window.__NV_PROBE__.read('neural').selected || {}).id)).toBe(low.id);
  await expect.poll(() => page.evaluate(() => window.__NV_PROBE__.read('neural').camTarget)).toBeNull();
  const at = await page.evaluate(id => {
    const s = window.__NV_PROBE__.read('neural');
    const node = s.nodes.find(n => n.id === id);
    return { x: s.width / 2 + s.panX + node.tx * s.zoom, y: s.height / 2 + s.panY + node.ty * s.zoom, width: s.width, height: s.height };
  }, low.id);
  expect(at.y).toBeLessThan(at.height * .42);
  expect(at.y).toBeGreaterThan(0);
  expect(at.x).toBeGreaterThan(at.width * .15);
  expect(at.x).toBeLessThan(at.width * .85);
});
