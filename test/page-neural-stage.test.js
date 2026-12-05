'use strict';

/*
 * The neural map's stage, asked directly (features/neural/neural-stage.ts) in
 * a stand-in browser: the stage as tall as the pane it scrolls in shows,
 * within its bounds; the canvases drawn at the screen's density; the page the
 * layout keeps a group on kept by the map, and the rows a folded group hides
 * marked; and a zoom by the wheel or a pinch holding the camera.
 */

const assert = require('assert');
const { createNeuralStage } = require('../apps/web/src/features/neural/neural-stage.ts');
const { createMapState } = require('../apps/web/src/features/neural/neural-map-state.ts');
const { addNode } = require('../apps/web/src/features/neural/graph-model.ts');
const { MAX_ROWS, PAGE_ROWS } = require('../apps/web/src/features/neural/graph-layout.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);

/* A canvas the size the page lays it out at, its backing store as the stage sets it. */
const canvas = (width, height) => ({ width: 0, height: 0, getBoundingClientRect: () => ({ width, height, left: 0, top: 0, right: width, bottom: height }) });

/*
 * The stage over a stand-in page: a pane of the given height that scrolls or
 * not, the workspace whose stage height the stage sets, a body that is
 * enlarged or not, and a screen of the given density.
 */
function stage({ pane = 700, scrolls = true, expanded = false, dpr = 1, size = [400, 300] } = {}) {
  const props = new Map();
  const workspace = { style: { setProperty: (name, value) => props.set(name, value), removeProperty: name => props.delete(name), getPropertyValue: name => props.get(name) || '' } };
  const paneElement = { clientHeight: pane };
  globalThis.document = {
    visibilityState: 'visible',
    getElementById: id => (id === 'tab-neural' ? paneElement : null),
    querySelector: selector => (selector === '.neural-workspace' ? workspace : null),
    body: { classList: { contains: name => expanded && name === 'neural-stage-expanded' } }
  };
  globalThis.window = { devicePixelRatio: dpr, innerWidth: 1280, innerHeight: 800, matchMedia: () => ({ matches: true }) };
  globalThis.getComputedStyle = () => ({ overflowY: scrolls ? 'auto' : 'visible' });
  globalThis.requestAnimationFrame = () => 1;
  globalThis.cancelAnimationFrame = () => {};
  const map = createMapState(0);
  map.fitPending = false;
  map.canvas = canvas(...size); map.fx = canvas(...size); map.field = canvas(...size);
  const ctx = {
    map,
    page: { state: { settings: { motion: false } } },
    groups: { savedPlacements: () => ({}) },
    view: { renderLegend() {} }
  };
  const api = createNeuralStage(ctx, { bindControls() {} });
  ctx.stage = api;
  return { api, map, props };
}

/* A hub and a group of branches, every one of them in the graph. */
function branches(map, count) {
  const nodes = new Map();
  addNode(nodes, 'repo:o/r', 'repo', 'o/r');
  for (let i = 0; i < count; i += 1) addNode(nodes, `branch:${i}`, 'branch', `feature/${String(i).padStart(3, '0')}`);
  map.nodes = [...nodes.values()].map(node => Object.assign(node, { visible: true, inScope: true }));
  return map.nodes.filter(node => node.type === 'branch');
}

check('the stage is as tall as the pane it scrolls in shows, within 420 and 860 pixels', () => {
  for (const [pane, height] of [[700, '680px'], [300, '420px'], [2000, '860px']]) {
    const s = stage({ pane });
    s.api.resize();
    assert.strictEqual(s.props.get('--neural-stage-h'), height, `a pane ${pane} pixels high`);
  }
  for (const options of [{ scrolls: false }, { expanded: true }]) {
    const s = stage(options);
    s.props.set('--neural-stage-h', '500px');
    s.api.resize();
    assert.strictEqual(s.props.has('--neural-stage-h'), false, `the stage takes no height of its own ${JSON.stringify(options)}`);
  }
});

check('the canvases are drawn at the screen\'s density, up to two device pixels a point', () => {
  for (const [dpr, wanted] of [[1, [400, 300]], [1.5, [600, 450]], [2.75, [800, 600]]]) {
    const s = stage({ dpr });
    s.api.resize();
    for (const layer of [s.map.canvas, s.map.fx, s.map.field]) assert.deepStrictEqual([layer.width, layer.height], wanted, `a screen of ${dpr} device pixels a point`);
    assert.strictEqual(s.map.dpr, Math.min(dpr, 2));
  }
});

check('a folded group marks the rows it hides; the page an opened group shows is the page the map keeps', () => {
  const s = stage();
  s.api.resize();
  const rows = branches(s.map, 25);
  s.api.layoutGraph();
  assert.strictEqual(rows.filter(node => !node.folded).length, MAX_ROWS - 1, 'a folded group shows its first rows and its footer');
  assert(rows.slice(MAX_ROWS - 1).every(node => node.folded));
  s.map.expandedGroups.add('branch');
  s.map.groupPages.set('branch', 7);
  s.api.layoutGraph();
  const last = Math.ceil(rows.length / PAGE_ROWS) - 1;
  assert.strictEqual(s.map.groupPages.get('branch'), last, 'a page past the end is kept as the last one shown');
  assert.strictEqual(rows.filter(node => !node.folded).length, rows.length - last * PAGE_ROWS);
});

check('a zoom by the wheel or a pinch holds the camera, as a zoom control does', () => {
  const s = stage();
  s.api.resize();
  assert.strictEqual(s.map.userCamera, false);
  s.api.zoomAt(200, 150, s.map.zoom * 1.5);
  assert.strictEqual(s.map.userCamera, true);
  const zoomed = stage();
  zoomed.api.zoomBy(1.25);
  assert.strictEqual(zoomed.map.userCamera, true);
  assert(zoomed.map.camTarget && zoomed.map.camTarget.zoom > zoomed.map.zoom, 'a zoom control sends the camera in');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page neural stage: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
