'use strict';

/*
 * Four node types were moved from a typed character to a drawn mark, and the
 * node builder was left copying only the character. Those four then reached the
 * canvas with no mark and no glyph, and `fillText(undefined)` paints the word
 * "undefined" in the middle of the node -- on the repository itself, which is
 * the largest node on the screen.
 *
 * The defect needed both halves to be wrong: every style must offer something
 * to draw, and the builder must carry whichever one the style offers. Both are
 * the graph model's now (features/neural/graph-model.ts), asked in
 * test/neural-graph-model.test.js. The canvas's half is asked here of the
 * drawing itself (features/neural/graph-renderer.ts), on a recording canvas.
 */

const assert = require('assert');
const { recordingCanvas, RecordedPath } = require('./helpers/recording-canvas');
const { addNode } = require('../apps/web/src/features/neural/graph-model.ts');
const { PALETTE, hexAlpha } = require('../apps/web/src/features/neural/graph-paint.ts');
const { drawNode, drawHub, drawAnimated } = require('../apps/web/src/features/neural/graph-renderer.ts');

const scene = (nodes, extra = {}) => ({
  width: 800, height: 600, dpr: 1, zoom: 1, panX: 0, panY: 0, nodes, edges: [], panels: [], panelByType: new Map(),
  layoutMode: 'split', selected: null, hover: null, focusGroup: null, highlightNodes: new Set(), highlightEdges: new Set(),
  interacting: false, ...extra
});
const node = (type, extra = {}) => {
  const map = new Map();
  return { ...addNode(map, `${type}:1`, type, `${type} one`), ...extra };
};

/* ---- The canvas never paints an absent glyph ----------------------------------------- */
{
  /* Without Path2D no icon can be drawn: the node falls back to its mark, then its letter. */
  delete globalThis.Path2D;
  const colors = PALETTE;
  const bare = recordingCanvas();
  drawNode(bare.ctx, scene([]), node('commit', { glyph: undefined, mark: undefined }), false, colors);
  assert.deepStrictEqual(bare.named('fillText'), [], 'an absent glyph must not be passed to fillText');
  assert.ok(bare.named('arc').length > 0, 'and the node is still drawn');

  const letter = recordingCanvas();
  drawNode(letter.ctx, scene([]), node('commit', { glyph: 'C', mark: undefined }), false, colors);
  assert.deepStrictEqual(letter.named('fillText').map(entry => entry.args[0]), ['C'], 'a glyph is set as its letter');

  const marked = recordingCanvas();
  drawNode(marked.ctx, scene([]), node('snapshot', { glyph: undefined, mark: 'restore' }), false, colors);
  assert.deepStrictEqual(marked.named('fillText'), [], 'a drawn mark sets no letter');
  assert.ok(marked.named('lineTo').length >= 2, 'it is drawn as a path');
}

/*
 * ---- Translucent ink -------------------------------------------------------------------
 * The pager's "next" button painted as a filled disc with its chevron gone:
 * a colour handed over as an rgb() string came back from the translucency
 * helper unchanged, so the button's "faint" fill was the chevron's own solid
 * colour. Ink takes the alpha it is asked for in whatever form it arrives.
 */
assert.strictEqual(hexAlpha('rgb(76, 29, 149)', 0.1), 'rgba(76,29,149,0.1)', 'rgb() ink must take the requested alpha');
assert.strictEqual(hexAlpha('rgba(10,20,30,.9)', 0.25), 'rgba(10,20,30,0.25)', 'rgba() ink must take the requested alpha');
assert.strictEqual(hexAlpha('#2563EB', 0.5), 'rgba(37,99,235,0.5)');
assert.strictEqual(hexAlpha('#abc', 1), 'rgba(170,187,204,1)');

/*
 * ---- The hub is the product's mark, in graphite and silver ------------------------------
 * It was once drawn under a blue halo, with a pale blue rim and a white-and-blue
 * N -- read on a phone as layers stacked on the node. Nothing in it carries a
 * hue: every colour the hub is drawn in is a grey.
 */
const channels = colour => {
  const text = String(colour).toLowerCase().replace(/\s/g, '');
  const rgb = /^rgba?\((\d+),(\d+),(\d+)/.exec(text);
  if (rgb) return rgb.slice(1, 4).map(Number);
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/.exec(text);
  if (!hex) return null;
  const full = hex[1].length === 3 ? hex[1].split('').map(c => c + c).join('') : hex[1];
  return [0, 2, 4].map(at => parseInt(full.slice(at, at + 2), 16));
};
const grey = colour => { const c = channels(colour); return Boolean(c) && c[0] === c[1] && c[1] === c[2]; };
assert.deepStrictEqual(['#4d4d4d', '#FFF', 'rgba(10, 10, 10, .4)', 'rgb(237,237,237)'].map(grey), [true, true, true, true]);
assert.deepStrictEqual(['#818cf8', '#8B5CF6', 'rgba(96,165,250,.3)', 'rgb(11,10,10)', 'teal', ''].map(grey), [false, false, false, false, false, false], 'a tint is not a grey, and neither is a colour that cannot be read');
globalThis.Path2D = RecordedPath;
for (const colors of [PALETTE]) {
  for (const active of [false, true]) {
    const hub = node('repo');
    const canvas = recordingCanvas();
    drawHub(canvas.ctx, scene([hub], active ? { selected: hub } : {}), hub, colors, false);
    /* The mark itself: everything drawn before the repository's name is set. */
    const label = canvas.calls.findIndex(entry => entry.set === 'font');
    const colours = canvas.calls.slice(0, label).flatMap(entry => {
      if (entry.set === 'fillStyle' || entry.set === 'strokeStyle' || entry.set === 'shadowColor') {
        return typeof entry.value === 'string' ? [entry.value] : entry.value && entry.value.stops ? entry.value.stops.map(stop => stop[1]) : [];
      }
      return [];
    });
    assert.ok(colours.length >= 8, 'the halo, the orb, its rim and the mark are drawn');
    for (const colour of colours) assert.ok(grey(colour) || colour === 'transparent', `the hub paints ${colour}`);
    assert.strictEqual(canvas.named('fill').filter(entry => entry.args[0] instanceof RecordedPath).length, 4, 'the mark is its four plates');
  }
}
for (const colors of [PALETTE]) {
  for (const key of ['halo', 'orb', 'glow', 'rim', 'rimOn', 'arc', 'arcOuter', 'light', 'deep', 'label']) {
    assert.ok(colors.hub[key], `the palette must say how its hub's ${key} is drawn`);
  }
  for (const value of JSON.stringify(colors.hub).match(/#[0-9a-f]{3,6}\b|rgba?\([^)]*\)/gi)) assert.ok(grey(value), `the hub tone holds ${value}`);
  /* And its turning arcs. */
  const hub = node('repo');
  const canvas = recordingCanvas();
  drawAnimated(canvas.ctx, scene([hub]), 1234, colors, null, hub, { minX: -1e4, minY: -1e4, maxX: 1e4, maxY: 1e4 }, true);
  const arcs = canvas.written('strokeStyle');
  assert.ok(arcs.length >= 2, 'the arcs are drawn');
  for (const colour of arcs) assert.ok(grey(colour), `the hub's turning arcs are ${colour}`);
}
delete globalThis.Path2D;

console.log('neural node mark tests passed');
