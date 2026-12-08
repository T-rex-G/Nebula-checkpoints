'use strict';
const assert = require('node:assert/strict');
const { loadsInShell } = require('./helpers/web-shell');
const fs = require('node:fs');
const path = require('node:path');
const { createLightWaves, DRAWS_A_SECOND, HOLD_MS, WATCHED_DRAWS } = require('../apps/web/src/visualizations/light-waves.ts');

function events(target = {}) {
  const listeners = new Map();
  /* How each listener asked to be called: captured or not, passive or not. */
  const asked = new Map();
  return Object.assign(target, {
    addEventListener(name, callback, options) { listeners.set(name, callback); asked.set(name, options || null); },
    removeEventListener(name) { listeners.delete(name); },
    fire(name) { if (listeners.has(name)) listeners.get(name)(); },
    listeners, asked
  });
}
function harness() {
  const frames = new Map();
  let id = 0;
  let paints = 0;
  let now = 0;
  /* The ribbon's colours, as the latest paint laid them along its length. */
  let stops = [];
  const observers = [];
  const doc = events({ documentElement: { dataset: { theme: 'light', motion: 'on' } }, hidden: false });
  const media = events({ matches: false });
  const connection = events({ saveData: false });
  const rect = { width: 1280, height: 800 };
  const ctx = {
    setTransform() {}, clearRect() { paints++; }, beginPath() {}, moveTo() {}, lineTo() {}, stroke() {},
    createLinearGradient() { stops = []; return { addColorStop(at, colour) { stops.push(colour); } }; }
  };
  const canvas = { dataset: {}, getContext: () => ctx, getBoundingClientRect: () => rect };
  const env = events({ document: doc, navigator: { connection }, devicePixelRatio: 3,
    performance: { now: () => now },
    matchMedia: () => media,
    requestAnimationFrame(callback) { frames.set(++id, callback); return id; },
    cancelAnimationFrame(frame) { frames.delete(frame); },
    MutationObserver: class {
      constructor(callback) { this.callback = callback; this.connected = true; observers.push(this); }
      observe() {}
      disconnect() { this.connected = false; }
    }
  });
  const api = createLightWaves(canvas, env);
  return { api, env, doc, media, connection, canvas, rect, frames, observers,
    paints: () => paints, stops: () => stops,
    /* One frame, this many milliseconds after the last: seventy by default, so that every frame is due a draw. */
    tick(step = 70) { now += step; const pending = [...frames.values()]; frames.clear(); pending.forEach(callback => callback(now)); },
    draws: () => api.state().draws,
    change() { observers.filter(o => o.connected).forEach(o => o.callback()); }
  };
}

const h = harness();
assert.equal(h.canvas.dataset.orientation, 'horizontal');
assert.equal(h.canvas.width, 1920, 'pixel density must be capped even on a 3x screen');
const initial = h.api.state().phase;
h.tick(); h.tick();
assert(h.api.state().phase > initial, 'enabled motion advances the drawing');
assert.equal(h.frames.size, 1, 'there is exactly one animation loop');
h.doc.documentElement.dataset.motion = 'off'; h.change();
const paused = h.api.state().phase;
const pausedPaints = h.paints();
h.tick(); h.tick();
assert.equal(h.api.state().phase, paused);
assert.equal(h.paints(), pausedPaints, 'stop means no repaint work, not just a frozen clock');
assert.equal(h.frames.size, 0);
assert.equal(h.canvas.dataset.waveState, 'still');
h.rect.width = 393; h.rect.height = 851; h.env.fire('resize');
assert.equal(h.canvas.dataset.orientation, 'vertical');
assert.equal(h.api.state().phase, paused, 'a stopped portrait resize keeps the same phase');
h.doc.documentElement.dataset.motion = 'on'; h.change(); h.change();
assert.equal(h.frames.size, 1, 'repeated settings changes cannot multiply the loop');
h.tick(); h.tick();
assert(h.api.state().phase > paused);
h.media.matches = true; h.media.fire('change');
assert.equal(h.frames.size, 0, 'OS reduced motion wins even with the in-app checkbox checked');
h.media.matches = false; h.media.fire('change');
assert.equal(h.frames.size, 1);
h.doc.hidden = true; h.doc.fire('visibilitychange');
assert.equal(h.frames.size, 0, 'hidden tabs spend no frames');
h.doc.hidden = false; h.doc.fire('visibilitychange');
assert.equal(h.frames.size, 1);
/* The waves are the ground's in both appearances: graphite on the light one, platinum on the dark. */
const graphite = colours => colours.length === 5 && colours.every(colour => /^rgba\(10,10,10,/.test(colour));
const platinum = colours => colours.length === 5 && colours.every(colour => /^rgba\(255,255,255,/.test(colour));
assert(graphite(h.stops()), 'on the light ground the ribbon is inked');
assert.deepEqual([h.stops()[0], h.stops()[4]], ['rgba(10,10,10,0)', 'rgba(10,10,10,0)'], 'and fades to nothing at both ends');
h.doc.documentElement.dataset.theme = 'dark'; h.change();
assert.equal(h.frames.size, 1, 'the dark ground keeps its waves moving');
assert.equal(h.canvas.dataset.waveState, 'running');
assert(platinum(h.stops()), 'and draws them in light');
h.doc.documentElement.dataset.motion = 'off'; h.change();
const stillPaints = h.paints();
h.doc.documentElement.dataset.theme = 'light'; h.change();
assert.equal(h.paints(), stillPaints + 1, 'a held ribbon is repainted once for the new appearance');
assert(graphite(h.stops()), 'in that appearance\'s ink');
assert.equal(h.frames.size, 0, 'and stays held');
h.doc.documentElement.dataset.motion = 'on'; h.change();
assert.equal(h.frames.size, 1);
h.connection.saveData = true; h.connection.fire('change');
assert.equal(h.frames.size, 0, 'Save-Data receives a composed still');
h.connection.saveData = false; h.connection.fire('change');
h.env.fire('pagehide');
assert.equal(h.frames.size, 0);
h.env.fire('pageshow');
assert.equal(h.frames.size, 1, 'a back/forward cache restore resumes correctly');
/*
 * What the ribbon costs the reader. It is drawn fifteen times a second on a
 * screen that shows sixty frames, and not at all while the page is being
 * moved: a scroll, a wheel, a touch or a key holds it still, the loop waiting
 * a frame at a time, and it goes on from where it stood a moment after.
 */
{
  const before = h.draws();
  for (let frame = 0; frame < 60; frame += 1) h.tick(1000 / 60);
  const drawn = h.draws() - before;
  assert(Math.abs(drawn - DRAWS_A_SECOND) <= 1, `a second of sixty frames drew the ribbon ${drawn} times`);
  assert.equal(DRAWS_A_SECOND, 15);
  for (const move of ['scroll', 'wheel', 'touchmove', 'keydown']) {
    assert.deepEqual(h.env.asked.get(move), { capture: true, passive: true }, `${move} is heard wherever it happens, and stops nothing`);
    h.tick(); h.tick();
    const standing = { draws: h.draws(), phase: h.api.state().phase };
    h.env.fire(move);
    for (let elapsed = 0; elapsed + 20 < HOLD_MS; elapsed += 20) h.tick(20);
    assert.equal(h.draws(), standing.draws, `the ribbon was redrawn while the page moved (${move})`);
    assert.equal(h.api.state().phase, standing.phase);
    assert.equal(h.frames.size, 1, 'held, the loop is still one loop');
    assert.equal(h.canvas.dataset.waveState, 'running', 'and the waves are still said to run');
    /* The page stops moving: the ribbon goes on from where it stood, with no jump for the time it was held. */
    h.tick(40); h.tick(70); h.tick(70);
    assert(h.draws() > standing.draws, `the ribbon did not go on after ${move}`);
    const step = h.api.state().phase - standing.phase;
    assert(step > 0 && step <= 3 * 100 * 0.00024 + 1e-9, `the ribbon jumped ${step} after being held`);
  }
  /* A page moved again before the hold has run out is held from the later move. */
  h.tick(); h.tick();
  const again = h.draws();
  h.env.fire('scroll');
  h.tick(HOLD_MS - 20);
  h.env.fire('scroll');
  h.tick(HOLD_MS - 20);
  assert.equal(h.draws(), again, 'a second move did not extend the hold');
}
/*
 * A screen the ribbon is too much for. Frames arrive as the screen makes
 * them; the one after a draw arrives as late as that draw made it. Where
 * that is late two times in three and the frames between draws are on time,
 * the ribbon stops and stands still, and is given another go when the page
 * is next shown. A page late on every frame is busy with something else.
 */
{
  /* Frames for this many draws: each arrives `between` after the last, or `afterDraw` when the last one drew the ribbon. */
  const run = (w, draws, cost) => {
    let next = cost.between;
    for (const end = w.draws() + draws; w.draws() < end && w.frames.size;) {
      const before = w.draws();
      w.tick(next);
      next = w.draws() > before ? (typeof cost.afterDraw === 'function' ? cost.afterDraw(w.draws()) : cost.afterDraw) : cost.between;
    }
  };
  const fresh = () => { const w = harness(); w.tick(); w.tick(); return w; };

  const able = fresh();
  run(able, WATCHED_DRAWS * 4, { between: 1000 / 60, afterDraw: 1000 / 60 });
  assert.deepEqual([able.api.state().tooMuch, able.canvas.dataset.waveState, able.frames.size], [false, 'running', 1], 'a screen that keeps its frames keeps its waves');
  /* Half the screen's rate, as a battery saver gives: late by one frame is not late. */
  run(able, WATCHED_DRAWS * 2, { between: 1000 / 30, afterDraw: 1000 / 30 });
  assert.equal(able.api.state().tooMuch, false, 'thirty frames a second is a screen\'s choice, not the ribbon\'s cost');

  const unable = fresh();
  run(unable, WATCHED_DRAWS + 2, { between: 1000 / 60, afterDraw: 60 });
  assert.deepEqual([unable.api.state().tooMuch, unable.canvas.dataset.waveState, unable.frames.size], [true, 'still', 0], 'the ribbon went on though each draw made the next frame late');
  const stood = unable.draws();
  unable.tick(); unable.tick();
  assert.equal(unable.draws(), stood, 'stopped, it is not drawn again');
  /* Shown again, it is given another go, and judged afresh. */
  unable.doc.hidden = true; unable.doc.fire('visibilitychange');
  assert.equal(unable.api.state().tooMuch, true, 'a page hidden is not a page shown');
  unable.doc.hidden = false; unable.doc.fire('visibilitychange');
  assert.deepEqual([unable.api.state().tooMuch, unable.canvas.dataset.waveState, unable.frames.size], [false, 'running', 1]);
  run(unable, WATCHED_DRAWS + 2, { between: 1000 / 60, afterDraw: 60 });
  assert.equal(unable.canvas.dataset.waveState, 'still');
  unable.env.fire('pageshow');
  assert.deepEqual([unable.api.state().tooMuch, unable.canvas.dataset.waveState], [false, 'running'], 'a page restored is shown again');
  /* And so is one whose reader changes the appearance or a motion setting: each asks for the waves again. */
  const stopped = () => { run(unable, WATCHED_DRAWS + 2, { between: 1000 / 60, afterDraw: 60 }); assert.equal(unable.canvas.dataset.waveState, 'still'); };
  stopped();
  unable.doc.documentElement.dataset.theme = 'dark'; unable.change();
  assert.deepEqual([unable.api.state().tooMuch, unable.canvas.dataset.waveState], [false, 'running'], 'a change of appearance asks for the waves again');
  stopped();
  unable.media.fire('change');
  assert.deepEqual([unable.api.state().tooMuch, unable.canvas.dataset.waveState], [false, 'running'], 'so does the device\'s motion preference');
  stopped();
  unable.connection.fire('change');
  assert.deepEqual([unable.api.state().tooMuch, unable.canvas.dataset.waveState], [false, 'running'], 'and its data saving');
  /* A window resized is not asking for anything. */
  stopped();
  unable.rect.width = 1000; unable.env.fire('resize');
  assert.deepEqual([unable.api.state().tooMuch, unable.canvas.dataset.waveState], [true, 'still'], 'a resize set the ribbon going again');

  /* One frame dropped after each draw, on a screen of sixty: the ribbon costs more than a frame, and stops. */
  const dropping = fresh();
  run(dropping, WATCHED_DRAWS + 2, { between: 1000 / 60, afterDraw: 2000 / 60 });
  assert.deepEqual([dropping.api.state().tooMuch, dropping.canvas.dataset.waveState], [true, 'still'], 'the ribbon went on though it cost a frame each time');
  dropping.api.destroy();
  /* On a screen of a hundred and twenty a draw that costs one of its frames is still on time. */
  const fast = fresh();
  run(fast, WATCHED_DRAWS * 3, { between: 1000 / 120, afterDraw: 2000 / 120 });
  assert.equal(fast.api.state().tooMuch, false, 'a draw inside a sixtieth of a second was called late');
  fast.api.destroy();

  /*
   * A draw that takes longer than the time between two draws: every frame would be due one, and none would be left to
   * compare with. The ribbon rests a frame after each draw, the rested frame comes on time, and the ribbon stops.
   */
  const crushed = fresh();
  const drawnBefore = crushed.draws();
  let frames = 0;
  for (let late = false; frames < 400 && crushed.frames.size; frames += 1) {
    const before = crushed.draws();
    crushed.tick(late ? 90 : 1000 / 60);
    late = crushed.draws() > before;
  }
  assert.deepEqual([crushed.api.state().tooMuch, crushed.canvas.dataset.waveState], [true, 'still'], 'a ribbon that cost more than its own cadence went on');
  assert(crushed.draws() - drawnBefore <= WATCHED_DRAWS + 1 && frames <= WATCHED_DRAWS * 2 + 4, `it took ${crushed.draws() - drawnBefore} draws and ${frames} frames to stop`);
  crushed.api.destroy();

  /* Late one time in two is under two in three. */
  const uneven = fresh();
  run(uneven, WATCHED_DRAWS * 3, { between: 1000 / 60, afterDraw: draw => (draw % 2 ? 60 : 1000 / 60) });
  assert.equal(uneven.api.state().tooMuch, false, 'the ribbon was stopped for being late one time in two');

  /* Every frame late: the page is busy, and the ribbon is not what makes it so. */
  const busy = fresh();
  run(busy, WATCHED_DRAWS * 3, { between: 60, afterDraw: 60 });
  assert.deepEqual([busy.api.state().tooMuch, busy.canvas.dataset.waveState], [false, 'running'], 'a busy page\'s lateness was put on the ribbon');

  /*
   * Frames while the page is moved are not the ribbon's. The reader scrolls
   * just after each draw, and the scroll's own work makes that frame late:
   * time after time, and the ribbon is not stopped for it.
   */
  const moved = fresh();
  for (let scroll = 0; scroll < WATCHED_DRAWS + 5; scroll += 1) {
    run(moved, 1, { between: 1000 / 60, afterDraw: 1000 / 60 });
    moved.env.fire('scroll');
    moved.tick(60);
    for (let elapsed = 60; elapsed + 20 < HOLD_MS; elapsed += 20) moved.tick(20);
  }
  assert(moved.draws() >= WATCHED_DRAWS + 5 && moved.draws() <= WATCHED_DRAWS + 8, 'the ribbon was drawn once for each scroll, so each scroll followed a draw');
  assert.deepEqual([moved.api.state().tooMuch, moved.canvas.dataset.waveState], [false, 'running'], 'a scroll\'s late frames were put on the ribbon');
  for (const w of [able, unable, uneven, busy, moved]) w.api.destroy();
}
h.api.destroy(); h.api.destroy();
assert.equal(h.frames.size, 0);
assert.equal(h.env.listeners.size, 0);
assert.equal(h.doc.listeners.size, 0);
assert.equal(h.media.listeners.size, 0);
assert(h.observers.every(o => !o.connected));
assert.equal(createLightWaves({ getContext: () => null }, h.env).state().available, false);

const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'apps/web/index.html'), 'utf8');
assert.match(html, /<canvas[^>]+id="lightWaves"[^>]+aria-hidden="true"/,
  'the actual page must mount the decorative canvas');
assert(loadsInShell('apps/web/src/visualizations/light-waves.ts'), 'the light waves are part of the page and therefore of its precached entry');
console.log('light waves lifecycle, motion, cadence, hold, cost, orientation and delivery tests passed');
