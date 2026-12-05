'use strict';

/*
 * A detail brought into view, asked directly (components/reveal.ts): a tall
 * one to its top and a short one just into view, smoothly unless motion is
 * off; a reveal asked for again replacing the one before it; once the
 * scrolling has been quiet, a head left out of view -- of the screen or of
 * a pane that scrolls -- brought to the top at once and looked at again
 * after the next quiet spell, until a look finds it in view; not when the
 * reader took the scroll in hand meanwhile, nor for a detail put away; and
 * the watch ended, with a last look, however long the scrolling goes on.
 */

const assert = require('assert');
const { createReveal, wholeInView, TALL, QUIET_MS, LONGEST_MS, TAKEN } = require('../apps/web/src/components/reveal.ts');

/* A page of frames, timers and listeners run by hand, and elements whose place on screen is set by the check. */
function page({ smooth = true, height = 800 } = {}) {
  let next = 1;
  const frames = new Map();
  const timers = new Map();
  const listeners = new Map();
  const log = [];
  let now = 0;
  const deps = {
    frame: run => { const id = next++; frames.set(id, run); return id; },
    cancelFrame: id => frames.delete(id),
    later: (run, ms) => { const id = next++; timers.set(id, { run, at: now + ms }); return id; },
    cancelLater: id => timers.delete(id),
    listen: (type, handler) => {
      const set = listeners.get(type) || new Set();
      set.add(handler);
      listeners.set(type, set);
      return () => set.delete(handler);
    },
    smooth: () => smooth,
    viewportHeight: () => height,
    scrolls: el => !!el.scrolls
  };
  const element = (rect, extra = {}) => ({
    rect,
    parentElement: null,
    isConnected: true,
    hidden: false,
    getBoundingClientRect() { return { top: this.rect.top, bottom: this.rect.bottom, height: this.rect.bottom - this.rect.top }; },
    ...extra
  });
  const detail = ({ top = 100, bottom = 300, headTop = top, scrolled = null } = {}) => {
    const pane = scrolled ? element(scrolled, { scrolls: true }) : null;
    const box = element({ top, bottom });
    const head = element({ top: headTop, bottom: headTop + 30 });
    head.parentElement = box;
    box.parentElement = pane;
    box.querySelector = selector => (selector === '.detail-head' ? head : null);
    box.firstElementChild = head;
    box.scrollIntoView = options => log.push(['scroll', options.behavior, options.block]);
    return { box, head, pane };
  };
  const runFrames = () => { const due = [...frames.values()]; frames.clear(); for (const run of due) run(); };
  const advance = ms => {
    const end = now + ms;
    for (;;) {
      const due = [...timers.entries()].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      timers.delete(due[0]);
      now = due[1].at;
      due[1].run();
    }
    now = end;
  };
  const fire = type => { for (const handler of [...(listeners.get(type) || [])]) handler(); };
  const listening = () => [...listeners.values()].reduce((n, set) => n + set.size, 0);
  return { deps, reveal: createReveal(deps), detail, runFrames, advance, fire, log, listening, frames, timers };
}

const checks = [];
const check = (name, run) => checks.push([name, run]);

check('a tall detail is brought to its top, a short one just into view, smoothly unless motion is off', () => {
  assert.strictEqual(TALL, 0.6);
  const p = page();
  const tall = p.detail({ top: 0, bottom: 481 });
  p.reveal(tall.box);
  assert.deepStrictEqual(p.log, [], 'nothing before the next frame');
  p.runFrames();
  assert.deepStrictEqual(p.log, [['scroll', 'smooth', 'start']]);
  const short = p.detail({ top: 0, bottom: 480 });
  p.reveal(short.box);
  p.runFrames();
  assert.deepStrictEqual(p.log[1], ['scroll', 'smooth', 'nearest'], 'as tall as three fifths of the screen is not tall');
  const still = page({ smooth: false });
  still.reveal(still.detail().box);
  still.runFrames();
  assert.deepStrictEqual(still.log, [['scroll', 'auto', 'nearest']]);
});

check('a reveal asked for again replaces the one before it: only the latest is scrolled to, and only its waiting goes on', () => {
  const p = page();
  const first = p.detail();
  const second = p.detail();
  p.reveal(first.box);
  p.reveal(second.box);
  p.runFrames();
  assert.strictEqual(p.log.length, 1, 'the first never scrolls');
  const listening = p.listening();
  assert.strictEqual(listening, 1 + TAKEN.length, 'one wait: scrolling, and each way a reader takes the scroll');
  p.reveal(first.box);
  assert.deepStrictEqual([p.listening(), p.timers.size], [0, 0], 'a new reveal ends the wait of the one before, timers and all');
  p.runFrames();
  assert.strictEqual(p.listening(), listening);
  p.advance(QUIET_MS);
  assert.strictEqual(p.listening(), 0, 'and the wait ends once the scrolling has stopped');
  assert.strictEqual(p.timers.size, 0, 'with nothing left to run');
});

check('once the scrolling has been quiet, a head left out of view is brought to the top at once, and looked at again until it is in view', () => {
  const p = page();
  const { box, head } = p.detail();
  p.reveal(box);
  p.runFrames();
  head.rect = { top: -129, bottom: -93 };
  p.advance(QUIET_MS - 1);
  p.fire('scroll');
  p.advance(QUIET_MS - 1);
  assert.strictEqual(p.log.length, 1, 'not while it still scrolls');
  p.advance(1);
  assert.deepStrictEqual(p.log, [['scroll', 'smooth', 'nearest'], ['scroll', 'auto', 'start']]);
  /* A smooth scroll that starts late carries the head away again: after the next quiet spell it is brought back. */
  head.rect = { top: -40, bottom: -10 };
  assert.ok(p.listening() > 0, 'still watching after a correction');
  p.fire('scroll');
  p.advance(QUIET_MS);
  assert.deepStrictEqual(p.log.slice(2), [['scroll', 'auto', 'start']], 'brought back');
  head.rect = { top: 301, bottom: 331 };
  p.advance(QUIET_MS);
  assert.strictEqual(p.log.length, 3, 'in view: nothing more');
  assert.deepStrictEqual([p.listening(), p.timers.size], [0, 0], 'and the watch is over');
  const below = page();
  const low = below.detail();
  below.reveal(low.box);
  below.runFrames();
  low.head.rect = { top: 790, bottom: 820 };
  below.advance(QUIET_MS);
  assert.deepStrictEqual(below.log[1], ['scroll', 'auto', 'start'], 'below the screen too');
  const seen = page();
  const fine = seen.detail({ headTop: 400 });
  seen.reveal(fine.box);
  seen.runFrames();
  seen.advance(QUIET_MS);
  assert.strictEqual(seen.log.length, 1, 'a head in view is left where it is');
});

check('a head inside the screen but outside the pane that scrolls it is out of view', () => {
  const p = page();
  const { box, head } = p.detail({ scrolled: { top: 204, bottom: 683 } });
  head.rect = { top: 117, bottom: 153 };
  assert.strictEqual(wholeInView(head, p.deps), false, 'above the pane');
  head.rect = { top: 660, bottom: 690 };
  assert.strictEqual(wholeInView(head, p.deps), false, 'partly below it');
  head.rect = { top: 204, bottom: 683 };
  assert.strictEqual(wholeInView(head, p.deps), true, 'its whole height, edge to edge');
  p.reveal(box);
  p.runFrames();
  head.rect = { top: 117, bottom: 153 };
  p.advance(QUIET_MS);
  assert.deepStrictEqual(p.log[1], ['scroll', 'auto', 'start']);
  const unscrolled = page();
  const plain = unscrolled.detail();
  plain.box.parentElement = { scrolls: false, parentElement: null, getBoundingClientRect: () => ({ top: 500, bottom: 510 }) };
  plain.head.rect = { top: 100, bottom: 130 };
  assert.strictEqual(wholeInView(plain.head, unscrolled.deps), true, 'an ancestor that does not scroll cuts nothing off');
});

check('a reader who takes the scroll meanwhile is not pulled back, nor is a detail put away', () => {
  for (const type of TAKEN) {
    const p = page();
    const { box, head } = p.detail();
    p.reveal(box);
    p.runFrames();
    head.rect = { top: -500, bottom: -470 };
    p.fire(type);
    p.advance(LONGEST_MS);
    assert.strictEqual(p.log.length, 1, type);
    assert.strictEqual(p.listening(), 0, `${type}: the wait is over`);
  }
  for (const away of [box => { box.isConnected = false; }, box => { box.hidden = true; }]) {
    const p = page();
    const { box, head } = p.detail();
    p.reveal(box);
    p.runFrames();
    head.rect = { top: -500, bottom: -470 };
    away(box);
    p.advance(QUIET_MS);
    assert.strictEqual(p.log.length, 1);
  }
});

check('however long the scrolling goes on, the watch ends with a last look', () => {
  /* Quiet for longer than the gap between frames of a busy page, and shorter than a pause a reader notices. */
  assert.ok(QUIET_MS >= 100 && QUIET_MS <= 250, `QUIET_MS ${QUIET_MS}`);
  assert.ok(LONGEST_MS >= 10 * QUIET_MS && LONGEST_MS <= 3000, `LONGEST_MS ${LONGEST_MS}`);
  const p = page();
  const { box, head } = p.detail();
  p.reveal(box);
  p.runFrames();
  head.rect = { top: -500, bottom: -470 };
  for (let t = QUIET_MS / 2; t < LONGEST_MS; t += QUIET_MS / 2) { p.advance(QUIET_MS / 2); p.fire('scroll'); }
  assert.deepStrictEqual(p.log, [['scroll', 'smooth', 'nearest']], 'never quiet, never looked at');
  p.advance(QUIET_MS / 2);
  assert.deepStrictEqual(p.log, [['scroll', 'smooth', 'nearest'], ['scroll', 'auto', 'start']], 'until the last look');
  assert.deepStrictEqual([p.listening(), p.timers.size], [0, 0]);
  p.advance(LONGEST_MS);
  assert.strictEqual(p.log.length, 2, 'once');
  const fine = page();
  const kept = fine.detail();
  fine.reveal(kept.box);
  fine.runFrames();
  for (let t = QUIET_MS / 2; t <= LONGEST_MS; t += QUIET_MS / 2) { fine.advance(QUIET_MS / 2); fine.fire('scroll'); }
  assert.strictEqual(fine.log.length, 1, 'a head in view at the last look is left where it is');
  /* A detail with no head of its own is judged by its first part, or by itself. */
  const bare = page();
  const plain = bare.detail();
  plain.box.querySelector = () => null;
  bare.reveal(plain.box);
  bare.runFrames();
  plain.head.rect = { top: -60, bottom: -30 };
  bare.advance(QUIET_MS);
  assert.strictEqual(bare.log.length, 2, 'its first part out of view');
  const none = page();
  const lone = none.detail({ top: -300, bottom: -100 });
  lone.box.querySelector = () => null;
  lone.box.firstElementChild = null;
  none.reveal(lone.box);
  none.runFrames();
  none.advance(QUIET_MS);
  assert.strictEqual(none.log.length, 2, 'itself out of view');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`reveal: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
