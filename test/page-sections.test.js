'use strict';

/*
 * The workbench's sections, asked directly (features/workbench/sections.ts):
 * which section is shown, choosing another and what refuses it, each
 * section's place kept for the repository and branch it was taken in, the
 * order of what a section does as it is shown or as another is, and the view
 * whose code loads the first time it is shown.
 */

const assert = require('assert');
const { createSections, createLazyView } = require('../apps/web/src/features/workbench/sections.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = () => new Promise(resolve => setImmediate(resolve));
const held = () => { let release; let fail; const promise = new Promise((resolve, reject) => { release = resolve; fail = reject; }); return { promise, release, fail }; };

function setup(options = {}) {
  const log = [];
  const page = {
    marked: options.marked === undefined ? 'editor' : options.marked,
    visiting: Boolean(options.visiting), refused: new Set(options.refused || []),
    place: options.place || 'octo/demo@main', scroller: options.scroller === null ? null : { scrollTop: 0 }
  };
  const sections = options.sections || [{ name: 'editor' }, { name: 'commits' }, { name: 'issues', feature: 'issues.read' }, { name: 'settings-like', feature: 'admin' }, { name: 'pulls' }];
  const x = createSections({
    sections: () => sections,
    marked: () => page.marked,
    visiting: () => page.visiting,
    visitorOnly: new Set(['pulls']),
    allowed: feature => { log.push(['allowed', feature]); return !page.refused.has(feature); },
    place: () => page.place,
    scroller: () => page.scroller,
    ui: {
      show: name => { log.push(['show', name, page.scroller ? page.scroller.scrollTop : null]); page.marked = name; },
      settle: name => log.push(['settle', name, page.scroller ? page.scroller.scrollTop : null])
    },
    effects: options.effects || [
      { name: 'commits', shown: () => log.push(['shown', 'commits']) },
      { name: 'issues', shown: () => log.push(['shown', 'issues']), left: () => log.push(['left', 'issues']) },
      { name: 'editor', shown: () => log.push(['shown', 'editor']) }
    ],
    saveRoute: push => log.push(['route', push])
  });
  return { x, log, page };
}

check('the section shown is the one marked, or the editor', () => {
  const one = setup({ marked: 'commits' });
  assert.strictEqual(one.x.current(), 'commits');
  const none = setup({ marked: null });
  assert.strictEqual(none.x.current(), 'editor');
});

check('a section chosen is shown, settled, done in order, and the address kept', () => {
  const { x, log } = setup();
  x.choose('commits');
  assert.deepStrictEqual(log, [['show', 'commits', 0], ['settle', 'commits', 0], ['shown', 'commits'], ['left', 'issues'], ['route', true]]);
  log.length = 0;
  x.choose('commits');
  assert.deepStrictEqual(log, [['show', 'commits', 0], ['settle', 'commits', 0], ['shown', 'commits'], ['left', 'issues'], ['route', false]], 'chosen again: shown again, the address replaced, not pushed');
  log.length = 0;
  x.choose('issues');
  assert.deepStrictEqual(log, [['allowed', 'issues.read'], ['show', 'issues', 0], ['settle', 'issues', 0], ['shown', 'issues'], ['route', true]], 'what it is left for is not left');
});

check('what refuses a section leaves the workbench as it was', () => {
  const { x, log, page } = setup({ refused: ['admin'] });
  x.choose('nowhere');
  assert.deepStrictEqual(log, [], 'a name no section has');
  x.choose('settings-like');
  assert.deepStrictEqual(log, [['allowed', 'admin']], 'a capability that is not Supported');
  assert.strictEqual(page.marked, 'editor');
  log.length = 0;
  page.visiting = true;
  page.marked = 'commits';
  x.choose('pulls');
  assert.deepStrictEqual(log, [['show', 'editor', 0], ['settle', 'editor', 0], ['left', 'issues'], ['shown', 'editor'], ['route', true]], "a collaborator's section, visiting, lands in the editor");
  log.length = 0;
  page.visiting = false;
  x.choose('pulls');
  assert.deepStrictEqual(log.map(entry => entry[0]), ['show', 'settle', 'left', 'route'], 'not visiting, it is shown');
});

check('each section keeps its own place, for its repository and branch', () => {
  const { x, page } = setup();
  x.choose('commits');
  page.scroller.scrollTop = 900;
  x.choose('issues');
  assert.strictEqual(page.scroller.scrollTop, 0, 'the next section starts at its top');
  page.scroller.scrollTop = 300;
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 900, 'back where it was');
  x.choose('issues');
  assert.strictEqual(page.scroller.scrollTop, 300);
  page.place = 'octo/demo@dev';
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 0, 'another branch: its own place');
  page.place = 'octo/demo@main';
  x.choose('issues');
  assert.strictEqual(page.scroller.scrollTop, 300, 'the first branch kept its own');
});

check("another repository opened is not given the last one's place", () => {
  const { x, page, log } = setup();
  x.choose('commits');
  page.scroller.scrollTop = 1540;
  /* The opener sets the repository first, then shows the editor. */
  page.place = 'octo/other@main';
  x.choose('editor');
  assert.strictEqual(page.scroller.scrollTop, 0);
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 0, "the new repository's list at its top");
  page.place = 'octo/demo@main';
  x.choose('editor');
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 0, 'nor is the offset kept for the first: the list under it was no longer its own');
  page.scroller.scrollTop = 200;
  x.choose('editor');
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 200, 'taken in its own repository, it is kept');
  assert.ok(log.length > 0);
  /* Shown again in another place without moving, the place is that one's. */
  page.place = 'octo/third@main';
  x.choose('commits');
  page.scroller.scrollTop = 70;
  x.choose('editor');
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 70);
});

check('chosen again where it is shown, a section stays where the reader is', () => {
  const { x, page } = setup();
  x.choose('commits');
  page.scroller.scrollTop = 500;
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 500);
  x.choose('issues');
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 500, 'and its place is kept');
});

check('the section shown when another repository opens is shown afresh there', () => {
  const { x, page } = setup();
  x.choose('editor');
  page.scroller.scrollTop = 800;
  /* The opener sets the repository first, then shows the editor -- the section already shown. */
  page.place = 'octo/other@main';
  x.choose('editor');
  assert.strictEqual(page.scroller.scrollTop, 0, "not at the last repository's place");
  page.scroller.scrollTop = 120;
  x.choose('commits');
  x.choose('editor');
  assert.strictEqual(page.scroller.scrollTop, 120, 'its own place, once taken, is kept');
});

check('the section shown when the page opens keeps its place', () => {
  const { x, page } = setup({ marked: 'commits' });
  /* Scrolled before any section is chosen: the page opened on it. */
  page.scroller.scrollTop = 640;
  x.choose('issues');
  x.choose('commits');
  assert.strictEqual(page.scroller.scrollTop, 640);
});

check('nothing to scroll: shown without a place', () => {
  const { x, log } = setup({ scroller: null });
  x.choose('commits');
  assert.deepStrictEqual(log, [['show', 'commits', null], ['settle', 'commits', null], ['shown', 'commits'], ['left', 'issues'], ['route', true]]);
});

check('the place is put back before the section settles, and taken before it is shown', () => {
  const order = [];
  const scroller = { get scrollTop() { return 0; }, set scrollTop(value) { order.push(['scroll', value]); } };
  const x = createSections({
    sections: () => [{ name: 'editor' }, { name: 'commits' }], marked: () => order.filter(entry => entry[0] === 'show').map(entry => entry[1]).pop() || 'editor',
    visiting: () => false, visitorOnly: new Set(), allowed: () => true, place: () => 'p', scroller: () => scroller,
    ui: { show: name => order.push(['show', name]), settle: name => order.push(['settle', name]) }, effects: [], saveRoute: () => {}
  });
  x.choose('commits');
  assert.deepStrictEqual(order, [['show', 'commits'], ['scroll', 0], ['settle', 'commits']]);
});

check('a view loads the first time it is shown, and starts if still wanted', async () => {
  const log = [];
  const gate = held();
  let wanted = true;
  const view = { activate: () => log.push('activate') };
  const lazy = createLazyView({ load: () => { log.push('load'); return gate.promise; }, wanted: () => wanted, failed: () => log.push('failed') });
  assert.strictEqual(lazy.loaded(), null);
  lazy.show();
  lazy.show();
  lazy.show();
  assert.deepStrictEqual(log, ['load'], 'one load however often it is asked for');
  gate.release(view);
  await tick();
  assert.deepStrictEqual(log, ['load', 'activate'], 'started once');
  assert.strictEqual(lazy.loaded(), view);
  lazy.show();
  assert.deepStrictEqual(log, ['load', 'activate', 'activate'], 'loaded, it starts at once');
  const late = held();
  const second = createLazyView({ load: () => late.promise, wanted: () => wanted, failed: () => log.push('failed') });
  second.show();
  wanted = false;
  late.release(view);
  await tick();
  assert.deepStrictEqual(log, ['load', 'activate', 'activate'], 'left before its code arrived: not started');
  assert.strictEqual(second.loaded(), view, 'but kept');
});

check('a view that fails to load is said once, and asked for again', async () => {
  const log = [];
  let gate = held();
  const lazy = createLazyView({ load: () => { log.push('load'); return gate.promise; }, wanted: () => true, failed: () => log.push('failed') });
  lazy.show();
  lazy.show();
  gate.fail(new Error('offline'));
  await tick();
  assert.deepStrictEqual(log, ['load', 'failed'], 'one failure, said once');
  assert.strictEqual(lazy.loaded(), null);
  gate = held();
  lazy.show();
  assert.deepStrictEqual(log, ['load', 'failed', 'load'], 'asked again, loaded again');
  const view = { activate: () => log.push('activate') };
  gate.release(view);
  await tick();
  assert.deepStrictEqual(log, ['load', 'failed', 'load', 'activate']);
  let loads = 0;
  const empty = createLazyView({ load: async () => { loads += 1; return null; }, wanted: () => true, failed: () => log.push('failed') });
  empty.show();
  await tick();
  assert.strictEqual(empty.loaded(), null, 'nothing loaded is nothing started');
  empty.show();
  await tick();
  assert.strictEqual(loads, 1, 'and settled: not tried again');
  assert.deepStrictEqual(log, ['load', 'failed', 'load', 'activate'], 'nor said to have failed');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  let failed = 0;
  for (const [name, run] of checks) {
    try { await run(); console.log(`ok - ${name}`); }
    catch (error) { failed += 1; console.error(`not ok - ${name}\n${error.stack}`); }
  }
  if (failed) { console.error(`page sections: ${failed} of ${checks.length} checks failed`); process.exit(1); }
  console.log(`page sections: ${checks.length} checks passed`);
  process.exitCode = 0;
})();
