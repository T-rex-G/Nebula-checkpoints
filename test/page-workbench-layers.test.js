'use strict';

/*
 * The layers over the workbench and the page's keys, asked directly
 * (features/workbench/workbench-layers.ts): a layer opened takes focus and
 * keeps the place it came from, keeps Tab inside, and gives focus back as it
 * closes only when the reader has nowhere else; and the keys -- Ctrl+K, F and
 * S where they apply, Tab inside a dialog or a layer, and Escape closing the
 * top layer, the dialog first, and nothing beneath it.
 */

const assert = require('assert');
const { createLayer, keepTab, createPageKeys } = require('../apps/web/src/features/workbench/workbench-layers.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);

function stop(name, log, page) {
  return { name, isConnected: true, focus: options => { log.push(['focus', name, options === undefined ? null : options]); if (page) page.active = stops[name] || name; } };
}
const stops = {};

function layerSetup(options = {}) {
  const log = [];
  const page = { open: false, applies: options.applies !== false, active: null };
  const opener = { name: 'opener', isConnected: true, focus: () => { log.push(['focus', 'opener', null]); page.active = opener; } };
  const inside = ['first', 'middle', 'last'].map(name => ({ name, isConnected: true, focus: o => { log.push(['focus', name, o === undefined ? null : o]); page.active = inside.find(s => s.name === name); } }));
  page.active = options.active === undefined ? opener : options.active;
  const layer = createLayer({
    applies: () => page.applies,
    ui: {
      isOpen: () => page.open,
      open: () => { log.push(['open']); page.open = true; },
      close: () => { log.push(['close']); page.open = false; },
      first: () => (options.noFirst ? null : inside[0]),
      stops: () => (options.noStops ? [] : inside),
      active: () => page.active,
      strayed: active => !active || active === 'body' || inside.includes(active),
      returnable: element => Boolean(element) && typeof element.focus === 'function'
    }
  });
  return { layer, log, page, opener, inside };
}

check('a layer opened takes focus without scrolling, and gives it back as it closes', () => {
  const { layer, log, page } = layerSetup();
  layer.open();
  assert.deepStrictEqual(log, [['open'], ['focus', 'first', { preventScroll: true }]]);
  assert.strictEqual(layer.isOpen(), true);
  log.length = 0;
  layer.close();
  assert.deepStrictEqual(log, [['close'], ['focus', 'opener', null]]);
  assert.strictEqual(page.open, false);
  log.length = 0;
  page.active = 'body';
  layer.close();
  assert.deepStrictEqual(log, [['close']], 'given back once');
});

check('focus is given back only when the reader has nowhere else', () => {
  const body = layerSetup();
  body.layer.open();
  body.page.active = 'body';
  body.log.length = 0;
  body.layer.close();
  assert.deepStrictEqual(body.log, [['close'], ['focus', 'opener', null]], 'on the body');
  const elsewhere = layerSetup();
  elsewhere.layer.open();
  elsewhere.page.active = { name: 'dialog field' };
  elsewhere.log.length = 0;
  elsewhere.layer.close();
  assert.deepStrictEqual(elsewhere.log, [['close']], 'a deliberate target is left alone');
  const gone = layerSetup();
  gone.layer.open();
  gone.opener.isConnected = false;
  gone.log.length = 0;
  gone.layer.close();
  assert.deepStrictEqual(gone.log, [['close']], 'an opener no longer on the page');
  const inert = layerSetup({ active: { name: 'svg', isConnected: true } });
  inert.layer.open();
  inert.log.length = 0;
  inert.layer.close();
  assert.deepStrictEqual(inert.log, [['close']], 'an opener that takes no focus');
});

check('opened again while open, it keeps the place it came from', () => {
  const { layer, log } = layerSetup();
  layer.open();
  layer.open();
  log.length = 0;
  layer.close();
  assert.deepStrictEqual(log, [['close'], ['focus', 'opener', null]]);
});

check('a layer that is not one here does nothing, and is never open', () => {
  const { layer, log, page } = layerSetup({ applies: false });
  layer.open();
  layer.close();
  assert.deepStrictEqual(log, []);
  page.open = true;
  assert.strictEqual(layer.isOpen(), false, 'whatever its element says');
  assert.strictEqual(layer.tab(false), false);
  const empty = layerSetup({ noFirst: true });
  empty.layer.open();
  assert.deepStrictEqual(empty.log, [['open']], 'nothing to focus: opened all the same');
});

check('Tab goes round inside an open layer', () => {
  const { layer, log, page, inside } = layerSetup();
  page.active = inside[2];
  assert.strictEqual(layer.tab(false), false, 'closed: Tab is not its own, wherever focus is');
  assert.deepStrictEqual(log, []);
  layer.open();
  page.active = inside[2];
  log.length = 0;
  assert.strictEqual(layer.tab(false), true);
  assert.deepStrictEqual(log, [['focus', 'first', null]], 'from the last to the first');
  assert.strictEqual(layer.tab(true), true);
  assert.deepStrictEqual(log.at(-1), ['focus', 'last', null], 'back from the first to the last');
  page.active = inside[1];
  log.length = 0;
  assert.strictEqual(layer.tab(false), false, 'between them, the browser moves it');
  assert.strictEqual(layer.tab(true), false);
  assert.deepStrictEqual(log, []);
  const none = layerSetup({ noStops: true });
  none.layer.open();
  assert.strictEqual(none.layer.tab(false), false);
});

check('keepTab on its own', () => {
  const log = [];
  const a = { focus: () => log.push('a') };
  const b = { focus: () => log.push('b') };
  assert.strictEqual(keepTab([], a, false), false);
  assert.strictEqual(keepTab([a], a, false), true, 'one stop goes round to itself');
  assert.strictEqual(keepTab([a, b], b, false), true);
  assert.strictEqual(keepTab([a, b], a, true), true);
  assert.strictEqual(keepTab([a, b], a, false), false);
  assert.strictEqual(keepTab([a, b], b, true), false);
  assert.deepStrictEqual(log, ['a', 'a', 'b']);
});

function keysSetup(options = {}) {
  const log = [];
  const page = { screen: options.screen || 'work', dialog: Boolean(options.dialog), editing: options.editing !== false, editor: options.editor !== false, open: new Set(options.open || []) };
  const layer = name => ({ isOpen: () => page.open.has(name), close: () => { log.push(['close', name]); page.open.delete(name); }, tab: shift => { log.push(['tab', name, shift]); return true; } });
  const keys = createPageKeys({
    screen: () => page.screen,
    dialog: { isOpen: () => page.dialog, tab: shift => { log.push(['tab', 'dialog', shift]); return options.dialogTab !== false; }, close: () => { log.push(['close', 'dialog']); page.dialog = false; } },
    layers: [layer('palette'), layer('stage'), { isOpen: () => page.open.has('sheet'), close: () => { log.push(['close', 'sheet']); page.open.delete('sheet'); } }, layer('drawer')],
    last: () => log.push(['last']),
    toRepositories: () => log.push(['repositories']),
    openPalette: () => log.push(['palette']),
    editing: () => page.editing,
    editorShown: () => page.editor,
    find: () => log.push(['find']),
    stage: () => log.push(['stage'])
  });
  const press = (key, mods = {}) => keys.press({ key, ctrlKey: false, metaKey: false, shiftKey: false, ...mods });
  return { press, log, page };
}

check('Escape closes the top layer and nothing beneath it, the dialog first', () => {
  const one = keysSetup({ dialog: true, open: ['stage'] });
  assert.strictEqual(one.press('Escape'), false, 'its default is left alone');
  assert.deepStrictEqual(one.log, [['close', 'dialog']], 'the review dialog over the staged changes: only the dialog');
  one.press('Escape');
  assert.deepStrictEqual(one.log, [['close', 'dialog'], ['close', 'stage']]);
  const two = keysSetup({ open: ['palette', 'stage', 'sheet', 'drawer'] });
  for (let i = 0; i < 5; i += 1) assert.strictEqual(two.press('Escape'), false, 'its default is left alone');
  assert.deepStrictEqual(two.log, [['close', 'palette'], ['close', 'stage'], ['close', 'sheet'], ['close', 'drawer'], ['last']]);
});

check('Tab is the dialog\'s when it is open, else the top open layer\'s alone', () => {
  const dialog = keysSetup({ dialog: true, open: ['sheet', 'drawer'] });
  assert.strictEqual(dialog.press('Tab', { shiftKey: true }), true);
  assert.deepStrictEqual(dialog.log, [['tab', 'dialog', true]]);
  const passed = keysSetup({ dialog: true, dialogTab: false });
  assert.strictEqual(passed.press('Tab'), false, 'between its stops, the browser moves it');
  const layer = keysSetup({ open: ['stage', 'drawer'] });
  assert.strictEqual(layer.press('Tab', { shiftKey: true }), true);
  assert.deepStrictEqual(layer.log, [['tab', 'stage', true]], 'the top one');
  const own = keysSetup({ open: ['sheet', 'drawer'] });
  assert.strictEqual(own.press('Tab'), false);
  assert.deepStrictEqual(own.log, [], 'a top layer that answers Tab itself leaves the drawer beneath alone');
  const none = keysSetup();
  assert.strictEqual(none.press('Tab'), false);
  assert.deepStrictEqual(none.log, []);
});

check('Ctrl+K opens the palette on the workbench and the repositories from the overview, never over a dialog', () => {
  const work = keysSetup();
  assert.strictEqual(work.press('k', { ctrlKey: true }), true);
  assert.strictEqual(work.press('K', { metaKey: true }), true);
  assert.deepStrictEqual(work.log, [['palette'], ['palette']]);
  const overview = keysSetup({ screen: 'overview' });
  assert.strictEqual(overview.press('k', { ctrlKey: true }), true);
  assert.deepStrictEqual(overview.log, [['repositories']]);
  const elsewhere = keysSetup({ screen: 'repos' });
  assert.strictEqual(elsewhere.press('k', { ctrlKey: true }), false);
  const dialog = keysSetup({ dialog: true });
  assert.strictEqual(dialog.press('k', { ctrlKey: true }), false);
  assert.deepStrictEqual([elsewhere.log, dialog.log], [[], []]);
  const plain = keysSetup();
  assert.strictEqual(plain.press('k'), false, 'k alone is typing');
  assert.deepStrictEqual(plain.log, []);
});

check('Ctrl+F finds in a file being edited in the editor; Ctrl+S stages it', () => {
  const editing = keysSetup();
  assert.strictEqual(editing.press('f', { ctrlKey: true }), true);
  assert.strictEqual(editing.press('S', { metaKey: true }), true);
  assert.deepStrictEqual(editing.log, [['find'], ['stage']]);
  const elsewhere = keysSetup({ editor: false });
  assert.strictEqual(elsewhere.press('f', { ctrlKey: true }), false, 'not with another section shown');
  assert.strictEqual(elsewhere.press('s', { ctrlKey: true }), true, 'staged from any section');
  const binary = keysSetup({ editing: false });
  assert.strictEqual(binary.press('f', { ctrlKey: true }), false);
  assert.strictEqual(binary.press('s', { ctrlKey: true }), false);
  const away = keysSetup({ screen: 'overview' });
  assert.strictEqual(away.press('f', { ctrlKey: true }), false);
  assert.strictEqual(away.press('s', { ctrlKey: true }), false);
  assert.deepStrictEqual([elsewhere.log, binary.log, away.log], [[['stage']], [], []]);
  const plain = keysSetup();
  assert.strictEqual(plain.press('f'), false);
  assert.strictEqual(plain.press('a'), false);
  assert.deepStrictEqual(plain.log, []);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  let failed = 0;
  for (const [name, run] of checks) {
    try { await run(); console.log(`ok - ${name}`); }
    catch (error) { failed += 1; console.error(`not ok - ${name}\n${error.stack}`); }
  }
  if (failed) { console.error(`page workbench layers: ${failed} of ${checks.length} checks failed`); process.exit(1); }
  console.log(`page workbench layers: ${checks.length} checks passed`);
  process.exitCode = 0;
})();
