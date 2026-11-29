'use strict';

/*
 * The command palette, asked directly (features/workbench/command-palette.ts):
 * what it offers for what is typed, how the rows are drawn and announced, the
 * keys it takes and the one it leaves to the page, and where focus goes when
 * it closes -- back to what held it when it first opened, however often it
 * was opened again while open.
 */

const assert = require('assert');
const cp = require('../apps/web/src/features/workbench/command-palette.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const held = () => { let release; const promise = new Promise(resolve => { release = resolve; }); return { promise, release }; };

function element(name, log, extra = {}) {
  return { name, isConnected: true, focus: options => log.push(['focus', name, options === undefined ? null : options]), ...extra };
}

function setup(options = {}) {
  const log = [];
  const commands = options.commands || [
    { label: 'New file', kind: 'action', feature: 'file.write', run: () => log.push(['run', 'New file']) },
    { label: 'Issues', kind: 'view', feature: 'issues.read', run: () => log.push(['run', 'Issues']) },
    { label: 'Settings', kind: 'view', run: () => log.push(['run', 'Settings']) }
  ];
  const page = {
    open: Boolean(options.open), workbench: options.workbench !== false,
    files: options.files === undefined ? null : options.files,
    recents: options.recents || [], withheld: new Set(options.withheld || []),
    refused: new Set(options.refused || []), load: options.load || (async () => false)
  };
  const opener = element('opener', log);
  page.active = options.active === undefined ? opener : options.active;
  const input = {
    name: 'input', value: 'left over', attrs: {}, isConnected: true,
    setAttribute(name, value) { this.attrs[name] = value; },
    removeAttribute(name) { delete this.attrs[name]; },
    focus(options) { log.push(['focus', 'input', options]); page.active = input; }
  };
  let rows = [];
  const list = {
    get innerHTML() { return rows.length ? '<rows>' : ''; },
    set innerHTML(value) { assert.strictEqual(value, ''); rows = []; },
    appendChild(row) { rows.push(row); },
    get rows() { return rows; }
  };
  const timers = [];
  const x = cp.createCommandPalette({
    commands: () => commands,
    withheld: feature => page.withheld.has(feature),
    files: () => page.files,
    loadFiles: async () => { log.push(['load']); return page.load(page); },
    recents: () => page.recents,
    openFile: path => log.push(['openFile', path]),
    runCapability: (feature, run) => { log.push(['capability', feature === undefined ? null : feature]); if (!page.refused.has(feature)) run(); return 'ran'; },
    onWorkbench: () => page.workbench,
    later: (run, ms) => timers.push([run, ms]),
    ui: {
      isOpen: () => page.open,
      open: () => { log.push(['open']); page.open = true; },
      close: () => { log.push(['close']); page.open = false; },
      anchor: from => log.push(['anchor', from && from.name ? from.name : from]),
      input: () => input,
      list: () => list,
      row: () => {
        const name = { textContent: null };
        const row = {
          className: '', id: '', innerHTML: '', textContent: null, dataset: {}, attrs: {}, handlers: {},
          setAttribute(key, value) { this.attrs[key] = value; },
          querySelector(selector) { assert.strictEqual(selector, 'span'); return this.innerHTML ? name : null; },
          addEventListener(type, run) { this.handlers[type] = run; },
          classList: { toggle: (key, on) => { const names = row.className.split(' ').filter(name => name && name !== key); row.className = (on ? [...names, key] : names).join(' '); } },
          scrollIntoView: how => log.push(['scroll', row.id, how]),
          name
        };
        return row;
      },
      selected: () => rows,
      applyCapabilities: host => log.push(['capabilities', host === list]),
      active: () => page.active,
      strayed: active => !active || active === 'body' || active === input,
      returnable: value => Boolean(value) && typeof value.focus === 'function'
    }
  });
  return { x, log, page, input, list, opener, timers };
}
const labels = rows => rows.map(row => row.name.textContent === null ? row.textContent : row.name.textContent);
const chosen = rows => rows.map(row => [row.attrs['aria-selected'], row.className.split(' ').includes('sel')]);

check('letters in order', () => {
  assert.strictEqual(cp.inOrder('nf', 'New file'), true);
  assert.strictEqual(cp.inOrder('NFL', 'new file'), true, 'case does not matter');
  assert.strictEqual(cp.inOrder('fn', 'New file'), false, 'out of order');
  assert.strictEqual(cp.inOrder('', 'anything'), true, 'nothing typed matches everything');
  assert.strictEqual(cp.inOrder('', ''), true, 'even nothing');
  assert.strictEqual(cp.inOrder('x', ''), false);
  assert.strictEqual(cp.inOrder('aa', 'a'), false, 'each letter once');
});

check('how well words name a path', () => {
  const at = (q, p) => cp.pathScore(q, p);
  assert.strictEqual(at('', 'src/a.js'), 0, 'nothing typed');
  assert.strictEqual(at('a.js', 'src/a.js'), 1000 - 8 / 4, "the file's own name");
  assert.strictEqual(at('A.JS', 'SRC/A.JS'), 1000 - 8 / 4, 'case does not matter');
  assert.strictEqual(at('app', 'src/app.js'), 800 - 10 / 4, 'the start of its name');
  assert.strictEqual(at('pp', 'src/app.js'), 650 - 10 / 4, 'inside its name');
  assert.strictEqual(at('src', 'src/app.js'), 520 - 10 / 4, 'the start of the path');
  assert.strictEqual(at('lib', 'src/lib/x.js'), 520 - 12 / 4, 'the start of a folder');
  assert.strictEqual(at('rc/l', 'src/lib/x.js'), 420 - 12 / 4, 'inside the path');
  assert.strictEqual(at('sx', 'src/lib/x.js'), 200 - 7 * 4 - 12 / 4, 'letters in order, fewer between scoring higher');
  assert.strictEqual(at('sx', 'sabcdefghijklx'), 200 - 8 * 4 - 14 / 4, 'a gap counted at most eight');
  assert.strictEqual(at('sxy', 'sabxcdy'), 200 - 2 * 4 - 2 * 4 - 7 / 4, 'every gap counted');
  assert.strictEqual(at('sr', 'sxr/q.js'), 200 - 4 - 8 / 4, 'one letter between');
  assert.strictEqual(at('ab', 'q/a_b.js'), 200 - 4 - 8 / 4, 'what comes before the first letter is no gap');
  assert.strictEqual(at('ab', 'ab/zz.js'), 520 - 8 / 4);
  assert.strictEqual(at('zq', 'src/a.js'), -1, 'no match');
  assert.strictEqual(at('ba', 'ab.js'), -1, 'letters out of order');
  assert.strictEqual(at('x', `${'d/'.repeat(200)}x`), 1000 - 60, 'a long path costs at most sixty');
  assert.strictEqual(at(null, 'a'), 0);
  assert.strictEqual(at('a', null), -1);
});

check('what is offered with nothing typed and with words typed', () => {
  const run = () => {};
  const commands = [{ label: 'New file', kind: 'action', feature: 'file.write', run }, { label: 'Issues', kind: 'view', feature: 'issues.read', run }, { label: 'Settings', kind: 'view', run }];
  const files = Array.from({ length: 40 }, (_, i) => `src/f${String(i).padStart(2, '0')}.js`);
  const recents = ['src/f05.js', 'gone.js', 'src/f01.js', 'src/f02.js', 'src/f03.js', 'src/f04.js', 'src/f06.js'];
  const opened = [];
  const source = { commands, withheld: feature => feature === 'issues.read', files, recents, open: path => opened.push(path) };
  const none = cp.paletteItems('', source);
  assert.deepStrictEqual(none.map(item => [item.kind, item.label]), [
    ['recent', 'src/f05.js'], ['recent', 'src/f01.js'], ['recent', 'src/f02.js'], ['recent', 'src/f03.js'], ['recent', 'src/f04.js'],
    ['action', 'New file'], ['view', 'Settings'],
    ['file', 'src/f00.js'], ['file', 'src/f01.js'], ['file', 'src/f02.js'], ['file', 'src/f03.js'], ['file', 'src/f04.js'], ['file', 'src/f05.js']
  ], 'five recents still in the repository, every command offered, six files');
  none[0].run();
  none[8].run();
  assert.deepStrictEqual(opened, ['src/f05.js', 'src/f01.js']);
  assert.strictEqual(none[5], commands[0], 'a command is itself');
  const unread = cp.paletteItems('', { ...source, files: null });
  assert.deepStrictEqual(unread.map(item => item.label), ['src/f05.js', 'gone.js', 'src/f01.js', 'src/f02.js', 'src/f03.js', 'New file', 'Settings'], 'recents not checked before the files are read');
  const typed = cp.paletteItems('f', { ...source, files: [...files, 'zz/f.js', 'lib/ref.md'] });
  assert.strictEqual(typed.filter(item => item.kind === 'file').length, 30, 'thirty files at most');
  assert.deepStrictEqual(typed.slice(0, 3).map(item => item.label), ['zz/f.js', 'src/f00.js', 'src/f01.js'], 'best named first, then by name');
  assert.deepStrictEqual(typed.slice(30).map(item => item.label), ['New file'], 'then the matching commands; none withheld, no recents');
  const many = Array.from({ length: 9 }, (_, i) => ({ label: `Go ${i}`, kind: 'view', run }));
  assert.deepStrictEqual(cp.paletteItems('go', { ...source, commands: many, files: [] }).map(item => item.label), ['Go 0', 'Go 1', 'Go 2', 'Go 3', 'Go 4', 'Go 5'], 'six commands at most with words typed');
  assert.strictEqual(cp.paletteItems('', { ...source, commands: many, files: null }).length, 5 + 9, 'every command with nothing typed');
  assert.strictEqual(cp.paletteItems('', { ...source, commands: many, files: [] }).length, 9, 'no recent file that is not in the repository');
  assert.deepStrictEqual(cp.paletteItems('zzz', source), []);
  const tie = cp.paletteItems('x', { ...source, commands: [], files: ['b/x.js', 'a/x.js'] });
  assert.deepStrictEqual(tie.map(item => item.label), ['a/x.js', 'b/x.js'], 'a tie read by name');
});

check('the rows drawn and announced', () => {
  const { x, log, list, input } = setup({ commands: [{ label: '<b>Bold</b>', kind: 'a<b>', feature: 'f.x', run: () => {} }, { label: 'Plain', kind: 'view', run: () => {} }], files: ['src/a.js'] });
  x.render('');
  assert.deepStrictEqual(labels(list.rows), ['<b>Bold</b>', 'Plain', 'src/a.js'], 'labels are text');
  assert.deepStrictEqual(list.rows.map(row => [row.id, row.attrs.role, row.className]), [['pal-option-0', 'option', 'pal-item sel'], ['pal-option-1', 'option', 'pal-item'], ['pal-option-2', 'option', 'pal-item']]);
  assert.deepStrictEqual(chosen(list.rows), [['true', true], ['false', false], ['false', false]]);
  assert.strictEqual(list.rows[0].innerHTML, '<span class=""></span><span class="pal-kind">a&lt;b&gt;</span>', 'the kind is text');
  assert.strictEqual(list.rows[2].innerHTML, '<span class="mono"></span><span class="pal-kind">file</span>', 'a file name set in monospace');
  assert.deepStrictEqual([list.rows[0].dataset, list.rows[1].dataset], [{ feature: 'f.x' }, {}]);
  assert.deepStrictEqual(input.attrs, { 'aria-expanded': 'true', 'aria-activedescendant': 'pal-option-0' });
  assert.deepStrictEqual(log, [['capabilities', true]], 'what is not Supported marked once drawn');
  x.render('zzz');
  assert.strictEqual(list.rows.length, 1);
  const [empty] = list.rows;
  assert.deepStrictEqual([empty.textContent, empty.className, empty.id, empty.attrs], ['No matches', 'pal-item', '', { role: 'option', 'aria-selected': 'false', 'aria-disabled': 'true' }]);
  assert.deepStrictEqual(input.attrs, { 'aria-expanded': 'true' }, 'pointing at nothing');
  assert.deepStrictEqual(log, [['capabilities', true]], 'nothing to mark');
});

check('the arrow keys move the selection; Enter runs it; Escape is the page\'s', () => {
  const { x, log, list, input } = setup({ files: ['src/a.js'] });
  x.render('');
  assert.strictEqual(x.key('ArrowUp'), true);
  assert.deepStrictEqual(chosen(list.rows).map(([on]) => on), ['true', 'false', 'false', 'false'], 'not above the first');
  assert.strictEqual(x.key('ArrowDown'), true);
  assert.deepStrictEqual(chosen(list.rows), [['false', false], ['true', true], ['false', false], ['false', false]]);
  assert.strictEqual(input.attrs['aria-activedescendant'], 'pal-option-1');
  for (let i = 0; i < 5; i += 1) x.key('ArrowDown');
  assert.deepStrictEqual(chosen(list.rows).map(([on]) => on), ['false', 'false', 'false', 'true'], 'not below the last');
  assert.deepStrictEqual(log.filter(entry => entry[0] === 'scroll').at(-1), ['scroll', 'pal-option-3', { block: 'nearest' }], 'scrolled into view');
  x.key('ArrowUp');
  assert.strictEqual(input.attrs['aria-activedescendant'], 'pal-option-2');
  x.render('');
  assert.deepStrictEqual(chosen(list.rows).map(([on]) => on), ['true', 'false', 'false', 'false'], 'drawn again, the first selected');
  x.key('ArrowDown');
  x.key('ArrowDown');
  log.length = 0;
  assert.strictEqual(x.key('Enter'), true);
  assert.deepStrictEqual(log, [['capability', null], ['close'], ['run', 'Settings']], 'the selected row runs');
  assert.strictEqual(x.key('Escape'), false, 'the page closes the top layer');
  assert.strictEqual(x.key('a'), false);
  assert.strictEqual(x.key('Tab'), true, 'Tab stays in the box');
});

check('with no matches the arrows select nothing and Enter runs nothing', () => {
  const { x, log, list, input } = setup({ files: [] });
  x.render('zzz');
  log.length = 0;
  for (const name of ['ArrowUp', 'ArrowDown', 'ArrowUp', 'ArrowDown']) assert.strictEqual(x.key(name), true, `${name} is taken`);
  assert.deepStrictEqual(chosen(list.rows), [['false', false]], 'No matches is never selected');
  assert.deepStrictEqual(input.attrs, { 'aria-expanded': 'true' });
  assert.strictEqual(x.key('Enter'), true);
  assert.deepStrictEqual(log, []);
  x.render('');
  assert.deepStrictEqual(chosen(list.rows)[0], ['true', true], 'the first row selected once there are rows');
  x.key('ArrowDown');
  assert.strictEqual(input.attrs['aria-activedescendant'], 'pal-option-1');
});

check('opened on the workbench only, anchored to what opened it, its box cleared and focused', async () => {
  const away = setup({ workbench: false });
  await away.x.open();
  assert.deepStrictEqual([away.log, away.page.open, away.input.value, away.timers.length], [[], false, 'left over', 0]);
  const { x, log, list, input, timers, page } = setup({ files: ['src/a.js'] });
  await x.open();
  assert.deepStrictEqual(log, [['open'], ['capabilities', true], ['anchor', 'opener']], 'measured where it grows from once its rows are drawn');
  assert.strictEqual(input.value, '');
  assert.deepStrictEqual(labels(list.rows), ['New file', 'Issues', 'Settings', 'src/a.js']);
  assert.deepStrictEqual(timers.map(([, ms]) => ms), [50]);
  assert.strictEqual(page.active.name, 'opener', 'focus is moved only once the layer is drawn');
  timers[0][0]();
  assert.deepStrictEqual(log.at(-1), ['focus', 'input', { preventScroll: true }]);
});

check('the files read when first needed, and drawn if the palette is still open', async () => {
  const late = held();
  const one = setup({ load: async page => { await late.promise; page.files = ['src/late.js']; return true; } });
  one.input.value = 'x';
  const opening = one.x.open();
  assert.deepStrictEqual(labels(one.list.rows), ['New file', 'Issues', 'Settings'], 'drawn before the files are read');
  one.input.value = 'late';
  late.release();
  await opening;
  assert.deepStrictEqual(labels(one.list.rows), ['src/late.js'], 'drawn again for what is typed by then');
  assert.strictEqual(one.log.filter(entry => entry[0] === 'load').length, 1);
  const closed = held();
  const two = setup({ load: async page => { await closed.promise; page.files = ['src/late.js']; return true; } });
  const away = two.x.open();
  two.x.close();
  closed.release();
  await away;
  assert.deepStrictEqual(labels(two.list.rows), ['New file', 'Issues', 'Settings'], 'not drawn once closed');
  const failed = setup({ load: async () => false });
  await failed.x.open();
  assert.strictEqual(failed.log.filter(entry => entry[0] === 'capabilities').length, 1, 'not drawn again when the files could not be read');
  const known = setup({ files: ['a.js'] });
  await known.x.open();
  assert.strictEqual(known.log.some(entry => entry[0] === 'load'), false, 'not read again');
});

check('closed, focus goes back to what opened it -- only when it has nowhere else', async () => {
  const one = setup();
  await one.x.open();
  one.timers[0][0]();
  one.log.length = 0;
  one.x.close();
  assert.deepStrictEqual(one.log, [['close'], ['focus', 'opener', null]], 'focus in the box');
  assert.deepStrictEqual(one.input.attrs, { 'aria-expanded': 'false' }, 'no longer expanded, pointing at nothing');
  one.log.length = 0;
  one.page.active = 'body';
  one.x.close();
  assert.deepStrictEqual(one.log, [['close']], 'given back once only');
  const body = setup();
  await body.x.open();
  body.page.active = 'body';
  body.log.length = 0;
  body.x.close();
  assert.deepStrictEqual(body.log, [['close'], ['focus', 'opener', null]], 'focus on the body after a row was pressed');
  const none = setup();
  await none.x.open();
  none.page.active = null;
  none.log.length = 0;
  none.x.close();
  assert.deepStrictEqual(none.log, [['close'], ['focus', 'opener', null]], 'focus on nothing');
  const elsewhere = setup();
  await elsewhere.x.open();
  elsewhere.page.active = element('dialog field', elsewhere.log);
  elsewhere.log.length = 0;
  elsewhere.x.close();
  assert.deepStrictEqual(elsewhere.log, [['close']], 'a deliberate target is left alone');
  const gone = setup();
  await gone.x.open();
  gone.opener.isConnected = false;
  gone.page.active = 'body';
  gone.log.length = 0;
  gone.x.close();
  assert.deepStrictEqual(gone.log, [['close']], 'an opener no longer on the page');
  const inert = setup({ active: { name: 'svg', isConnected: true } });
  await inert.x.open();
  inert.page.active = 'body';
  inert.log.length = 0;
  inert.x.close();
  assert.deepStrictEqual(inert.log, [['close']], 'an opener that takes no focus');
  const nothing = setup({ active: null });
  await nothing.x.open();
  nothing.log.length = 0;
  nothing.x.close();
  assert.deepStrictEqual(nothing.log, [['close']]);
});

check('opened again while open, it keeps the place it came from', async () => {
  const { x, log, timers, input, page } = setup();
  await x.open();
  timers[0][0]();
  assert.strictEqual(page.active, input);
  input.value = 'typed';
  await x.open();
  assert.strictEqual(input.value, '', 'cleared again');
  assert.deepStrictEqual(log.filter(entry => entry[0] === 'anchor'), [['anchor', 'opener'], ['anchor', 'opener']], 'anchored where it came from');
  log.length = 0;
  x.close();
  assert.deepStrictEqual(log, [['close'], ['focus', 'opener', null]], 'not its own box');
  const again = setup();
  await again.x.open();
  again.x.close();
  const other = element('other', again.log);
  again.page.active = other;
  await again.x.open();
  again.page.active = 'body';
  again.log.length = 0;
  again.x.close();
  assert.deepStrictEqual(again.log, [['close'], ['focus', 'other', null]], 'a new opening remembers its new opener');
});

check('a row runs through what may run it, closing the palette first', async () => {
  const { x, log, list, page } = setup({ refused: ['file.write'] });
  await x.open();
  log.length = 0;
  list.rows[0].handlers.click();
  assert.deepStrictEqual(log, [['capability', 'file.write']], 'refused: nothing closed, nothing run');
  assert.strictEqual(page.open, true);
  log.length = 0;
  /* Pressing a row blurs the box: focus is on the body by the time the press is handled. */
  page.active = 'body';
  list.rows[2].handlers.click();
  assert.deepStrictEqual(log, [['capability', null], ['close'], ['focus', 'opener', null], ['run', 'Settings']], 'focus given back before the command runs');
  const item = { label: 'Any', kind: 'view', feature: 'issues.read', run: () => log.push(['run', 'Any']) };
  log.length = 0;
  assert.strictEqual(x.run(item), 'ran', 'what the capability check answers');
  assert.deepStrictEqual(log, [['capability', 'issues.read'], ['close'], ['run', 'Any']]);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  let failed = 0;
  for (const [name, run] of checks) {
    try { await run(); console.log(`ok - ${name}`); }
    catch (error) { failed += 1; console.error(`not ok - ${name}\n${error.stack}`); }
  }
  if (failed) { console.error(`page command palette: ${failed} of ${checks.length} checks failed`); process.exit(1); }
  console.log(`page command palette: ${checks.length} checks passed`);
  process.exitCode = 0;
})();
