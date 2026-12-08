'use strict';

/*
 * The upload panel's own parts, asked directly
 * (features/workbench/upload-panel.ts): the drop zone taking files chosen
 * and dropped, a folder dropped read whole, its chooser opened once a
 * press; and the card each queued file is shown on, newest first, with
 * its words as text; a failed one's Retry, named for its file, waiting on
 * its card until the file is sent again, the focus held on the card and
 * handed to the card that takes its place.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createUploadDrop, createUploadCards } = require('../apps/web/src/features/workbench/upload-panel.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);

const settingsOf = (targetPath, transport = 'auto') => Object.freeze({ owner: 'o', repo: 'r', branch: 'main', targetPath, message: 'm', transport, mode: 'single' });

function cards() {
  const doc = createDocument();
  const queue = doc.createElement('div');
  const elsewhere = doc.createElement('button');
  doc.body.append(elsewhere, queue);
  const again = [];
  const panel = createUploadCards({
    document: doc,
    queue: () => queue,
    size: bytes => `${bytes} B`,
    route: (bytes, transport) => `route ${bytes} ${transport}`,
    again: entry => again.push(entry)
  });
  const items = () => queue.children;
  return { doc, queue, elsewhere, again, panel, items };
}

check('a card is drawn at the top of the queue, named for where its file lands, its words as text', () => {
  const h = cards();
  const first = h.panel.card({ size: 12 }, settingsOf('docs/a.md'));
  const second = h.panel.card({ size: 3 }, settingsOf('<b>x</b>.txt', 'lfs'));
  assert.deepStrictEqual(h.items(), [second.item, first.item], 'newest first');
  const item = first.item;
  assert.strictEqual(item.className, 'uq-item');
  assert.deepStrictEqual([item.getAttribute('role'), item.getAttribute('aria-label'), item.getAttribute('tabindex')], ['group', 'docs/a.md', null]);
  assert.strictEqual(item.querySelector('.uq-name').textContent, 'docs/a.md');
  assert.strictEqual(item.querySelector('.uq-size').textContent, '12 B');
  const route = item.querySelector('.uq-strategy');
  assert.deepStrictEqual([route.textContent, route.dataset.size, route.dataset.transport], ['route 12 auto', '12', 'auto']);
  assert.strictEqual(item.querySelector('.uq-verdict').getAttribute('hidden'), '', 'no verdict before one is said');
  assert.strictEqual(item.querySelector('.uq-status').textContent, 'Comparing with repo\u2026');
  assert.deepStrictEqual(item.querySelector('.uq-top').children.map(e => e.className), ['uq-name', 'uq-size', 'uq-verdict', 'uq-strategy']);
  assert.deepStrictEqual(item.children.map(e => e.className), ['uq-top', 'uq-bar', 'uq-status']);
  assert.ok(item.querySelector('.uq-bar .uq-fill'));
  const marked = second.item.querySelector('.uq-name');
  assert.deepStrictEqual([marked.textContent, marked.children.length], ['<b>x</b>.txt', 0], 'a path is text, never markup');
  assert.strictEqual(second.item.querySelector('.uq-strategy').dataset.transport, 'lfs');
});

check('a card shows how its file goes: its bar, its words, its verdict, and how it ended', () => {
  const h = cards();
  const c = h.panel.card({ size: 1 }, settingsOf('a'));
  c.fill(42);
  assert.strictEqual(c.item.querySelector('.uq-fill').style.width, '42%');
  c.say('Transmitting\u2026 42%');
  assert.strictEqual(c.item.querySelector('.uq-status').textContent, 'Transmitting\u2026 42%');
  c.verdict('update', 'update');
  const verdict = c.item.querySelector('.uq-verdict');
  assert.deepStrictEqual([verdict.getAttribute('hidden'), verdict.textContent, verdict.className], [null, 'update', 'uq-verdict v-update']);
  c.done();
  c.fellBack();
  assert.strictEqual(c.item.className, 'uq-item done fell-back');
  const f = h.panel.card({ size: 1 }, settingsOf('b'));
  f.failed('<i>no</i>');
  assert.strictEqual(f.item.className, 'uq-item error');
  assert.deepStrictEqual([f.item.querySelector('.uq-status').textContent, f.item.querySelector('.uq-status').children.length], ['\u2717 <i>no</i>', 0]);
});

check('a failed card offers a Retry named for its file, which waits on the card until the file is sent again', () => {
  const h = cards();
  const file = { size: 5 };
  const settings = settingsOf('dir/one.txt');
  const c = h.panel.card(file, settings);
  c.fill(30);
  c.failed('Provider unavailable');
  h.panel.retry(file, 'one.txt', settings, c);
  const button = c.item.querySelector('button');
  assert.deepStrictEqual([button.textContent, button.getAttribute('aria-label'), button.getAttribute('type'), button.className, button.style.marginTop],
    ['Retry', 'Retry dir/one.txt', 'button', 'btn btn-ghost small', '8px']);
  assert.strictEqual(c.item.children[c.item.children.length - 1], button, 'under its words');
  button.click();
  assert.deepStrictEqual(h.again, [{ file, rel: 'one.txt', upload: settings }], 'sent again as it was first queued');
  assert.strictEqual(c.item.querySelector('button'), null, 'pressed once, no more');
  assert.ok(c.item.isConnected, 'the card stays while the file waits');
  assert.strictEqual(c.item.className, 'uq-item', 'no longer failed');
  assert.strictEqual(c.item.querySelector('.uq-status').textContent, 'Waiting to be sent again\u2026');
  assert.strictEqual(c.item.querySelector('.uq-fill').style.width, '0%');
  const other = h.panel.card({ size: 1 }, settingsOf('other.txt'));
  assert.ok(c.item.isConnected, 'another file drawn does not take its place');
  const next = h.panel.card(file, settings);
  assert.ok(!c.item.isConnected, 'its own sending takes its place');
  assert.deepStrictEqual(h.items(), [next.item, other.item]);
  const later = h.panel.card(file, settings);
  assert.deepStrictEqual(h.items(), [later.item, next.item, other.item], 'only the card that waited is taken away');
});

check('the focus a Retry had is held on its card, then handed to the card that takes its place', () => {
  const h = cards();
  const file = { size: 1 };
  const c = h.panel.card(file, settingsOf('a.txt'));
  c.failed('no');
  h.panel.retry(file, 'a.txt', settingsOf('a.txt'), c);
  const button = c.item.querySelector('button');
  button.focus();
  button.click();
  assert.strictEqual(h.doc.activeElement, c.item, 'held on the card, not dropped to the page');
  assert.strictEqual(c.item.getAttribute('tabindex'), '-1', 'focusable for this, never a stop in the tab order');
  h.panel.card({ size: 1 }, settingsOf('b.txt'));
  assert.strictEqual(h.doc.activeElement, c.item, 'another file drawn leaves it');
  const next = h.panel.card(file, settingsOf('a.txt'));
  assert.strictEqual(h.doc.activeElement, next.item, 'handed to the card that takes its place');
  assert.strictEqual(next.item.getAttribute('tabindex'), '-1');
});

check('a Retry pressed with the focus elsewhere leaves it there, and its next card takes none', () => {
  const h = cards();
  const file = { size: 1 };
  const c = h.panel.card(file, settingsOf('a.txt'));
  c.failed('no');
  h.panel.retry(file, 'a.txt', settingsOf('a.txt'), c);
  h.elsewhere.focus();
  c.item.querySelector('button').click();
  assert.strictEqual(h.doc.activeElement, h.elsewhere);
  assert.strictEqual(c.item.getAttribute('tabindex'), null);
  const next = h.panel.card(file, settingsOf('a.txt'));
  assert.strictEqual(h.doc.activeElement, h.elsewhere);
  assert.strictEqual(next.item.getAttribute('tabindex'), null);
});

check('files waiting together are each given back their own card\u2019s place, in the order they are sent', () => {
  const h = cards();
  const one = { size: 1 };
  const two = { size: 2 };
  const a = h.panel.card(one, settingsOf('one'));
  const b = h.panel.card(two, settingsOf('two'));
  for (const [file, card, path] of [[one, a, 'one'], [two, b, 'two']]) { card.failed('no'); h.panel.retry(file, path, settingsOf(path), card); }
  b.item.querySelector('button').focus();
  b.item.querySelector('button').click();
  a.item.querySelector('button').click();
  assert.deepStrictEqual(h.again.map(entry => entry.rel), ['two', 'one']);
  assert.strictEqual(h.doc.activeElement, b.item);
  const twoAgain = h.panel.card(two, settingsOf('two'));
  assert.deepStrictEqual(h.items(), [twoAgain.item, a.item]);
  assert.strictEqual(h.doc.activeElement, twoAgain.item);
  const oneAgain = h.panel.card(one, settingsOf('one'));
  assert.deepStrictEqual(h.items(), [oneAgain.item, twoAgain.item]);
  assert.strictEqual(h.doc.activeElement, twoAgain.item, 'the focus stays with the file it followed');
});

function zone() {
  const doc = createDocument();
  const zoneElement = doc.createElement('div');
  const picker = doc.createElement('input');
  const browse = doc.createElement('button');
  zoneElement.append(browse, picker);
  doc.body.append(zoneElement);
  const log = [];
  picker.click = () => { log.push(['chooser']); return Promise.resolve([]); };
  createUploadDrop({
    zone: zoneElement,
    picker,
    files: files => log.push(['files', files, picker.value]),
    folders: entries => log.push(['folders', entries])
  });
  return { zone: zoneElement, picker, browse, log };
}
const entry = (name, isDirectory) => ({ name, isDirectory });
const item = found => ({ webkitGetAsEntry: () => found });

check('a press on the zone or its browse opens the chooser once; the chooser\u2019s own click passing through does not', async () => {
  const h = zone();
  await h.zone.dispatch('click', { target: h.browse });
  await h.zone.dispatch('click', { target: h.zone });
  await h.zone.dispatch('click', { target: h.picker });
  assert.deepStrictEqual(h.log, [['chooser'], ['chooser']]);
});

check('files chosen are taken as they came, and the chooser emptied after, so the same files can be chosen again', async () => {
  const h = zone();
  const list = ['a', 'b'];
  h.picker.files = list;
  h.picker.value = 'C:\\fakepath\\a';
  await h.picker.dispatch('change');
  assert.deepStrictEqual(h.log, [['files', list, 'C:\\fakepath\\a']]);
  assert.strictEqual(h.picker.value, '');
});

check('a drag over the zone is marked and allowed; leaving or dropping unmarks it', async () => {
  const h = zone();
  const prevented = [];
  const stopped = type => () => prevented.push(type);
  for (const type of ['dragenter', 'dragover']) {
    await h.zone.dispatch(type, { preventDefault: stopped(type) });
    assert.ok(h.zone.classList.contains('drag'), type);
    assert.ok(prevented.includes(type), `${type}: the drop allowed`);
  }
  await h.zone.dispatch('dragleave', { preventDefault: stopped('dragleave') });
  assert.ok(!h.zone.classList.contains('drag'));
  h.zone.classList.add('drag');
  await h.zone.dispatch('drop', { preventDefault: stopped('drop'), dataTransfer: { items: [], files: [] } });
  assert.ok(!h.zone.classList.contains('drag'));
  assert.ok(prevented.includes('drop'), 'the browser does not open what is dropped');
  assert.deepStrictEqual(prevented, ['dragenter', 'dragover', 'dragleave', 'drop']);
});

check('files dropped are taken as they came; a folder among them has everything dropped read whole', async () => {
  const h = zone();
  const files = ['f'];
  await h.zone.dispatch('drop', { dataTransfer: { items: [item(entry('a.txt', false))], files } });
  await h.zone.dispatch('drop', { dataTransfer: { items: undefined, files } });
  const folder = entry('dir', true);
  const loose = entry('b.txt', false);
  await h.zone.dispatch('drop', { dataTransfer: { items: [item(loose), item(null), { }, item(folder)], files } });
  await h.zone.dispatch('drop', { dataTransfer: null });
  assert.deepStrictEqual(h.log, [['files', files, ''], ['files', files, ''], ['folders', [loose, folder]]]);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page upload panel: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
