'use strict';

/*
 * The views of the file open, asked directly
 * (features/workbench/editor-views.ts): the editor, a Markdown file's
 * preview and the diff of unsaved edits, one shown at a time, each button
 * showing its view or the editor again, the diff's button saying whether
 * the diff is shown; the diff's lines changed with two lines of context and
 * a mark where lines are left out, as text; and a file opened showing the
 * editor.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createEditorViews, editLines } = require('../apps/web/src/features/workbench/editor-views.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);

function harness(original = 'a\nb\nc\n', text = 'a\nB\nc\n') {
  const doc = createDocument();
  const make = tag => { const el = doc.createElement(tag); doc.body.appendChild(el); return el; };
  const elements = { host: make('div'), preview: make('div'), previewButton: make('button'), diff: make('div'), diffBody: doc.createElement('div'), diffButton: make('button') };
  elements.diff.appendChild(elements.diffBody);
  elements.preview.hidden = true;
  elements.diff.hidden = true;
  elements.previewButton.textContent = 'Preview';
  const at = { original, text };
  const log = [];
  const views = createEditorViews({
    document: doc,
    elements: () => elements,
    original: () => at.original,
    text: () => at.text,
    markdown: (host, source) => { log.push(['markdown', source]); host.textContent = `rendered:${source}`; },
    refresh: () => log.push(['refresh'])
  });
  const state = () => [views.shown(), elements.host.style.display, elements.preview.hidden, elements.diff.hidden, elements.previewButton.textContent, elements.diffButton.getAttribute('aria-pressed')];
  return { views, elements, at, log, state };
}

check('the diff is the lines changed, each with two lines either side, a mark where lines are left out', () => {
  assert.deepStrictEqual(editLines('a\nb', 'a\nb'), [], 'no change, nothing to show');
  const before = 'l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10';
  const after = 'l1\nl2\nl3\nl4\nl5\nL6\nl7\nl8\nl9\nl10';
  assert.deepStrictEqual(editLines(before, after).map(l => [l.kind, l.text]), [
    ['gap', '\u00b7\u00b7\u00b7'], ['same', '  l4'], ['same', '  l5'], ['del', '\u2212 l6'], ['add', '+ L6'], ['same', '  l7'], ['same', '  l8']
  ]);
  /* Two changes close together share their context; far apart, each has its own and a mark between. */
  const twice = editLines('1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12', 'X\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\nY');
  assert.deepStrictEqual(twice.filter(l => l.kind === 'gap').length, 1);
  assert.deepStrictEqual(twice[0], { kind: 'del', text: '\u2212 1' }, 'a change on the first line has no mark before it');
});

check('each button shows its view, and the other\'s is put away: never two views at once', () => {
  const h = harness();
  assert.strictEqual(h.views.shown(), 'editor');
  h.views.togglePreview();
  assert.deepStrictEqual(h.state(), ['preview', 'none', false, true, 'Edit', 'false']);
  assert.deepStrictEqual(h.log, [['markdown', 'a\nB\nc\n']]);
  h.views.toggleDiff();
  assert.deepStrictEqual(h.state(), ['diff', 'none', true, false, 'Preview', 'true'], 'the diff in place of the preview');
  h.views.togglePreview();
  assert.deepStrictEqual(h.state(), ['preview', 'none', false, true, 'Edit', 'false'], 'the preview in place of the diff');
  h.views.togglePreview();
  assert.deepStrictEqual(h.state(), ['editor', '', true, true, 'Preview', 'false'], 'the editor again');
  assert.deepStrictEqual(h.log.filter(e => e[0] === 'refresh').length, 1, 'told once it is shown again');
  h.views.toggleDiff();
  h.views.toggleDiff();
  assert.deepStrictEqual([h.state(), h.log.filter(e => e[0] === 'refresh').length], [['editor', '', true, true, 'Preview', 'false'], 2]);
});

check('the diff is drawn as text, each line marked as added, removed or kept, and a file without changes says so', () => {
  const h = harness('a\n<b>\nc\n', 'a\n<i>\nc\n');
  h.views.toggleDiff();
  const spans = h.elements.diffBody.querySelectorAll('span');
  assert.deepStrictEqual(spans.map(s => [s.className, s.textContent]), [['', '  a'], ['del', '\u2212 <b>'], ['add', '+ <i>'], ['', '  c'], ['', '  ']]);
  assert.strictEqual(h.elements.diffBody.querySelectorAll('b').length, 0, 'markup in a line is text');
  /* Shown again, drawn afresh, not added to what was drawn. */
  h.views.toggleDiff();
  h.views.toggleDiff();
  assert.strictEqual(h.elements.diffBody.querySelectorAll('span').length, 5);
  /* A gap is marked as one. */
  const far = harness('1\n2\n3\n4\n5\n6\n7\n8', '1\n2\n3\n4\n5\n6\n7\nX');
  far.views.toggleDiff();
  assert.deepStrictEqual(far.elements.diffBody.querySelectorAll('span')[0].className, 'hunk');
  /* Drawn again for the text as it is now. */
  h.views.toggleDiff();
  h.at.text = h.at.original;
  h.views.toggleDiff();
  assert.strictEqual(h.elements.diffBody.textContent, 'No changes vs the loaded version.');
});

check('a file opened shows the editor, whatever was shown, without being told to refresh', () => {
  const h = harness();
  h.views.toggleDiff();
  h.views.reset();
  assert.deepStrictEqual([h.state(), h.log.filter(e => e[0] === 'refresh').length], [['editor', '', true, true, 'Preview', 'false'], 0]);
  h.views.togglePreview();
  h.views.reset();
  assert.deepStrictEqual(h.state(), ['editor', '', true, true, 'Preview', 'false']);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page editor views: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
