'use strict';

/*
 * Unsaved drafts and recent files, asked directly
 * (features/workbench/drafts.ts): a draft written once the edit rests,
 * under the repository, branch and file of the edit, or dropped when the
 * text is the file's again; written at once when flushed -- another file
 * opened, the page hidden or left -- and never across a sign-out; offered
 * when its file opens with other text, said as it appears, restored or
 * discarded; a draft that is not one let go of, never stopping its file; and
 * a repository's recent files, newest first, at most eight.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createDrafts, draftKey, readDraft, recentFiles, rememberRecent, DRAFT_REST_MS } = require('../apps/web/src/features/workbench/drafts.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const KEY = 'nv_draft:sandbox/demo@main:src/a.js';

function storage(initial = {}) {
  const held = { ...initial };
  return {
    held,
    getItem: key => (key in held ? held[key] : null),
    setItem: (key, value) => { held[key] = String(value); },
    removeItem: key => { delete held[key]; }
  };
}

function harness(options = {}) {
  const doc = createDocument();
  const anchor = doc.createElement('div');
  anchor.className = 'editor-bar';
  doc.body.appendChild(anchor);
  doc.body.appendChild(doc.createElement('main'));
  const store = options.storage || storage(options.held);
  const at = { place: { owner: 'sandbox', repo: 'demo', branch: 'main' }, epoch: 1, file: { path: 'src/a.js', original: 'loaded' }, text: 'loaded', now: 1000 };
  const timers = [];
  const log = [];
  const drafts = createDrafts({
    storage: () => (options.refuse ? (() => { throw new Error('denied'); })() : store),
    place: () => at.place,
    epoch: () => at.epoch,
    file: () => at.file,
    text: () => at.text,
    now: () => at.now,
    later: (run, ms) => { const timer = { run, ms }; timers.push(timer); return timer; },
    cancel: timer => { const i = timers.indexOf(timer); if (i !== -1) timers.splice(i, 1); },
    document: doc,
    anchor: () => (options.noAnchor ? null : anchor),
    ago: iso => `ago(${iso})`,
    restored: content => log.push(['restored', content])
  });
  const tick = () => timers.splice(0).forEach(timer => timer.run());
  const bar = () => doc.body.querySelector('#draftBar');
  return { drafts, store, at, timers, tick, log, bar, doc, anchor };
}

check('a kept draft is read only when it is one: text, and a time that is a time', () => {
  assert.strictEqual(draftKey({ owner: 'o', repo: 'r', branch: 'feature/x' }, 'a/b.js'), 'nv_draft:o/r@feature/x:a/b.js');
  assert.deepStrictEqual(readDraft(JSON.stringify({ content: 'x', t: 5 })), { content: 'x', t: 5 });
  for (const raw of [null, 'not json', 'null', '5', '"x"', '[]', JSON.stringify({ content: 'x' }), JSON.stringify({ t: 5 }), JSON.stringify({ content: 5, t: 5 }), JSON.stringify({ content: 'x', t: 'yesterday' }), JSON.stringify({ content: 'x', t: '2020-01-01' }), JSON.stringify({ content: 'x', t: null }), JSON.stringify({ content: 'x', t: 1e20 })]) {
    assert.strictEqual(readDraft(raw), null, String(raw));
  }
});

check('an edit is kept once it rests, under the repository, branch and file it was typed in', () => {
  const h = harness();
  h.at.text = 'typed';
  h.drafts.save();
  h.drafts.save();
  assert.deepStrictEqual([h.timers.map(t => t.ms), h.store.held], [[DRAFT_REST_MS], {}], 'one rest for the edits together, nothing yet');
  /* The branch changes before it rests: the draft is still the edit's. */
  h.at.place = { owner: 'sandbox', repo: 'demo', branch: 'dev' };
  h.tick();
  assert.deepStrictEqual(JSON.parse(h.store.held[KEY]), { content: 'typed', t: 1000 });
  /* The text back as the file had it: the draft goes. */
  h.at.place = { owner: 'sandbox', repo: 'demo', branch: 'main' };
  h.at.text = 'loaded';
  h.drafts.save();
  h.tick();
  assert.deepStrictEqual(h.store.held, {});
});

check('a waiting draft is written at once when flushed, and not twice; never one from before a sign-out', () => {
  const h = harness();
  h.at.text = 'typed';
  h.drafts.save();
  h.drafts.flush();
  assert.deepStrictEqual([JSON.parse(h.store.held[KEY]).content, h.timers.length], ['typed', 0]);
  delete h.store.held[KEY];
  h.drafts.flush();
  assert.deepStrictEqual(h.store.held, {}, 'nothing waiting, nothing written');
  const out = harness();
  out.at.text = 'typed';
  out.drafts.save();
  out.at.epoch = 2;
  out.drafts.flush();
  assert.deepStrictEqual(out.store.held, {}, 'signed out meanwhile: never written');
  const none = harness();
  none.at.file = null;
  none.drafts.save();
  assert.strictEqual(none.timers.length, 0, 'no file open, nothing to keep');
});

check('a draft dropped or cleared goes, the one waiting with it; one kept is kept as given', () => {
  const h = harness({ held: { [KEY]: JSON.stringify({ content: 'old', t: 1 }) } });
  h.at.text = 'typed';
  h.drafts.save();
  h.drafts.drop('src/a.js');
  h.tick();
  assert.deepStrictEqual([h.store.held, h.timers.length], [{}, 0]);
  h.drafts.keep('src/b.js', 'kept text');
  assert.deepStrictEqual(JSON.parse(h.store.held['nv_draft:sandbox/demo@main:src/b.js']), { content: 'kept text', t: 1000 });
  h.drafts.clear('src/b.js');
  assert.deepStrictEqual(h.store.held, {});
});

check('a file opened with a draft other than its text offers it, said as it appears; restored or discarded, the bar goes', () => {
  const h = harness({ held: { [KEY]: JSON.stringify({ content: 'the <draft>', t: 0 }) } });
  h.drafts.offer('src/a.js', 'loaded');
  const bar = h.bar();
  assert.ok(bar, 'offered');
  assert.strictEqual(bar.getAttribute('role'), 'status');
  assert.strictEqual(bar.querySelector('span').textContent, 'Unsaved draft from ago(1970-01-01T00:00:00.000Z)');
  const kids = h.doc.body.childNodes;
  assert.strictEqual(kids[kids.indexOf(h.anchor) + 1], bar, 'right after the editor\'s bar');
  assert.deepStrictEqual(bar.querySelectorAll('button').map(b => [b.textContent, b.getAttribute('type')]), [['Restore', 'button'], ['Discard', 'button']]);
  bar.querySelector('#draftRestore').click();
  assert.deepStrictEqual([h.log, h.bar()], [[['restored', 'the <draft>']], null]);
  /* Offered again, a second offer replaces the first; discarded, the draft goes. */
  h.drafts.offer('src/a.js', 'loaded');
  h.drafts.offer('src/a.js', 'loaded');
  assert.strictEqual(h.doc.body.querySelectorAll('.draft-bar').length, 1);
  h.bar().querySelector('#draftDiscard').click();
  assert.deepStrictEqual([h.bar(), h.store.held], [null, {}]);
  h.drafts.offer('src/a.js', 'loaded');
  h.drafts.removeBar();
  assert.strictEqual(h.bar(), null);
});

check('a draft the same as the file, or not a draft at all, is let go of and nothing is offered', () => {
  for (const raw of [JSON.stringify({ content: 'loaded', t: 1 }), JSON.stringify({ content: 'x' }), 'garbage', '5']) {
    const h = harness({ held: { [KEY]: raw } });
    h.drafts.offer('src/a.js', 'loaded');
    assert.deepStrictEqual([h.bar(), h.store.held], [null, {}], raw);
  }
  const none = harness();
  none.drafts.offer('src/a.js', 'loaded');
  assert.strictEqual(none.bar(), null);
  const nowhere = harness({ held: { [KEY]: JSON.stringify({ content: 'x', t: 1 }) }, noAnchor: true });
  nowhere.drafts.offer('src/a.js', 'loaded');
  assert.strictEqual(nowhere.bar(), null, 'no editor bar to follow, nothing offered');
});

check('storage refused keeps nothing and breaks nothing', () => {
  const h = harness({ refuse: true });
  h.at.text = 'typed';
  h.drafts.save();
  h.tick();
  h.drafts.keep('x', 'y');
  h.drafts.clear('x');
  h.drafts.offer('src/a.js', 'loaded');
  assert.strictEqual(h.bar(), null);
  assert.deepStrictEqual([recentFiles(null, { owner: 'o', repo: 'r' }), recentFiles(storage(), null)], [[], []]);
  const refusing = { getItem: () => { throw new Error('denied'); }, setItem: () => { throw new Error('denied'); }, removeItem: () => {} };
  assert.deepStrictEqual(recentFiles(refusing, { owner: 'o', repo: 'r' }), []);
  rememberRecent(refusing, { owner: 'o', repo: 'r' }, 'a');
});

check('a repository\'s recent files, newest first, each once, at most eight; what is kept that is not a list is none', () => {
  const s = storage();
  const place = { owner: 'o', repo: 'r' };
  for (const path of ['a', 'b', 'c', 'a', 'd', 'e', 'f', 'g', 'h', 'i']) rememberRecent(s, place, path);
  assert.deepStrictEqual(recentFiles(s, place), ['i', 'h', 'g', 'f', 'e', 'd', 'a', 'c']);
  assert.deepStrictEqual(Object.keys(s.held), ['nv_recent:o/r']);
  assert.deepStrictEqual(recentFiles(s, { owner: 'o', repo: 'other' }), [], 'another repository\'s are its own');
  const again = storage();
  for (const path of ['x', 'y', 'x']) rememberRecent(again, place, path);
  assert.deepStrictEqual(recentFiles(again, place), ['x', 'y'], 'opened again, a file moves to the front, once');
  for (const raw of ['{}', '"a"', 'garbage', '[1, "x", null]']) {
    const t = storage({ 'nv_recent:o/r': raw });
    assert.deepStrictEqual(recentFiles(t, place), raw === '[1, "x", null]' ? ['x'] : [], raw);
    rememberRecent(t, place, 'new');
    assert.strictEqual(recentFiles(t, place)[0], 'new', `${raw}: remembered over it`);
  }
  rememberRecent(s, null, 'z');
  assert.ok(!recentFiles(s, place).includes('z'));
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page drafts: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
