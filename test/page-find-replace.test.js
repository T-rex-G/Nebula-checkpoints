'use strict';

/*
 * Find and replace, asked directly (features/workbench/find-replace.ts), on
 * an editor small enough to read: the query as a pattern, literal or regular,
 * by case or not, and one that is not a pattern said; every match found, the
 * empty ones too, up to the most; a replacement written from its match; the
 * bar opened with what was asked or selected, matches marked and the first in
 * hand; stepping round; an edit searched again without moving the reader;
 * replacing one or all where the match is now; a file the reader cannot
 * change searched and not rewritten; and closing giving the editor its focus
 * back.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createFakeEditor } = require('./helpers/fake-editor');
const { createFindReplace, findIn, literalMatches, matchesIn, patternFor, replacementFor, MOST_MATCHES, TYPING_REST_MS, EDIT_REST_MS } = require('../apps/web/src/features/workbench/find-replace.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const TEXT = 'foo bar foo\nbaz Foo\nbar foo\n';

function finder(text = TEXT, options = {}) {
  const doc = createDocument();
  const make = (id, tag = 'div') => { const el = doc.createElement(tag); el.setAttribute('id', id); doc.body.appendChild(el); return el; };
  const bar = make('findBar');
  bar.hidden = true;
  const put = (id, tag, parent = bar) => { const el = doc.createElement(tag); el.setAttribute('id', id); parent.appendChild(el); return el; };
  const elements = { bar, input: put('findInput', 'input'), count: put('findCount', 'span'), matchCase: put('findCase', 'button'), regex: put('findRegex', 'button'), replaceRow: put('replaceRow', 'div') };
  elements.replacement = put('replaceInput', 'input', elements.replaceRow);
  elements.input.select = () => { elements.input.selected = true; };
  elements.replacement.select = () => {};
  const editor = createFakeEditor(text, options);
  const log = [];
  const timers = [];
  let cm = options.none ? null : editor;
  const find = createFindReplace({
    editor: () => cm,
    elements: () => elements,
    place: () => log.push(['place']),
    showEditor: () => log.push(['editor-shown']),
    active: () => doc.activeElement,
    toast: (message, kind) => log.push(['toast', message, kind]),
    later: (run, ms) => { const timer = { run, ms }; timers.push(timer); return timer; },
    cancel: timer => { const i = timers.indexOf(timer); if (i !== -1) timers.splice(i, 1); }
  });
  const tick = () => { const due = timers.splice(0); due.forEach(timer => timer.run()); return due.map(timer => timer.ms); };
  const query = q => { elements.input.value = q; find.typed(); tick(); };
  const view = () => [elements.count.textContent, editor.selection];
  return { find, elements, editor, log, timers, tick, query, view, doc, swap: next => { cm = next; } };
}

check('a regular expression is a pattern over the whole file, by case or not; one that is not a pattern is said', () => {
  assert.strictEqual(patternFor('', false), null);
  assert.deepStrictEqual([String(patternFor('^a+', false)), String(patternFor('^a+', true))], ['/^a+/gim', '/^a+/gm']);
  assert.strictEqual(patternFor('(', false), 'invalid');
  assert.strictEqual(findIn('a(b', '(', true, false), 'invalid');
  assert.deepStrictEqual(findIn('a(b', '(', false, false), [{ index: 1, end: 2, match: null }], 'typed, a bracket is only a bracket');
  assert.deepStrictEqual(findIn('a.b axb', 'a.b', false, false).map(f => f.index), [0], 'typed, a dot is only a dot');
  assert.deepStrictEqual(findIn('a.b axb', 'a.b', true, false).map(f => f.index), [0, 4]);
  assert.deepStrictEqual(findIn('', 'x', true, false), []);
  assert.deepStrictEqual(findIn('abc', '', false, false), []);
});

check('a typed query is found as the editor finds it: line by line, letters decomposed, by case or not', () => {
  const text = 'Foo foo\n\u00e9cole ECOLE\nfoofoo';
  const at = (q, cs) => literalMatches(text, q, cs).map(f => text.slice(f.index, f.end));
  assert.deepStrictEqual(at('foo', false), ['Foo', 'foo', 'foo', 'foo']);
  assert.deepStrictEqual(at('foo', true), ['foo', 'foo', 'foo']);
  assert.deepStrictEqual(at('ecole', false), ['ECOLE'], 'a word with its accent decomposed is not the word without it');
  assert.deepStrictEqual(at('\u00e9cole', false), ['\u00e9cole'], 'an accent asked for is not folded away');
  assert.deepStrictEqual(at('e', true), ['\u00e9', 'e'], 'an accented letter found by its plain one, and taken whole, never half of it');
  assert.deepStrictEqual(at('ECOLE', true), ['ECOLE']);
  /* A match whose mapped end falls past its line's is held to the line, never taking the line break with it. */
  assert.deepStrictEqual(literalMatches('\u00c9COLE \u00e9cole\nx', '\u00e9cole', true).map(f => [f.index, f.end]), [[6, 11]]);
  assert.deepStrictEqual(at('o\nf', false), [], 'a query does not run across lines');
  assert.deepStrictEqual(literalMatches('ab\ncd', 'b\nc', false), [], 'the field holds no line break; a query given one anyway is not run across lines');
  assert.deepStrictEqual(literalMatches('aaaa', 'aa', false).map(f => [f.index, f.end]), [[0, 2], [2, 4]], 'the next match is looked for from where the last ends');
  /* A letter decomposed into three: the place after it is found by halving, and still lands after it. */
  assert.deepStrictEqual(literalMatches('\u01d6\u01d6x', 'x', false).map(f => [f.index, f.end]), [[2, 3]]);
  assert.deepStrictEqual(literalMatches('ab\ncd', 'c', false), [{ index: 3, end: 4, match: null }], 'places counted through the lines before');
  assert.strictEqual(literalMatches('a'.repeat(MOST_MATCHES + 5), 'a', false).length, MOST_MATCHES);
  /* A letter that folds into more than one -- the German sharp s stays one letter, the ligature becomes two. */
  assert.deepStrictEqual(literalMatches('\ufb01x', 'x', false).map(f => [f.index, f.end]), [[1, 2]]);
});

check('every match is found, the empty ones too, and no more than the most', () => {
  assert.deepStrictEqual(matchesIn('a1 b22 c', /\d+/g).map(m => [m.index, m[0]]), [[1, '1'], [4, '22']]);
  assert.deepStrictEqual(matchesIn('ab\ncd', /^/gm).map(m => m.index), [0, 3], 'each line\'s start');
  assert.deepStrictEqual(matchesIn('aaa', /x*/g).map(m => m.index), [0, 1, 2, 3]);
  assert.strictEqual(matchesIn('a'.repeat(MOST_MATCHES + 5), /a/g).length, MOST_MATCHES);
  /* A pattern left part way through a file -- stopped at the most -- is searched again from the start. */
  const again = /a/g;
  matchesIn('a'.repeat(MOST_MATCHES + 5), again);
  assert.strictEqual(matchesIn('aa', again).length, 2);
  /* A lookbehind sees what is around the match, across lines too. */
  assert.deepStrictEqual(matchesIn('bar foo\nfoo', /(?<=bar )foo/g).map(m => m.index), [4]);
  assert.deepStrictEqual(matchesIn('x\nfoo', /(?<=x\n)foo/g).map(m => m.index), [2]);
});

check('a replacement is written from its match: as typed, or with $&, $1, $<name>, $`, $\' and $$ filled', () => {
  const text = 'say hello world';
  const [m] = matchesIn(text, /(?<first>hello) (world)/g);
  assert.strictEqual(replacementFor('[$1|$2|$<first>|$&|$$|$`|$\'|$3|$9|$<none>|$]', m, text, true), '[hello|world|hello|hello world|$|say ||$3|$9||$]');
  assert.strictEqual(replacementFor('[$1]', m, text, false), '[$1]', 'typed, a dollar is only a dollar');
  const [two] = matchesIn('abcdefghijkl', /(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)/g);
  assert.strictEqual(replacementFor('$11,$10,$1', two, 'abcdefghijkl', true), 'k,j,a');
  const [one] = matchesIn('ab', /(a)/g);
  assert.strictEqual(replacementFor('$10', one, 'ab', true), 'a0', 'a group that does not exist as two digits is read as one');
  const [plain] = matchesIn('ab', /a/g);
  assert.strictEqual(replacementFor('$<x>', plain, 'ab', true), '$<x>', 'no named groups, written as is');
  assert.strictEqual(replacementFor('$&', null, 'ab', true), '$&', 'no match to fill it from, written as is');
});

check('opened: placed, the editor shown, what was asked for or selected searched, the first match in hand', () => {
  const f = finder();
  f.find.open('foo');
  assert.deepStrictEqual(f.log.slice(0, 2), [['place'], ['editor-shown']]);
  assert.deepStrictEqual([f.elements.bar.hidden, f.elements.input.value, f.doc.activeElement === f.elements.input, f.elements.input.selected], [false, 'foo', true, true]);
  assert.deepStrictEqual(f.view(), ['1/4', [0, 3]]);
  assert.deepStrictEqual(f.editor.marks(), [[0, 3, 'cm-find-match'], [8, 11, 'cm-find-match'], [16, 19, 'cm-find-match'], [24, 27, 'cm-find-match']]);
  assert.deepStrictEqual(f.editor.scrolled[0], [0, 90]);
  const s = finder();
  s.editor.selection = [4, 7];
  s.find.open();
  assert.deepStrictEqual([s.elements.input.value, s.view()], ['bar', ['1/2', [4, 7]]]);
  const long = finder('x'.repeat(300));
  long.editor.selection = [0, 300];
  long.find.open();
  assert.strictEqual(long.elements.input.value.length, 120, 'a long selection is taken in part');
  const waiting = finder();
  waiting.find.open('');
  waiting.elements.input.value = 'bar';
  waiting.find.typed();
  waiting.find.open('foo');
  assert.deepStrictEqual([waiting.timers.length, waiting.elements.count.textContent], [0, '1/4'], 'a search still resting is let go of, not run over what was asked');
  const none = finder(TEXT, { none: true });
  none.find.open('foo');
  assert.deepStrictEqual([none.elements.bar.hidden, none.elements.count.textContent], [false, ''], 'no file open: shown, nothing searched');
});

check('typing searches once it rests; stepping goes round either way, and waits for nothing', () => {
  const f = finder();
  f.find.open('');
  assert.strictEqual(f.elements.count.textContent, '0/0');
  f.elements.input.value = 'ba';
  f.find.typed();
  f.elements.input.value = 'bar';
  f.find.typed();
  assert.deepStrictEqual(f.timers.map(t => t.ms), [TYPING_REST_MS], 'the earlier rest let go of');
  f.tick();
  assert.deepStrictEqual(f.view(), ['1/2', [4, 7]]);
  f.find.step(1);
  assert.deepStrictEqual(f.view(), ['2/2', [20, 23]]);
  f.find.step(1);
  assert.deepStrictEqual(f.view(), ['1/2', [4, 7]]);
  f.find.step(-1);
  assert.deepStrictEqual(f.view(), ['2/2', [20, 23]]);
  /* Enter right after typing: the query searched now, then the step. */
  f.elements.input.value = 'foo';
  f.find.typed();
  assert.strictEqual(f.find.key({ key: 'Enter', shiftKey: false }, false), true);
  assert.deepStrictEqual([f.view(), f.timers.length], [['2/4', [8, 11]], 0]);
  assert.strictEqual(f.find.key({ key: 'Enter', shiftKey: true }, false), true);
  assert.deepStrictEqual(f.view(), ['1/4', [0, 3]]);
  assert.strictEqual(f.find.key({ key: 'a', shiftKey: false }, false), false);
  const empty = finder();
  empty.find.open('zzz');
  empty.find.step(1);
  assert.deepStrictEqual(empty.view(), ['0/0', null]);
});

check('match case and regular expression are toggles that say whether they are on, and search again', () => {
  const f = finder();
  f.find.open('foo');
  assert.strictEqual(f.elements.count.textContent, '1/4');
  f.find.toggleCase();
  assert.deepStrictEqual([f.elements.matchCase.className, f.elements.matchCase.getAttribute('aria-pressed'), f.elements.count.textContent], ['on', 'true', '1/3']);
  f.find.toggleCase();
  assert.deepStrictEqual([f.elements.matchCase.className, f.elements.matchCase.getAttribute('aria-pressed'), f.elements.count.textContent], ['', 'false', '1/4']);
  f.elements.input.value = '^ba.';
  f.find.toggleRegex();
  assert.deepStrictEqual([f.elements.regex.getAttribute('aria-pressed'), f.view()], ['true', ['1/2', [12, 15]]]);
  /* A pattern that is not one says so, and is searched for nothing. */
  f.elements.input.value = 'ba(';
  f.find.typed();
  f.tick();
  assert.deepStrictEqual([f.elements.count.textContent, f.elements.count.className, f.elements.input.getAttribute('aria-invalid'), f.editor.marks()], ['Invalid', 'invalid', 'true', []]);
  f.elements.input.value = 'baz';
  f.find.typed();
  f.tick();
  assert.deepStrictEqual([f.elements.count.textContent, f.elements.count.className, f.elements.input.getAttribute('aria-invalid')], ['1/1', '', null]);
  /* A toggle with a search still resting: the query as it is now, once. */
  f.elements.input.value = 'bar';
  f.find.typed();
  f.find.toggleRegex();
  assert.deepStrictEqual([f.timers.length, f.elements.count.textContent], [0, '1/2']);
});

check('an edit while the bar is open is searched again once it rests, without moving the reader', () => {
  const f = finder();
  f.find.open('foo');
  f.editor.selection = [12, 12];
  f.editor.type('foo ', 12);
  assert.deepStrictEqual(f.timers.map(t => t.ms), [EDIT_REST_MS]);
  f.editor.type('x', 0);
  assert.strictEqual(f.timers.length, 1, 'one rest for the edits together');
  f.tick();
  assert.deepStrictEqual([f.elements.count.textContent, f.editor.selection], ['1/5', [12, 12]]);
  assert.deepStrictEqual(f.editor.marks().map(m => m[0]), [1, 9, 13, 21, 29]);
  /* The match in hand stays the one the reader stepped to, wherever the edit moved it. */
  const g = finder();
  g.find.open('foo');
  g.find.step(1);
  g.find.step(1);
  g.editor.type('x', 0);
  g.tick();
  assert.strictEqual(g.elements.count.textContent, '3/4');
  /* Closed, edits are not watched. */
  f.find.close();
  assert.strictEqual(f.editor.listening('changes'), 0);
  f.editor.type('foo', 0);
  assert.strictEqual(f.timers.length, 0);
});

check('a replacement lands where the match is now, even after an edit that has not rested', () => {
  const f = finder();
  f.find.open('foo');
  f.elements.replacement.value = 'Q';
  f.editor.type('XYZ', 0);
  f.find.replaceOne();
  assert.strictEqual(f.editor.getValue(), 'XYZQ bar foo\nbaz Foo\nbar foo\n', 'the reader\'s typing kept, the match replaced');
  assert.deepStrictEqual([f.view(), f.timers.length], [['1/3', [9, 12]], 0], 'the next match in hand');
  assert.strictEqual(f.find.key({ key: 'Enter', shiftKey: false }, true), true);
  assert.strictEqual(f.editor.getValue(), 'XYZQ bar Q\nbaz Foo\nbar foo\n');
  f.find.replaceAll();
  assert.deepStrictEqual([f.editor.getValue(), f.elements.count.textContent], ['XYZQ bar Q\nbaz Q\nbar Q\n', '0/0']);
  assert.deepStrictEqual(f.log.filter(e => e[0] === 'toast'), [['toast', 'Replaced 2 occurrences \u2014 remember to commit or stage', 'ok']]);
  assert.strictEqual(f.timers.length, 0, 'its own replacements are not edits to search again');
  /* Replaced in hand, the next match is the one after it, not the first. */
  const second = finder();
  second.find.open('foo');
  second.find.step(1);
  second.elements.replacement.value = 'Q';
  second.find.replaceOne();
  assert.deepStrictEqual([second.editor.getValue(), second.view()], ['foo bar Q\nbaz Foo\nbar foo\n', ['2/3', [14, 17]]]);
  /* All of a line's matches replaced, each where it was, whatever the replacement's length. */
  const line = finder('foo foo foo');
  line.find.open('foo');
  line.elements.replacement.value = 'longer';
  line.find.replaceAll();
  assert.strictEqual(line.editor.getValue(), 'longer longer longer');
  /* All replaced after an edit that has not rested: where the matches are now. */
  const after = finder();
  after.find.open('foo');
  after.elements.replacement.value = 'Q';
  after.editor.type('XYZ', 0);
  after.find.replaceAll();
  assert.strictEqual(after.editor.getValue(), 'XYZQ bar Q\nbaz Q\nbar Q\n');
  const one = finder('a foo');
  one.find.open('foo');
  one.find.replaceAll();
  assert.deepStrictEqual([one.editor.getValue(), one.log.filter(e => e[0] === 'toast')[0][1]], ['a ', 'Replaced 1 occurrence \u2014 remember to commit or stage']);
  one.find.replaceOne();
  one.find.replaceAll();
  assert.strictEqual(one.log.filter(e => e[0] === 'toast').length, 1, 'nothing to replace, nothing said');
});

check('a regular expression is replaced from its match, its surroundings counted', () => {
  const f = finder('bar foo\nbaz foo\nbar foo\n');
  f.find.open('(?<=bar )(f)oo');
  f.find.toggleRegex();
  assert.strictEqual(f.elements.count.textContent, '1/2');
  f.elements.replacement.value = '[$1$&]';
  f.find.replaceAll();
  assert.strictEqual(f.editor.getValue(), 'bar [ffoo]\nbaz foo\nbar [ffoo]\n');
  const single = finder('bar foo\nbar foo\n');
  single.find.open('(f)(o)o');
  single.find.toggleRegex();
  single.elements.replacement.value = '<$2$1>';
  single.find.replaceOne();
  assert.strictEqual(single.editor.getValue(), 'bar <of>\nbar foo\n', 'one replaced from its match too');
  const lines = finder('a\nb\n');
  lines.find.open('^');
  lines.find.toggleRegex();
  lines.elements.replacement.value = '> ';
  lines.find.replaceAll();
  assert.strictEqual(lines.editor.getValue(), '> a\n> b\n> ', 'each line\'s start, the last empty one too');
});

check('a file the reader cannot change is searched, and not offered to be rewritten', () => {
  const f = finder(TEXT, { readOnly: true });
  f.find.open('foo');
  assert.deepStrictEqual([f.elements.replaceRow.hidden, f.elements.count.textContent], [true, '1/4']);
  f.elements.replacement.value = 'Q';
  f.find.replaceOne();
  f.find.replaceAll();
  f.find.key({ key: 'Enter', shiftKey: false }, true);
  assert.deepStrictEqual([f.editor.getValue(), f.log.filter(e => e[0] === 'toast')], [TEXT, []]);
  /* The same bar opened on a file that can be changed offers it again. */
  f.editor.setReadOnly(false);
  f.find.open('foo');
  assert.strictEqual(f.elements.replaceRow.hidden, false);
  /* And a file made read-only under an open bar is not rewritten either. */
  f.editor.setReadOnly(true);
  f.find.replaceAll();
  assert.strictEqual(f.editor.getValue(), TEXT);
});

check('closing: matches let go of, waiting searches dropped, and focus in the bar given back to the editor', () => {
  const f = finder();
  f.find.open('foo');
  f.elements.input.value = 'bar';
  f.find.typed();
  f.editor.type('z', 0);
  assert.strictEqual(f.find.key({ key: 'Escape', shiftKey: false }, false), false);
  assert.deepStrictEqual([f.elements.bar.hidden, f.editor.marks(), f.timers.length, f.editor.focused], [true, [], 0, 1]);
  f.tick();
  assert.deepStrictEqual(f.editor.marks(), [], 'nothing searched once closed');
  /* Closed with focus elsewhere -- another file opened from the tree -- focus stays where it is. */
  const g = finder();
  g.find.open('foo');
  g.doc.body.focus = () => {};
  g.doc.activeElement = g.doc.body;
  g.find.close();
  assert.strictEqual(g.editor.focused, 0);
  /* The editor swapped while open: the old one let go of. */
  const h = finder();
  h.find.open('foo');
  const next = createFakeEditor('foo');
  h.swap(next);
  h.find.open('foo');
  assert.deepStrictEqual([h.editor.listening('changes'), next.listening('changes')], [0, 1]);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page find replace: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
