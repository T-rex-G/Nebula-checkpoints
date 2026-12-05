'use strict';

/*
 * The staged changes, asked directly (features/workbench/staged-changes.ts
 * and line-diff.ts): staging, replacing and unstaging by path; the panel's
 * list, its focus and its count; each file's preview against the exact
 * commit; and the reviewed commit -- refused when anything it was reviewed
 * for changed, and once taken by the provider, said and no longer staged,
 * whatever changed while it was out.
 */

const assert = require('assert');
const sc = require('../apps/web/src/features/workbench/staged-changes.ts');
const { lineDiff, LINE_DIFF_LIMIT } = require('../apps/web/src/features/workbench/line-diff.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const held = () => { let release; const promise = new Promise(resolve => { release = resolve; }); return { promise, release }; };
const b64 = value => Buffer.from(value).toString('base64');
const HEAD = 'a'.repeat(40);

function setup(options = {}) {
  const log = [];
  const page = {
    work: options.work === undefined ? { owner: 'octo', repo: 'demo', branch: 'main' } : options.work,
    epoch: 1, me: 'me', head: options.head === undefined ? HEAD : options.head,
    staged: (options.staged || [{ op: 'put', path: 'src/a.js', content: 'a = 2\n' }]).map(op => ({ ...op })),
    message: options.message || '', open: Boolean(options.open), active: options.active === undefined ? { name: 'opener', isConnected: true, closest: () => null, focus: () => log.push(['focus', 'opener']) } : options.active,
    holds: options.holds !== false, lost: Boolean(options.lost)
  };
  const host = { innerHTML: '', rows: [], appendChild: row => host.rows.push(row) };
  const answers = options.answers || {};
  const dialogs = [...(options.dialogs || [])];
  const x = sc.createStagedChanges({
    api: async (path, request) => {
      log.push(['api', path, request === undefined ? null : request]);
      const key = `${request ? request.method : 'GET'} ${path.split('?')[0]}`;
      const name = new URL(path, 'https://x').searchParams.get('path');
      const answer = answers[`${key} ${name}`] !== undefined ? answers[`${key} ${name}`] : answers[key];
      const value = typeof answer === 'function' ? await answer(request, page) : answer;
      if (value instanceof Error) throw value;
      if (value !== undefined) return value;
      /* By default, every file is there with one line, and every commit is taken. */
      return key.startsWith('GET ') ? { sha: 's0', content: b64('a = 1\n') } : { commit: 'c'.repeat(40) };
    },
    work: () => page.work,
    epoch: () => page.epoch,
    identity: () => page.me,
    staged: () => page.staged,
    setStaged: changes => { page.staged = changes; log.push(['set', changes.map(op => op.path)]); },
    mutateStaged: change => { change(page.staged); log.push(['mutate', page.staged.map(op => op.path)]); },
    headSha: () => page.head,
    rememberHead: (commit, branch) => { log.push(['head', commit, branch]); page.head = String(commit); },
    decode: base64 => Buffer.from(base64, 'base64').toString('utf8'),
    modal: async request => {
      log.push(['modal', request]);
      const next = dialogs.length ? dialogs.shift() : true;
      return typeof next === 'function' ? next(page) : next;
    },
    ensureCsrf: async () => { log.push(['csrf']); if (options.csrf) options.csrf(page); },
    queueCommit: async (op, error) => { log.push(['queue', op, error.message]); return Boolean(options.queued); },
    presentError: error => log.push(['error', error.message]),
    toast: (message, kind) => log.push(['toast', message, kind === undefined ? null : kind]),
    reloadTree: () => log.push(['tree']),
    refreshRate: () => log.push(['rate']),
    productName: 'Nebulaverse-X',
    closeIcon: '<svg>x</svg>',
    ui: {
      count: n => log.push(['count', n]),
      list: () => { log.push(['list']); host.rows = []; return host; },
      row: () => {
        const parts = { '.stage-path': { textContent: '' }, '.stage-x': { listeners: [], addEventListener(type, run) { this.listeners.push(run); } } };
        return { className: '', innerHTML: '', parts, querySelector: selector => parts[selector] || null };
      },
      message: () => page.message,
      clearMessage: () => { page.message = ''; log.push(['message-cleared']); },
      busy: on => log.push(['busy', on]),
      isOpen: () => page.open,
      open: () => { page.open = true; log.push(['panel-open']); },
      close: () => { page.open = false; log.push(['panel-closed']); },
      active: () => page.active,
      returnable: element => Boolean(element) && element.name !== 'body' && element.name !== 'in-dialog',
      holdsFocus: () => page.holds,
      lost: () => page.lost,
      commitButton: () => ({ focus: o => log.push(['focus', 'commit', o]) }),
      closeButton: () => ({ focus: o => log.push(['focus', 'close', o]) })
    }
  });
  return { x, log, page, host };
}
const kinds = (log, ...names) => log.filter(entry => names.includes(entry[0]));
const paths = page => page.staged.map(op => op.path);

check('the line diff keeps, removes and adds lines by their common subsequence, and past its limit replaces the whole', () => {
  assert.deepStrictEqual(lineDiff(['a', 'b', 'c'], ['a', 'x', 'c', 'd']), [[' ', 'a'], ['-', 'b'], ['+', 'x'], [' ', 'c'], ['+', 'd']]);
  assert.deepStrictEqual(lineDiff([], ['a']), [['+', 'a']]);
  assert.deepStrictEqual(lineDiff(['a'], []), [['-', 'a']]);
  assert.deepStrictEqual(lineDiff(['a', 'b'], ['b', 'a']), [['-', 'a'], [' ', 'b'], ['+', 'a']]);
  assert.deepStrictEqual(lineDiff(['x', 'a', 'b'], ['a', 'b', 'y']), [['-', 'x'], [' ', 'a'], [' ', 'b'], ['+', 'y']]);
  assert.strictEqual(LINE_DIFF_LIMIT, 4000000);
  const big = Array.from({ length: 2001 }, (_, i) => `l${i}`);
  const other = Array.from({ length: 2000 }, (_, i) => `l${i}`);
  const whole = lineDiff(big, other);
  assert.strictEqual(whole.length, 4001, 'past the limit, everything out and everything in');
  assert.deepStrictEqual([whole[0], whole[2001]], [['-', 'l0'], ['+', 'l0']]);
  const atLimit = lineDiff(Array.from({ length: 2000 }, (_, i) => `l${i}`), other);
  assert.ok(atLimit.every(line => line[0] === ' '), 'at the limit itself, still compared');
});

check('staging replaces a change to the same path, keeps the rest in order, and draws the list again only while it is shown', () => {
  const s = setup({ staged: [{ op: 'put', path: 'a', content: '1' }, { op: 'put', path: 'b', content: '1' }] });
  s.x.add({ op: 'put', path: 'a', content: '2' });
  assert.deepStrictEqual(s.page.staged, [{ op: 'put', path: 'b', content: '1' }, { op: 'put', path: 'a', content: '2' }]);
  assert.deepStrictEqual(kinds(s.log, 'count', 'list'), [['count', 2]]);
  s.page.open = true;
  s.x.add({ op: 'delete', path: 'c' });
  assert.deepStrictEqual(kinds(s.log, 'count', 'list').slice(1), [['count', 3], ['list']]);
  assert.deepStrictEqual(s.host.rows.map(row => row.parts['.stage-path'].textContent), ['b', 'a', 'c']);
});

check('unstaging takes away the change of the path pressed, even after the list was reordered', () => {
  const s = setup({ open: true, staged: [{ op: 'put', path: 'a', content: '1' }, { op: 'put', path: 'b', content: '1' }] });
  s.x.render();
  const [pressA] = s.host.rows;
  s.x.add({ op: 'put', path: 'a', content: '2' });
  assert.deepStrictEqual(paths(s.page), ['b', 'a']);
  pressA.parts['.stage-x'].listeners[0]();
  assert.deepStrictEqual(paths(s.page), ['b'], 'the row pressed was a, whatever its place now');
  s.x.unstage('nowhere');
  assert.deepStrictEqual(paths(s.page), ['b']);
  s.x.unstage('b');
  assert.deepStrictEqual([paths(s.page), s.host.innerHTML.includes('Nothing staged yet.')], [[], true]);
});

check('the panel lists each change with its operation and a path that is text, or says nothing is staged', () => {
  const s = setup({ staged: [{ op: 'put', path: '<b>x</b>.js', content: '' }, { op: 'delete', path: 'old.txt' }] });
  s.x.render();
  assert.deepStrictEqual(s.host.rows.map(row => [row.className, row.parts['.stage-path'].textContent]), [['stage-item', '<b>x</b>.js'], ['stage-item', 'old.txt']]);
  assert.ok(s.host.rows[0].innerHTML.includes('<span class="stage-op op-put">PUT</span>') && s.host.rows[1].innerHTML.includes('<span class="stage-op op-del">DEL</span>'));
  assert.ok(s.host.rows[0].innerHTML.includes('<button class="stage-x" aria-label="Unstage"><svg>x</svg></button>'));
  assert.ok(!s.host.rows[0].innerHTML.includes('<b>x</b>'), 'the path is never markup');
  const empty = setup({ staged: [] });
  empty.x.render();
  assert.strictEqual(empty.host.innerHTML, '<div class="stage-empty">Nothing staged yet.<br><br>Use <b>Stage</b> in the editor (or stage new files &amp; deletions) to build up a set of changes, then commit them all here as <b>one atomic commit</b>.</div>');
  assert.deepStrictEqual(empty.host.rows, []);
  const counted = setup({ staged: [{ op: 'delete', path: 'a' }, { op: 'delete', path: 'b' }] });
  counted.x.count();
  assert.deepStrictEqual(counted.log, [['count', 2]]);
});

check('the panel takes focus as it opens and gives it back as it closes, only to what can take it', () => {
  const s = setup({});
  s.x.open();
  assert.deepStrictEqual(s.log, [['list'], ['panel-open'], ['focus', 'commit', { preventScroll: true }]]);
  s.page.active = { name: 'elsewhere' };
  s.x.open();
  s.x.close();
  assert.deepStrictEqual(s.log.slice(-2), [['panel-closed'], ['focus', 'opener']], 'what held focus when it first opened gets it back');
  const empty = setup({ staged: [] });
  empty.x.open();
  assert.deepStrictEqual(kinds(empty.log, 'focus'), [['focus', 'close', { preventScroll: true }]]);
  for (const [active, holds] of [[{ name: 'body' }, true], [{ name: 'in-dialog' }, true], [{ name: 'gone', isConnected: false, closest: () => null, focus: () => assert.fail('gone') }, true],
    [{ name: 'hidden', isConnected: true, closest: () => ({}), focus: () => assert.fail('hidden') }, true], [{ name: 'away', isConnected: true, closest: () => null, focus: () => assert.fail('not held') }, false], [null, true]]) {
    const t = setup({ active, holds });
    t.x.open();
    t.x.close();
    assert.deepStrictEqual(kinds(t.log, 'focus').length, 1, JSON.stringify(active && active.name));
  }
  const twice = setup({});
  twice.x.close();
  assert.deepStrictEqual(twice.log, [['panel-closed']], 'closed without opening, nothing to give back');
});

check('each file is previewed against the exact commit: created, updated, deleted or unchanged', async () => {
  const s = setup({ staged: [
    { op: 'put', path: 'new.txt', content: 'hello\n', newFile: true },
    { op: 'put', path: 'empty.txt', content: '', newFile: true },
    { op: 'put', path: 'a.js', content: 'a = 2\n' },
    { op: 'put', path: 'same.js', content: 'same\n' },
    { op: 'delete', path: 'old.txt', content: 'never shown' },
    { op: 'put', path: '<i>x</i>.md', content: 'x\n' }
  ], answers: {
    'GET /api/repo/octo/demo/file new.txt': Object.assign(new Error('Not found'), { status: 404 }),
    'GET /api/repo/octo/demo/file empty.txt': Object.assign(new Error('Not found'), { status: 404 }),
    'GET /api/repo/octo/demo/file a.js': { sha: 'sa', content: b64('a = 1\n') },
    'GET /api/repo/octo/demo/file same.js': { sha: 'ss', content: b64('same\n') },
    'GET /api/repo/octo/demo/file old.txt': { sha: 'so', content: b64('<gone>\n') },
    'GET /api/repo/octo/demo/file <i>x</i>.md': { sha: 'sx', content: b64('x\n') }
  }, dialogs: [false] });
  const scope = { path: 'octo/demo', owner: 'octo', repo: 'demo', branch: 'main', head: HEAD };
  const previews = await sc.previewStaged({ api: path => s.log.push(['api', path]) && Promise.resolve(s.page) && setup.api, decode: () => '' }, scope, []).catch(() => null);
  assert.deepStrictEqual(previews, []);
  await s.x.commit();
  assert.deepStrictEqual(kinds(s.log, 'api').map(entry => entry[1]), ['new.txt', 'empty.txt', 'a.js', 'same.js', 'old.txt', '<i>x</i>.md'].map(name => `/api/repo/octo/demo/file?ref=${HEAD}&path=${encodeURIComponent(name)}`));
  const body = kinds(s.log, 'modal')[0][1].bodyHTML;
  assert.ok(body.includes('<h3 class="mono">new.txt</h3><p class="stage-preview-kind">Create file</p><pre class="diff-patch mono"><span class="add">+ hello</span><span class="add">+ </span></pre>'));
  assert.ok(body.includes('<h3 class="mono">empty.txt</h3><p class="stage-preview-kind">Create empty file</p></section>'), 'nothing to show, no empty patch');
  assert.ok(body.includes('<p class="stage-preview-kind">Update file</p><pre class="diff-patch mono"><span class="del">- a = 1</span><span class="add">+ a = 2</span><span class="">  </span></pre>'));
  assert.ok(body.includes('<h3 class="mono">same.js</h3><p class="stage-preview-kind">No content changes</p></section>'));
  assert.ok(body.includes('<p class="stage-preview-kind">Delete file</p><pre class="diff-patch mono"><span class="del">- &lt;gone&gt;</span><span class="del">- </span></pre>'), 'a deletion shows the file going, whatever it carries');
  assert.ok(body.includes('<h3 class="mono">&lt;i&gt;x&lt;/i&gt;.md</h3><p class="stage-preview-kind">No content changes</p>'), 'a path is never markup');
});

check('a preview that cannot be made stops the review, and nothing is sent', async () => {
  const refuse = async (answer, change, said) => {
    const s = setup({ staged: [change], answers: { 'GET /api/repo/octo/demo/file': answer } });
    await s.x.commit();
    assert.deepStrictEqual([kinds(s.log, 'error'), kinds(s.log, 'modal').length, kinds(s.log, 'busy')], [[['error', said]], 0, [['busy', true], ['busy', false]]], said);
  };
  await refuse({ sha: 's', content: b64('x') }, { op: 'put', path: 'n.txt', content: '', newFile: true }, 'n.txt already exists. Open it in the editor to stage an update instead.');
  await refuse(Object.assign(new Error('Not found'), { status: 404 }), { op: 'delete', path: 'd.txt' }, 'Not found');
  await refuse(Object.assign(new Error('Unavailable'), { status: 503 }), { op: 'put', path: 'a.js', content: '' }, 'Unavailable');
  for (const answer of [{ sha: 's', tooLarge: true }, { sha: 's', lfs: true, content: '' }, { sha: 's', binary: true, content: '' }, { sha: 's' }, { sha: 's', content: 1 }]) {
    await refuse(answer, { op: 'put', path: 'b.bin', content: '' }, 'b.bin cannot be previewed as text here. Review it with a tool that supports this file before committing.');
  }
  const big = 'x'.repeat(1024 * 1024);
  await refuse({ sha: 's', content: b64(big) }, { op: 'put', path: 'big.txt', content: `${big}y` }, 'This staged diff is too large or contains binary content. Split it into smaller text changes for review.');
  await refuse({ sha: 's', content: b64('a\0b') }, { op: 'put', path: 'z.txt', content: 'a' }, 'This staged diff is too large or contains binary content. Split it into smaller text changes for review.');
  await refuse({ sha: 's', content: b64('a') }, { op: 'put', path: 'z.txt', content: 'a\0' }, 'This staged diff is too large or contains binary content. Split it into smaller text changes for review.');
  const lines = Array.from({ length: 5000 }, (_, i) => `l${i}`).join('\n');
  await refuse({ sha: 's', content: b64(lines) }, { op: 'put', path: 'long.txt', content: `${lines}\nmore` }, 'This staged diff has too many lines to review here. Split it into smaller changes.');
  const fits = setup({ staged: [{ op: 'put', path: 'fits.txt', content: Array.from({ length: 5000 }, (_, i) => `m${i}`).join('\n') }], answers: { 'GET /api/repo/octo/demo/file': { sha: 's', content: b64(Array.from({ length: 5000 }, (_, i) => `l${i}`).join('\n')) } }, dialogs: [false] });
  await fits.x.commit();
  assert.deepStrictEqual([kinds(fits.log, 'error'), kinds(fits.log, 'modal').length], [[], 1], 'ten thousand lines are still reviewed');
});

check('the review names the repository, branch, expected commit and message; cancelled, nothing is sent', async () => {
  const s = setup({ work: { owner: 'o<', repo: 'r', branch: 'b&' }, message: '  Tidy <up>  ', dialogs: [false] });
  await s.x.commit();
  const [[, request]] = kinds(s.log, 'modal');
  assert.deepStrictEqual([request.title, request.wide, request.okText], ['Review staged changes', true, 'Commit 1 change']);
  assert.ok(request.bodyHTML.startsWith(`<dl class="stage-review-facts">
          <dt>Repository</dt><dd>o&lt;/r</dd>
          <dt>Branch</dt><dd>b&amp;</dd>
          <dt>Expected commit</dt><dd><code class="stage-preview-head mono">${HEAD}</code></dd>
          <dt>Message</dt><dd>Tidy &lt;up&gt;</dd>
        </dl>`));
  assert.ok(request.bodyHTML.endsWith('<p class="hint">Commit only if these changes match your intent. A moved branch head is refused by the server.</p>'));
  assert.deepStrictEqual(kinds(s.log, 'csrf', 'error', 'toast', 'queue'), []);
  assert.deepStrictEqual(kinds(s.log, 'busy'), [['busy', true], ['busy', false]]);
  const many = setup({ staged: [{ op: 'put', path: 'a', content: '' }, { op: 'delete', path: 'b' }], dialogs: [false] });
  await many.x.commit();
  assert.deepStrictEqual(kinds(many.log, 'modal')[0][1].okText, 'Commit 2 changes');
  assert.ok(kinds(many.log, 'modal')[0][1].bodyHTML.includes('<dd>Batch commit (2 changes) via Nebulaverse-X</dd>'));
  const created = setup({ staged: [{ op: 'put', path: 'n.md', content: '', newFile: true }], answers: { 'GET /api/repo/octo/demo/file': Object.assign(new Error('nf'), { status: 404 }) }, dialogs: [false] });
  await created.x.commit();
  assert.ok(kinds(created.log, 'modal')[0][1].bodyHTML.includes('<dd>Create n.md via Nebulaverse-X</dd>'));
  const updated = setup({ dialogs: [false] });
  await updated.x.commit();
  assert.ok(kinds(updated.log, 'modal')[0][1].bodyHTML.includes('<dd>Batch commit (1 changes) via Nebulaverse-X</dd>'), 'the default message as it was');
});

check('the review settled with the panel open gives focus back to its button, when focus was lost and only then', async () => {
  /* The button was busy while the review was prepared: the dialog closed with focus on the body. */
  const cancelled = setup({ open: true, lost: true, dialogs: [false] });
  await cancelled.x.commit();
  assert.deepStrictEqual(kinds(cancelled.log, 'busy', 'focus'), [['busy', true], ['busy', false], ['focus', 'commit', undefined]]);
  const refused = setup({ open: true, lost: true, answers: { 'PUT /api/repo/octo/demo/file': new Error('refused') } });
  await refused.x.commit();
  assert.deepStrictEqual(kinds(refused.log, 'error', 'focus'), [['error', 'refused'], ['focus', 'commit', undefined]], 'refused');
  const elsewhere = setup({ open: true, lost: false, dialogs: [false] });
  await elsewhere.x.commit();
  assert.deepStrictEqual(kinds(elsewhere.log, 'focus'), [], 'focus taken somewhere on purpose is left there');
  const closed = setup({ open: false, lost: true, dialogs: [false] });
  await closed.x.commit();
  assert.deepStrictEqual(kinds(closed.log, 'focus'), [], 'the panel closed: nothing to give it to');
  const taken = setup({ open: true, lost: true });
  await taken.x.commit();
  assert.deepStrictEqual(kinds(taken.log, 'panel-closed', 'focus'), [['panel-closed']], 'a commit taken closes the panel, which gives focus back itself');
});

check('nothing staged, no repository, or no known head: no review', async () => {
  for (const [options, said] of [[{ staged: [] }, 'Nothing staged'], [{ work: null }, 'Nothing staged'],
    [{ head: '' }, 'Refresh repository metadata before reviewing changes; the expected commit is unavailable.']]) {
    const s = setup(options);
    await s.x.commit();
    assert.deepStrictEqual(s.log, [['toast', said, 'err']]);
  }
});

check('a change to what was reviewed for refuses the commit: before the review, and before it is sent', async () => {
  const moves = [
    page => { page.staged = [...page.staged, { op: 'delete', path: 'x' }]; },
    page => { page.staged[0] = { ...page.staged[0], content: 'other' }; },
    page => { page.head = 'b'.repeat(40); },
    page => { page.work = { ...page.work, branch: 'dev' }; },
    page => { page.work = { ...page.work, repo: 'other' }; },
    page => { page.work = { ...page.work, owner: 'else' }; },
    page => { page.work = null; },
    page => { page.epoch = 2; },
    page => { page.me = 'other'; }
  ];
  for (const move of moves) {
    const before = setup({ answers: { 'GET /api/repo/octo/demo/file': (request, page) => { move(page); return { sha: 's', content: b64('a = 1\n') }; } } });
    await before.x.commit();
    assert.deepStrictEqual([kinds(before.log, 'modal').length, kinds(before.log, 'error')], [0, [['error', 'The staged changes or repository changed. Review the current changes again.']]], String(move));
    const after = setup({ answers: { 'GET /api/repo/octo/demo/file': { sha: 's', content: b64('a = 1\n') } }, csrf: move });
    await after.x.commit();
    assert.deepStrictEqual([kinds(after.log, 'api').length, kinds(after.log, 'error')], [1, [['error', 'The reviewed repository, head or staged changes changed. Review again before committing.']]], String(move));
  }
});

check('one file updated is written with its version; anything else is one batch', async () => {
  const one = setup({ message: 'Tidy', answers: { 'GET /api/repo/octo/demo/file': { sha: 'sa', content: b64('a = 1\n') } } });
  await one.x.commit();
  assert.deepStrictEqual(kinds(one.log, 'api')[1], ['api', '/api/repo/octo/demo/file', { method: 'PUT', body: { branch: 'main', message: 'Tidy', expectedHeadSha: HEAD, path: 'src/a.js', content: 'a = 2\n', sha: 'sa' } }]);
  const created = setup({ staged: [{ op: 'put', path: 'n.md', content: 'x', newFile: true }], answers: { 'GET /api/repo/octo/demo/file': Object.assign(new Error('nf'), { status: 404 }) } });
  await created.x.commit();
  assert.deepStrictEqual(kinds(created.log, 'api')[1][2].body, { branch: 'main', message: 'Create n.md via Nebulaverse-X', expectedHeadSha: HEAD, path: 'n.md', content: 'x' }, 'no version for a file that has none');
  const removed = setup({ staged: [{ op: 'delete', path: 'old.txt' }], answers: { 'GET /api/repo/octo/demo/file': { sha: 'so', content: b64('x') } } });
  await removed.x.commit();
  assert.deepStrictEqual(kinds(removed.log, 'api')[1], ['api', '/api/repo/octo/demo/batch', { method: 'POST', body: { branch: 'main', message: 'Batch commit (1 changes) via Nebulaverse-X', expectedHeadSha: HEAD, ops: [{ op: 'delete', path: 'old.txt' }] } }]);
  const many = setup({ staged: [{ op: 'put', path: 'a', content: 'A', newFile: true }, { op: 'delete', path: 'b' }], answers: { 'GET /api/repo/octo/demo/file a': Object.assign(new Error('nf'), { status: 404 }), 'GET /api/repo/octo/demo/file b': { sha: 'sb', content: b64('B') } } });
  await many.x.commit();
  assert.deepStrictEqual(kinds(many.log, 'api')[2][2].body.ops, [{ op: 'put', path: 'a', content: 'A' }, { op: 'delete', path: 'b' }]);
});

check('a commit taken is said with its commit; its head remembered; nothing left staged; the panel closed and the tree read again', async () => {
  const s = setup({ message: 'Tidy', answers: { 'GET /api/repo/octo/demo/file': { sha: 'sa', content: b64('a = 1\n') }, 'PUT /api/repo/octo/demo/file': { commit: 'f'.repeat(40) } } });
  s.x.open();
  await s.x.commit();
  assert.deepStrictEqual(s.log.slice(s.log.findIndex(entry => entry[0] === 'head')), [
    ['head', 'f'.repeat(40), 'main'],
    ['toast', '\u2726 1 change committed as fffffff', 'ok'],
    ['set', []], ['message-cleared'], ['count', 0], ['panel-closed'], ['focus', 'opener'],
    ['tree'], ['rate'], ['busy', false]
  ]);
  const created = setup({ staged: [{ op: 'put', path: 'n.md', content: '', newFile: true }], answers: { 'GET /api/repo/octo/demo/file': Object.assign(new Error('nf'), { status: 404 }) } });
  await created.x.commit();
  assert.deepStrictEqual(kinds(created.log, 'toast'), [['toast', 'Created n.md \u2726', 'ok']]);
  const many = setup({ staged: [{ op: 'delete', path: 'a' }, { op: 'delete', path: 'b' }], answers: { 'GET /api/repo/octo/demo/file': { sha: 's', content: b64('x') }, 'POST /api/repo/octo/demo/batch': {} } });
  await many.x.commit();
  assert.deepStrictEqual(kinds(many.log, 'toast', 'head'), [['head', undefined, 'main'], ['toast', '\u2726 2 changes committed', 'ok']], 'no commit named, none said');
});

check('a commit taken while what was staged changed is said, and only what it took is no longer staged', async () => {
  const put = held();
  const s = setup({ open: true, staged: [{ op: 'put', path: 'a', content: '1' }, { op: 'delete', path: 'b' }], answers: {
    'GET /api/repo/octo/demo/file': { sha: 's', content: b64('x') },
    'POST /api/repo/octo/demo/batch': async () => { await put.promise; return { commit: 'f'.repeat(40) }; }
  } });
  const running = s.x.commit();
  await new Promise(resolve => setImmediate(resolve));
  for (let i = 0; i < 6; i += 1) await new Promise(resolve => setImmediate(resolve));
  s.page.staged = [{ op: 'put', path: 'a', content: '2' }, { op: 'delete', path: 'b' }, { op: 'put', path: 'c', content: '3' }];
  put.release();
  await running;
  assert.deepStrictEqual(s.page.staged, [{ op: 'put', path: 'a', content: '2' }, { op: 'put', path: 'c', content: '3' }], 'b was committed; a was staged again since');
  assert.deepStrictEqual(kinds(s.log, 'head', 'toast', 'message-cleared', 'panel-closed', 'tree', 'rate'), [
    ['head', 'f'.repeat(40), 'main'], ['toast', '\u2726 2 changes committed as fffffff', 'ok'], ['tree'], ['rate']]);
  assert.strictEqual(s.host.rows.length, 2, 'the panel shows what is still staged');
  const moved = setup({ answers: { 'GET /api/repo/octo/demo/file': { sha: 's', content: b64('x') }, 'PUT /api/repo/octo/demo/file': (request, page) => { page.work = { ...page.work, branch: 'dev' }; return { commit: 'f'.repeat(40) }; } } });
  await moved.x.commit();
  assert.deepStrictEqual([kinds(moved.log, 'head', 'toast', 'tree'), moved.page.staged], [[['head', 'f'.repeat(40), 'main'], ['toast', '\u2726 1 change committed as fffffff', 'ok'], ['tree']], []],
    'another branch opened meanwhile: the head of the branch committed to, and the change no longer staged');
  for (const move of [page => { page.work = { owner: 'octo', repo: 'other', branch: 'main' }; page.staged = []; }, page => { page.epoch = 2; }, page => { page.me = 'other'; }]) {
    const away = setup({ answers: { 'GET /api/repo/octo/demo/file': { sha: 's', content: b64('x') }, 'PUT /api/repo/octo/demo/file': (request, page) => { move(page); return { commit: 'f'.repeat(40) }; } } });
    await away.x.commit();
    assert.deepStrictEqual(kinds(away.log, 'head', 'toast', 'set', 'tree', 'rate'), [['toast', '\u2726 1 change committed as fffffff', 'ok']], 'another repository or session: said, and nothing of it touched');
  }
});

check('a refused commit is queued for the repository it was for, or said', async () => {
  const offline = new Error('Failed to fetch');
  const queued = setup({ open: true, queued: true, answers: { 'GET /api/repo/octo/demo/file': { sha: 'sa', content: b64('a = 1\n') }, 'PUT /api/repo/octo/demo/file': offline } });
  await queued.x.commit();
  assert.deepStrictEqual(kinds(queued.log, 'queue'), [['queue', { kind: 'put', owner: 'octo', repo: 'demo', branch: 'main', message: 'Batch commit (1 changes) via Nebulaverse-X', expectedHeadSha: HEAD, path: 'src/a.js', content: 'a = 2\n', sha: 'sa' }, 'Failed to fetch']]);
  assert.deepStrictEqual([queued.page.staged, kinds(queued.log, 'error'), queued.host.innerHTML.includes('Nothing staged yet.')], [[], [], true]);
  const batch = setup({ queued: true, staged: [{ op: 'delete', path: 'a' }], answers: { 'GET /api/repo/octo/demo/file': { sha: 's', content: b64('x') }, 'POST /api/repo/octo/demo/batch': offline } });
  await batch.x.commit();
  assert.deepStrictEqual(kinds(batch.log, 'queue')[0][1], { kind: 'batch', owner: 'octo', repo: 'demo', branch: 'main', message: 'Batch commit (1 changes) via Nebulaverse-X', expectedHeadSha: HEAD, ops: [{ op: 'delete', path: 'a' }] });
  const said = setup({ answers: { 'GET /api/repo/octo/demo/file': { sha: 's', content: b64('x') }, 'PUT /api/repo/octo/demo/file': new Error('refused') } });
  await said.x.commit();
  assert.deepStrictEqual([kinds(said.log, 'queue', 'error'), said.page.staged.length], [[['queue', kinds(said.log, 'queue')[0] ? kinds(said.log, 'queue')[0][1] : null, 'refused'], ['error', 'refused']], 1]);
  const moved = setup({ queued: true, answers: { 'GET /api/repo/octo/demo/file': { sha: 's', content: b64('x') }, 'PUT /api/repo/octo/demo/file': (request, page) => { page.staged = [...page.staged, { op: 'delete', path: 'z' }]; return offline; } } });
  await moved.x.commit();
  assert.deepStrictEqual([kinds(moved.log, 'queue', 'error'), moved.page.staged.length], [[['error', 'Failed to fetch']], 2], 'not queued once what was reviewed changed');
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  let failed = 0;
  for (const [name, run] of checks) {
    try { await run(); console.log(`ok - ${name}`); }
    catch (error) { failed += 1; console.error(`not ok - ${name}\n${error.stack}`); }
  }
  if (failed) { console.error(`page staged changes: ${failed} of ${checks.length} checks failed`); process.exit(1); }
  console.log(`page staged changes: ${checks.length} checks passed`);
  process.exitCode = 0;
})();
