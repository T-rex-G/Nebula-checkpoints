'use strict';

/*
 * The release list, asked directly (features/workbench/release-list.ts):
 * each release as a card -- its kind in its tone, title, tag, date, files and
 * the start of its notes -- as text; an empty list and one that cannot be
 * read; a list for a repository left, or overtaken, drawn nowhere; and a
 * release published from what the reader wrote, from the branch open.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createReleaseList, releaseKind, NOTES_SHOWN } = require('../apps/web/src/features/workbench/release-list.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = async (n = 3) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };
const holder = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };

const release = (tag, extra = {}) => ({ tag, name: `Release ${tag}`, created_at: `d-${tag}`, draft: false, prerelease: false, assets: [], body: '', ...extra });

function page({ releases = () => [release('v1'), release('v2')], dialogs = [], fields = {}, write = () => ({ ok: true }) } = {}) {
  const doc = createDocument();
  const host = doc.createElement('div');
  doc.body.appendChild(host);
  const log = [];
  const at = { place: { owner: 'sandbox', repo: 'demo' }, branch: 'main<b>' };
  const asked = [...dialogs];
  const list = createReleaseList({
    document: doc,
    host: () => host,
    place: () => at.place,
    releases: async place => {
      log.push(['releases', `${place.owner}/${place.repo}`]);
      const answer = await releases(place);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    branch: () => at.branch,
    api: async (path, options) => {
      log.push(['api', path, options.method, options.body]);
      const answer = await write(path, options);
      if (answer instanceof Error) throw answer;
      return answer;
    },
    confirm: async request => {
      log.push(['confirm', request.title, request.okText]);
      const next = asked.shift();
      return typeof next === 'function' ? next(request) : !!next;
    },
    field: id => (id in fields ? fields[id] : null),
    markdown: (el, text) => { el.textContent = `md:${text}`; },
    ago: date => `ago <${date}>`,
    emptyIcon: '<svg class="empty"></svg>',
    toast: (message, kind) => log.push(['toast', String(message), kind])
  });
  const cards = () => host.querySelectorAll('.list-item');
  const of = kind => log.filter(entry => entry[0] === kind);
  return { doc, host, list, log, at, cards, of };
}

check('a release is said as what it is, and only one published is in the bright tone', () => {
  assert.deepStrictEqual(releaseKind({}), ['release', 'state-open']);
  assert.deepStrictEqual(releaseKind({ prerelease: true }), ['pre', 'state-draft']);
  assert.deepStrictEqual(releaseKind({ draft: true }), ['draft', 'state-draft']);
  assert.deepStrictEqual(releaseKind({ draft: true, prerelease: true }), ['draft', 'state-draft']);
  assert.deepStrictEqual(releaseKind(null), ['release', 'state-open']);
});

check('each release is a card: its kind, title or tag, tag, date, files and the start of its notes, as text', async () => {
  const long = 'x'.repeat(NOTES_SHOWN + 5);
  const p = page({ releases: () => [
    release('v<b>1</b>', { name: 'First <b>one</b>', assets: [{}, {}], body: 'Notes **here**' }),
    release('v2', { name: '', draft: true, assets: [{}] }),
    release('v3', { prerelease: true, assets: null, body: long }),
    release(null, { name: null }),
    release('v5', { body: 'z'.repeat(NOTES_SHOWN) })
  ].concat(Array.from({ length: 10 }, (_, i) => release(`m${i}`))) });
  const loading = p.list.load();
  assert.strictEqual(p.host.querySelectorAll('.skeleton').length, 2, 'shown as loading while read');
  await loading;
  const cards = p.cards();
  assert.strictEqual(cards.length, 15);
  const [first, second, third, fourth, fifth] = cards;
  assert.strictEqual(first.className, 'card list-item');
  assert.deepStrictEqual([first.querySelector('.state-pill').className, first.querySelector('.state-pill').textContent], ['state-pill state-open', 'release']);
  assert.strictEqual(first.querySelector('.li-title').textContent, 'First <b>one</b>', 'its title as text');
  assert.strictEqual(first.querySelector('.mono').textContent, 'v<b>1</b>', 'its tag as text');
  assert.deepStrictEqual(first.querySelectorAll('.li-meta span').map(s => s.textContent), ['ago <d-v<b>1</b>>', '2 assets']);
  assert.strictEqual(first.querySelector('.rel-body').textContent, 'md:Notes **here**');
  assert.deepStrictEqual([second.querySelector('.state-pill').className, second.querySelector('.state-pill').textContent], ['state-pill state-draft', 'draft']);
  assert.strictEqual(second.querySelector('.li-title').textContent, 'v2', 'no title, its tag');
  assert.deepStrictEqual(second.querySelectorAll('.li-meta span').map(s => s.textContent), ['ago <d-v2>', '1 asset']);
  assert.strictEqual(second.querySelector('.rel-body'), null, 'no notes, no place for them');
  assert.deepStrictEqual([third.querySelector('.state-pill').textContent, third.querySelector('.state-pill').className], ['pre', 'state-pill state-draft']);
  assert.strictEqual(third.querySelectorAll('.li-meta span').length, 1, 'no files said when it carries none');
  assert.strictEqual(third.querySelector('.rel-body').textContent, `md:${'x'.repeat(NOTES_SHOWN)}\u2026`, 'long notes cut, and said to be');
  assert.strictEqual(fourth.querySelector('.li-title').textContent, '');
  assert.strictEqual(fifth.querySelector('.rel-body').textContent, `md:${'z'.repeat(NOTES_SHOWN)}`, 'notes as long as shown, whole');
  assert.deepStrictEqual(cards.map(c => c.style.animationDelay).slice(0, 3), ['0ms', '40ms', '80ms']);
  assert.strictEqual(cards[14].style.animationDelay, '360ms');
});

check('an empty list says so, and one that cannot be read says why', async () => {
  const empty = page({ releases: () => [] });
  await empty.list.load();
  assert.strictEqual(empty.host.querySelector('p').textContent, 'No releases yet.Tag your first launch with \u201cNew release\u201d.');
  assert.strictEqual(empty.host.querySelector('.empty-icon svg').className, 'empty');
  const failed = page({ releases: () => new Error('Releases <down>') });
  await failed.list.load();
  assert.deepStrictEqual([failed.host.innerHTML, failed.of('toast')], ['', [['toast', 'Releases <down>', 'err']]]);
});

check('a list for a repository left, or overtaken by another read, is drawn nowhere, nor its failure said', async () => {
  const held = holder();
  const p = page({ releases: place => (place.repo === 'demo' ? held.promise : [release('other-v1')]) });
  const first = p.list.load();
  p.list.clear();
  p.at.place = { owner: 'sandbox', repo: 'other' };
  await p.list.load();
  held.release([release('demo-v1')]);
  await first;
  assert.deepStrictEqual(p.cards().map(c => c.querySelector('.mono').textContent), ['other-v1']);
  const failing = holder();
  const f = page({ releases: () => failing.promise });
  const reading = f.list.load();
  f.at.place = { owner: 'sandbox', repo: 'other' };
  failing.release(new Error('late'));
  await reading;
  assert.deepStrictEqual(f.of('toast'), []);
  const older = holder();
  let n = 0;
  const o = page({ releases: () => (n++ === 0 ? older.promise : [release('newer')]) });
  const before = o.list.load();
  await o.list.load();
  older.release([release('older')]);
  await before;
  assert.deepStrictEqual(o.cards().map(c => c.querySelector('.mono').textContent), ['newer']);
  /* An older read that fails after a newer one is drawn says nothing, and takes nothing away. */
  const failingOlder = holder();
  let k = 0;
  const g = page({ releases: () => (k++ === 0 ? failingOlder.promise : [release('newer')]) });
  const olderRead = g.list.load();
  await g.list.load();
  failingOlder.release(new Error('late'));
  await olderRead;
  assert.deepStrictEqual([g.of('toast'), g.cards().length], [[], 1]);
  /* A list read for one owner's repository is not drawn for another owner's of the same name; nor one cleared away. */
  for (const leave of [q => { q.at.place = { owner: 'someone', repo: 'demo' }; }, q => q.list.clear()]) {
    const late = holder();
    const q = page({ releases: () => late.promise });
    const reading2 = q.list.load();
    leave(q);
    late.release([release('late')]);
    await reading2;
    assert.strictEqual(q.cards().length, 0);
  }
  /* Cleared, the list is empty; and with no repository open nothing is asked. */
  o.list.clear();
  assert.strictEqual(o.host.innerHTML, '');
  o.at.place = null;
  const asked = o.of('releases').length;
  await o.list.load();
  assert.strictEqual(o.host.innerHTML, '', 'nothing shown as loading');
  await o.list.create();
  assert.strictEqual(o.of('releases').length, asked);
  assert.deepStrictEqual(o.of('confirm'), []);
});

check('a release is published from what the reader wrote, from the branch open, and the list read again', async () => {
  const fields = { relTag: { value: '  v2.0  ' }, relName: { value: '  Two  ' }, relBody: { value: 'Notes' }, relPre: { value: '', checked: true } };
  const p = page({ dialogs: [request => { p.asked = request; return true; }], fields });
  await p.list.create();
  assert.deepStrictEqual([p.asked.title, p.asked.okText], ['New release', 'Publish \u2726']);
  const form = p.doc.createElement('div');
  form.innerHTML = p.asked.bodyHTML;
  assert.ok(form.querySelector('#relTag') && form.querySelector('#relName') && form.querySelector('#relBody') && form.querySelector('#relPre'));
  assert.strictEqual(form.querySelector('.hint b').textContent, 'main<b>', 'the branch open, as text');
  assert.deepStrictEqual(p.of('api'), [['api', '/api/repo/sandbox/demo/releases', 'POST', { tag: 'v2.0', name: 'Two', body: 'Notes', target: 'main<b>', prerelease: true }]]);
  assert.deepStrictEqual(p.of('toast'), [['toast', 'Release v2.0 published \u2726', 'ok']]);
  assert.strictEqual(p.of('releases').length, 1, 'read again');
  const plain = page({ dialogs: [true], fields: { ...fields, relPre: { value: '', checked: false } } });
  await plain.list.create();
  assert.strictEqual(plain.of('api')[0][3].prerelease, false);
  const untagged = page({ dialogs: [true], fields: { ...fields, relTag: { value: '   ' } } });
  await untagged.list.create();
  assert.deepStrictEqual([untagged.of('api'), untagged.of('toast')], [[], [['toast', 'Tag required', 'err']]]);
  const declined = page({ dialogs: [false], fields });
  await declined.list.create();
  assert.deepStrictEqual(declined.of('api'), []);
  /* What the dialog said is what is published: the repository and branch it named, whatever opened while it was open. */
  const moved = page({ dialogs: [request => { moved.at.place = { owner: 'sandbox', repo: 'other' }; moved.at.branch = 'dev'; return true; }], fields });
  await moved.list.create();
  assert.deepStrictEqual(moved.of('api').map(entry => [entry[1], entry[3].target]), [['/api/repo/sandbox/demo/releases', 'main<b>']]);
  assert.deepStrictEqual(moved.of('releases'), [['releases', 'sandbox/other']], 'the list of the repository open read again');
  const bare = page({ dialogs: [true], fields: { relTag: { value: 'v1' } } });
  await bare.list.create();
  assert.deepStrictEqual(bare.of('api')[0][3], { tag: 'v1', name: '', body: '', target: 'main<b>', prerelease: false }, 'a field missing read as empty');
  const refused = page({ dialogs: [true], fields, write: () => new Error('Tag exists') });
  await refused.list.create();
  assert.deepStrictEqual([refused.of('toast'), refused.of('releases')], [[['toast', 'Tag exists', 'err']], []]);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page release list: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
