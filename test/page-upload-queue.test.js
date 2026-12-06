'use strict';

/*
 * The upload queue, asked directly (features/workbench/upload-queue.ts):
 * where a file lands and how it travels, fixed as it is queued; whether the
 * page is where it was queued; what a system leaves behind left out, and a
 * selection of nothing else said; the wrapper folder and Git LFS questions;
 * files sent one at a time, across selections too; and what did not land
 * offered again as it was first queued.
 */

const assert = require('assert');
const { createUploadQueue, settingsFor, placingFor, atPlace, LEFT_BEHIND } = require('../apps/web/src/features/workbench/upload-queue.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = () => new Promise(resolve => setTimeout(resolve, 0));

const WORK = { owner: 'sandbox', repo: 'demo', branch: 'main' };
const ME = { provider: 'github', offlineCacheScope: 'scope-1', login: 'reader' };
const FORM = { folder: '', message: '', transport: 'auto', mode: 'single' };

/*
 * A page of stand-ins: what was asked, sent, said and taken away, in order.
 * `answers` are the questions' answers in turn (true when they run out);
 * `outcome(rel, n)` is how the n-th sending of a file ends; `form` and
 * `work` are the page's, which a check may change while the queue runs.
 */
function page({ answers = [], strip = true, form = FORM, work = WORK, outcome = () => ({ status: 'uploaded' }), hold = null } = {}) {
  const log = [];
  let sends = 0;
  const deps = {
    ask: async request => { log.push(['ask', request.title, request.okText, request.bodyHTML]); return answers.length ? answers.shift() : true; },
    strip: () => strip,
    placing: () => {
      const place = placingFor(form, work, ME, 'Product');
      return (file, rel) => { log.push(['settings', rel]); return place(file.name, rel); };
    },
    send: async (file, rel, settings) => {
      const n = sends++;
      log.push(['send', rel, settings.targetPath, settings.mode, settings.transport]);
      if (hold) await hold(rel);
      const out = outcome(rel, n);
      if (out instanceof Error || out === 'throw') throw out;
      return out;
    },
    fresh: () => log.push(['fresh']),
    settled: () => log.push(['settled']),
    discard: item => log.push(['discard', item]),
    toast: (message, kind) => log.push(['toast', message, kind]),
    escape: text => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;')
  };
  return { queue: createUploadQueue(deps), log, of: kind => log.filter(e => e[0] === kind) };
}
const files = (...rels) => rels.map(rel => ({ file: { name: rel.split('/').pop() }, rel }));

check('where a file lands and how it travels are fixed from the form, the repository and the reader', () => {
  const s = settingsFor({ folder: '  /assets/img/ ', message: '  Add art  ', transport: 'lfs', mode: 'batch' }, WORK, ME, 'Product', 'a.png', 'icons/a.png');
  assert.deepStrictEqual({ ...s }, { owner: 'sandbox', repo: 'demo', branch: 'main', provider: 'github', account: 'scope-1', login: 'reader',
    targetPath: 'assets/img/icons/a.png', message: 'Add art', transport: 'lfs', mode: 'batch' });
  assert.ok(Object.isFrozen(s));
  const bare = settingsFor(FORM, WORK, ME, 'Product', 'b.txt', '');
  assert.strictEqual(bare.targetPath, 'b.txt', 'a file with no path of its own is named for itself');
  assert.strictEqual(bare.message, 'Sync b.txt via Product');
  assert.strictEqual(settingsFor({ ...FORM, folder: '///' }, WORK, ME, 'Product', 'c.txt', 'c.txt').targetPath, 'c.txt');
  const nobody = settingsFor(FORM, WORK, null, 'Product', 'd.txt', 'd.txt');
  assert.deepStrictEqual([nobody.provider, nobody.account, nobody.login], [null, null, null]);
});

check('a file is sent only where it was queued: the same account, repository and branch', () => {
  const s = settingsFor(FORM, WORK, ME, 'Product', 'a', 'a');
  assert.strictEqual(atPlace(s, WORK, ME), true);
  assert.strictEqual(atPlace(s, { ...WORK }, { ...ME }), true);
  for (const work of [{ ...WORK, owner: 'x' }, { ...WORK, repo: 'x' }, { ...WORK, branch: 'x' }, null]) assert.strictEqual(atPlace(s, work, ME), false, JSON.stringify(work));
  for (const me of [{ ...ME, provider: 'x' }, { ...ME, offlineCacheScope: 'x' }, { ...ME, login: 'x' }, null]) assert.strictEqual(atPlace(s, WORK, me), false, JSON.stringify(me));
  assert.strictEqual(atPlace(settingsFor(FORM, WORK, null, 'P', 'a', 'a'), WORK, null), false, 'nobody signed in is nowhere');
});

check('what a system leaves behind is left out, and a selection of nothing else is said to hold nothing', async () => {
  for (const rel of ['__MACOSX/a.txt', 'x/__MACOSX/b', '.DS_Store', 'x/.DS_Store', 'Thumbs.db', 'd/Thumbs.db']) assert.ok(LEFT_BEHIND.test(rel), rel);
  for (const rel of ['a.DS_Store.txt', 'Thumbs.dbx', 'MACOSX/a', 'x__MACOSX/a', 'thumbs.db.bak']) assert.ok(!LEFT_BEHIND.test(rel), rel);
  const p = page();
  await p.queue.queue(files('a.txt', '.DS_Store', 'b.txt'));
  assert.deepStrictEqual(p.of('send').map(s => s[1]), ['a.txt', 'b.txt']);
  const one = page();
  await one.queue.queue(files('.DS_Store'));
  assert.deepStrictEqual(one.log, [['toast', 'Nothing to upload: the file chosen is what a system leaves behind (__MACOSX, .DS_Store, Thumbs.db).', 'err']]);
  const many = page();
  await many.queue.queue(files('__MACOSX/a', 'Thumbs.db'));
  assert.deepStrictEqual(many.log, [['toast', 'Nothing to upload: all 2 files chosen are what a system leaves behind (__MACOSX, .DS_Store, Thumbs.db).', 'err']]);
  const none = page();
  await none.queue.queue([]);
  assert.deepStrictEqual(none.log, [], 'nothing chosen, nothing said');
});

check('everything inside one wrapper folder asks first: declined, nothing is sent; its contents sent directly, or the folder kept', async () => {
  const declined = page({ answers: [false] });
  await declined.queue.queue(files('site<1>/index.html', 'site<1>/css/a.css'));
  const [ask] = declined.of('ask');
  assert.deepStrictEqual(ask.slice(1, 3), ['Wrapper folder detected', 'Continue']);
  assert.ok(ask[3].includes('<b class="mono">site&lt;1>/</b>') && ask[3].includes('<span class="mono">site&lt;1>/</span>') && ask[3].includes('id="stripTop" checked'), ask[3]);
  assert.deepStrictEqual(declined.log.filter(e => e[0] !== 'ask'), []);
  const stripped = page();
  await stripped.queue.queue(files('site/index.html', 'site/css/a.css'));
  assert.deepStrictEqual(stripped.of('send').map(s => s[1]), ['index.html', 'css/a.css']);
  assert.deepStrictEqual(stripped.of('settings').map(s => s[1]), ['index.html', 'css/a.css'], 'placed after the folder is settled');
  /* A zip can hold a file named as the folder beside it: stripped, it has no path left, and is not sent. */
  const bare = page();
  await bare.queue.queue(files('site/a.txt', 'site'));
  assert.deepStrictEqual(bare.of('send').map(s => s[1]), ['a.txt']);
  const kept = page({ strip: false });
  await kept.queue.queue(files('site/index.html', 'site/css/a.css'));
  assert.deepStrictEqual(kept.of('send').map(s => s[1]), ['site/index.html', 'site/css/a.css']);
  for (const rels of [['a/x', 'b/y'], ['a.txt'], ['a.txt', 'b.txt']]) {
    const p = page();
    await p.queue.queue(files(...rels));
    assert.deepStrictEqual(p.of('ask'), [], rels.join());
  }
});

check('Git LFS in batch mode asks first, for this selection: declined, nothing is sent; agreed, those files go one at a time', async () => {
  const declined = page({ answers: [false], form: { ...FORM, transport: 'lfs', mode: 'batch' } });
  await declined.queue.queue(files('a.bin'));
  const [ask] = declined.of('ask');
  assert.deepStrictEqual(ask.slice(1, 3), ['Git LFS uses separate commits', 'Upload with LFS']);
  assert.ok(ask[3].includes('creating up to <b>1 separate commit</b>'), ask[3]);
  assert.deepStrictEqual(declined.log.filter(e => e[0] !== 'ask' && e[0] !== 'settings'), [], 'nothing sent, nothing read');
  const agreed = page({ form: { ...FORM, transport: 'lfs', mode: 'batch' } });
  await agreed.queue.queue(files('a.bin', 'b.bin'));
  assert.ok(agreed.of('ask')[0][3].includes('<b>2 separate commits</b>'));
  assert.deepStrictEqual(agreed.of('send').map(s => [s[1], s[3], s[4]]), [['a.bin', 'single', 'lfs'], ['b.bin', 'single', 'lfs']]);
  /* The approval is for the files it was asked about: one already placed elsewhere keeps its own way. */
  const mixed = page({ form: { ...FORM, transport: 'lfs', mode: 'batch' } });
  const placed = settingsFor({ ...FORM, transport: 'git', mode: 'batch' }, WORK, ME, 'Product', 'kept.txt', 'kept.txt');
  await mixed.queue.queue([{ file: { name: 'kept.txt' }, rel: 'kept.txt', upload: placed }, ...files('new.bin')]);
  assert.deepStrictEqual(mixed.of('send').map(s => [s[1], s[3], s[4]]), [['kept.txt', 'batch', 'git'], ['new.bin', 'single', 'lfs']]);
  assert.ok(mixed.of('ask')[0][3].includes('<b>1 separate commit</b>'));
  for (const form of [{ ...FORM, transport: 'lfs' }, { ...FORM, mode: 'batch' }]) {
    const p = page({ form });
    await p.queue.queue(files('a.bin'));
    assert.deepStrictEqual(p.of('ask'), [], JSON.stringify(form));
  }
});

check('files are sent one at a time after the folders are forgotten, and a selection of several is summed up', async () => {
  let open = 0; let peak = 0;
  const p = page({ hold: async () => { open += 1; peak = Math.max(peak, open); await tick(); open -= 1; },
    outcome: rel => ({ status: { 'a': 'uploaded', 'b': 'queued', 'c': 'skipped', 'd': 'uploaded' }[rel] }) });
  await p.queue.queue(files('a', 'b', 'c', 'd'));
  assert.strictEqual(peak, 1);
  assert.deepStrictEqual(p.log.map(e => e[0]), ['settings', 'settings', 'settings', 'settings', 'fresh', 'send', 'send', 'send', 'send', 'settled', 'toast']);
  assert.deepStrictEqual(p.of('toast'), [['toast', '2 files uploaded; 1 file queued \u2014 commit pending; 1 file unchanged \u2014 skipped', '']]);
  const done = page({ outcome: rel => ({ status: rel === 'a' ? 'uploaded' : 'skipped' }) });
  await done.queue.queue(files('a', 'b'));
  assert.deepStrictEqual(done.of('toast'), [['toast', '1 file uploaded; 1 file unchanged \u2014 skipped', 'ok']]);
  const single = page();
  await single.queue.queue(files('a'));
  assert.deepStrictEqual(single.of('toast'), [], 'one file says its own landing');
});

check('what did not land is listed and offered again, as it was first queued and without asking again', async () => {
  const seen = new Set();
  const p = page({ answers: [true, true], form: { ...FORM, transport: 'lfs', mode: 'batch' },
    outcome: rel => {
      const again = seen.has(rel);
      seen.add(rel);
      if (again) return { status: 'uploaded' };
      if (rel === 'x/b') return { status: 'failed', message: 'b <too> big', item: 'card-b' };
      if (rel === 'x/c') return new Error('lost');
      if (rel === 'x/d') return new Error('');
      if (rel === 'x/<e>') return { status: 'failed' };
      return { status: 'uploaded' };
    } });
  await p.queue.queue(files('x/a', 'x/b', 'x/c', 'x/d', 'x/<e>', 'top.txt'));
  const asks = p.of('ask');
  assert.deepStrictEqual(asks.map(a => a[1]), ['Git LFS uses separate commits', "4 of 6 didn't upload"]);
  assert.ok(asks[1][3].includes('<span class="mono">x/&lt;e></span> \u2014 </p>'), 'a path with markup as text, and no words as none');
  assert.strictEqual(asks[1][2], 'Retry failed');
  for (const said of ['<span class="mono">x/b</span> \u2014 b &lt;too> big', '<span class="mono">x/c</span> \u2014 lost', '<span class="mono">x/d</span> \u2014 failed']) {
    assert.ok(asks[1][3].includes(said), said);
  }
  assert.deepStrictEqual(p.of('discard'), [['discard', 'card-b']], 'only a failure with a card has one taken away');
  assert.deepStrictEqual(p.of('send').slice(6).map(s => [s[1], s[3], s[4]]), [['x/b', 'single', 'lfs'], ['x/c', 'single', 'lfs'], ['x/d', 'single', 'lfs'], ['x/<e>', 'single', 'lfs']], 'sent again as approved, not asked again');
  assert.strictEqual(p.of('settings').length, 6, 'placed once');
  assert.strictEqual(p.of('fresh').length, 2);
  assert.strictEqual(p.of('settled').length, 2);
  assert.deepStrictEqual(p.of('toast'), [['toast', '4 files uploaded', 'ok']], 'the retry sums up its own');

  const declined = page({ answers: [false], outcome: () => ({ status: 'failed', message: 'no', item: 'card' }) });
  await declined.queue.queue(files('a', 'b'));
  assert.deepStrictEqual(declined.of('discard'), [], 'declined, the cards stay');
  assert.strictEqual(declined.of('send').length, 2);
});

check('a long list of failures shows thirty and counts the rest', async () => {
  const p = page({ answers: [false], outcome: () => ({ status: 'failed', message: 'no' }) });
  await p.queue.queue(files(...Array.from({ length: 33 }, (_, i) => `f${i}`)));
  const [ask] = p.of('ask');
  assert.strictEqual(ask[1], "33 of 33 didn't upload");
  assert.strictEqual((ask[3].match(/<p class="hint" style="margin:3px 0">/g) || []).length, 30);
  assert.ok(ask[3].includes('<p class="hint">\u2026and 3 more</p>'));
  assert.deepStrictEqual(p.of('toast'), [], 'declined, nothing more');
  const exact = page({ answers: [false], outcome: () => ({ status: 'failed', message: 'no' }) });
  await exact.queue.queue(files(...Array.from({ length: 30 }, (_, i) => `f${i}`)));
  assert.ok(!exact.of('ask')[0][3].includes('more'));
});

check('a selection made while another is sent waits for it, says so, and goes out after it, its retries included', async () => {
  const gates = {};
  const p = page({ answers: [true], hold: rel => (gates[rel] ? gates[rel].promise : null),
    outcome: (rel, n) => (rel === 'a1' && n === 0 ? { status: 'failed', message: 'stale' } : { status: 'uploaded' }) });
  let release;
  gates.a1 = { promise: new Promise(resolve => { release = resolve; }) };
  const first = p.queue.queue(files('a1', 'a2'));
  await tick();
  const second = p.queue.queue(files('b1'));
  const third = p.queue.queue(files('c1', 'c2'));
  assert.deepStrictEqual(p.of('toast'), [['toast', '1 file will upload once the files ahead of it have.', undefined], ['toast', '2 files will upload once the files ahead of them have.', undefined]]);
  assert.deepStrictEqual(p.of('send').map(s => s[1]), ['a1'], 'nothing else sent while the first file is out');
  delete gates.a1;
  release();
  await Promise.all([first, second, third]);
  assert.deepStrictEqual(p.of('send').map(s => s[1]), ['a1', 'a2', 'a1', 'b1', 'c1', 'c2'], 'the first selection, its retry, then the others in turn');
  const said = p.of('toast').length;
  await p.queue.queue(files('z'));
  assert.strictEqual(p.of('toast').length, said, 'with the queue drained, nothing before it, nothing said');
});

/*
 * A selection is placed as it is queued: one waiting its turn goes as it was
 * chosen and where it was chosen, whatever the form says by then and
 * whichever repository and branch are open. It took both as they stood when
 * its turn came, so a selection queued with ordinary Git went by Git LFS, and
 * one queued on a branch was placed on the branch opened meanwhile.
 */
check('a selection waiting its turn goes as it was queued, and where: not as the form or the page stand by then', async () => {
  const form = { ...FORM, folder: 'docs', transport: 'git', mode: 'single' };
  const work = { ...WORK };
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const p = page({ form, work, hold: rel => (rel === 'a1' ? gate : null) });
  const first = p.queue.queue(files('a1'));
  await tick();
  const second = p.queue.queue(files('b1'));
  Object.assign(form, { folder: 'elsewhere', transport: 'lfs', mode: 'batch' });
  work.branch = 'topic';
  release();
  await Promise.all([first, second]);
  assert.deepStrictEqual(p.of('send').map(s => [s[1], s[2], s[3], s[4]]), [['a1', 'docs/a1', 'single', 'git'], ['b1', 'docs/b1', 'single', 'git']]);
  assert.deepStrictEqual(p.of('ask'), [], 'nothing asked of a choice the selection was not queued with');
  const third = page({ form, work });
  await third.queue.queue(files('c1'));
  assert.deepStrictEqual(third.of('send').map(s => [s[1], s[2], s[4]]), [['c1', 'elsewhere/c1', 'lfs']], 'a selection queued now goes as the form stands now');
});

check('a placing keeps the form, the repository and the reader it was taken with', () => {
  const form = { ...FORM, folder: 'a', message: 'm', transport: 'git' };
  const work = { ...WORK };
  const me = { ...ME };
  const place = placingFor(form, work, me, 'Product');
  Object.assign(form, { folder: 'b', message: 'n', transport: 'lfs', mode: 'batch' });
  Object.assign(work, { owner: 'other', repo: 'thing', branch: 'topic' });
  Object.assign(me, { login: 'someone', offlineCacheScope: 'scope-2' });
  const settings = place('x.txt', 'x.txt');
  assert.deepStrictEqual(settings, settingsFor({ ...FORM, folder: 'a', message: 'm', transport: 'git' }, WORK, ME, 'Product', 'x.txt', 'x.txt'));
  assert.ok(atPlace(settings, WORK, ME) && !atPlace(settings, work, me), 'sent only where it was queued');
  assert.strictEqual(placingFor(FORM, WORK, null, 'P')('y', 'y').login, null, 'nobody signed in is kept as nobody');
});

check('a file sent again waits for what is ahead of it, is sent as it was first queued, asks nothing, and is said if it fails again', async () => {
  let release;
  const p = page({ hold: rel => (rel === 'a1' ? new Promise(resolve => { release = resolve; }) : null), outcome: rel => ({ status: rel === 'x/again' ? 'failed' : 'uploaded', message: 'no' }) });
  const first = p.queue.queue(files('a1', 'a2'));
  await tick();
  const placedBefore = settingsFor({ ...FORM, folder: 'kept', mode: 'batch' }, WORK, ME, 'Product', 'again', 'x/again');
  const again = p.queue.retry({ file: { name: 'again' }, rel: 'x/again', upload: placedBefore });
  assert.deepStrictEqual(p.of('toast'), [['toast', '1 file will upload once the files ahead of it have.', undefined]]);
  assert.deepStrictEqual(p.of('send').map(s => s[1]), ['a1'], 'not sent alongside the file out');
  release();
  await Promise.all([first, again]);
  assert.deepStrictEqual(p.of('send').map(s => [s[1], s[2], s[3]]), [['a1', 'a1', 'single'], ['a2', 'a2', 'single'], ['x/again', 'kept/x/again', 'batch']]);
  assert.deepStrictEqual(p.log.slice(-4).map(e => e[0]), ['fresh', 'send', 'settled', 'toast'], 'the folders read afresh, the bar painted after');
  assert.deepStrictEqual(p.of('ask'), [], 'its failure asks nothing: its card offers Retry again');
  assert.deepStrictEqual(p.log[p.log.length - 1], ['toast', "kept/x/again didn't upload: no", 'err'], 'and is said where it lands, with why');
  const idle = page();
  await idle.queue.retry({ file: { name: 'z' }, rel: 'z', upload: placedBefore });
  assert.deepStrictEqual(idle.of('toast'), [], 'nothing ahead, nothing said, and nothing when it lands');
  for (const [message, said] of [[undefined, "kept/x/again didn't upload."], [null, "kept/x/again didn't upload."], ['', "kept/x/again didn't upload."], [409, "kept/x/again didn't upload: 409"]]) {
    const failing = page({ outcome: () => ({ status: 'failed', message }) });
    await failing.queue.retry({ file: { name: 'again' }, rel: 'x/again', upload: placedBefore });
    assert.deepStrictEqual(failing.of('toast'), [['toast', said, 'err']], `a failure said without words it was not given: ${message}`);
  }
  for (const status of ['queued', 'skipped']) {
    const landed = page({ outcome: () => ({ status }) });
    await landed.queue.retry({ file: { name: 'again' }, rel: 'x/again', upload: placedBefore });
    assert.deepStrictEqual(landed.of('toast'), [], `${status}: shown on its card, nothing said`);
  }
});

check('a selection that ends in error does not stop the ones after it', async () => {
  let calls = 0;
  const sent = [];
  const q = createUploadQueue({
    ask: async () => { calls += 1; if (calls === 1) throw new Error('dialog gone'); return true; },
    strip: () => true, placing: () => { const place = placingFor(FORM, WORK, ME, 'P'); return (file, rel) => place(file.name, rel); },
    send: async (file, rel) => { sent.push(rel); return { status: 'uploaded' }; },
    fresh: () => {}, settled: () => {}, discard: () => {}, toast: () => {}, escape: text => text
  });
  const first = q.queue(files('w/a', 'w/b'));
  const second = q.queue(files('c'));
  await assert.rejects(first, /dialog gone/);
  await second;
  assert.deepStrictEqual(sent, ['c']);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page upload queue: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
