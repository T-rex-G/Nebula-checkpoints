'use strict';

/*
 * One file's upload, asked directly (features/workbench/file-upload.ts): the
 * checks before a byte is sent; the comparison with the repository's own
 * copy, its folder read once per selection and its Git blob hash; the
 * hand-off to the batch; the request, its progress and how it landed; and
 * every way it can fail, each offering a Retry.
 */

const assert = require('assert');
const crypto = require('crypto');
const { createFileUpload, createFolderIndex, gitBlobSha, COMPARE_MAX_BYTES } = require('../apps/web/src/features/workbench/file-upload.ts');
const { settingsFor } = require('../apps/web/src/features/workbench/upload-queue.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = () => new Promise(resolve => setTimeout(resolve, 0));

const WORK = { owner: 'sandbox', repo: 'demo', branch: 'main' };
const ME = { provider: 'github', offlineCacheScope: 'scope-1', login: 'reader' };
const placed = (form = {}, rel = 'docs/a.txt') => settingsFor({ folder: '', message: '', transport: 'auto', mode: 'single', ...form }, WORK, ME, 'Product', rel.split('/').pop(), rel);
const fileOf = (name = 'a.txt', size = 10) => ({ name, size });

/*
 * A page of stand-ins. `answer` says how the request ends: an object { status,
 * body } answered, 'lost', 'aborted', 'timedout' or 'ended' (no answer at all).
 */
function page({ here = () => true, known = [true], maxMb = 10, plan = () => ({ route: 'git-data' }), listed = new Map(), sha = 'local', batch = () => null,
  head = 'h'.repeat(40), answer = { status: 200, body: { ok: true, strategy: 'git-data-api', commit: 'abcdef1234' } }, csrf = async () => 'token', progress = [] } = {}) {
  const log = [];
  const cards = [];
  let knownN = 0;
  const deps = {
    card: (file, settings) => {
      const calls = [];
      const card = { item: `card-${cards.length}`, calls, fill: p => calls.push(['fill', p]), say: t => calls.push(['say', t]), verdict: (k, t) => calls.push(['verdict', k, t]),
        done: () => calls.push(['done']), failed: t => calls.push(['failed', t]), fellBack: () => calls.push(['fellBack']) };
      cards.push(card);
      log.push(['card', file.name, settings.targetPath]);
      return card;
    },
    here: settings => here(settings),
    limits: { known: () => known[Math.min(knownN++, known.length - 1)], load: async () => { log.push(['load']); }, maxMb: () => maxMb },
    plan: (size, transport) => { log.push(['plan', size, transport]); return plan(size, transport); },
    index: async (settings, dir) => { log.push(['index', dir]); if (listed instanceof Error) throw listed; return typeof listed === 'function' ? listed() : listed; },
    blobSha: async file => { log.push(['blobSha', file.name]); return typeof sha === 'function' ? sha() : sha; },
    batch: (file, targetPath, settings, card) => { log.push(['batch', targetPath, card.item]); return batch(); },
    csrf: async () => { log.push(['csrf']); return csrf(); },
    head: branch => { log.push(['head', branch]); return head; },
    request: () => {
      const listeners = [];
      const xhr = {
        headers: {}, upload: { onprogress: null }, onload: null, onerror: null, onabort: null, ontimeout: null, status: 0, responseText: '',
        open: (method, url) => log.push(['open', method, url]),
        setRequestHeader: (name, value) => { xhr.headers[name] = value; },
        addEventListener: (type, listener, options) => { assert.strictEqual(type, 'loadend'); assert.deepStrictEqual(options, { once: true }); listeners.push(listener); },
        send: body => {
          log.push(['send', body.name, { ...xhr.headers }]);
          setTimeout(() => {
            for (const p of progress) xhr.upload.onprogress(p);
            if (typeof answer === 'object') { xhr.status = answer.status; xhr.responseText = typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body); xhr.onload(); }
            else if (answer === 'lost') xhr.onerror();
            else if (answer === 'aborted') xhr.onabort();
            else if (answer === 'timedout') xhr.ontimeout();
            log.push(['loadend']);
            for (const listener of listeners) listener();
          }, 0);
        }
      };
      return xhr;
    },
    landed: (settings, commit) => log.push(['landed', settings.branch, commit]),
    toast: (message, kind) => log.push(['toast', message, kind]),
    retry: (file, rel, settings, card) => log.push(['retry', file.name, rel, settings.targetPath, card.item])
  };
  return { upload: createFileUpload(deps), log, cards, of: kind => log.filter(e => e[0] === kind) };
}
const said = card => card.calls.filter(c => c[0] === 'say').map(c => c[1]);

check('the Git blob hash is git\u2019s own', async () => {
  const hash = text => gitBlobSha(new TextEncoder().encode(text).buffer);
  assert.strictEqual(await hash(''), 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391');
  assert.strictEqual(await hash('hello\n'), 'ce013625030ba8dba906f756967f9e9ca394464a');
  const bytes = crypto.randomBytes(5000);
  const expected = crypto.createHash('sha1').update(Buffer.concat([Buffer.from(`blob ${bytes.length}\0`), bytes])).digest('hex');
  assert.strictEqual(await gitBlobSha(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length)), expected);
});

check('a folder is read once for each place it is asked for, files only, and read again once cleared', async () => {
  const reads = [];
  const index = createFolderIndex(async (settings, dir) => {
    reads.push(`${settings.branch}:${dir}`);
    if (dir === 'gone') throw new Error('404');
    if (dir === 'odd') return { not: 'a list' };
    return [{ type: 'file', name: 'a.txt', sha: 'sha-a' }, { type: 'dir', name: 'sub', sha: 'sha-sub' }, null, { type: 'file', name: 'b.txt', sha: 'sha-b' }];
  });
  const main = placed();
  const files = await index.get(main, 'docs');
  assert.deepStrictEqual([...files], [['a.txt', 'sha-a'], ['b.txt', 'sha-b']]);
  assert.strictEqual(await index.get(main, 'docs'), files, 'the same reading');
  await index.get({ ...main, branch: 'dev' }, 'docs');
  await index.get({ ...main, account: 'other' }, 'docs');
  await index.get({ ...main, repo: 'other' }, 'docs');
  assert.deepStrictEqual([...await index.get(main, 'gone')], [], 'a folder not there holds nothing');
  assert.deepStrictEqual([...await index.get(main, 'odd')], []);
  assert.deepStrictEqual(reads, ['main:docs', 'dev:docs', 'main:docs', 'main:docs', 'main:gone', 'main:odd']);
  index.clear();
  await index.get(main, 'docs');
  assert.strictEqual(reads.length, 7, 'read again once cleared');
});

check('refused before a byte is sent: away from where it was queued, limits unknown, too large, or Git LFS asked of a batch', async () => {
  const cases = [
    [{ here: () => false }, placed(), 'Return to the original account and sandbox/demo on main before retrying this upload.'],
    [{ known: [false, false] }, placed(), 'a.txt: upload limits are unavailable, so the size cannot be checked. Retry once the service responds.'],
    [{ maxMb: 1 }, placed(), 'a.txt: exceeds the 1 MB per-file limit', fileOf('a.txt', 1048577)],
    [{}, placed({ mode: 'batch', transport: 'lfs' }), 'Select the files again and confirm separate LFS commits before uploading.']
  ];
  for (const [options, settings, words, file = fileOf()] of cases) {
    const p = page(options);
    const sent = await p.upload.send(file, 'docs/a.txt', settings);
    assert.deepStrictEqual(sent, { status: 'failed', message: words, item: 'card-0' }, words);
    assert.deepStrictEqual(p.cards[0].calls, [['failed', words]]);
    assert.deepStrictEqual(p.of('retry'), [['retry', file.name, 'docs/a.txt', 'docs/a.txt', 'card-0']], 'a Retry offered');
    assert.deepStrictEqual(p.of('open'), [], 'nothing sent');
    assert.deepStrictEqual(p.of('index'), [], 'nothing of the repository read');
  }
  const gone = page({ here: () => false, known: [false, false] });
  await gone.upload.send(fileOf(), 'docs/a.txt', placed());
  assert.deepStrictEqual(gone.of('load'), [], 'away, the limits are not even read');
  const loaded = page({ known: [false, true] });
  assert.strictEqual((await loaded.upload.send(fileOf(), 'docs/a.txt', placed())).status, 'uploaded', 'limits read, then sent');
  assert.deepStrictEqual(loaded.of('load').length, 1);
  const exact = page({ maxMb: 1 });
  assert.strictEqual((await exact.upload.send(fileOf('a.txt', 1048576), 'a.txt', placed())).status, 'uploaded', 'exactly the limit is within it');
});

check('a file the repository holds byte for byte is not sent; otherwise it is said to be an update or new', async () => {
  const same = page({ listed: new Map([['a.txt', 'local']]) });
  assert.deepStrictEqual(await same.upload.send(fileOf(), 'docs/a.txt', placed()), { status: 'skipped', item: 'card-0' });
  assert.deepStrictEqual(same.of('index'), [['index', 'docs']]);
  assert.deepStrictEqual(same.cards[0].calls, [['done'], ['fill', 100], ['verdict', 'skip', 'unchanged'], ['say', '\u2713 Identical to the repo version \u2014 skipped, nothing to commit.']]);
  assert.deepStrictEqual(same.of('open'), []);
  const changed = page({ listed: new Map([['a.txt', 'other']]) });
  await changed.upload.send(fileOf(), 'docs/a.txt', placed());
  assert.deepStrictEqual(changed.cards[0].calls[0], ['verdict', 'update', 'update']);
  const deep = page();
  await deep.upload.send(fileOf(), 'deep/er/a.txt', placed({}, 'deep/er/a.txt'));
  assert.deepStrictEqual(deep.of('index'), [['index', 'deep/er']], 'the folder the file is in, however deep');
  const fresh = page();
  await fresh.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'));
  assert.deepStrictEqual(fresh.of('index'), [['index', '']], 'a file at the top reads the top folder');
  assert.deepStrictEqual(fresh.cards[0].calls[0], ['verdict', 'new', 'new']);
  /* Not compared: asked to go by Git LFS, larger than is compared, or its folder unreadable. */
  const lfs = page({ listed: new Map([['a.txt', 'local']]) });
  await lfs.upload.send(fileOf(), 'docs/a.txt', placed({ transport: 'lfs' }));
  assert.deepStrictEqual(lfs.of('blobSha'), []);
  assert.deepStrictEqual(lfs.cards[0].calls[0], ['verdict', 'update', 'update']);
  const big = page({ maxMb: 100, listed: new Map([['a.txt', 'local']]) });
  assert.strictEqual((await big.upload.send(fileOf('a.txt', COMPARE_MAX_BYTES + 1), 'docs/a.txt', placed())).status, 'uploaded');
  assert.deepStrictEqual(big.of('blobSha'), []);
  const edge = page({ maxMb: 100, listed: new Map([['a.txt', 'local']]) });
  assert.strictEqual((await edge.upload.send(fileOf('a.txt', COMPARE_MAX_BYTES), 'docs/a.txt', placed())).status, 'skipped', 'exactly the limit is compared');
  const unread = page({ listed: new Error('lost') });
  assert.strictEqual((await unread.upload.send(fileOf(), 'docs/a.txt', placed())).status, 'uploaded');
  assert.ok(!unread.cards[0].calls.some(c => c[0] === 'verdict'), 'nothing said of a copy not read');
  let moved = false;
  const left = page({ here: () => !moved, listed: () => { moved = true; return new Map([['a.txt', 'local']]); } });
  const stopped = await left.upload.send(fileOf(), 'docs/a.txt', placed());
  assert.strictEqual(stopped.status, 'failed', 'the reader leaving while the folder is read stops it');
  assert.ok(!left.cards[0].calls.some(c => c[0] === 'verdict'), 'and nothing is said of a copy compared for a place left');
  assert.deepStrictEqual(left.of('blobSha'), []);
  let away = false;
  const hashing = page({ here: () => !away, listed: new Map([['a.txt', 'remote']]), sha: () => { away = true; return 'local'; } });
  assert.strictEqual((await hashing.upload.send(fileOf(), 'docs/a.txt', placed())).status, 'failed', 'the reader leaving while the file is compared stops it');
  assert.deepStrictEqual(hashing.of('csrf'), [], 'before its token is even asked for');
});

check('in batch mode a file the Git Data API can carry joins the batch; a larger one goes on its own', async () => {
  const queued = page();
  assert.deepStrictEqual(await queued.upload.send(fileOf(), 'docs/a.txt', placed({ mode: 'batch' })), { status: 'queued', item: 'card-0' });
  assert.deepStrictEqual(queued.of('batch'), [['batch', 'docs/a.txt', 'card-0']]);
  assert.deepStrictEqual(said(queued.cards[0]), ['Queued for the batch commit.']);
  assert.deepStrictEqual(queued.of('open'), []);
  const refused = page({ batch: () => 'A batch of 1 file waits to be committed to sandbox/demo on main: commit it there first.' });
  const no = await refused.upload.send(fileOf(), 'docs/a.txt', placed({ mode: 'batch' }));
  assert.deepStrictEqual(no, { status: 'failed', message: 'A batch of 1 file waits to be committed to sandbox/demo on main: commit it there first.', item: 'card-0' });
  for (const plan of [() => ({ route: 'git-push' }), () => ({ route: 'lfs' }), () => { throw new TypeError('limits unknown'); }]) {
    const alone = page({ plan });
    assert.strictEqual((await alone.upload.send(fileOf(), 'docs/a.txt', placed({ mode: 'batch' }))).status, 'uploaded');
    assert.deepStrictEqual(alone.of('batch'), []);
    assert.strictEqual(said(alone.cards[0])[0], 'Big file \u2014 pushing individually via the smart router (GitHub cannot batch blobs this large)\u2026');
  }
  const single = page({ plan: () => { throw new Error('never asked'); } });
  await single.upload.send(fileOf(), 'docs/a.txt', placed());
  assert.deepStrictEqual(single.of('plan'), [], 'a file sent on its own is routed by the server');
  assert.strictEqual(said(single.cards[0])[0], 'Launching\u2026');
});

check('the request carries the file where it was queued, with the head last read and its token, and shows its progress', async () => {
  const p = page({ progress: [{ lengthComputable: false, loaded: 0, total: 0 }, { lengthComputable: true, loaded: 50, total: 100 }, { lengthComputable: true, loaded: 99, total: 100 }, { lengthComputable: true, loaded: 100, total: 100 }] });
  const settings = placed({ message: 'Add a', transport: 'git' }, 'docs/a b.txt');
  await p.upload.send(fileOf('a b.txt'), 'docs/a b.txt', settings);
  const [[, method, url]] = p.of('open');
  assert.strictEqual(method, 'POST');
  assert.strictEqual(url, `/api/repo/sandbox/demo/upload?path=docs%2Fa+b.txt&branch=main&message=Add+a&lfs=git&expectedHeadSha=${'h'.repeat(40)}`);
  assert.deepStrictEqual(p.of('send'), [['send', 'a b.txt', { 'Content-Type': 'application/octet-stream', 'x-nv': '1', 'x-nv-csrf': 'token' }]]);
  assert.deepStrictEqual(p.of('head'), [['head', 'main']]);
  assert.deepStrictEqual(p.cards[0].calls.slice(1, 8), [['say', 'Launching\u2026'], ['fill', 50], ['say', 'Transmitting\u2026 50%'], ['fill', 92], ['say', 'Transmitting\u2026 99%'], ['fill', 92], ['say', 'Relay received \u2014 pushing to GitHub\u2026']]);
  const headless = page({ head: '' });
  await headless.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'));
  assert.ok(!headless.of('open')[0][2].includes('expectedHeadSha'), 'no head known, none sent');
  const awayPage = page({ here: () => !awayPage.away, csrf: async () => { awayPage.away = true; return 't'; } });
  awayPage.away = false;
  assert.strictEqual((await awayPage.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'))).status, 'failed', 'gone while the token was asked for, nothing is sent');
  assert.deepStrictEqual(awayPage.of('open'), []);
});

check('a landing says how it landed, names a transport not chosen, and reads the place again only if the page is still there', async () => {
  const strategies = [['git-data-api', 'Git Data API'], ['contents-api', 'Git Data API'], ['git-data-blob', 'Git Data API'], ['git-push', 'native git push \u27f4'], ['lfs', 'Git LFS'], ['carrier-pigeon', 'carrier-pigeon']];
  for (const [strategy, words] of strategies) {
    const p = page({ answer: { status: 201, body: { ok: true, strategy, commit: 'abcdef1234' } } });
    assert.deepStrictEqual(await p.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt')), { status: 'uploaded', item: 'card-0' });
    assert.strictEqual(said(p.cards[0]).pop(), `\u2726 Landed on main via ${words} \u2014 commit abcdef1`);
    assert.ok(!p.cards[0].calls.some(c => c[0] === 'fellBack'), 'carried as chosen, not marked as swapped');
  }
  const p = page({ answer: { status: 200, body: { ok: true, strategy: 'lfs', commit: 'c'.repeat(40), transport: { fallback: { from: 'git', reason: 'it is over the ceiling' } } } } });
  await p.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'));
  const calls = p.cards[0].calls;
  assert.deepStrictEqual(calls.slice(-4), [['fill', 100], ['done'], ['say', '\u2726 Landed on main via Git LFS \u2014 asked for Git, but it is over the ceiling \u2014 commit ccccccc'], ['fellBack']]);
  assert.deepStrictEqual(p.of('toast'), [['toast', 'a.txt pushed \u2726', 'ok']]);
  assert.deepStrictEqual(p.of('landed'), [['landed', 'main', 'c'.repeat(40)]]);
  const lfs = page({ answer: { status: 200, body: { ok: true, strategy: 'git-push', transport: { fallback: { from: 'lfs', reason: 'none here' } } } } });
  await lfs.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'));
  assert.strictEqual(said(lfs.cards[0]).pop(), '\u2726 Landed on main via native git push \u27f4 \u2014 asked for Git LFS, but none here \u2014 commit ');
  let atLanding = true;
  const away = page({ here: () => atLanding });
  const going = away.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'));
  await tick();
  atLanding = false;
  await going;
  assert.deepStrictEqual(away.of('landed'), [], 'the page left: no head written, nothing read again');
});

check('every way a request can fail is said on its card with a Retry, and the file is sent only once its request has ended', async () => {
  const cases = [
    [{ status: 409, body: { error: 'The branch moved' } }, 'The branch moved'],
    [{ status: 500, body: { ok: true } }, 'Upload failed (500)'],
    [{ status: 302, body: { ok: true } }, 'Upload failed (302)'],
    [{ status: 199, body: { ok: true } }, 'Upload failed (199)'],
    [{ status: 200, body: { ok: false } }, 'Upload failed (200)'],
    [{ status: 500, body: '<html>' }, 'Upload failed (500)'],
    [{ status: 502, body: 'null' }, 'Upload failed (502)'],
    ['lost', 'Network error during upload'],
    ['aborted', 'Upload cancelled'],
    ['timedout', 'Upload timed out'],
    ['ended', 'Upload ended without a confirmed result']
  ];
  for (const [answer, words] of cases) {
    const p = page({ answer });
    const sent = await p.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'));
    assert.deepStrictEqual(sent, { status: 'failed', message: words, item: 'card-0' }, String(words));
    assert.deepStrictEqual(p.cards[0].calls.slice(-1), [['failed', words]]);
    assert.strictEqual(p.of('retry').length, 1);
    /* Said as the request fails, or, ended unanswered, once it has ended. */
    assert.deepStrictEqual(p.log.slice(-2).map(e => e[0]), answer === 'ended' ? ['loadend', 'retry'] : ['retry', 'loadend']);
    assert.deepStrictEqual(p.of('toast'), []);
  }
  const thrown = page({ csrf: async () => { throw new Error('The session ended.'); } });
  assert.strictEqual((await thrown.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'))).message, 'The session ended.');
  const bare = page({ csrf: async () => { throw new Error(''); } });
  assert.strictEqual((await bare.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt'))).message, 'Upload failed');
  let ended = false;
  const slow = page();
  const going = slow.upload.send(fileOf(), 'a.txt', placed({}, 'a.txt')).then(() => { ended = true; });
  await tick(); await tick();
  assert.strictEqual(ended, slow.of('loadend').length > 0, 'resolved only once the request ended');
  await going;
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page file upload: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
