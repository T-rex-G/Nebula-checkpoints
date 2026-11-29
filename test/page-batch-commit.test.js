'use strict';

/*
 * The batch commit, asked directly (features/workbench/batch-commit.ts): files
 * waiting on the bar, named for the branch they were queued on; their blobs
 * sent, each with its own token, and landed as one commit, or as several once
 * the reader agrees; a part or a blob that fails said, what landed kept and
 * the rest waiting; and a batch that belongs to the account, repository and
 * branch it was queued on.
 */

const assert = require('assert');
const { createBatchCommit } = require('../apps/web/src/features/workbench/batch-commit.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = () => new Promise(resolve => setTimeout(resolve, 0));

const MAIN = Object.freeze({ owner: 'sandbox', repo: 'demo', branch: 'main', provider: 'github', account: 'scope-1', login: 'reader' });
const DEV = Object.freeze({ ...MAIN, branch: 'dev' });

/*
 * A page of stand-ins: what was asked, sent, said and painted, in order.
 * `blob(path)` says how a blob's request goes: ok (the default), refused,
 * garbled, unsigned (answered without its sha), lost (a network error),
 * ended (aborted or timed out), or held (answered when `release` is called).
 */
function page({ limit, here = () => true, blob = () => 'ok', commitAnswer = n => ({ commit: `${n}`.repeat(40) }), answer = true } = {}) {
  const log = [];
  const held = [];
  let csrfs = 0;
  let commits = 0;
  const deps = {
    limit,
    here: place => here(place),
    ask: async request => { log.push(['ask', request.title, request.okText, request.bodyHTML]); return typeof answer === 'function' ? answer() : answer; },
    bar: {
      show: shown => log.push(['show', shown]),
      info: text => log.push(['info', text]),
      label: text => log.push(['label', text]),
      busy: busy => log.push(['busy', busy])
    },
    message: () => deps.typed || '',
    product: 'Product',
    csrf: async () => { csrfs += 1; return `token-${csrfs}`; },
    request: () => {
      const xhr = {
        headers: {}, upload: { onprogress: null }, onload: null, onerror: null, onloadend: null, responseText: '',
        open: (method, url) => { xhr.method = method; xhr.url = url; },
        setRequestHeader: (name, value) => { xhr.headers[name] = value; },
        send: body => {
          const path = decodeURIComponent(xhr.url.split('path=')[1]);
          log.push(['blob', xhr.method, xhr.url, { ...xhr.headers }, body]);
          const how = blob(path);
          const finish = () => {
            xhr.upload.onprogress({ lengthComputable: false, loaded: 0, total: 0 });
            xhr.upload.onprogress({ lengthComputable: true, loaded: 50, total: 100 });
            xhr.upload.onprogress({ lengthComputable: true, loaded: 100, total: 100 });
            if (how === 'ok') { xhr.responseText = JSON.stringify({ ok: true, sha: `sha-of-${path}` }); xhr.onload(); }
            else if (how === 'refused') { xhr.responseText = JSON.stringify({ ok: false, error: `${path} is too large` }); xhr.onload(); }
            else if (how === 'refusedQuietly') { xhr.responseText = JSON.stringify({ ok: false }); xhr.onload(); }
            else if (how === 'refusedSigned') { xhr.responseText = JSON.stringify({ ok: false, sha: 'f'.repeat(40), error: 'not stored' }); xhr.onload(); }
            else if (how === 'refusedOddly') { xhr.responseText = JSON.stringify({ ok: false, error: { code: 'X' } }); xhr.onload(); }
            else if (how === 'garbled') { xhr.responseText = '<html>'; xhr.onload(); }
            else if (how === 'unsigned') { xhr.responseText = JSON.stringify({ ok: true }); xhr.onload(); }
            else if (how === 'lost') xhr.onerror();
            xhr.onloadend();
          };
          if (how === 'held') held.push(() => { how2(); });
          else setTimeout(finish, 0);
          function how2() { xhr.responseText = JSON.stringify({ ok: true, sha: `sha-of-${path}` }); xhr.onload(); xhr.onloadend(); }
        }
      };
      return xhr;
    },
    commit: async (place, message, ops) => {
      commits += 1;
      log.push(['commit', place, message, ops.map(op => `${op.op} ${op.path} ${op.sha}`)]);
      const out = commitAnswer(commits);
      if (out instanceof Error) throw out;
      return out;
    },
    head: (place, commit) => log.push(['head', place.branch, commit]),
    reread: rate => log.push(['reread', rate]),
    toast: (message, kind) => log.push(['toast', message, kind]),
    escape: text => String(text).replace(/</g, '&lt;')
  };
  const batch = createBatchCommit(deps);
  return { batch, deps, log, held, of: kind => log.filter(entry => entry[0] === kind) };
}

/* A queued file and the card it is shown on, the card's calls kept in order. */
function entry(path, place = MAIN) {
  const card = { calls: [], fill(p) { this.calls.push(['fill', p]); }, say(t) { this.calls.push(['say', t]); }, done() { this.calls.push(['done']); } };
  return { file: `bytes of ${path}`, targetPath: path, place, card };
}
const said = queued => (queued.card || queued).calls.filter(c => c[0] === 'say').map(c => c[1]);

check('files queued wait on the bar, named for the branch they were queued on, and land as one commit', async () => {
  const p = page();
  const a = entry('docs/read me.md');
  const b = entry('src/app.js');
  assert.strictEqual(p.batch.add(a), null);
  assert.strictEqual(p.batch.add(b), null);
  assert.strictEqual(p.batch.count(), 2);
  p.batch.paint();
  assert.deepStrictEqual(p.log.splice(0), [['show', true], ['info', '2 files ready \u2014 will land as one commit on main'], ['label', 'Commit all as one \u2726']]);
  await p.batch.commit();
  assert.deepStrictEqual(p.of('blob').map(b => [b[1], b[2], b[3], b[4]]), [
    ['POST', '/api/repo/sandbox/demo/blob?path=docs%2Fread%20me.md', { 'Content-Type': 'application/octet-stream', 'x-nv': '1', 'x-nv-csrf': 'token-2' }, 'bytes of docs/read me.md'],
    ['POST', '/api/repo/sandbox/demo/blob?path=src%2Fapp.js', { 'Content-Type': 'application/octet-stream', 'x-nv': '1', 'x-nv-csrf': 'token-3' }, 'bytes of src/app.js']
  ], 'each blob with a token asked for it');
  assert.deepStrictEqual(p.of('commit'), [['commit', MAIN, 'Sync 2 files via Product', ['put docs/read me.md sha-of-docs/read me.md', 'put src/app.js sha-of-src/app.js']]]);
  assert.deepStrictEqual(said(a.card), ['Uploading blob\u2026', 'Blob stored \u2014 waiting for the commit\u2026', '\u2726 Committed in 1111111 (one atomic commit)']);
  assert.deepStrictEqual(a.card.calls.filter(c => c[0] !== 'say'), [['fill', 50], ['fill', 90], ['done'], ['fill', 100]], 'the bar held short of full until the commit');
  assert.deepStrictEqual(p.of('toast'), [['toast', '\u2726 2 files landed as one commit', 'ok']]);
  assert.deepStrictEqual(p.of('head'), [['head', 'main', '1'.repeat(40)]]);
  assert.deepStrictEqual(p.of('reread'), [['reread', true]]);
  assert.deepStrictEqual(p.of('busy'), [['busy', true], ['busy', false]]);
  assert.deepStrictEqual(p.log.slice(-2), [['show', false], ['reread', true]], 'the bar hidden, then the tree and rate read again');
  assert.strictEqual(p.batch.count(), 0);
});

check('one file is one file, on the bar and when it lands, and the message typed is the commit\u2019s', async () => {
  const p = page();
  p.deps.typed = 'Add the logo';
  p.batch.add(entry('logo.svg'));
  p.batch.paint();
  assert.deepStrictEqual(p.of('info'), [['info', '1 file ready \u2014 will land as one commit on main']]);
  await p.batch.commit();
  assert.strictEqual(p.of('commit')[0][2], 'Add the logo');
  const quiet = page();
  quiet.batch.add(entry('logo.svg'));
  await quiet.batch.commit();
  assert.strictEqual(quiet.of('commit')[0][2], 'Sync 1 file via Product', 'the default message counts one file as one');
  assert.deepStrictEqual(p.of('toast'), [['toast', '\u2726 1 file landed as one commit', 'ok']]);
});

check('past the most one commit carries, the reader is asked first: declined, nothing is sent; agreed, each part lands in order', async () => {
  const declined = page({ limit: 2, answer: false });
  for (const name of ['a', 'b', 'c', 'd', 'e']) declined.batch.add(entry(name, { ...MAIN, branch: 'rel<1>' }));
  declined.batch.paint();
  assert.deepStrictEqual(declined.log.splice(0), [['show', true], ['info', '5 files ready \u2014 more than 2 per commit, so this will land as 3 commits on rel<1>'], ['label', 'Commit in 3 parts \u2726']]);
  await declined.batch.commit();
  const [ask] = declined.of('ask');
  assert.deepStrictEqual(ask.slice(0, 3), ['ask', 'More than one commit', 'Commit in 3 parts']);
  assert.ok(ask[3].includes('at most <b>2</b> files, and this queue holds <b>5</b>') && ask[3].includes('<b>3 commits</b> on <b class="mono">rel&lt;1></b>'), ask[3]);
  assert.deepStrictEqual(declined.log.filter(e => e[0] !== 'ask'), [], 'nothing sent, nothing said');
  assert.strictEqual(declined.batch.count(), 5);

  const agreed = page({ limit: 2 });
  agreed.deps.typed = 'Import';
  const entries = ['a', 'b', 'c', 'd', 'e'].map(name => entry(name));
  for (const e of entries) agreed.batch.add(e);
  await agreed.batch.commit();
  assert.deepStrictEqual(agreed.of('commit').map(c => [c[2], c[3].length]), [['Import (part 1 of 3)', 2], ['Import (part 2 of 3)', 2], ['Import (part 3 of 3)', 1]]);
  assert.deepStrictEqual(said(entries[2]), ['Uploading blob\u2026 (part 2 of 3)', 'Blob stored \u2014 waiting for the commit\u2026', '\u2726 Committed in 2222222 (part 2 of 3)']);
  assert.deepStrictEqual(agreed.of('head').map(h => h[2]), ['1'.repeat(40), '2'.repeat(40), '3'.repeat(40)]);
  assert.deepStrictEqual(agreed.of('toast'), [['toast', '\u2726 5 files landed as 3 commits', 'ok']]);
  const quiet = page({ limit: 2 });
  for (const name of ['a', 'b', 'c']) quiet.batch.add(entry(name));
  await quiet.batch.commit();
  assert.deepStrictEqual(quiet.of('commit').map(c => c[2]), ['Sync 3 files via Product (part 1 of 2)', 'Sync 3 files via Product (part 2 of 2)']);
});

check('a part that fails stops the batch: what landed is said and leaves the queue, the rest wait, said not committed', async () => {
  const p = page({ limit: 2, commitAnswer: n => (n === 2 ? new Error('head moved') : { commit: `${n}`.repeat(40) }) });
  const entries = ['a', 'b', 'c', 'd', 'e'].map(name => entry(name));
  for (const e of entries) p.batch.add(e);
  await p.batch.commit();
  assert.deepStrictEqual(p.of('toast'), [['toast', 'Batch stopped after 1 of 3 commits: head moved', 'err']]);
  assert.strictEqual(p.batch.count(), 3);
  assert.deepStrictEqual(said(entries[0]).slice(-1), ['\u2726 Committed in 1111111 (part 1 of 3)']);
  for (const e of entries.slice(2)) assert.deepStrictEqual(said(e).slice(-1), ['Not committed: head moved \u2014 commit again to retry.']);
  assert.ok(!said(entries[4]).includes('Uploading blob\u2026 (part 3 of 3)'), 'the last part never sent');
  assert.deepStrictEqual(p.of('head').length, 1);
  assert.deepStrictEqual(p.of('reread'), [['reread', false]], 'the tree read again, the rate not');
  assert.deepStrictEqual(p.of('info').slice(-1), [['info', '3 files ready \u2014 more than 2 per commit, so this will land as 2 commits on main']]);

  const none = page({ commitAnswer: () => new Error('conflict') });
  none.batch.add(entry('a'));
  await none.batch.commit();
  assert.deepStrictEqual(none.of('toast'), [['toast', 'Batch failed: conflict', 'err']]);
  assert.deepStrictEqual(none.of('reread'), [], 'nothing landed, nothing read again');
  assert.strictEqual(none.batch.count(), 1);
  const nothing = page({ commitAnswer: () => null });
  nothing.batch.add(entry('a'));
  await nothing.batch.commit();
  assert.ok(nothing.of('toast')[0][1].startsWith('Batch failed: '), 'a commit answered with nothing is not a commit');
  assert.strictEqual(nothing.batch.count(), 1);
});

check('a blob refused, garbled, unsigned, lost or ended without an answer stops the batch with the words why', async () => {
  const cases = [['refused', 'Batch failed: b is too large'], ['refusedQuietly', 'Batch failed: blob failed'], ['refusedSigned', 'Batch failed: not stored'],
    ['refusedOddly', 'Batch failed: blob failed'], ['garbled', 'Batch failed: blob failed'],
    ['unsigned', 'Batch failed: blob failed'], ['lost', 'Batch failed: network error'], ['ended', 'Batch failed: the blob upload ended without an answer']];
  for (const [how, words] of cases) {
    const p = page({ blob: path => (path === 'b' ? how : 'ok') });
    const entries = ['a', 'b', 'c'].map(name => entry(name));
    for (const e of entries) p.batch.add(e);
    await p.batch.commit();
    assert.deepStrictEqual(p.of('toast'), [['toast', words, 'err']], how);
    assert.deepStrictEqual(p.of('commit'), [], `${how}: no commit`);
    assert.deepStrictEqual(p.of('blob').length, 2, `${how}: the blobs after it never sent`);
    assert.deepStrictEqual(p.of('busy'), [['busy', true], ['busy', false]], `${how}: the button given back`);
    assert.strictEqual(p.batch.count(), 3);
    for (const e of entries) assert.strictEqual(said(e).slice(-1)[0], `Not committed: ${words.slice('Batch failed: '.length)} \u2014 commit again to retry.`);
  }
});

check('a batch belongs to where it was queued: another branch\u2019s file is refused, and away from it nothing is sent', async () => {
  let at = MAIN;
  const p = page({ here: place => place.owner === at.owner && place.repo === at.repo && place.branch === at.branch && place.account === at.account && place.login === at.login && place.provider === at.provider });
  assert.strictEqual(p.batch.add(entry('a')), null);
  assert.strictEqual(p.batch.add(entry('b', DEV)), 'A batch of 1 file waits to be committed to sandbox/demo on main: commit it there first.');
  for (const other of [{ ...MAIN, owner: 'x' }, { ...MAIN, repo: 'x' }, { ...MAIN, provider: 'x' }, { ...MAIN, account: 'x' }, { ...MAIN, login: 'x' }]) {
    assert.ok(p.batch.add(entry('c', other)), JSON.stringify(other));
  }
  assert.strictEqual(p.batch.add(entry('d', { ...MAIN })), null, 'the same place, another object');
  assert.strictEqual(p.batch.add(entry('e')), null);
  assert.strictEqual(p.batch.add(entry('f', DEV)), 'A batch of 3 files waits to be committed to sandbox/demo on main: commit it there first.');
  at = DEV;
  p.batch.paint();
  assert.deepStrictEqual(p.of('info'), [['info', '3 files ready \u2014 will land as one commit on main']], 'named for its own branch');
  await p.batch.commit();
  assert.deepStrictEqual(p.of('toast'), [['toast', 'Return to sandbox/demo on main, as the account that queued them, to commit these files.', 'err']]);
  assert.deepStrictEqual(p.of('blob'), []);
  assert.deepStrictEqual(p.of('busy'), []);
  at = MAIN;
  await p.batch.commit();
  assert.deepStrictEqual(p.of('commit').map(c => c[1].branch), ['main']);

  /* Several parts, away: refused before the question. */
  const several = page({ limit: 1, here: () => false });
  several.batch.add(entry('a'));
  several.batch.add(entry('b'));
  await several.batch.commit();
  assert.deepStrictEqual(several.of('ask'), [], 'nothing asked of a reader who is elsewhere');
  assert.deepStrictEqual(several.of('toast'), [['toast', 'Return to sandbox/demo on main, as the account that queued them, to commit these files.', 'err']]);

  /* Gone while the question was open, the same batch waiting: refused as it would have been before it, nothing sent. */
  let present = true;
  const leaving = page({ limit: 1, here: () => present, answer: () => { present = false; return true; } });
  leaving.batch.add(entry('a'));
  leaving.batch.add(entry('b'));
  await leaving.batch.commit();
  assert.deepStrictEqual(leaving.of('blob'), []);
  assert.deepStrictEqual(leaving.of('busy'), []);
  assert.deepStrictEqual(leaving.of('toast'), [['toast', 'Return to sandbox/demo on main, as the account that queued them, to commit these files.', 'err']]);
  assert.strictEqual(leaving.batch.count(), 2);
});

check('the reader leaving while the batch is sent stops it before the next request, and nothing is read again', async () => {
  /* Gone after the first blob, the second is not sent; gone after both, the commit is not. */
  for (const [after, blobs] of [[0, 1], [1, 2]]) {
    let sent = 0;
    const p = page({ here: () => sent <= after, blob: () => { sent += 1; return 'ok'; } });
    for (const name of ['a', 'b']) p.batch.add(entry(name));
    await p.batch.commit();
    assert.deepStrictEqual(p.of('toast'), [['toast', 'Batch failed: Return to sandbox/demo on main, as the account that queued them, to commit these files.', 'err']], `after ${after}`);
    assert.strictEqual(p.of('blob').length, blobs, `after ${after}`);
    assert.deepStrictEqual(p.of('commit'), []);
  }
  let away = false;
  const late = page({ here: () => !away, commitAnswer: () => { away = true; return { commit: 'f'.repeat(40) }; } });
  late.batch.add(entry('a'));
  await late.batch.commit();
  assert.deepStrictEqual(late.of('toast'), [['toast', '\u2726 1 file landed as one commit', 'ok']]);
  assert.deepStrictEqual(late.of('head'), [], 'the head of a branch the page has left is not written');
  assert.deepStrictEqual(late.of('reread'), [], 'nor its tree read into the page now open');
});

check('files queued while a commit is under way wait for the next one', async () => {
  const p = page({ blob: path => (path === 'a' ? 'held' : 'ok') });
  p.batch.add(entry('a'));
  const going = p.batch.commit();
  await tick(); await tick();
  const late = entry('late');
  assert.strictEqual(p.batch.add(late), null);
  await p.batch.commit();
  assert.strictEqual(p.of('blob').length, 1, 'a second press while one runs does nothing');
  p.held.shift()();
  await going;
  assert.deepStrictEqual(p.of('commit')[0][3], ['put a sha-of-a']);
  assert.strictEqual(p.batch.count(), 1);
  assert.deepStrictEqual(said(late.card), []);
  assert.deepStrictEqual(p.of('info').slice(-1), [['info', '1 file ready \u2014 will land as one commit on main']]);
  await p.batch.commit();
  assert.deepStrictEqual(p.of('commit')[1][3], ['put late sha-of-late']);
});

check('a batch let go hides the bar; one let go while the question is open sends nothing', async () => {
  const p = page();
  p.batch.add(entry('a'));
  p.batch.clear();
  assert.strictEqual(p.batch.count(), 0);
  assert.deepStrictEqual(p.log, [['show', false]]);
  await p.batch.commit();
  assert.deepStrictEqual(p.log, [['show', false]], 'nothing waits, nothing is done');

  let release;
  const asking = page({ limit: 1, answer: () => new Promise(resolve => { release = resolve; }) });
  asking.batch.add(entry('a'));
  asking.batch.add(entry('b'));
  const going = asking.batch.commit();
  await tick();
  await asking.batch.commit();
  assert.strictEqual(asking.of('ask').length, 1, 'a second press while the question is open asks nothing more');
  asking.batch.clear();
  asking.batch.add(entry('x', DEV));
  asking.batch.add(entry('y', DEV));
  release(true);
  await going;
  assert.deepStrictEqual(asking.of('blob'), []);
  assert.deepStrictEqual(asking.of('toast'), [['toast', 'Return to sandbox/demo on main, as the account that queued them, to commit these files.', 'err']]);
  assert.strictEqual(asking.batch.count(), 2, 'the new batch kept');

  const shrunk = page({ limit: 1, answer: () => { shrunk.batch.clear(); shrunk.batch.add(entry('z')); return true; } });
  shrunk.batch.add(entry('a'));
  shrunk.batch.add(entry('b'));
  await shrunk.batch.commit();
  assert.deepStrictEqual(shrunk.of('blob'), [], 'a batch emptied and refilled while asked about is not the one agreed to');
});

/* A check left waiting forever ends the process with nothing failed; it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page batch commit: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
