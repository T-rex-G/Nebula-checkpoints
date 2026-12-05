'use strict';

/*
 * The repository's workflow runs, asked directly
 * (features/workbench/action-runs.ts): a card for each run, its header the
 * one toggle, its words as text; its jobs read once, the failed
 * and running ones open; the run's actions offered as the page's
 * capabilities decide, a re-run asked once at a time and a provider's
 * address followed only when it is a web address; a list drawn only for the
 * repository it was read for while it is open, and only the latest reading;
 * every request asked of the repository the list was read for.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { createActionRuns, tone, word } = require('../apps/web/src/features/workbench/action-runs.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = () => new Promise(resolve => setTimeout(resolve, 0));

const RUN = { id: 11, name: 'CI <b>', status: 'completed', conclusion: 'failure', branch: 'feat/<b>x</b>', event: '<i>push</i>', sha: 'abcdef0123', created_at: '2026-01-01T00:00:00Z', html_url: 'https://example.test/runs/11', number: 498 };
const JOBS = [
  { name: 'lint', status: 'completed', conclusion: 'success', steps: [{ name: 'Checkout', status: 'completed', conclusion: 'success' }] },
  { name: 'test <i>', status: 'completed', conclusion: 'failure', steps: [{ name: 'Run <u>', status: 'completed', conclusion: 'failure' }, { name: 'Post', status: 'completed', conclusion: 'skipped' }] },
  { name: 'deploy', status: 'in_progress', conclusion: null, steps: [] }
];

/* A page: the list's host, the repository open, and what was asked, said, revealed and opened. */
function page({ runs = [RUN], jobs = JOBS, held = null } = {}) {
  const doc = createDocument();
  const host = doc.createElement('div');
  doc.body.append(host);
  const at = { work: { id: 'demo' }, path: 'o/demo' };
  const log = [];
  const answers = { runs, jobs };
  const runs$ = createActionRuns({
    document: doc,
    host: () => host,
    place: () => at.path,
    opened: () => at.work,
    /* Each answer is the one given when it was asked, however late it arrives. */
    cached: async path => { log.push(['cached', path]); const out = answers.runs; if (held) await held(path); if (out instanceof Error) throw out; return out; },
    api: async (path, init) => {
      log.push(['api', path, init && init.method]);
      const jobsNow = answers.jobs;
      if (held) await held(path);
      if (path.endsWith('/jobs')) { if (jobsNow instanceof Error) throw jobsNow; return jobsNow; }
      if (answers.rerun instanceof Error) throw answers.rerun;
      return { ok: true };
    },
    ago: iso => `ago(${iso})`,
    escape: text => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'),
    capabilities: root => log.push(['capabilities', root.className]),
    reveal: box => log.push(['reveal', box.className]),
    toast: (message, kind) => log.push(['toast', message, kind]),
    open: url => log.push(['open', url])
  });
  const of = kind => log.filter(entry => entry[0] === kind);
  return { doc, host, at, log, of, answers, runs: runs$ };
}

check('a run\u2019s state and its words: running until it completes, then how it ended', () => {
  assert.deepStrictEqual([tone({ status: 'queued' }), tone({ status: 'completed', conclusion: 'success' }), tone({ status: 'completed', conclusion: 'failure' }), tone({ status: 'completed', conclusion: 'cancelled' })],
    ['running', 'success', 'failure', 'neutral']);
  assert.deepStrictEqual([word({ status: 'in_progress' }), word({}), word({ status: 'completed', conclusion: 'skipped' }), word({ status: 'completed' })],
    ['in progress', 'queued', 'skipped', 'done']);
});

check('each run is a card whose header is its one toggle, its words as text', async () => {
  const p = page();
  await p.runs.load();
  assert.deepStrictEqual(p.of('cached'), [['cached', '/api/repo/o/demo/actions']]);
  const cards = p.host.children;
  assert.strictEqual(cards.length, 1);
  const toggle = cards[0].querySelector('.run-toggle');
  assert.deepStrictEqual([toggle.localName, toggle.getAttribute('type'), toggle.getAttribute('aria-expanded'), toggle.getAttribute('aria-controls')], ['button', 'button', 'false', 'runJobs11']);
  assert.deepStrictEqual([toggle.querySelector('.li-title').textContent, toggle.querySelector('.badge').textContent], ['CI <b>', 'failure']);
  const meta = toggle.querySelector('.li-meta').children;
  assert.deepStrictEqual(meta.map(span => [span.textContent, span.children.length]), [['#498', 0], ['feat/<b>x</b>', 0], ['<i>push</i>', 0], ['abcdef0', 0], ['ago(2026-01-01T00:00:00Z)', 0]]);
  assert.strictEqual(cards[0].style.animationDelay, '0ms');
  assert.strictEqual(toggle.querySelector('.li-title').children.length, 0, 'a name is text, never markup');
  assert.strictEqual(toggle.querySelector('.run-dot').className, 'run-dot failure');
  const box = cards[0].querySelector('.run-jobs');
  assert.deepStrictEqual([box.getAttribute('id'), box.hidden], ['runJobs11', true]);
});

check('a run opened reads its jobs once, the failed and running ones open, its actions under them', async () => {
  const p = page();
  await p.runs.load();
  const card = p.host.children[0];
  const toggle = card.querySelector('.run-toggle');
  await toggle.click();
  assert.deepStrictEqual(p.of('api'), [['api', '/api/repo/o/demo/actions/11/jobs', undefined]]);
  assert.deepStrictEqual([toggle.getAttribute('aria-expanded'), card.classList.contains('open'), card.querySelector('.run-jobs').hidden], ['true', true, false]);
  const jobs = card.querySelectorAll('.run-job');
  assert.deepStrictEqual(jobs.map(job => [job.dataset.state, job.getAttribute('open') !== null]), [['success', false], ['failure', true], ['running', true]]);
  assert.deepStrictEqual(['b', '.run-job-word', '.run-job-n'].map(part => jobs[1].querySelector(part).textContent), ['test <i>', 'failure', '2 steps \u00b7 1 failed']);
  assert.strictEqual(jobs[1].querySelector('b').children.length, 0);
  assert.deepStrictEqual(jobs[1].querySelectorAll('.step-row').map(row => [row.dataset.state, row.querySelector('.step-name').textContent]), [['failure', 'Run <u>'], ['neutral', 'Post']]);
  assert.strictEqual(jobs[2].querySelector('.run-job-n').textContent, '0 steps');
  assert.strictEqual(jobs[0].querySelector('.run-job-n').textContent, '1 step');
  assert.deepStrictEqual(jobs[1].querySelectorAll('.step-word').map(word => word.textContent), ['failure', 'skipped']);
  assert.strictEqual(card.querySelector('.run-jobs').querySelector('.skeleton'), null, 'the wait gives way to the jobs');
  assert.deepStrictEqual(p.of('capabilities'), [['capabilities', 'detail-actions']]);
  assert.deepStrictEqual(p.of('reveal'), [['reveal', 'run-jobs']]);
  await toggle.click();
  assert.deepStrictEqual([toggle.getAttribute('aria-expanded'), card.classList.contains('open'), card.querySelector('.run-jobs').hidden], ['false', false, true]);
  await toggle.click();
  assert.strictEqual(p.of('api').length, 1, 'read once');
  assert.strictEqual(p.of('reveal').length, 2, 'brought into view each time it opens');
});

check('a run with no jobs says so; a reading that fails says why, and is read again next time', async () => {
  const none = page({ jobs: [] });
  await none.runs.load();
  await none.host.children[0].querySelector('.run-toggle').click();
  assert.strictEqual(none.host.querySelector('.run-jobs .hint').textContent, 'This run reported no jobs.');
  const failing = page({ jobs: new Error('<b>gone</b>') });
  await failing.runs.load();
  const toggle = failing.host.children[0].querySelector('.run-toggle');
  await toggle.click();
  const hint = failing.host.querySelector('.run-jobs .hint');
  assert.deepStrictEqual([hint.textContent, hint.children.length], ['\u26a0 <b>gone</b>', 0]);
  failing.answers.jobs = JOBS;
  await toggle.click();
  await toggle.click();
  assert.strictEqual(failing.host.querySelectorAll('.run-job').length, 3);
});

check('a re-run is asked once at a time, of the run\u2019s own repository, and said', async () => {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const p = page({ held: path => (path.endsWith('/rerun') ? gate : null) });
  await p.runs.load();
  await p.host.children[0].querySelector('.run-toggle').click();
  const rerun = p.host.querySelector('[data-rerun]');
  assert.deepStrictEqual([rerun.textContent, rerun.getAttribute('type'), rerun.dataset.feature], ['Re-run', 'button', 'workflows.rerun']);
  rerun.click();
  rerun.click();
  rerun.click();
  await tick();
  assert.deepStrictEqual(p.of('api').slice(1), [['api', '/api/repo/o/demo/actions/11/rerun', 'POST']], 'pressed three times, asked once');
  assert.strictEqual(rerun.getAttribute('aria-busy'), 'true');
  release();
  await tick();
  assert.deepStrictEqual(p.of('toast'), [['toast', 'Re-run requested \u2726', 'ok']]);
  assert.strictEqual(rerun.getAttribute('aria-busy'), null);
  p.answers.rerun = new Error('Forbidden');
  await rerun.click();
  await tick();
  assert.deepStrictEqual(p.of('toast').slice(1), [['toast', 'Forbidden', 'err']]);
  assert.strictEqual(rerun.getAttribute('aria-busy'), null, 'and can be asked again after a refusal');
});

check('a provider\u2019s address is followed only when it is a web address', async () => {
  for (const [url, followed] of [['https://example.test/runs/11', true], ['javascript:alert(1)', false], ['http://example.test/', false], ['', false]]) {
    const p = page({ runs: [{ ...RUN, html_url: url }] });
    await p.runs.load();
    await p.host.children[0].querySelector('.run-toggle').click();
    const open = p.host.querySelector('[data-open]');
    assert.strictEqual(Boolean(open.hidden), !followed, url);
    await open.click();
    assert.deepStrictEqual(p.of('open'), followed ? [['open', url]] : [], url);
  }
});

check('runs are staggered in, up to a bound; a run without a name, a number or a time says so plainly', async () => {
  const many = Array.from({ length: 12 }, (_, i) => ({ ...RUN, id: 100 + i }));
  many[3] = { ...many[3], name: '', number: 'x', created_at: undefined };
  many[4] = { ...many[4], name: undefined, number: undefined };
  const p = page({ runs: many });
  await p.runs.load();
  assert.deepStrictEqual(p.host.children.map(card => card.style.animationDelay), many.map((_, i) => `${Math.min(i * 40, 360)}ms`));
  const head = i => p.host.children[i].querySelector('.run-toggle');
  assert.deepStrictEqual([3, 4].map(i => [head(i).querySelector('.li-title').textContent, head(i).querySelector('.li-meta').children[0].textContent]), [['workflow', '#0'], ['workflow', '#0']]);
  assert.strictEqual(head(3).querySelector('.li-meta').children[4].textContent, 'ago(undefined)');
});

check('no runs says how to add a workflow; a list that cannot be read is emptied and says why', async () => {
  const none = page({ runs: [] });
  await none.runs.load();
  assert.match(none.host.textContent, /No workflow runs yet\.Add a workflow under \.github\/workflows\/ to light up CI\./);
  const failing = page({ runs: new Error('Rate limited') });
  await failing.runs.load();
  assert.deepStrictEqual([failing.host.children.length, failing.of('toast')], [0, [['toast', 'Rate limited', 'err']]]);
});

check('a list is drawn only for the repository it was read for, while it is open, and only the latest reading', async () => {
  const waits = [];
  const p = page({ held: () => new Promise(resolve => waits.push(resolve)) });
  const first = p.runs.load();
  assert.strictEqual(p.host.querySelectorAll('.skeleton').length, 3, 'a wait shown while the runs are read');
  p.at.work = { id: 'other' };
  p.at.path = 'o/other';
  p.answers.runs = [{ ...RUN, id: 22, name: 'Other' }];
  const second = p.runs.load();
  await tick();
  waits[1]();
  await second;
  waits[0]();
  await first;
  assert.deepStrictEqual(p.host.querySelectorAll('.li-title').map(title => title.textContent), ['Other'], 'the repository left does not draw over the one open');
  const again = page({ held: () => new Promise(resolve => waits.push(resolve)) });
  waits.length = 0;
  const older = again.runs.load();
  again.answers.runs = [{ ...RUN, name: 'Newer' }];
  const newer = again.runs.load();
  await tick();
  waits[1]();
  await newer;
  waits[0]();
  await older;
  assert.deepStrictEqual(again.host.querySelectorAll('.li-title').map(title => title.textContent), ['Newer'], 'an older reading does not draw over a newer one');
  const failed = page({ held: () => new Promise(resolve => waits.push(resolve)) });
  waits.length = 0;
  failed.answers.runs = new Error('late');
  const late = failed.runs.load();
  failed.at.work = { id: 'elsewhere' };
  await tick();
  waits[0]();
  await late;
  assert.deepStrictEqual(failed.of('toast'), [], 'a failure for a repository left is not said over the one open');
});

check('a run\u2019s jobs and re-run are asked of the repository its list was read for', async () => {
  const p = page();
  await p.runs.load();
  p.at.path = 'o/elsewhere';
  await p.host.children[0].querySelector('.run-toggle').click();
  await p.host.querySelector('[data-rerun]').click();
  assert.deepStrictEqual(p.of('api').map(entry => entry[1]), ['/api/repo/o/demo/actions/11/jobs', '/api/repo/o/demo/actions/11/rerun']);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page action runs: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
