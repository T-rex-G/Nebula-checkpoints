'use strict';

/*
 * The parts of one-server.cjs that ask the server: the release before's own measurement again, a mixed crowd, the queue of
 * scans, and what happens at the limits. Each writes down what it was answered and holds every answer to what the rows say
 * has to be told (one-server-seed.cjs). A time is counted from when a request was due, so that a wait of this program is
 * in it and not hidden.
 */
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { putInPlace } = require('./advisory-change.cjs');
const { follow } = require('./follower.cjs');
const { PAGE_WAITS_MS, until, wait } = require('./one-server-lab.cjs');
const { REFUSED, openBook, round, spread, startMeter } = require('./one-server-meter.cjs');
const { ADVISORIES, NAMED_FIRST, expect, feedOf, judged, scansEnd } = require('./one-server-seed.cjs');

const [ASSETS, CODE] = ['/api/assets/v1', '/api/code-security/v1'];
const [OK, ACCEPTED, NOT_FOUND, TOO_MANY] = [200, 202, 404, 429];
const PACKAGES = 400;
/* 240 a minute from each account: below the 300 that it is allowed (rate-admission.ts), so a refusal is the server's and not the crowd's own fault. */
const PACE_MS = 250;
const LEASE_SECONDS = 60;
const BACKOFF_SECONDS = 30;
const FILES_OF_A_SCAN = 9;
const DAY_MS = 86_400_000;

const total = (list, key) => list.reduce((sum, one) => sum + one[key], 0);
const overview = days => ({
  path: () => `${CODE}/posture?days=${days}`,
  right(body, one) {
    assert.deepEqual([body.days, total(body.open, 'open'), total(body.changes.days, 'added')], [days, one.expected.open, one.expected.added[days]], 'the days, what is open and what was added');
  }
});
const once = nodes => assert.equal(new Set(nodes.map(({ id }) => id)).size, nodes.length, 'each record is told once');
/* The first of so many days, today among them. */
const since = days => new Date(Date.now() - (days - 1) * DAY_MS).toISOString().slice(0, 10);

/* What a page asks for, and what makes its answer right. */
const KINDS = {
  'overview, 7 days': overview(7),
  'overview, 30 days': overview(30),
  'overview, 90 days': overview(90),
  'overview, one repository': {
    path: one => `${CODE}/posture?days=90&assetId=${one.live[0]}`,
    right(body, one, { held }) { assert.deepEqual([body.assetId, total(body.open, 'open')], [one.live[0], held.findingsOfAScan]); }
  },
  'how it was, 90 days': {
    path: () => `${CODE}/trends?from=${since(90)}&to=${since(1)}`,
    right(body, one) { assert.deepEqual([total(body.open.at(-1).counts, 'count'), body.openCut, body.changesCut], [one.expected.open, false, false], 'as many are open at the end of today as now, and nothing is left out'); }
  },
  'activity by day, 7 days': {
    path: () => `${ASSETS}/activity/days?from=${since(8)}&to=${since(1)}`,
    right(body, one) {
      const all = total(body.counts, 'allow') + total(body.counts, 'deny') + total(body.counts, 'record');
      assert(!body.cut && all >= one.expected.published, `${all} records are counted, and ${one.expected.published} results were published`);
    }
  },
  repositories: { path: () => `${ASSETS}/overview`, right(body, one) { assert.equal(body.repositories.length, one.expected.repositories); } },
  findings: { path: () => `${CODE}/findings`, right(body, one) { assert.deepEqual([body.tracked.length, body.trackedTruncated], [one.expected.tracked, false]); } },
  dependencies: {
    path: one => `${CODE}/assets/${one.live[0]}/dependencies`,
    right(body, one, { named }) {
      assert.deepEqual([body.assetId, body.components.length], [one.live[0], PACKAGES]);
      /* Between a result and its comparison with the feed it is said to be of before, and there is nothing to hold it to. */
      if (body.known.judged.current && body.known.judged.ofLatest) assert(named.includes(body.known.found.length), `${body.known.found.length} advisories are told, and the feed names ${named.join(' or ')}`);
    }
  },
  activity: {
    path: () => `${ASSETS}/activity`,
    right(body) { const times = body.events.map(({ at }) => at); assert(times.length > 0 && times.every((at, n) => n === 0 || times[n - 1] >= at), 'the newest comes first'); }
  },
  'earlier results': {
    path: () => `${CODE}/assurance`,
    right(body, one) { assert(body.assets.find(({ assetId }) => assetId === one.live[0]).claims.some(({ key, outcome }) => key === 'server.tests' && outcome === 'pass'), 'the record that was handed in is told'); }
  },
  'investigation of an advisory': {
    path: () => `${CODE}/investigation?advisory=${ADVISORIES[0]}`,
    right(body, one) {
      once(body.nodes);
      assert.deepEqual([body.root, body.nodes.filter(({ kind, until: ended }) => kind === 'dependency' && ended === null).length], [`advisory:${ADVISORIES[0]}`, one.expected.inventories], 'each repository that has the package is told');
    }
  },
  'investigation of a finding': {
    path: one => `${CODE}/investigation?assetId=${one.live[0]}&findingId=${one.finding}`,
    right(body, one) { once(body.nodes); assert.equal(body.root, `finding:${one.live[0]}/${one.finding}`); }
  },
  'another workspace\'s repository': {
    wanted: NOT_FOUND, path: (one, { world }) => `${CODE}/assets/${world.find(other => other !== one).live[0]}/dependencies`,
    right(body) { assert.equal(body.code, 'ASSET_NOT_FOUND'); }
  }
};
const EACH = Object.keys(KINDS);

async function visit(run, book, one, name, { due = performance.now(), account = one.account } = {}) {
  const { path, right, wanted = OK } = KINDS[name];
  let answer;
  try { answer = await run.lab.ask(path(one, run), { account }); } catch (error) {
    book.write(name, { status: error.name, ms: performance.now() - due });
    return null;
  }
  book.write(name, { status: answer.status, ms: answer.endedAt - due, wanted });
  /* Whatever the status is, no name of another workspace's is in it. */
  const other = new RegExp(`octo-owner/(?!${one.name}-)[a-z]+-`).exec(answer.text);
  if (other) run.wrong(`${name}: ${one.name} was told of ${other[0]}`);
  if (answer.status === wanted) try { right(answer.body, one, run); } catch (error) { run.wrong(`${name}, ${one.name}: ${error.message.split('\n').join(' ')}`); }
  return answer;
}

/* A scan asked for twice at once by one key, as a page does that got no answer: it is one scan. */
async function askScan(run, book, one, assetId, wants = 'succeeded') {
  const key = `perf-${randomUUID()}`;
  const answers = await Promise.all([0, 1].map(() => run.lab.ask(`${CODE}/scans`, { method: 'POST', account: one.account, body: { assetId }, key })));
  for (const { status, took } of answers) book.write('a scan is asked for', { status, ms: took, wanted: ACCEPTED });
  const ids = [...new Set(answers.filter(({ status }) => status === ACCEPTED).map(({ body }) => body.scanId))];
  if (ids.length > 1) run.wrong(`one request became ${ids.length} scans: ${ids.join(', ')}`);
  if (!ids.length) return null;
  const scan = { scanId: ids[0], of: one.name, wants };
  run.asked.push(scan);
  return scan;
}

/* Every scan that was admitted is there once, ended as it had to, was published once with what it found; and there is none that nobody asked for. What is told of them is of those from `first` on. */
async function holdScans(run, first = 0) {
  const { asked, held, lab } = run;
  const found = new Map((await lab.rows(`SELECT s.scan_id::text AS id, s.state, s.reason, s.finding_count AS says, s.attempts, (SELECT count(*) FROM nv_code_scan_findings f WHERE f.scan_id = s.scan_id)::int AS findings,
      (SELECT count(*) FROM nv_asset_audit a WHERE a.job_id = s.scan_id AND a.reason = 'published')::int AS published, extract(epoch FROM s.claimed_at - s.requested_at)::float8 * 1000 AS waited, extract(epoch FROM s.finished_at - s.requested_at)::float8 * 1000 AS took
    FROM nv_code_scans s WHERE s.scan_id = ANY($1::uuid[])`, [asked.map(one => one.scanId)])).map(one => [one.id, one]));
  for (const { scanId, of, wants } of asked) {
    const one = found.get(scanId);
    if (!one) { run.wrong(`a scan of ${of} was admitted and is not there: ${scanId}`); continue; }
    const wanted = wants === 'succeeded' ? ['succeeded', held.findingsOfAScan, held.findingsOfAScan, 1] : [wants, null, 0, 0];
    if (JSON.stringify([one.state, one.says, one.findings, one.published]) !== JSON.stringify(wanted)) run.wrong(`a scan of ${of} is ${one.state} (${one.reason}), found ${one.says}, kept ${one.findings} and was published ${one.published} times; wanted ${wanted.join(', ')}`);
  }
  const [{ n }] = await lab.rows('SELECT count(*)::int AS n FROM nv_code_scans');
  const wanted = held.results + new Set(asked.map(one => one.scanId)).size;
  if (n !== wanted) run.wrong(`${n} scans are kept, and ${wanted} were asked for`);
  /* One that was begun again says when that was, and no more how long it first waited. */
  const told = asked.slice(first).flatMap(({ of, scanId }) => (found.has(scanId) ? [{ of, ...found.get(scanId) }] : []));
  const by = key => Object.fromEntries(run.world.map(({ name }) => [name, spread(told.filter(one => one.of === name && one.attempts === 1 && one[key] !== null).map(one => one[key]))]).filter(([, one]) => one.of));
  return { asked: told.length, ended: Object.fromEntries([...new Set(told.map(({ state }) => state))].map(state => [state, told.filter(one => one.state === state).length])), waitedMs: by('waited'), tookMs: by('took') };
}

/* ---- What the release before was measured by ---- */

async function baseline(run) {
  const book = openBook();
  const large = run.of('large');
  const meter = await startMeter(run.lab);
  for (const name of ['overview, 7 days', 'overview, 30 days', 'overview, 90 days', 'overview, one repository']) {
    /* One after another, and the first is not counted. */
    await visit(run, openBook(), large, name);
    for (let n = 0; n < run.plan.calls; n += 1) await visit(run, book, large, name);
  }
  const cost = await meter.stop();
  return { requests: book.told(cost.seconds), cost, book };
}

/* ---- A mixed crowd ---- */

async function holdStreams(run, followers, from) {
  const { lab, world } = run;
  const rows = async () => lab.rows('SELECT audit_id::text AS id, workspace_id::text AS workspace, (extract(epoch FROM at) * 1000)::float8 AS at, at >= $1::timestamptz AS counted FROM nv_asset_audit', [from]);
  const owed = all => followers.map(one => all.filter(({ counted, workspace, id }) => counted && workspace === one.workspace && !one.told.has(id)).length);
  let kept = [];
  /* What was recorded last is told within a question's time, and the slowest question comes after fifteen seconds. */
  await until('every record told', async () => { kept = await rows(); return owed(kept).every(n => n === 0); }, 20_000, 500).catch(() => run.wrong(`records were not told to a page that follows: ${owed(kept).join(', ')}`));
  const owner = new Map(kept.map(({ id, workspace }) => [id, workspace]));
  for (const one of followers) for (const id of one.told.keys()) if (owner.get(id) !== one.workspace) run.wrong(`a stream of ${one.name} told of a record that is not its own`);
  const lags = followers.flatMap(one => kept.filter(({ counted, workspace, id }) => counted && workspace === one.workspace && one.told.has(id)).map(({ id, at }) => one.told.get(id) - at));
  return { openAtOnce: followers.length, busyWorkspaces: world.length, records: kept.filter(({ counted }) => counted).length, connectedAgain: total(followers, 'opened') - followers.length, toldAgain: total(followers, 'repeated'), recordedToToldMs: spread(lags) };
}

async function replaceFeed(run) {
  const { held, lab } = run;
  const count = ADVISORIES.length;
  run.named = [NAMED_FIRST, count];
  const put = putInPlace(lab.advisories, feedOf(count, 30, run.plan.others));
  const is = await until('every repository is compared with the new feed', async () => {
    const [{ seq }] = await lab.rows('SELECT seq::int8 AS seq FROM nv_advisory_feed');
    const now = await judged(lab);
    return Number(seq) > held.feed && now.n === held.judged && now;
  }, 60_000, 250).catch(() => null);
  if (!is) { run.wrong('the new feed was not compared with every repository within a minute'); return { repositories: held.judged, inPlaceToAllComparedMs: null }; }
  run.named = [count];
  return { repositories: held.judged, inPlaceToAllComparedMs: Math.max(0, Number(is.at) - put) };
}

async function crowd(run) {
  const { lab, plan, world } = run;
  const book = openBook();
  const first = run.asked.length;
  const readers = [];
  for (let n = 0; n < plan.readers; n += 1) readers.push({ name: `reader${n}`, account: await lab.signIn(`reader${n}`) });
  const followers = [...world, ...readers].flatMap(({ name, account }) => Array.from({ length: plan.streams }, () => Object.assign(follow({ origin: lab.origin, cookie: account.cookie, workspace: account.workspace }), { name, workspace: account.workspace })));
  try {
    await until('every stream is open', () => followers.every(one => one.opened), 30_000);
    const [{ from }] = await lab.rows('SELECT clock_timestamp()::text AS from');
    const meter = await startMeter(lab);
    run.meterPid = meter.pidOf;
    await run.plant?.before?.(run);
    const began = performance.now();
    const ends = began + plan.seconds * 1000;
    const visits = world.map(async (one, w) => {
      const under = [];
      for (let n = 0; ; n += 1) {
        const due = began + (w * PACE_MS) / world.length + n * PACE_MS;
        if (due >= ends) break;
        await wait(Math.max(0, due - performance.now()));
        /* Not waited for: the next comes when it is due, however long this one takes. */
        under.push(visit(run, book, one, EACH[(n + 3 * w) % EACH.length], { due }));
      }
      await Promise.all(under);
    });
    const scanning = world.filter(({ name }) => name !== 'twin').map(async one => {
      for (let n = 0; performance.now() < ends; n += 1) {
        const scan = await askScan(run, book, one, one.live[n % one.live.length]);
        if (scan) await scansEnd(lab, [scan.scanId], `a scan of ${one.name}`);
        await wait(1000);
      }
    });
    const feed = wait((plan.seconds * 1000) / 3).then(() => replaceFeed(run));
    const [replaced] = await Promise.all([feed, ...visits, ...scanning]);
    const cost = await meter.stop();
    await run.plant?.after?.(run, followers);
    const scans = await holdScans(run, first);
    const streams = await holdStreams(run, followers, from);
    /* And once more when all is quiet: every kind, of every workspace. */
    for (const one of world) for (const name of EACH) await visit(run, openBook(), one, name);
    const requests = book.told(cost.seconds);
    const asked = Object.values(requests);
    const throughput = { askedASecond: round(total(asked, 'asked') / cost.seconds), answeredASecond: round(total(asked, 'answered') / cost.seconds) };
    return { requests, throughput, scans: { ...scans, aMinute: round((60 * scans.asked) / cost.seconds) }, streams, feed: replaced, cost, book };
  } finally { await Promise.all(followers.map(one => one.stop())); }
}

/* ---- The queue of scans ---- */

const stateOf = async (lab, scanId) => (await lab.rows('SELECT state, stage, attempts FROM nv_code_scans WHERE scan_id = $1::uuid', [scanId]))[0];
/* Its files come slowly, so that it is found in the middle of its work. */
async function held(run, book, one, wants) {
  const { fullName } = one.repositories[0];
  await run.lab.slow(`/repos/${fullName}/git/blobs`, 2500, FILES_OF_A_SCAN);
  const scan = await askScan(run, book, one, one.live[0], wants);
  assert(scan, `the scan of ${fullName} is admitted`);
  await until('the scan reads its files', async () => { const now = await stateOf(run.lab, scan.scanId); return now.state === 'running' && now.stage === 'reading'; });
  return scan;
}
const cancel = (run, one, { scanId }) => run.lab.well(`${CODE}/scans/${scanId}/cancel`, { method: 'POST', account: one.account });

async function scans(run) {
  const { lab, plan } = run;
  const [small, middle, large] = ['small', 'middle', 'large'].map(run.of);
  const book = openBook();
  const first = run.asked.length;
  const meter = await startMeter(lab);
  for (const one of [small, middle, large]) for (const assetId of one.spare) await lab.well(`${ASSETS}/repositories/${assetId}/select`, { method: 'POST', account: one.account });

  /* The large workspace asks for more than it may have under way, all at once; then the others ask for one each. */
  for (const { fullName } of large.repositories.filter(({ kind }) => kind === 'spare')) await lab.slow(`/repos/${fullName}/git/blobs`, 400, FILES_OF_A_SCAN);
  const filling = await Promise.all(large.spare.map(assetId => askScan(run, book, large, assetId)));
  const queued = filling.filter(Boolean);
  if (queued.length !== 10) run.wrong(`${queued.length} scans of one workspace were admitted at once, and ten may be`);
  await until('one of them runs', async () => (await lab.rows("SELECT 1 FROM nv_code_scans WHERE state = 'running'")).length > 0);
  const late = await Promise.all([small, middle].map(one => askScan(run, book, one, one.spare[0])));
  /* One that waits is given up: it ends at once and is never begun. */
  const [last] = await lab.rows("SELECT scan_id::text AS id FROM nv_code_scans WHERE scan_id = ANY($1::uuid[]) AND state = 'queued' ORDER BY requested_at DESC LIMIT 1", [queued.map(one => one.scanId)]);
  const given = queued.find(one => one.scanId === last.id);
  given.wants = 'cancelled';
  const asked = performance.now();
  await cancel(run, large, given);
  const cancelledQueuedMs = performance.now() - asked;
  if ((await lab.rows("SELECT 1 FROM nv_code_scans WHERE scan_id = $1::uuid AND state = 'cancelled' AND claimed_at IS NULL", [given.scanId])).length !== 1) run.wrong('a scan that was cancelled while it waited did not end there');
  await scansEnd(lab, [...queued, ...late].map(one => one.scanId), 'the queue is worked off', 180_000);
  /* How many scans of the large workspace were begun while another's waited. */
  const overtaken = {};
  for (const one of late) {
    [{ n: overtaken[one.of] }] = await lab.rows(`SELECT count(*)::int AS n FROM nv_code_scans s, nv_code_scans mine WHERE mine.scan_id = $1::uuid AND s.scan_id = ANY($2::uuid[]) AND s.claimed_at > mine.requested_at AND s.claimed_at < mine.claimed_at`, [one.scanId, queued.map(({ scanId }) => scanId)]);
  }
  /* The one that was refused may come again. */
  const refusedAsset = large.spare[filling.indexOf(null)];
  if (refusedAsset) assert(await askScan(run, book, large, refusedAsset), 'once there is room it is admitted');

  /* One that runs is cancelled. */
  const running = await held(run, book, large, 'cancelled');
  const stopped = performance.now();
  await cancel(run, large, running);
  await scansEnd(lab, [running.scanId], 'the running scan is cancelled');
  const cancelledRunningMs = performance.now() - stopped;

  /* The worker is killed in the middle. Another is started, does what others ask, and has the first one again once its lease is over. */
  const broken = await held(run, book, middle, 'succeeded');
  run.expected.push('worker');
  const killed = performance.now();
  process.kill(meter.pidOf('worker'), 'SIGKILL');
  const next = await askScan(run, book, small, small.live[0]);
  await until('another worker begins', async () => (await stateOf(lab, next.scanId)).state !== 'queued');
  const nextWorkerMs = performance.now() - killed;
  await scansEnd(lab, [next.scanId], 'the scan asked for meanwhile');
  const left = await stateOf(lab, broken.scanId);
  if (left.state !== 'running') run.wrong(`the scan whose worker was killed is ${left.state} while its lease holds`);
  /* Its lease and the wait after it, passed at once unless the run is told to sit through them. */
  if (!plan.realLease) await lab.rows('UPDATE nv_code_scans SET lease_expires_at = lease_expires_at - $2::int4 * interval \'1 second\', claimed_at = claimed_at - $2::int4 * interval \'1 second\' WHERE scan_id = $1::uuid', [broken.scanId, 2 * (LEASE_SECONDS + BACKOFF_SECONDS)]);
  const over = performance.now();
  await until('it is begun again', async () => (await stateOf(lab, broken.scanId)).attempts === 2, 1000 * (LEASE_SECONDS + BACKOFF_SECONDS + 30));
  const begunAgainMs = performance.now() - over;
  await scansEnd(lab, [broken.scanId], 'it ends');
  const [{ lapsed }] = await lab.rows("SELECT count(*)::int AS lapsed FROM nv_asset_audit WHERE job_id = $1::uuid AND reason = 'lease_lapsed'", [broken.scanId]);
  if (lapsed !== 1) run.wrong(`the lapse of the killed worker's lease is recorded ${lapsed} times`);

  const kept = await scansEnd(lab, run.asked.map(one => one.scanId), 'every scan ends').then(() => holdScans(run, first));
  const cost = await meter.stop();
  for (const one of run.world) { await expect(lab, one); await visit(run, openBook(), one, 'overview, 30 days'); await visit(run, openBook(), one, 'findings'); }
  return { requests: book.told(cost.seconds), scans: { ...kept, admittedAtOnce: queued.length, overtaken, cancelledQueuedMs: round(cancelledQueuedMs), cancelledRunningMs: round(cancelledRunningMs), nextWorkerMs: round(nextWorkerMs), begunAgainMs: round(begunAgainMs), leasePassed: plan.realLease ? 'waited for' : 'put back in the row' }, cost, book };
}

/* ---- At and past the limits ---- */

/* Streams are opened until one is refused; how many were, and what the refusal said. */
async function fillStreams({ lab }, accounts, most) {
  const abort = new AbortController();
  /* Each answer is kept: one that nothing holds is taken away with its connection, and its stream is over. */
  const answers = [];
  try {
    for (const account of accounts) for (let n = 0; n < most; n += 1) {
      const answer = await fetch(`${lab.origin}${ASSETS}/activity/stream?workspace=${account.workspace}`, { headers: { cookie: account.cookie, 'x-forwarded-for': account.address }, signal: abort.signal });
      answers.push(answer);
      if (answer.status !== OK) return { opened: answers.length - 1, refusedWith: answer.status, code: (await answer.json()).code };
    }
    return { opened: answers.length, refusedWith: null };
  } finally { abort.abort(); for (const one of answers) await one.body?.cancel().catch(() => {}); }
}

async function limit(run) {
  const { lab, plan, world } = run;
  const [small, middle, large, twin] = ['small', 'middle', 'large', 'twin'].map(run.of);
  const book = openBook();
  const meter = await startMeter(lab);
  const streams = { ofOneAccount: await fillStreams(run, [small.account], 6) };
  if (streams.ofOneAccount.opened !== 5 || streams.ofOneAccount.refusedWith !== TOO_MANY) run.wrong(`one account may follow in 5 places: ${JSON.stringify(streams.ofOneAccount)}`);
  if (plan.fillAll) {
    /* The places of those that were just given up are free again within moments. */
    await wait(1000);
    const accounts = [];
    for (let n = 0; n < 21; n += 1) accounts.push(await lab.signIn(`filler${n}`));
    streams.ofAll = await fillStreams(run, accounts, 5);
    if (streams.ofAll.opened !== 100 || streams.ofAll.refusedWith !== TOO_MANY) run.wrong(`100 streams may be open: ${JSON.stringify(streams.ofAll)}`);
  }

  /* More of the heaviest question than may wait in line, while somebody else reads a little. Each account keeps some of its 300 for afterwards. */
  const ends = performance.now() + plan.floodSeconds * 1000;
  const flood = [large, twin, middle].flatMap(one => {
    let left = 240;
    return Array.from({ length: 8 }, async () => {
      while (performance.now() < ends && left > 0) {
        left -= 1;
        const answer = await visit(run, book, one, 'overview, 90 days');
        if (REFUSED.includes(answer?.status)) await wait(500);
      }
    });
  });
  const beside = (async () => { while (performance.now() < ends) { await visit(run, book, small, 'activity'); await wait(500); } })();
  const health = (async () => {
    while (performance.now() < ends) {
      const answer = await lab.ask('/healthz').catch(error => ({ status: error.name, took: PAGE_WAITS_MS }));
      book.write('is it alive', { status: answer.status, ms: answer.took });
      await wait(250);
    }
  })();
  await Promise.all([...flood, beside, health]);
  const over = performance.now();
  await until('the server answers again', async () => (await visit(run, openBook(), twin, 'overview, 90 days'))?.status === OK, 60_000, 50);
  const answersAgainMs = performance.now() - over;

  /* One account asks more often than it may. It alone is refused, is told until when, and is answered then. */
  const rate = { answered: 0, refused: 0, others: 0 };
  let retry = null;
  let toAsk = 330;
  await Promise.all(Array.from({ length: 12 }, async () => {
    while (toAsk > 0) {
      toAsk -= 1;
      const answer = await lab.ask(`${ASSETS}/activity?limit=1`, { account: small.account });
      if (answer.status === OK) rate.answered += 1;
      else if (answer.status === TOO_MANY) { rate.refused += 1; retry = answer.retryAfter; } else { book.write('asked too often', { status: answer.status, ms: answer.took }); }
    }
  }));
  if (!rate.refused || rate.answered > 300 || !(retry >= 1 && retry <= 61)) run.wrong(`300 a minute are answered and the next is told when to come: ${JSON.stringify({ ...rate, retry })}`);
  for (let n = 0; n < 5; n += 1) if ((await visit(run, openBook(), middle, 'repositories'))?.status !== OK) rate.others += 1;
  if (rate.others) run.wrong(`an account was refused for what another asked: ${rate.others} of 5`);
  await wait(retry * 1000);
  const again = await lab.ask(`${ASSETS}/activity?limit=1`, { account: small.account });
  if (again.status !== OK) run.wrong(`told to come again after ${retry} s, the account was answered ${again.status}`);

  /* Nothing of it is left: every kind is right again for everybody. */
  await wait(1000);
  const after = openBook();
  for (const one of world) for (const name of EACH) await visit(run, after, one, name);
  const cost = await meter.stop();
  return { requests: book.told(cost.seconds), streams, limits: { answersAgainMs: round(answersAgainMs), tooOften: { ...rate, retryAfterS: retry } }, after: after.told(1), cost, book, afterBook: after };
}

module.exports = { KINDS, baseline, crowd, limit, scans, visit };
