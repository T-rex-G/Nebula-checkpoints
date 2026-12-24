'use strict';

/*
 * What automatic scans cost and how soon they answer (ADR-123), at a small,
 * known volume: run by vertical-slice.cjs when NV_SLICE_MEASURE names how many
 * more repositories to follow, on the slice's own database, simulator and
 * processes. It prints one JSON line and holds only what must never differ:
 * no push lost, none kept twice, one scan for each repository of where its
 * branch is. The times are of this machine, against a simulator that answers
 * at once: they say what the loop itself adds, never what GitHub takes.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { MEASURED_PACKAGES } = require('./advisory-change.cjs');

const PUSHES = 3;
const AT_ONCE = 8;
const IDLE_MS = 10000;
/* A process's clock tick, in milliseconds: 100 a second on Linux. */
const TICK_MS = 10;
/* The fields of /proc/<pid>/stat after the name, which may hold a space: user and system time are the 14th and 15th of the whole. */
const USER_TIME = 11;

const filesOf = answer => [{ path: 'src/app.js', content: `export const answer = ${answer};\n` }, ...MEASURED_PACKAGES];
const measuredRepositories = count => Array.from({ length: count }, (_, n) => ({
  id: 201 + n, full_name: `octo-owner/measured-${n}`, default_branch: 'main', private: true,
  files: filesOf(n)
}));
const numberOf = one => Number(/\d+$/.exec(one.fullName)[0]);

const at = (sorted, share) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * share))];
const spread = values => {
  const sorted = [...values].map(Number).sort((a, b) => a - b);
  return { p50: Math.round(at(sorted, 0.5)), p95: Math.round(at(sorted, 0.95)), most: Math.round(sorted.at(-1)), of: sorted.length };
};
const usage = pid => {
  const fields = fs.readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' ');
  const resident = /VmRSS:\s+(\d+) kB/.exec(fs.readFileSync(`/proc/${pid}/status`, 'utf8'));
  return { cpuMs: (Number(fields[USER_TIME]) + Number(fields[USER_TIME + 1])) * TICK_MS, kib: Number(resident[1]) };
};

async function measure({ count, ask, cookie, deliver, change, timePasses, query, processes, eventually }) {
  const ours = (await ask('/api/assets/v1/overview', { cookie })).body.repositories.filter(one => /\/measured-\d+$/.test(one.fullName));
  assert.equal(ours.length, count, 'every repository to measure is listed');
  const ids = ours.map(one => one.assetId);
  const all = async (path, body) => {
    for (const one of ours) {
      const answer = await ask(path(one.assetId), { method: 'POST', cookie, body });
      assert.equal(answer.status, 200, JSON.stringify(answer.body));
    }
  };
  const quiet = async (what, trigger) => eventually(what, async () => {
    const [row] = await query(
      `SELECT count(DISTINCT s.asset_id) FILTER (WHERE s.state = 'succeeded' AND s.trigger = $2)::int AS done, count(*) FILTER (WHERE s.state IN ('queued', 'running'))::int AS live,
              (SELECT count(*) FROM nv_asset_events e WHERE e.asset_id = ANY($1::uuid[]) AND e.state = 'pending')::int AS pending
         FROM nv_code_scans s WHERE s.asset_id = ANY($1::uuid[])`, [ids, trigger]);
    return row.done === count && row.live === 0 && row.pending === 0;
  });

  /* Followed for the first time: each is scanned once, as many at a time as a workspace may have of these. */
  await all(id => `/api/assets/v1/repositories/${id}/select`);
  const asked = Date.now();
  await all(id => `/api/code-security/v1/assets/${id}/watch`, { onPush: true, every: null });
  await quiet('the first scan of each', 'catch_up');
  const firstMs = Date.now() - asked;

  /* Nothing due: what following them costs while nothing happens. */
  await timePasses('an hour off');
  const pids = Object.entries(processes());
  const spent = () => Object.fromEntries(pids.map(([name, pid]) => [name, usage(pid)]));
  const still = spent();
  await new Promise(resolve => setTimeout(resolve, IDLE_MS));
  const idle = spent();

  /* Every branch moves, and each move is told by three pushes, every one of them delivered twice. */
  for (const one of ours) await change(201 + numberOf(one), filesOf(numberOf(one) + 1000));
  await timePasses('an hour off');
  const [{ bytes: before }] = await query("SELECT pg_total_relation_size('nv_asset_events')::int8 AS bytes");
  const work = ours.flatMap(one => Array.from({ length: PUSHES }, () => ({ one, id: crypto.randomUUID(), before: crypto.randomBytes(20).toString('hex'), after: crypto.randomBytes(20).toString('hex') })));
  const queue = [...work, ...work];
  const answered = [];
  const taken = new Set();
  const refused = [];
  const busy = spent();
  await Promise.all(Array.from({ length: AT_ONCE }, async () => {
    for (let push = queue.shift(); push; push = queue.shift()) {
      const began = performance.now();
      const answer = await deliver(201 + numberOf(push.one), push.one.fullName, push);
      if (answer.status === 202) { answered.push(performance.now() - began); taken.add(push.id); } else refused.push(answer.status);
    }
  }));
  await quiet('the scan of each push', 'push');
  const done = spent();

  const lag = await query(
    `SELECT extract(epoch FROM s.requested_at - min(e.received_at)) * 1000 AS queued, extract(epoch FROM s.claimed_at - s.requested_at) * 1000 AS claimed,
            extract(epoch FROM s.finished_at - s.requested_at) * 1000 AS published
       FROM nv_code_scans s JOIN nv_asset_events e ON e.scan_id = s.scan_id AND e.source = 'delivery'
      WHERE s.asset_id = ANY($1::uuid[]) AND s.trigger = 'push' GROUP BY s.scan_id`, [ids]);
  const [kept] = await query(
    `SELECT count(*)::int AS events, count(DISTINCT payload_digest)::int AS moves, count(*) FILTER (WHERE state <> 'settled')::int AS unanswered,
            pg_total_relation_size('nv_asset_events')::int8 AS bytes FROM nv_asset_events WHERE asset_id = ANY($1::uuid[]) AND source = 'delivery'`, [ids]);
  console.log(`slice measure: ${JSON.stringify({
    repositories: count, pushes: work.length, delivered: work.length * 2, refused: refused.length, taken: taken.size, eventsKept: kept.events, keptTwice: kept.events - kept.moves, unanswered: kept.unanswered,
    scans: lag.length, firstScansMs: firstMs, answerMs: spread(answered), pushToQueuedMs: spread(lag.map(one => one.queued)), queuedToClaimedMs: spread(lag.map(one => one.claimed)),
    queuedToPublishedMs: spread(lag.map(one => one.published)), bytesAnEvent: Math.round((Number(kept.bytes) - Number(before)) / Math.max(1, kept.events)),
    cpuMs: Object.fromEntries(pids.map(([name]) => [name, { idleOf10s: idle[name].cpuMs - still[name].cpuMs, burst: done[name].cpuMs - busy[name].cpuMs }])),
    kib: Object.fromEntries(pids.map(([name]) => [name, done[name].kib]))
  })}`);
  assert.equal(kept.events, taken.size, 'each push taken is kept, and once');
  assert.deepEqual([kept.events - kept.moves, kept.unanswered], [0, 0], 'none twice, and none unanswered');
  assert.equal(lag.length, count, 'one scan for each repository, however many pushes told of it');
  return { spent };
}

module.exports = { measure, measuredRepositories, spread };
