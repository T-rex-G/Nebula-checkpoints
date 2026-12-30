'use strict';

/*
 * What a run of one-server.cjs costs the machine, read from /proc and from PostgreSQL's own counters while it goes on: the
 * processor time, memory and input and output of each process of the server and of the database's processes that serve it,
 * and how many connections each role holds. And the book in which each answer is written down.
 */
const fs = require('node:fs');
const { monitorEventLoopDelay } = require('node:perf_hooks');

const EVERY_MS = 500;
/* A process's clock tick: 100 a second on Linux. */
const TICKS_A_SECOND = 100;
/* The fields of /proc/<pid>/stat behind the name, which may hold a space: the parent, and user and system time. */
const [PARENT, USER_TIME, SYSTEM_TIME] = [1, 11, 12];
const KIB_A_MIB = 1024;
const NS_A_MS = 1e6;
const REFUSED = Object.freeze([429, 503]);

const round = (value, places = 1) => Math.round(value * 10 ** places) / 10 ** places;
/* The nearest rank: of forty, the 95th percentile is the thirty-eighth, as the release before was counted. */
const at = (sorted, share) => sorted[Math.max(0, Math.ceil(sorted.length * share) - 1)];
function spread(values) {
  const sorted = [...values].map(Number).sort((a, b) => a - b);
  return sorted.length ? { of: sorted.length, p50: round(at(sorted, 0.5)), p95: round(at(sorted, 0.95)), p99: round(at(sorted, 0.99)), most: round(sorted.at(-1)) } : { of: 0 };
}
const sum = list => list.reduce((total, one) => total + one, 0);

/* Null once the process is gone. */
function look(pid) {
  try {
    const read = name => fs.readFileSync(`/proc/${pid}/${name}`, 'utf8');
    const stat = read('stat');
    const fields = stat.slice(stat.lastIndexOf(') ') + 2).split(' ');
    const status = read('status');
    const kib = key => Number((new RegExp(`^${key}:\\s+(\\d+) kB$`, 'm').exec(status) || [])[1] || 0);
    const io = Object.fromEntries(read('io').trim().split('\n').map(line => line.split(': ')).map(([key, value]) => [key, Number(value)]));
    return { cpuS: (Number(fields[USER_TIME]) + Number(fields[SYSTEM_TIME])) / TICKS_A_SECOND, rss: kib('VmRSS'), peak: kib('VmHWM'), own: kib('RssAnon'), shared: kib('RssShmem'), io };
  } catch { return null; }
}

/* The host's processes by what each is, and the database's that serve this run. */
function processes(host, database) {
  const found = [{ pid: host, role: 'host' }];
  for (const name of fs.readdirSync('/proc')) {
    if (!/^\d+$/.test(name)) continue;
    let line = '';
    let parent = 0;
    try {
      line = fs.readFileSync(`/proc/${name}/cmdline`, 'utf8').replaceAll('\0', ' ');
      if (line.startsWith('postgres: ')) { if (line.includes(` ${database.name} `) && Object.values(database.roles).some(role => line.includes(role))) found.push({ pid: Number(name), role: 'postgres' }); continue; }
      const stat = fs.readFileSync(`/proc/${name}/stat`, 'utf8');
      parent = Number(stat.slice(stat.lastIndexOf(') ') + 2).split(' ')[PARENT]);
    } catch { continue; }
    if (parent !== host) continue;
    const role = [['nv-control-plane', 'plane'], ['scan-worker.ts', 'worker'], ['main.ts', 'server']].find(([mark]) => line.includes(mark))?.[1];
    if (role) found.push({ pid: Number(name), role });
  }
  return found;
}

/*
 * What went to and from storage, and what was read and written in all by calls of those names, sockets among them. The
 * host's holds that of its children that ended, since Linux gives it to the parent.
 */
const IO = Object.freeze({ readFromStorage: 'read_bytes', writtenToStorage: 'write_bytes', readInAll: 'rchar', writtenInAll: 'wchar' });
const HOLDS = `SELECT usename AS role, count(*)::int AS held, count(*) FILTER (WHERE state = 'active')::int AS busy, count(*) FILTER (WHERE wait_event_type = 'Lock')::int AS waits
   FROM pg_stat_activity WHERE datname = current_database() AND usename = ANY($1) GROUP BY usename`;
const COUNTERS = `SELECT xact_commit::int8 AS commits, xact_rollback::int8 AS rollbacks, blks_read::int8 AS "blocksRead", blks_hit::int8 AS "blocksHeld", temp_bytes::int8 AS "temporaryBytes", deadlocks::int8 AS deadlocks
   FROM pg_stat_database WHERE datname = current_database()`;

async function startMeter({ host, database, rows }) {
  const seen = new Map();
  const roles = Object.values(database.roles);
  const connections = Object.fromEntries(['runtime', 'reader', 'writer'].map(role => [role, { held: 0, busy: 0, waits: 0 }]));
  let together = 0;
  let own = 0;
  let shared = 0;
  const loop = monitorEventLoopDelay({ resolution: 10 });
  loop.enable();
  const began = { at: performance.now(), cpu: process.cpuUsage(), counters: (await rows(COUNTERS))[0] };
  const take = first => {
    let [app, backends] = [0, 0];
    for (const { pid, role } of processes(host.pid, database)) {
      const now = look(pid);
      if (!now) continue;
      /* One that came later is counted from its own beginning. */
      const known = seen.get(pid) ?? { role, from: first ? now : { cpuS: 0, io: {} } };
      seen.set(pid, { ...known, now });
      if (role === 'postgres') { backends += now.own; shared = Math.max(shared, now.shared); } else app += now.rss;
    }
    together = Math.max(together, app);
    own = Math.max(own, backends);
  };
  take(true);
  let busy = false;
  const timer = setInterval(async () => {
    take(false);
    if (busy) return;
    busy = true;
    try {
      for (const { role, ...now } of await rows(HOLDS, [roles])) {
        const held = connections[Object.keys(database.roles).find(key => database.roles[key] === role)];
        if (held) for (const key of Object.keys(now)) held[key] = Math.max(held[key], now[key]);
      }
    } catch { /* looked at again half a second later */ } finally { busy = false; }
  }, EVERY_MS);
  return {
    /* The process that has a role now. */
    pidOf: role => processes(host.pid, database).find(one => one.role === role)?.pid,
    async stop() {
      clearInterval(timer);
      take(false);
      loop.disable();
      const seconds = (performance.now() - began.at) / 1000;
      const after = (await rows(COUNTERS))[0];
      const mine = process.cpuUsage(began.cpu);
      const of = role => [...seen.values()].filter(one => one.role === role);
      const told = role => ({
        started: of(role).length, cpuS: round(sum(of(role).map(one => one.now.cpuS - one.from.cpuS)), 2), peakMiB: round(Math.max(0, ...of(role).map(one => one.now.peak)) / KIB_A_MIB),
        ...Object.fromEntries(Object.entries(IO).map(([name, key]) => [`${name}MiB`, round(sum(of(role).map(one => one.now.io[key] - (one.from.io[key] ?? 0))) / KIB_A_MIB ** 2, 2)]))
      });
      return {
        seconds: round(seconds), processes: Object.fromEntries(['host', 'plane', 'server', 'worker', 'postgres'].map(role => [role, told(role)])),
        /* The four of the application at one moment; and the database's: what each has of its own, and what they share once. */
        appTogetherMiB: round(together / KIB_A_MIB), postgresTogetherMiB: round((own + shared) / KIB_A_MIB), connections,
        database: Object.fromEntries(Object.keys(after).map(key => [key, Number(after[key]) - Number(began.counters[key])])),
        /* What this program itself took, and how late it was: its own share of every time it tells. */
        measuring: { cpuS: round((mine.user + mine.system) / 1e6, 2), lateP99Ms: round(loop.percentile(99) / NS_A_MS), lateMostMs: round(loop.max / NS_A_MS) }
      };
    }
  };
}

/* Each answer under the kind it is of. Being told to come back later is a refusal and not a failure; everything else that is not what was wanted is one. */
function openBook() {
  const kinds = new Map();
  const failures = [];
  return {
    failures,
    write(kind, { status, ms, wanted = 200 }) {
      const one = kinds.get(kind) ?? { times: [], refusedTimes: [], by: {}, failed: 0 };
      kinds.set(kind, one);
      one.by[status] = (one.by[status] ?? 0) + 1;
      if (status === wanted) one.times.push(ms);
      else if (REFUSED.includes(status)) one.refusedTimes.push(ms);
      else { one.failed += 1; failures.push(`${kind}: ${status}`); }
    },
    told: seconds => Object.fromEntries([...kinds].map(([kind, one]) => [kind, {
      asked: one.times.length + one.refusedTimes.length + one.failed, answered: one.times.length, refused: one.refusedTimes.length, failed: one.failed, by: one.by, aSecond: round(one.times.length / seconds, 2), ms: spread(one.times)
    }]))
  };
}

module.exports = { REFUSED, openBook, round, spread, startMeter };
