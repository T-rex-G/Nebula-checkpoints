'use strict';

/*
 * One server under a mixed crowd: how soon it answers, what it costs, and what must never differ whatever is asked of it.
 *
 *   node native/slice/one-server.cjs [--part baseline,page,crowd,scans,limit] [--memory <MiB>] [--dry] [--real-lease] [--plant <fault>]
 *
 * It starts the product as a deployment runs it (scripts/genesis-host.js) on a scratch database of NV_TEST_DATABASE_URL,
 * beside a simulator of GitHub, makes four synthetic workspaces, and asks. Nothing is asked of any other machine. The
 * profile is 4 vCPU and 16 GiB. It is a profile to test by: no server was bought, and nothing here says what one can carry.
 *
 *   baseline  what the release before was measured by, one question after another
 *   page      the first figures on the first page, in Chromium with nothing stored
 *   crowd     four owners, open pages that follow the activity, scans, and a feed of advisories that is replaced meanwhile
 *   scans     whose scan waits for whose, two that are cancelled, and a worker that is killed in the middle
 *   limit     past what may wait, be followed and be asked in a minute, and back
 *
 * --memory runs the host in a cgroup of so many MiB, as a container's limit, and says what of it ended and why.
 * --dry is a small fixture, to see that the program works: its times say nothing. --real-lease waits for the lease of a
 * killed worker instead of putting it back in its row. --plant puts one fault in, which has to be found: the run then fails.
 *
 * It ends with 1 for a wrong answer, one of another workspace, a scan or a record lost or doubled, a process that ended by
 * itself, a failure to answer, and a gate that is missed. A refusal (429, 503) is counted and is not a failure. The gates
 * stand here and were written before the first run. None is changed because of one: a gate that is missed is told as that.
 *
 * Needs the binaries of nv-control-plane and nv-github-sim (NV_PERF_BINARIES names their folder), and for `page` the built
 * web (node scripts/build-web.js) and Chromium.
 */
const { execFileSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const os = require('node:os');
const { parseArgs } = require('node:util');
const { ROOT, openLab } = require('./one-server-lab.cjs');
const { openBook, round } = require('./one-server-meter.cjs');
const { KINDS, baseline, crowd, limit, scans, visit } = require('./one-server-parts.cjs');
const { seed, worldOf } = require('./one-server-seed.cjs');

/*
 * The most that each may come to. What stands under `before` was measured of the release before on 26 December 2026, on
 * four cores with everything on them, by a plane that is not optimised (ADR-128): forty calls one after another on this
 * same fixture. What stands under `proposed` had no measurement to go by: each is a limit that the product already sets
 * itself, named beside it, and is a proposal until its owner takes it.
 */
const GATES = Object.freeze({
  before: {
    'overview, 7 days: p95 ms': 203,
    'overview, 30 days: p95 ms': 254,
    'overview, 90 days: p95 ms': 289,
    'overview, one repository: p95 ms': 47,
    'first figures on the page: p50 ms': 374
  },
  proposed: {
    /* The plane ends a statement after 2 s (nv-authority-pg, Limits::DEFAULT). An answer of a crowd is to need less than one of them. */
    'crowd, slowest kind of read: p95 ms': 2000,
    /* The plane gives up a request after 10 s (nv-control-plane, Limits::DEFAULT), and the page five seconds later. */
    'crowd, longest answer: ms': 10_000,
    /* The crowd asks less than each account may, so hardly one is to be told to come back. */
    'crowd, refused: %': 1,
    /* A stream asks every 3 s (activity-stream.ts), and the plane reads for 3 s at the most. */
    'crowd, a record told to an open page: p95 ms': 6000,
    /* The feed's file is looked at every 15 s and what is due every 5 s (advisory_feed.rs), and as long again to compare. */
    'crowd, a new feed compared everywhere: ms': 30_000,
    /* The scan that was being given out as another workspace asked, and no other (scans.rs, claim_scan). */
    'scans of the large workspace begun while another waits': 1,
    /* One answer of the plane. */
    'cancelled while it waits: ms': 3000,
    /* A worker says that it is alive every 20 s (scan-worker.ts), and hears then that it is to stop. */
    'cancelled while it runs: ms': 23_000,
    /* The host waits 1 s before it starts another worker (genesis-host.js), which asks every 2 s; the rest is its start. */
    'another worker begins: ms': 10_000,
    /* A worker with nothing to do asks every 2 s, and is answered within 3. */
    'a lapsed scan begun again: ms': 5000,
    /* What the plane may read for (Limits::DEFAULT.read): the line is empty again by then. */
    'answers again after the flood: ms': 3000,
    /* The container's own check of its health gives up after 5 s (deploy/vps/compose.yaml). */
    'is it alive, longest: ms': 5000,
    /* Three for requests and two in the background (database-pool.ts); four in each store of the plane, and one to look whether the schema moved. */
    'connections of the server': 5, 'connections of the plane that reads': 5, 'connections of the plane that writes': 5,
    /* What the container of each may use (deploy/vps/compose.yaml). */
    'memory of the application: MiB': 4096, 'memory of the database: MiB': 4096
  }
});
const PROFILE = Object.freeze({ cpus: 4, memoryGiB: 16 });
const PLANS = Object.freeze({
  full: { calls: 40, loads: 10, seconds: 45, streams: 5, readers: 4, others: 5000, floodSeconds: 15, fillAll: true },
  dry: { calls: 8, loads: 2, seconds: 12, streams: 2, readers: 1, others: 100, floodSeconds: 5, fillAll: false }
});
const PARTS = Object.freeze({ baseline, page: run => require('./one-server-page.cjs').page(run), crowd, scans, limit });

/* Each fault that this program says it finds, put in once at a time while the crowd is there. */
const PLANTS = Object.freeze({
  /* A row more in the latest result of one repository, after what has to be told was counted: every figure of it is then wrong. */
  answer: { before: ({ lab, of }) => lab.rows(`INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict, title, why, fix, path, line)
    SELECT scan_id, workspace_id, 'planted', asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict, title, why, fix, path, line FROM nv_code_scan_findings
     WHERE workspace_id = $1::uuid AND finding_id = 'kept-1' ORDER BY commit_sha DESC LIMIT 1`, [of('small').account.workspace]) },
  /* One owner's question, sent with another owner's session. */
  stranger: { before: async run => { await visit(run, openBook(), run.of('small'), 'repositories', { account: run.of('twin').account }); } },
  lost: { after: run => { run.asked.push({ scanId: randomUUID(), of: 'small', wants: 'succeeded' }); } },
  doubled: { after: async ({ asked, lab }) => { await lab.rows(`INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, authority_id, asset_id, job_id)
    SELECT gen_random_uuid(), workspace_id, now() - interval '1 day', stage, decision, reason, correlation_id, authority_id, asset_id, job_id FROM nv_asset_audit WHERE job_id = $1::uuid AND reason = 'published'`, [asked[0].scanId]); } },
  /* A page that was told of a record, and has it no more. */
  untold: { after: (run, [first]) => { first.told.delete([...first.told.keys()].at(-1)); } },
  death: { before: ({ meterPid }) => { process.kill(meterPid('worker'), 'SIGKILL'); } },
  late: { gate: value => value + 60_000 }
});

/* Which of the host's processes ended, how, and whether this program had ended it. */
function deaths({ expected, lab }) {
  const ended = lab.lines.flatMap(line => { const [, said] = /^\[host\] (\{.*"host-process-exited".*\})$/.exec(line) || []; return said ? [JSON.parse(said)] : []; });
  const mine = [...expected];
  const killed = lab.group?.told().killedForMemory ?? 0;
  return ended.map(({ process: name, code, signal }) => {
    const at = mine.indexOf(name);
    if (at >= 0) mine.splice(at, 1);
    return { process: name, code, signal, byThisProgram: at >= 0, why: at >= 0 ? 'killed here' : signal === 'SIGKILL' && killed ? 'killed by the kernel for want of memory' : 'by itself' };
  });
}

/* What the server and the plane complained of, each once and how often. A plane that did not answer is a failure, though the page is told to come back. */
function complaints(run) {
  const said = {};
  for (const line of run.lab.lines) {
    const [, from, text] = /^\[host\] \[(plane|server|worker)\] (\{.*\})$/.exec(line) || [];
    if (!text) continue;
    let one;
    try { one = JSON.parse(text); } catch { continue; }
    const what = one.warn ? `${one.warn}: ${one.why}` : ['WARN', 'ERROR', 'error'].includes(one.level) ? [one.fields?.status, one.fields?.route, one.fields?.message ?? one.message ?? one.event].filter(Boolean).join(' ') : null;
    if (!what) continue;
    said[`${from}: ${what}`] = (said[`${from}: ${what}`] ?? 0) + 1;
    if (one.warn) run.wrong(`the server had no answer from the plane: ${one.why}`);
  }
  return said;
}

/* What was measured, under the name of its gate. */
function valuesOf(parts) {
  const found = {};
  const { baseline: before, page, crowd: mixed, scans: queue, limit: past } = parts;
  if (before) for (const [name, { ms }] of Object.entries(before.requests)) found[`${name}: p95 ms`] = ms.p95;
  if (page) found['first figures on the page: p50 ms'] = page.firstFiguresMs.p50;
  if (mixed) {
    const reads = Object.entries(mixed.requests).filter(([name]) => name in KINDS).map(([, one]) => one);
    const all = Object.values(mixed.requests);
    const count = key => all.reduce((sum, one) => sum + one[key], 0);
    found['crowd, slowest kind of read: p95 ms'] = Math.max(...reads.map(({ ms }) => ms.p95));
    found['crowd, longest answer: ms'] = Math.max(...all.map(({ ms }) => ms.most));
    found['crowd, refused: %'] = round((100 * count('refused')) / count('asked'), 2);
    found['crowd, a record told to an open page: p95 ms'] = mixed.streams.recordedToToldMs.p95;
    found['crowd, a new feed compared everywhere: ms'] = mixed.feed.inPlaceToAllComparedMs;
  }
  if (queue) {
    found['scans of the large workspace begun while another waits'] = Math.max(...Object.values(queue.scans.overtaken));
    found['cancelled while it waits: ms'] = queue.scans.cancelledQueuedMs;
    found['cancelled while it runs: ms'] = queue.scans.cancelledRunningMs;
    found['another worker begins: ms'] = queue.scans.nextWorkerMs;
    /* Sat through, the lease and the wait after it are the time itself. */
    if (queue.scans.leasePassed !== 'waited for') found['a lapsed scan begun again: ms'] = queue.scans.begunAgainMs;
  }
  if (past) {
    found['answers again after the flood: ms'] = past.limits.answersAgainMs;
    found['is it alive, longest: ms'] = past.requests['is it alive'].ms.most;
  }
  const costs = Object.values(parts).map(one => one.cost);
  const most = pick => Math.max(...costs.map(pick));
  Object.assign(found, {
    'connections of the server': most(one => one.connections.runtime.held), 'connections of the plane that reads': most(one => one.connections.reader.held), 'connections of the plane that writes': most(one => one.connections.writer.held),
    'memory of the application: MiB': most(one => one.appTogetherMiB), 'memory of the database: MiB': most(one => one.postgresTogetherMiB)
  });
  return found;
}

const row = (cells, widths) => cells.map((cell, n) => (n ? String(cell ?? '-').padStart(widths[n]) : String(cell).padEnd(widths[n]))).join('  ');
function print(result) {
  const said = text => console.log(text);
  for (const [name, part] of Object.entries(result.parts)) {
    said(`\n${name}, ${part.cost.seconds} s`);
    if (part.requests) {
      const widths = [34, 6, 6, 7, 6, 8, 8, 8, 8, 6];
      said(row(['', 'asked', 'right', 'refused', 'failed', 'p50 ms', 'p95 ms', 'p99 ms', 'longest', 'a s'], widths));
      for (const [kind, one] of Object.entries(part.requests)) said(row([kind, one.asked, one.answered, one.refused, one.failed, one.ms.p50, one.ms.p95, one.ms.p99, one.ms.most, one.aSecond], widths));
    }
    for (const key of ['firstFiguresMs', 'askedMs', 'throughput', 'scans', 'streams', 'feed', 'limits']) if (part[key]) said(`${key}: ${JSON.stringify(part[key])}`);
    const widths = [10, 8, 9, 12, 12];
    said(row(['', 'CPU s', 'peak MiB', 'storage MiB', 'r and w MiB'], widths));
    for (const [role, one] of Object.entries(part.cost.processes)) said(row([role, one.cpuS, one.peakMiB, round(one.readFromStorageMiB + one.writtenToStorageMiB), round(one.readInAllMiB + one.writtenInAllMiB)], widths));
    said(`connections at the most: ${Object.entries(part.cost.connections).map(([role, one]) => `${role} ${one.held} (${one.busy} busy, ${one.waits} waiting for a lock)`).join(', ')}`);
  }
  said(`\ngates${result.size === 'dry' ? ': the fixture is a small one, so no time here is comparable with any other' : ''}`);
  for (const { name, value, most, source, kept } of result.gates) said(row([name, value, most, source, kept ? 'kept' : 'MISSED'], [58, 10, 8, 9, 7]));
  if (result.memory) said(`\nmemory limit: ${JSON.stringify(result.memory)}`);
  for (const one of result.ended) said(`ended: ${one.process} (${one.signal ?? one.code}), ${one.why}`);
  for (const [text, times] of Object.entries(result.complained)) said(`said ${times} times by the ${text}`);
  for (const [text, times] of Object.entries(result.wrong)) said(`WRONG (${times}): ${text}`);
  said(result.passed ? '\nnothing was wrong and every gate was kept' : '\nFAILED');
}

async function main() {
  const { values: asked } = parseArgs({ options: { part: { type: 'string' }, memory: { type: 'string' }, plant: { type: 'string' }, dry: { type: 'boolean' }, 'real-lease': { type: 'boolean' } } });
  const names = asked.part ? asked.part.split(',') : Object.keys(PARTS);
  const unknown = names.find(name => !(name in PARTS));
  if (unknown) throw new Error(`--part is of ${Object.keys(PARTS).join(', ')}, and not ${unknown}`);
  if (asked.plant && !(asked.plant in PLANTS)) throw new Error(`--plant is one of ${Object.keys(PLANTS).join(', ')}`);
  if (asked.plant && !names.includes('crowd')) throw new Error('--plant is put in while the crowd is there: --part crowd');
  if (asked.memory && !/^[1-9]\d{2,5}$/.test(asked.memory)) throw new Error('--memory is a number of MiB');
  const size = asked.dry ? 'dry' : 'full';
  const plant = asked.plant ? PLANTS[asked.plant] : null;
  const began = performance.now();
  const world = worldOf(size);
  const lab = await openLab({ workspaces: world, memoryMiB: asked.memory ? Number(asked.memory) : null });
  const wrong = {};
  const run = {
    lab, world, size, plant, plan: { ...PLANS[size], realLease: Boolean(asked['real-lease']) }, asked: [], expected: [], named: [1],
    of: name => world.find(one => one.name === name), wrong: text => { wrong[text] = (wrong[text] ?? 0) + 1; }
  };
  const measure = async () => {
    run.held = await seed(lab, world);
    const parts = {};
    for (const name of names) {
      await lab.rest();
      console.error(`one-server: ${name}`);
      /* A session is confirmed every ten minutes, so each part begins with new ones. */
      for (const one of world) one.account = await lab.signIn(one.name, one.account);
      parts[name] = await PARTS[name](run);
      const { book, ...told } = parts[name];
      parts[name] = told;
      for (const one of [...new Set([...(book?.failures ?? []), ...(told.afterBook?.failures ?? [])])]) run.wrong(`not answered: ${one}`);
      delete told.afterBook;
    }
    const ended = deaths(run);
    const complained = complaints(run);
    for (const one of ended) if (!one.byThisProgram) run.wrong(`the ${one.process} ended ${one.why} (${one.signal ?? one.code})`);
    if (lab.host.exitCode !== null || lab.host.signalCode !== null) run.wrong('the host is gone');
    for (const line of lab.lines) if (line.includes('panicked at')) run.wrong(line.slice(0, 200));
    const found = valuesOf(parts);
    const gates = Object.entries(GATES).flatMap(([source, all]) => Object.entries(all).filter(([name]) => name in found).map(([name, most]) => {
      const value = plant?.gate ? plant.gate(found[name]) : found[name];
      /* What could not be measured is not kept. */
      return { name, value, most, source, kept: Number.isFinite(value) && value <= most };
    }));
    const [{ version }] = await lab.rows("SELECT current_setting('server_version') AS version");
    const [{ loaded }] = await lab.rows("SELECT current_setting('shared_preload_libraries') LIKE '%pg_stat_statements%' AS loaded");
    const machine = { cpus: os.cpus().length, memoryGiB: round(os.totalmem() / 2 ** 30), model: os.cpus()[0].model, loadBefore: round(os.loadavg()[2]), node: process.version, postgres: version, statementsCounted: loaded };
    const result = {
      at: new Date().toISOString(), commit: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim(), size, seconds: round((performance.now() - began) / 1000),
      profile: { ...PROFILE, isThisMachine: machine.cpus === PROFILE.cpus && Math.abs(machine.memoryGiB - PROFILE.memoryGiB) < 1 }, machine, held: run.held, parts, gates, memory: lab.group?.told() ?? null, ended, complained, wrong,
      passed: !Object.keys(wrong).length && gates.every(one => one.kept)
    };
    if (asked.plant) result.plant = asked.plant;
    print(result);
    console.log(`one-server: ${JSON.stringify(result)}`);
    if (!result.passed) process.exitCode = 1;
  };
  try { await Promise.race([measure(), lab.over]); } catch (error) {
    const ended = deaths(run);
    if (ended.length || lab.group) console.error(`one-server: ended meanwhile: ${JSON.stringify({ ended, memory: lab.group?.told() ?? null })}`);
    for (const text of Object.keys(wrong)) console.error(`WRONG: ${text}`);
    console.error(lab.lines.filter(line => !/"m":"|"level":"INFO"/.test(line)).slice(-25).join('\n').slice(-6000));
    throw error;
  } finally { await lab.close(); }
}

/* Whatever still waits for an answer after a failure is not waited for. */
main().catch(error => { console.error(error); process.exit(1); });
