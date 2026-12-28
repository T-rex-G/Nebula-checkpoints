'use strict';

/*
 * What is known of a dependency changes, and the code does not (ADR-125): run
 * by vertical-slice.cjs on its own processes. An operator's file of advisories
 * is put in place, changed, corrected and broken, and the assessment of a
 * repository scanned once follows it each time, on a page left open, with no
 * scan made and nothing asked of GitHub. The first file covers one of the
 * repository's packages, and the next is made by the program's own command for
 * all that it names. Every advisory is made here.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const MINUTE_MS = 60000;
/* As many advisories as one file may hold, and how many packages each measured repository locks: of those, the first few are affected. */
const MOST = 10000;
const LOCKED = 400;
const AFFECTED = 20;
/* What brings a file of the most advisories near the largest that is read, 8 MiB. */
const DETAILS = 'x'.repeat(420);

const ago = minutes => new Date(Date.now() - minutes * MINUTE_MS).toISOString();
/* A record in the OSV schema: `name` of npm is affected from `introduced` on, and fixed in `fixed`. */
const record = (id, modified, name, introduced, fixed, over = {}) => ({
  schema_version: '1.6.0', id, modified, summary: `Synthetic: ${name}`, aliases: [], database_specific: { severity: 'HIGH' },
  affected: [{ package: { ecosystem: 'npm', name }, ranges: [{ type: 'SEMVER', events: [{ introduced }, { fixed }] }] }], ...over
});
/* An operator puts a file in place whole: written beside it, and renamed. Answered with when. */
function putInPlace(file, text) {
  fs.writeFileSync(`${file}.new`, text, { mode: 0o644 });
  fs.renameSync(`${file}.new`, file);
  return Date.now();
}
/* A file that says what it covers: all of npm, or the packages that are named, which are of a list that the deployment gave out. */
const feed = (asOf, advisories, { list, packages } = {}) => JSON.stringify({
  schema: 'nebulavisory.advisory-feed/3', feed: 'Synthetic feed', asOf, madeAt: asOf, ...(list && { list }),
  sources: [{
    id: 'made', without: [],
    snapshots: [{ ecosystem: 'npm', asOf, sha256: 'a'.repeat(64), bytes: 1, records: advisories.length, leftOut: 0, index: 'c'.repeat(64), complete: true, absent: 0 }],
    covers: [{ ecosystem: 'npm', ...(packages ? { packages: Object.fromEntries(packages.map(name => [name, 1])) } : { all: true }) }], partly: [], advisories
  }]
});
/* The packages that the deployment names, as the program prints them: the list's id, and each name with its turn in it. */
function listed(program) {
  const [head, ...lines] = program(['advisories', 'packages']).split('\n').filter(Boolean);
  assert.match(head, /^# list [0-9a-f-]{36}$/);
  assert(lines.every(line => /^[1-9][0-9]* [a-z]+\/\S+$/.test(line)), 'by name alone, and nothing of whose it is');
  return { list: head.slice('# list '.length), named: lines.map(line => line.slice(line.indexOf(' ') + 1)) };
}
/* The same made by the program from a folder of records and the list of them, for every package that the deployment names; answered with the file's text and what the program said. */
function imported(program, asOf, advisories) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-advisories-'));
  try {
    fs.mkdirSync(path.join(folder, 'npm'));
    for (const one of advisories) fs.writeFileSync(path.join(folder, 'npm', `${one.id}.json`), JSON.stringify(one));
    const lines = advisories.map(one => `${one.modified},${one.id}\n`).sort().reverse();
    fs.writeFileSync(path.join(folder, 'npm', 'modified_id.csv'), lines.join(''));
    const out = path.join(folder, 'feed.json');
    const said = program(['advisories', 'import', '--first', '--from', folder, '--loose', '--ecosystem', 'npm', '--as-of', asOf, '--out', out]);
    return { text: fs.readFileSync(out, 'utf8'), said };
  } finally { fs.rmSync(folder, { recursive: true, force: true }); }
}

const lockOf = packages => JSON.stringify({ name: 'made', lockfileVersion: 3, packages: {
  '': { name: 'made', dependencies: packages }, ...Object.fromEntries(Object.entries(packages).map(([name, version]) => [`node_modules/${name}`, { version }]))
} });
/* A manifest and the lockfile that says what it was resolved to. */
const locked = packages => [
  { path: 'package.json', content: JSON.stringify({ name: 'made', dependencies: packages }) },
  { path: 'package-lock.json', content: lockOf(packages) }
];
/* What the slice's repository declares: two resolved by its lockfile, and one of which only a range is said. */
const PACKAGES = [...locked({ lodash: '4.17.20', minimist: '1.2.8' }), { path: 'tools/package.json', content: JSON.stringify({ name: 'tools', dependencies: { 'left-pad': '^1.0.0' } }) }];
const MEASURED_PACKAGES = locked(Object.fromEntries(Array.from({ length: LOCKED }, (_, n) => [`made-${n}`, '1.0.0'])));

const told = list => list.map(one => [one.advisoryId, one.name, one.version, one.source, one.state, one.uncertain, one.endedReason ?? one.brought]);

/* The assessment follows the file, through every kind of change there is; answered with how long each took to be judged and to be seen, in milliseconds. */
async function followAdvisories({ file, program, ask, cookie, stranger, asset, page, eventually, query, accessible, shoot }) {
  const route = `/api/code-security/v1/assets/${asset}/dependencies`;
  const known = async () => (await ask(route, { cookie })).body.known;
  const judgedAt = async () => {
    const [row] = await query('SELECT (extract(epoch FROM judged_at) * 1000)::int8 AS at FROM nv_asset_advisory_judgements WHERE asset_id = $1::uuid', [asset]);
    return Number(row.at);
  };
  const work = async () => (await query('SELECT count(*)::int AS scans, sum(files_served)::int AS files, sum(attempts)::int AS attempts FROM nv_code_scans'))[0];
  const lags = [];
  /* A change of the file, waited for in the answer and on the page. */
  const changed = async (what, text, holds, sentence) => {
    const put = putInPlace(file, text);
    const answer = await eventually(what, async () => { const now = await known(); return holds(now) && now; });
    const at = await judgedAt();
    if (sentence) {
      await page.getByText(sentence, { exact: false }).first().waitFor();
      lags.push({ judged: at - put, seen: Date.now() - put });
    }
    return answer;
  };

  await eventually('that there is no file yet', async () => (await known()).feed?.problem === 'feed_missing');
  await page.goto('/workspace/security/code/dependencies');
  await page.getByText('No feed has been taken yet, so nothing has been judged.', { exact: false }).first().waitFor();
  const before = await work();

  const lodash = record('GHSA-made-0001', ago(300), 'lodash', '0', '4.17.21', { aliases: ['CVE-2026-90001'] });
  const { list, named } = listed(program);
  assert(['npm/left-pad', 'npm/lodash', 'npm/minimist'].every(one => named.includes(one)) && !named.includes('npm/chalk'), 'what is to be covered is asked of the deployment');
  const first = await changed('the first advisory', feed(ago(240), [lodash], { list, packages: ['lodash'] }), now => now.found.length === 1, 'GHSA-made-0001');
  await page.locator('.ws-matches .ws-row-fold').first().click();
  await page.locator('.ws-proofs').getByText('resolved by a lockfile', { exact: true }).first().waitFor();
  assert.deepEqual(told(first.found), [['GHSA-made-0001', 'lodash', '4.17.20', 'lock', 'affected', null, 'inventory']]);
  assert.deepEqual([first.judged.current, first.judged.whole, first.judged.components], [true, true, 3], JSON.stringify(first.judged));
  /* It was asked about one of the three alone, and the other two are not said to be named by none. */
  const madeFrom = now => now.judged.sources.map(one => [one.source, one.ecosystem, one.complete]);
  assert.deepEqual([first.judged.uncovered.length, madeFrom(first)], [2, [['made', 'npm', true]]], JSON.stringify(first.judged));
  await page.getByText('The feed does not cover 2 of its 3 packages: those were not compared.', { exact: false }).first().waitFor();

  /* Published since: one that a range alone reaches, one of a version nobody has, and one of a package nobody declares. */
  const [padding, minimist, stray] = [record('GHSA-made-0002', ago(200), 'left-pad', '1.3.0', '1.3.1'), record('GHSA-made-0003', ago(200), 'minimist', '0', '1.2.6'), record('GHSA-made-0004', ago(200), 'chalk', '0', '9.0.0')];
  const made = imported(program, ago(180), [{ ...lodash, details: DETAILS }, padding, minimist, stray]);
  const second = await changed('what was published since', made.text, now => now.found.length === 2, 'GHSA-made-0002');
  await page.locator('.ws-matches tbody').filter({ hasText: 'GHSA-made-0002' }).locator('.ws-row-fold').click();
  await page.locator('.ws-proofs').getByText('May be affected: only a range is declared', { exact: false }).first().waitFor();
  assert.deepEqual(told(second.found)[1], ['GHSA-made-0002', 'left-pad', '1.0.0', 'range', 'possible', 'declared', 'advisory'], JSON.stringify(second.found));
  assert.deepEqual([second.judged.uncovered, madeFrom(second)], [[], [['osv', 'npm', true]]], `every package is covered: ${JSON.stringify(second.judged)}, ${made.said}`);
  assert(!made.text.includes(DETAILS) && !made.text.includes('GHSA-made-0004'), 'and nothing else is in the file');
  await accessible(page, 'Dependencies, known advisories');
  await shoot(page, 'known-advisories');

  /* One corrected and one withdrawn: each ends, and says why. */
  const third = await changed('the correction and the withdrawal',
    feed(ago(120), [record('GHSA-made-0001', ago(130), 'lodash', '0', '4.17.20'), { ...padding, modified: ago(130), withdrawn: ago(130) }]), now => now.ended.length === 2, 'Ended matches: 2');
  assert.deepEqual([third.found.length, told(third.ended).map(one => [one[0], one.at(-1)]).sort()], [0, [['GHSA-made-0001', 'corrected'], ['GHSA-made-0002', 'withdrawn']]]);

  /* A file cut short, one of before, and none: each is said, and changes nothing. */
  const cut = feed(ago(60), [lodash]);
  for (const [text, problem] of [[cut.slice(0, cut.length / 2), 'feed_unreadable'], [feed(ago(600), []), 'feed_older']]) {
    const now = await changed(problem, text, one => one.feed.problem === problem);
    assert.deepEqual([now.found.length, now.ended.length, now.feed.asOf, now.judged.current], [0, 2, third.feed.asOf, true], problem);
  }
  fs.unlinkSync(file);
  await eventually('that the file is gone', async () => (await known()).feed.problem === 'feed_missing');

  assert.deepEqual(await work(), before, 'no scan was made for any of it, and no file read');
  const theirs = await ask(route, { cookie: stranger });
  assert(theirs.status >= 400 && theirs.status < 500, `another workspace reads none of it: ${theirs.status}`);
  return lags;
}

/* The most a file may hold, against every measured repository: how soon it is taken and each is judged, and what that costs the plane. */
async function measureAdvisories({ file, count, query, spent, eventually, spread }) {
  const text = feed(ago(5), Array.from({ length: MOST }, (_, n) => record(`GHSA-most-${n}`, ago(10), `made-${n}`, '0', n < AFFECTED ? '1.0.1' : '1.0.0', { details: DETAILS })));
  const before = spent();
  const put = putInPlace(file, text);
  const rows = await eventually('every repository judged by the largest file', async () => {
    const found = await query(
      `SELECT (extract(epoch FROM j.judged_at) * 1000)::int8 AS judged, (extract(epoch FROM f.taken_at) * 1000)::int8 AS taken, j.found, j.components
         FROM nv_asset_advisory_judgements j JOIN nv_advisory_feed f ON f.seq = j.seq WHERE j.components = $1 AND f.taken_at > to_timestamp($2::int8 / 1000.0)`, [LOCKED, put]);
    return found.length === count && found;
  });
  const after = spent();
  const [{ bytes }] = await query("SELECT sum(pg_total_relation_size(name))::int8 AS bytes FROM unnest(ARRAY['nv_advisories', 'nv_advisory_packages', 'nv_workspace_advisories']) AS name");
  const judged = rows.map(one => Number(one.judged)).sort((a, b) => a - b);
  console.log(`slice advisories: ${JSON.stringify({
    advisories: MOST, fileBytes: Buffer.byteLength(text), repositories: rows.length, packagesEach: LOCKED, foundEach: [...new Set(rows.map(one => one.found))],
    inPlaceToTakenMs: Number(rows[0].taken) - put, inPlaceToJudgedMs: spread(judged.map(at => at - put)), eachJudgedMs: spread(judged.slice(1).map((at, n) => at - judged[n])),
    storedBytes: Number(bytes), planeCpuMs: after.plane.cpuMs - before.plane.cpuMs, planeKib: { before: before.plane.kib, after: after.plane.kib }
  })}`);
  assert(rows.every(one => one.found === AFFECTED), 'each is told of the versions it has that are affected, and of no other');
}

module.exports = { ago, feed, followAdvisories, measureAdvisories, putInPlace, record, PACKAGES, MEASURED_PACKAGES };
