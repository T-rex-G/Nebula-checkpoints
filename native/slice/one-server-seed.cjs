'use strict';

/*
 * What one-server.cjs measures on: four made workspaces, and what has to be true of each.
 *
 * Through the product's own way: each account, its connection, the selection of its live repositories, their first scans by
 * the worker with their packages and claims, a build's record, a decision and the feed of advisories. By SQL, as rows like
 * the ones that way left: the repositories that only have a history, their results, findings, published records and, in the
 * middling workspace, their packages. Months of history cannot be scanned in a minute.
 *
 * What is expected is counted here from the rows by what each figure is defined as (docs/reference/METRIC_CONTRACTS.md),
 * in statements of this file, and never taken from an answer that is to be judged by it.
 */
const assert = require('node:assert/strict');
const { MEASURED_PACKAGES, ago, feed, putInPlace, record } = require('./advisory-change.cjs');
const { recordOf } = require('../../scripts/qualification-record.js');
const { ROOT, until } = require('./one-server-lab.cjs');

/*
 * Repositories with a history, results of each and findings in each. `large` and `twin` are the fixture that the release
 * before was measured on (ADR-128): fifty, sixty and twenty, over 89 days, beside another of the same size.
 */
const SIZES = Object.freeze({
  full: { small: [3, 10, 5], middle: [12, 30, 20], large: [50, 60, 20], twin: [50, 60, 20] },
  dry: { small: [2, 4, 5], middle: [4, 6, 10], large: [8, 10, 20], twin: [8, 10, 20] }
});
const SPAN_DAYS = 89;
/* Scanned by the worker while it is measured, and scanned for the first time only when the queue is filled. */
const LIVE = 2;
const SPARE = Object.freeze({ small: 1, middle: 2, large: 11, twin: 0 });
const FILES = 6;
/* Of the packages that each live repository locks (advisory-change.cjs), those that the first feed names, and the second. */
const ADVISORIES = Object.freeze(['GHSA-made-0101', 'GHSA-made-0102', 'GHSA-made-0103']);
const NAMED_FIRST = 1;
const VULNERABLE = ["const { exec } = require('child_process');", "const app = require('express')();", "app.get('/run', (req, res) => {", '  exec(req.query.cmd, (error, out) => res.send(out));', '});', ''].join('\n');

/* A feed that names the first few of the packages, among `others` of packages that nobody here has. */
const feedOf = (count, minutes, others = 0) => feed(ago(minutes), [
  ...ADVISORIES.slice(0, count).map((id, n) => record(id, ago(minutes + 1), `made-${n}`, '0', '1.0.1')),
  ...Array.from({ length: others }, (_, n) => record(`GHSA-other-${n}`, ago(minutes + 1), `other-${n}`, '0', '1.0.1'))
]);

function worldOf(size) {
  return Object.keys(SIZES[size]).map((name, w) => ({
    name, installation: 7 + w, made: SIZES[size][name],
    repositories: ['live', 'spare'].flatMap((kind, k) => Array.from({ length: kind === 'live' ? LIVE : SPARE[name] }, (_, n) => ({
      kind, id: 1000 * (w + 1) + 100 * k + n, fullName: `octo-owner/${name}-${kind}-${n}`,
      files: [{ path: 'src/run.js', content: VULNERABLE }, ...MEASURED_PACKAGES,
        /* Text of its own in each, so that no two are answered by one stored copy. */
        ...Array.from({ length: FILES }, (__, f) => ({ path: `src/part-${f}.js`, content: `export const part = '${name} ${kind} ${n} ${f}';\n` }))]
    })))
  }));
}

/* Rows like the one there is, but for what is given: each value is SQL over `o`, that row, and whatever `from` counts by. */
async function like(rows, table, over, from) {
  const names = (await rows("SELECT column_name AS c FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 AND is_generated = 'NEVER' ORDER BY ordinal_position", [table])).map(one => one.c);
  await rows(`INSERT INTO ${table}(${names.join(', ')}) SELECT ${names.map(name => over[name] ?? `o.${name}`).join(', ')} ${from}`);
}

async function history({ rows }, one, w) {
  const [repositories, results, findings] = one.made;
  const { workspace } = one.account;
  const [template] = one.live;
  const id = (kind, n) => `md5('${one.name}:${kind}:' || (${n}))::uuid`;
  const [asset, scan, grant] = [id('asset', 'n'), id('scan', 'n * 1000 + r'), id('grant', 'n')];
  const number = 100_000 * (w + 1);
  const each = `generate_series(1, ${repositories}) n`;
  const every = `${each}, generate_series(1, ${results}) r`;
  await like(rows, 'nv_asset_repositories', { asset_id: asset, provider_repository_id: `${number} + n`, full_name: `'octo-owner/${one.name}-made-' || lpad(n::text, 3, '0')` },
    `FROM nv_asset_repositories o, ${each} WHERE o.asset_id = '${template}'`);
  await like(rows, 'nv_asset_grants', { authority_id: grant, asset_id: asset, canonical_target: `'github:repository:' || (${number} + n)` },
    `FROM nv_asset_grants o, ${each} WHERE o.asset_id = '${template}' AND o.state = 'verified'`);
  /* Each result says what it changed against the one before: every third found another in the place of one. */
  const at = `(now() - make_interval(secs => 3600 + (${results} - r) * ${Math.floor((SPAN_DAYS * 86_400) / (results - 1))} * 1.0))`;
  const moves = 'CASE WHEN r > 1 AND r % 3 = 0 THEN 1 ELSE 0 END';
  const change = `jsonb_build_object('findings', ${findings}, 'complete', true, 'since', CASE WHEN r = 1 THEN NULL ELSE repeat('0', 40) END, 'alike', r > 1, 'added', ${moves}, 'gone', ${moves})`;
  const commit = "lpad(to_hex(n * 1000 + r), 40, '0')";
  await like(rows, 'nv_code_scans', {
    scan_id: scan, asset_id: asset, authority_id: grant, idempotency_key: "'measured-' || n || '-' || r", commit_sha: commit, requested_at: `${at} - interval '20 seconds'`,
    started_at: `${at} - interval '15 seconds'`, claimed_at: `${at} - interval '15 seconds'`, finished_at: at, stage_at: at, last_progress_at: at, finding_count: String(findings), coverage: `o.coverage || jsonb_build_object('change', ${change})`
  }, `FROM (SELECT * FROM nv_code_scans WHERE asset_id = '${template}' AND state = 'succeeded' ORDER BY finished_at LIMIT 1) o, ${every}`);
  await like(rows, 'nv_code_scan_findings', {
    scan_id: scan, asset_id: asset, finding_id: `CASE WHEN f = ${findings} THEN 'moving-' || (r / 3) ELSE 'kept-' || f END`, commit_sha: commit,
    severity: "(ARRAY['critical', 'serious', 'warning', 'warning', 'serious'])[1 + f % 5]", verdict: "CASE WHEN f % 3 = 0 THEN 'confirmed' ELSE 'needs-validation' END",
    title: "'A made finding, number ' || f", path: "'src/part-' || f || '.js'", line: 'f'
  }, `FROM (SELECT * FROM nv_code_scan_findings WHERE asset_id = '${template}' LIMIT 1) o, ${every}, generate_series(1, ${findings}) f`);
  await like(rows, 'nv_asset_audit', { audit_id: 'gen_random_uuid()', at, authority_id: grant, asset_id: asset, job_id: scan },
    `FROM (SELECT * FROM nv_asset_audit WHERE workspace_id = '${workspace}' AND stage = 'scan' AND reason = 'published' LIMIT 1) o, ${every}`);
  /* The fixture of the release before had no packages beside these findings, so they are in the middling workspace alone. */
  if (one.name === 'middle') {
    for (const table of ['nv_code_scan_inventories', 'nv_code_scan_components']) {
      await like(rows, table, { scan_id: id('scan', `n * 1000 + ${results}`) }, `FROM ${table} o, ${each} WHERE o.scan_id = (SELECT scan_id FROM nv_code_scans WHERE asset_id = '${template}' AND state = 'succeeded' LIMIT 1)`);
    }
  }
}

/* The latest result of each repository that is counted. */
const LATEST = `SELECT DISTINCT ON (s.asset_id) s.asset_id, s.scan_id FROM nv_code_scans s
   JOIN nv_asset_repositories r ON r.asset_id = s.asset_id AND r.presence = 'listed'
   JOIN nv_asset_grants g ON g.asset_id = s.asset_id AND g.state = 'verified'
  WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' ORDER BY s.asset_id, s.finished_at DESC`;
/* What has to be told of a workspace, whatever of it is asked: worked out again whenever this program changed something itself. */
async function expect({ rows }, one) {
  const ask = async text => (await rows(text, [one.account.workspace]))[0].n;
  one.expected = {
    /* What the results of these days say that they found anew, of repositories that are counted, by days of UTC with today among them. */
    added: Object.fromEntries(await Promise.all([7, 30, 90].map(async days => [days, await ask(`SELECT COALESCE(sum((s.coverage->'change'->>'added')::int), 0)::int AS n FROM nv_code_scans s
        JOIN nv_asset_repositories r ON r.asset_id = s.asset_id AND r.presence = 'listed' JOIN nv_asset_grants g ON g.asset_id = s.asset_id AND g.state = 'verified'
       WHERE s.workspace_id = $1::uuid AND s.state = 'succeeded' AND (s.coverage->'change'->>'alike')::boolean
         AND s.finished_at >= (date_trunc('day', now() AT TIME ZONE 'UTC') - make_interval(days => ${days - 1})) AT TIME ZONE 'UTC'`)]))),
    repositories: await ask('SELECT count(*)::int AS n FROM nv_asset_repositories WHERE workspace_id = $1::uuid'),
    open: await ask(`WITH l AS (${LATEST}) SELECT count(*)::int AS n FROM l JOIN nv_code_scan_findings f USING (scan_id)
      WHERE COALESCE((SELECT d.disposition FROM nv_code_finding_decisions d WHERE d.asset_id = f.asset_id AND d.finding_id = f.finding_id ORDER BY d.decided_at DESC LIMIT 1), 'open') = 'open'`),
    tracked: await ask(`WITH l AS (${LATEST}) SELECT count(*)::int AS n FROM l JOIN nv_code_scan_findings f USING (scan_id)`),
    inventories: await ask(`WITH l AS (${LATEST}) SELECT count(*)::int AS n FROM l JOIN nv_code_scan_inventories i USING (scan_id)`),
    /* Results that were published in the last week: more may be by now, and never fewer. */
    published: await ask("SELECT count(*)::int AS n FROM nv_asset_audit WHERE workspace_id = $1::uuid AND reason = 'published' AND at >= now() - interval '7 days'")
  };
}

async function scansEnd(lab, ids, what, ms = 120_000) {
  return until(what, async () => {
    const found = await lab.rows("SELECT scan_id::text AS id, state, reason, finding_count FROM nv_code_scans WHERE scan_id = ANY($1::uuid[]) AND state NOT IN ('queued', 'running')", [ids]);
    return found.length === ids.length && found;
  }, ms);
}
/* Every repository whose packages are kept is judged by the newest feed. */
const judged = async ({ rows }) => (await rows(`SELECT count(*)::int AS n, COALESCE((extract(epoch FROM max(j.judged_at)) * 1000)::int8, 0) AS at FROM nv_asset_advisory_judgements j JOIN nv_advisory_feed f ON f.seq = j.seq`))[0];

async function seed(lab, world) {
  for (const one of world) {
    one.account = await lab.signIn(one.name);
    await lab.connect(one.account, one.installation);
    const { repositories } = await lab.well('/api/assets/v1/overview', { account: one.account });
    const idOf = Object.fromEntries(repositories.map(({ fullName, assetId }) => [fullName, assetId]));
    [one.live, one.spare] = ['live', 'spare'].map(kind => one.repositories.filter(({ kind: is }) => is === kind).map(({ fullName }) => { assert(idOf[fullName], `${fullName} is listed`); return idOf[fullName]; }));
  }
  /* The first scans, by the worker, one after another. */
  const asked = [];
  for (const one of world) for (const assetId of one.live) {
    await lab.well(`/api/assets/v1/repositories/${assetId}/select`, { method: 'POST', account: one.account });
    asked.push((await lab.well('/api/code-security/v1/scans', { method: 'POST', account: one.account, body: { assetId } }, 202)).scanId);
  }
  const ended = await scansEnd(lab, asked, 'the first scans');
  assert(ended.every(({ state }) => state === 'succeeded'), JSON.stringify(ended));
  const found = [...new Set(ended.map(one => one.finding_count))];
  assert(found.length === 1 && found[0] > 0, `the same fault is found in each: ${JSON.stringify(ended)}`);

  for (const [w, one] of world.entries()) await history(lab, one, w);
  for (const one of world) {
    const [assetId] = one.live;
    await lab.well(`/api/code-security/v1/assets/${assetId}/assurance/records`, { method: 'POST', account: one.account, body: recordOf(ROOT, { outcomes: { 'server.tests': 'pass', 'native.tests': 'pass' }, observedAt: ago(60) }) }, 201);
    const { tracked } = await lab.well(`/api/code-security/v1/findings?assetId=${assetId}`, { account: one.account });
    one.finding = tracked[0].findingId;
    await lab.well(`/api/code-security/v1/assets/${one.live[1]}/findings/${one.finding}/decisions`, { method: 'POST', account: one.account, body: { disposition: 'false_positive', reason: 'Synthetic: a made fault in a made repository.' } }, 201);
  }
  await lab.rows('ANALYZE');
  for (const one of world) await expect(lab, one);
  putInPlace(lab.advisories, feedOf(NAMED_FIRST, 60));
  const packages = world.reduce((sum, one) => sum + one.expected.inventories, 0);
  await until('the first feed is judged', async () => (await judged(lab)).n === packages, 90_000);
  const [held] = await lab.rows(`SELECT (SELECT count(*) FROM nv_asset_repositories)::int AS repositories, (SELECT count(*) FROM nv_code_scans)::int AS results, (SELECT count(*) FROM nv_code_scan_findings)::int AS findings,
    (SELECT count(*) FROM nv_code_scan_components)::int AS packages, (SELECT count(*) FROM nv_asset_audit)::int AS activity, (SELECT count(*) FROM nv_assurance_claims)::int AS claims, (SELECT seq FROM nv_advisory_feed)::int8 AS feed, pg_database_size(current_database())::int8 AS bytes`);
  return { ...held, bytes: Number(held.bytes), feed: Number(held.feed), findingsOfAScan: found[0], judged: packages };
}

module.exports = { ADVISORIES, NAMED_FIRST, expect, feedOf, judged, scansEnd, seed, worldOf };
