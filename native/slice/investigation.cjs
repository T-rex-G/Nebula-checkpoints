'use strict';

/*
 * One question followed through the records it touches (ADR-129): run by vertical-slice.cjs on its own processes. A page
 * is opened at an advisory that nobody has stated yet, and left open. It comes; it is corrected while the plane is down;
 * and each time the page comes to say so by itself, with no scan made for it, while a moment gone back to still says what
 * was so then. What is told is held, record by record and relation by relation, to the rows of the database. Then a
 * finding is followed to its scans, its places and what was decided of it; and at the end, with the access taken back,
 * what is there is said to be of before. Every advisory is made here.
 */
const assert = require('node:assert/strict');
const { ago, feed, putInPlace, record } = require('./advisory-change.cjs');

const API = '/api/code-security/v1';
const ADVISORY = 'GHSA-made-0020';
const [OK, ACCEPTED, SIGNED_OUT, NOT_FOUND] = [200, 202, 401, 404];

const utc = instant => `to_char(${instant} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`;
/* The rows of one repository, or of its workspace, that a relation can say it is held by, each by the key that is given beside its table's name. */
const OF_WORKSPACE = 'WHERE workspace_id = (SELECT workspace_id FROM nv_asset_repositories WHERE asset_id = $1::uuid)';
const HELD_BY = Object.freeze({
  nv_workspace_advisories: `SELECT advisory_id AS key FROM nv_workspace_advisories ${OF_WORKSPACE}`,
  nv_workspace_advisory_texts: `SELECT advisory_id || '/' || row_number() OVER (PARTITION BY advisory_id ORDER BY until) AS key FROM nv_workspace_advisory_texts ${OF_WORKSPACE}`,
  nv_asset_advisories: 'SELECT judgement_id::text AS key FROM nv_asset_advisories WHERE asset_id = $1::uuid',
  nv_asset_audit: 'SELECT audit_id::text AS key FROM nv_asset_audit WHERE asset_id = $1::uuid',
  nv_code_scans: 'SELECT scan_id::text AS key FROM nv_code_scans WHERE asset_id = $1::uuid',
  nv_code_scan_findings: "SELECT scan_id || '/' || finding_id AS key FROM nv_code_scan_findings WHERE asset_id = $1::uuid",
  nv_code_finding_decisions: 'SELECT decision_id::text AS key FROM nv_code_finding_decisions WHERE asset_id = $1::uuid',
  nv_assurance_records: 'SELECT record_id::text AS key FROM nv_assurance_records WHERE asset_id = $1::uuid',
  nv_assurance_claims: 'SELECT claim_id::text AS key FROM nv_assurance_claims WHERE asset_id = $1::uuid',
  nv_assurance_changes: "SELECT claim_id || '/' || seq AS key FROM nv_assurance_changes WHERE asset_id = $1::uuid"
});
/*
 * What the database holds of each kind that is told whole: its key, how it stands, its name, from when and until when. Of
 * the answers about a result those are told that are of one which the advisory put in doubt.
 */
const STANDING = "SELECT claim_id FROM nv_assurance_standings WHERE asset_id = $1::uuid AND state <> 'replaced'";
const IN_DOUBT = `SELECT claim_id FROM nv_assurance_changes WHERE asset_id = $1::uuid AND because @> '[{"advisory":"${ADVISORY}"}]'`;
const ROWS = Object.freeze({
  dependency: `SELECT judgement_id::text AS key, CASE WHEN ended_at IS NULL THEN state ELSE 'ended' END AS state, name || '@' || version AS label, ${utc('since')} AS at, ${utc('ended_at')} AS until
                 FROM nv_asset_advisories WHERE asset_id = $1::uuid AND advisory_id = '${ADVISORY}'`,
  claim: `SELECT c.claim_id::text AS key, s.state, c.title AS label, ${utc('c.recorded_at')} AS at, NULL AS until
            FROM nv_assurance_claims c JOIN nv_assurance_standings s USING (claim_id) WHERE claim_id IN (${STANDING})`,
  standing: `SELECT claim_id || '/' || seq AS key, state, state AS label, ${utc('at')} AS at, ${utc('lead(at) OVER (PARTITION BY claim_id ORDER BY seq)')} AS until
               FROM nv_assurance_changes WHERE claim_id IN (${IN_DOUBT})`
});
const sorted = rows => rows.map(one => JSON.stringify(one)).sort();
const of = (document, kind) => document.nodes.filter(one => one.kind === kind);
/* Everything but when it was read. */
const alike = (one, other) => JSON.stringify({ ...one, asOf: null }) === JSON.stringify({ ...other, asOf: null });

async function followInvestigation({ file, ask, cookie, stranger, asset, fullName, finding, page, eventually, query, restart, accessible, shoot }) {
  const investigate = (about, who = cookie) => ask(`${API}/investigation?${new URLSearchParams(about)}`, { cookie: who });
  const told = async about => {
    const { status, body } = await investigate(about);
    assert.equal(status, OK, JSON.stringify(body));
    return body;
  };
  /* Each record once, each relation between two that are told, held by a row that is there and is this repository's, and by a rule only where it says which. */
  const isHeld = async document => {
    const ids = new Set(document.nodes.map(one => one.id));
    assert.equal(ids.size, document.nodes.length, 'each record is told once');
    const tables = [...new Set(document.edges.map(one => one.evidence.record))];
    const keys = new Map(await Promise.all(tables.map(async name => [name, new Set((await query(HELD_BY[name], [asset])).map(one => one.key))])));
    for (const edge of document.edges) {
      assert(ids.has(edge.source) && ids.has(edge.target), `${edge.id} joins what is told`);
      assert(keys.get(edge.evidence.record).has(edge.evidence.key), `${edge.id} is held by no row ${JSON.stringify(edge.evidence)}`);
      assert.equal(edge.basis === 'inferred', Boolean(edge.rule), `${edge.id} says its rule where it is one's word`);
    }
  };
  /* The answer once it holds, the same before and after the rows were read that it is held to. */
  const settled = async (what, holds) => {
    const { document, rows } = await eventually(`the investigation ${what}`, async () => {
      const before = await told({ advisory: ADVISORY });
      if (!holds(before)) return null;
      const read = await Promise.all(Object.entries(ROWS).map(async ([kind, text]) => [kind, await query(text, [asset])]));
      return alike(before, await told({ advisory: ADVISORY })) && { document: before, rows: Object.fromEntries(read) };
    });
    for (const [kind, found] of Object.entries(rows)) {
      const [here, kept] = [of(document, kind).map(({ id, state, label, at, until }) => ({ key: id.slice(kind.length + 1), state, label, at, until })), found].map(sorted);
      const [untold, unkept] = [kept.filter(one => !here.includes(one)), here.filter(one => !kept.includes(one))];
      assert.deepEqual([here.length, untold, unkept], [kept.length, [], []], `${what}: each ${kind} is its row, and none is left out: not told ${untold.slice(0, 4).join(' ')}; of no row ${unkept.slice(0, 4).join(' ')}`);
    }
    /* Put in doubt by it are the results a reason of which names it, now or before; and no other is said to be. */
    const naming = await query("SELECT DISTINCT claim_id::text AS key FROM nv_assurance_changes WHERE asset_id = $1::uuid AND because @> jsonb_build_array(jsonb_build_object('advisory', $2::text))", [asset, ADVISORY]);
    const touched = of(document, 'claim').filter(one => ['now', 'before'].includes(one.facts.touched));
    assert.deepEqual(sorted(touched.map(one => one.id)), sorted(naming.map(one => `claim:${one.key}`)), `${what}: the results that it put in doubt`);
    await isHeld(document);
    return document;
  };
  const work = async () => (await query('SELECT count(*)::int AS scans, sum(files_served)::int AS files FROM nv_code_scans'))[0];
  const card = name => page.getByRole('region', { name, exact: true });
  const story = card(ADVISORY);
  const says = text => story.getByText(text, { exact: false }).first().waitFor();
  const row = id => story.locator(`[data-record="${id}"]`).first();
  /* Nothing folded: what is told of is all there to be found. */
  const goTo = about => page.goto(`/workspace/neural?investigate=${encodeURIComponent(about)}&view=list&fold=none`);
  const details = page.getByRole('complementary', { name: 'Details', exact: true });

  /* A scan of now, that no advisory is said of: its packages pass. */
  putInPlace(file, feed(ago(5.9), []));
  const asked = await ask(`${API}/scans`, { cookie, method: 'POST', body: { assetId: asset } });
  assert.equal(asked.status, ACCEPTED, JSON.stringify(asked.body));
  await eventually('a result that no advisory is said of', async () => {
    const { body } = await ask(`${API}/assets/${asset}/assurance`, { cookie });
    const own = body.assets[0].claims.find(one => one.key === 'scan.dependencies' && one.evidence.scanId === asked.body.scanId);
    return own?.outcome === 'pass' && own.state === 'current';
  });
  const before = await work();
  await goTo(`advisory:${ADVISORY}`);
  await says('That is not a clean result');

  /* It is stated: the page left open says which version it names and which result it puts in doubt. */
  const put = putInPlace(file, feed(ago(5.6), [record(ADVISORY, ago(5.7), 'lodash', '0', '4.17.21')]));
  await says(`It names lodash@4.17.20 in ${fullName}.`);
  await says('1 earlier result is in doubt because of it.');
  const seenMs = Date.now() - put;
  const named = await settled('once it is stated', one => of(one, 'claim').some(({ facts }) => facts.touched === 'now'));
  const [version] = of(named, 'dependency');
  const [doubted, ...more] = of(named, 'claim').filter(one => one.facts.touched === 'now');
  assert.deepEqual([version.state, doubted.state, doubted.facts.key, more], ['affected', 'stale', 'scan.dependencies', []]);
  assert(named.edges.some(one => one.relation === 'made_from' && one.source === doubted.id && one.target === `scan:${asked.body.scanId}`), 'and that result is of the scan that listed it');
  assert(of(named, 'claim').some(one => one.facts.touched === 'never'), 'the results that it did not touch are told apart');
  await row(doubted.id).click();
  await details.getByRole('heading', { name: doubted.label, exact: true }).waitFor();
  await details.getByText('Requalification required', { exact: true }).first().waitFor();
  await details.getByRole('list', { name: /^Path in \d+ steps?$/ }).waitFor();
  await accessible(page, 'Neural, an advisory followed');
  await shoot(page, 'investigation-advisory');
  await story.getByRole('button', { name: 'Map', exact: true }).click();
  await story.locator(`.ws-map-card[data-node="${doubted.id}"][aria-pressed="true"]`).waitFor();
  assert.equal(await story.locator('.ws-map-card[data-node]').count(), named.nodes.length, 'the map holds each record that is told');
  await accessible(page, 'Neural, the map of an advisory');
  await shoot(page, 'investigation-map');
  await story.getByRole('button', { name: 'List', exact: true }).click();

  /* It is corrected while no plane runs: started again, the plane takes the file, and the page connects again and says so. */
  await restart(async () => { putInPlace(file, feed(ago(5.3), [record(ADVISORY, ago(5.4), 'lodash', '0', '4.17.20')])); });
  await says('It names no version that is listed here now.');
  await says('1 earlier result was in doubt because of it, and is no longer.');
  const corrected = await settled('once it is corrected', one => of(one, 'claim').some(({ facts, state }) => facts.touched === 'before' && state === 'current'));
  const [ended] = of(corrected, 'dependency');
  assert.deepEqual([ended.id, ended.at, ended.facts.endedReason], [version.id, version.at, 'corrected'], 'it is the same record, which ended');
  assert.equal(of(corrected, 'claim').find(one => one.id === doubted.id).state, 'current', 'and the same result, which holds again');
  assert.deepEqual(await work(), before, 'no scan was made for either, and no file read');
  /* What changed since the page was opened; and a moment gone back to says what was so then. */
  await story.getByRole('button', { name: 'Changed since you opened it', exact: true }).click();
  await story.getByRole('region', { name: /^Ended, \d+$/ }).locator(`[data-record="${version.id}"]`).waitFor();
  await shoot(page, 'investigation-compared');
  /* The moments stand behind the filters, where the row of tools has no room for them. */
  const stale = of(corrected, 'standing').find(one => one.facts.namesIt);
  await story.getByRole('button', { name: /^Filters/ }).click();
  for (const [name, moment] of [['Compare with', ''], ['As of', stale.at]]) await story.getByRole('combobox', { name, exact: true }).selectOption(moment);
  await page.keyboard.press('Escape');
  await row(version.id).getByText('Affected', { exact: true }).waitFor();
  await row(doubted.id).getByText('Requalification required', { exact: true }).waitFor();
  await accessible(page, 'Neural, a moment gone back to');
  await shoot(page, 'investigation-moment');

  /* A finding, to the scans that have it, the places where it was seen and what was decided of it. */
  const found = await told({ assetId: asset, findingId: finding });
  await isHeld(found);
  const [held, decided] = [
    await query('SELECT f.scan_id::text AS scan, f.evidence, f.path, f.line FROM nv_code_scan_findings f JOIN nv_code_scans s USING (scan_id) WHERE f.asset_id = $1::uuid AND f.finding_id = $2 ORDER BY s.finished_at DESC', [asset, finding]),
    await query('SELECT decision_id::text AS id, disposition FROM nv_code_finding_decisions WHERE asset_id = $1::uuid AND finding_id = $2', [asset, finding])
  ];
  const seen = held[0].evidence?.trace?.length ? held[0].evidence.trace : [held[0]];
  assert.deepEqual(sorted(of(found, 'scan').filter(one => one.facts.hasIt).map(one => one.id)), sorted(held.map(one => `scan:${one.scan}`)), 'the scans that have it');
  assert.deepEqual(of(found, 'place').map(one => one.label), seen.map(one => `${one.path}:${one.line}`), 'its places, step by step, as the last scan that has it recorded them');
  assert.deepEqual(sorted(of(found, 'decision').map(one => [one.id, one.state])), sorted(decided.map(one => [`decision:${one.id}`, one.disposition])), 'what was decided of it');
  assert(decided.length > 0 && !JSON.stringify(found).includes('exec(req.query.cmd'), 'and no source text');
  const root = found.nodes.find(one => one.id === found.root);
  await goTo(`finding:${asset}/${finding}`);
  await card(root.label).getByText(`${held.length} of the latest ${of(found, 'scan').length} scans`, { exact: false }).first().waitFor();
  const [first] = of(found, 'place');
  await card(root.label).locator(`[data-record="${first.id}"]`).first().click();
  await details.getByRole('heading', { name: first.label, exact: true }).waitFor();
  await details.getByText('held by', { exact: false }).first().waitFor();
  await accessible(page, 'Neural, a finding followed');
  await shoot(page, 'investigation-finding');

  /* Nobody else is told any of it, nor that there is any: the answer is the one about what nobody has heard of. */
  const refused = async (about, who) => { const { status, body } = await investigate(about, who); return [status, body.code]; };
  const unheard = await refused({ advisory: 'GHSA-made-9999' }, stranger);
  assert.equal(unheard[0], NOT_FOUND);
  for (const about of [{ advisory: ADVISORY }, { advisory: ADVISORY, assetId: asset }, { assetId: asset, findingId: finding }]) {
    assert.deepEqual(await refused(about, stranger), unheard, JSON.stringify(about));
    assert.equal((await investigate(about, null)).status, SIGNED_OUT);
  }

  /* Left open at the advisory. Once the access has ended, what is told is said to be of before. */
  await goTo(`advisory:${ADVISORY}`);
  await says('It names no version that is listed here now.');
  const over = async () => {
    await says('The workspace may not read this repository now. What is told of it was recorded before.');
    await accessible(page, 'Neural, followed after the access ended');
    await shoot(page, 'investigation-ended');
  };
  return { seenMs, records: named.nodes.length, relations: named.edges.length, over };
}

module.exports = { followInvestigation };
