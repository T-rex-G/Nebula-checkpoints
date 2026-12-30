'use strict';

/*
 * An earlier result is asked about again when something it rests on changes (ADR-127): run by vertical-slice.cjs on its
 * own processes, with this repository as the first subject. The owner adds the record of a build that passed on a
 * runtime of before; an advisory that names that runtime is put in the operator's file; the page left open says which
 * result fell and which did not; the plane is killed and nothing of it is lost; and the record of the patched build
 * brings the result back, with what became of the old one kept beside it.
 *
 * The runtime of before is only written in a record: nothing affected is run, and nothing is tried against anything.
 * The advisory is made here and says so. What is deployed was not looked at, and is said to be not known throughout.
 */
const assert = require('node:assert/strict');
const path = require('node:path');

const { ago, feed, putInPlace, record } = require('./advisory-change.cjs');
const { recordOf } = require('../../scripts/qualification-record.js');

const ROOT = path.join(__dirname, '..', '..');
const BEFORE = '26.15.0';
const PATCHED = '26.15.1';
const ADVISORY = 'GHSA-made-node';
const CREATED = 201;
const NOT_FOUND = 404;

async function followAssurance({ file, ask, cookie, stranger, asset, fullName, page, eventually, query, restart, accessible, shoot }) {
  const route = `/api/code-security/v1/assets/${asset}/assurance`;
  const add = (document, who = cookie) => ask(`${route}/records`, { cookie: who, method: 'POST', body: document });
  const told = async () => {
    const { status, body } = await ask(route, { cookie });
    assert.equal(status, 200, JSON.stringify(body));
    return body.assets[0];
  };
  /* What may be said of each result now, by its key; one that a newer took the place of is left out. */
  const stands = async () => Object.fromEntries((await told()).claims.filter(one => one.state !== 'replaced').map(one => [one.key, [one.outcome, one.state, ...one.because.map(({ why }) => why)].join(' ')]));
  const until = async (what, wanted) => {
    let now = {};
    try {
      return await eventually(what, async () => {
        now = await stands();
        return Object.entries(wanted).every(([key, says]) => now[key] === says) && now;
      });
    } catch (cause) { throw new Error(`${what}: wanted ${JSON.stringify(wanted)}, said ${JSON.stringify(now)}`, { cause }); }
  };
  const scans = async () => (await query('SELECT count(*)::int AS n FROM nv_code_scans'))[0].n;
  /* One that still stands is folded away: the fold is opened for it, and stays open while the page does. */
  const card = page.getByRole('region', { name: fullName });
  const result = title => card.locator('.ws-claims > .ws-mini').filter({ hasText: title });
  const chip = (title, says) => eventually(`${title}: ${says}`, async () => {
    const fold = card.locator('.ws-fold[aria-expanded="false"]');
    if (await fold.count()) await fold.click();
    return result(title).locator('.ws-chip', { hasText: says }).isVisible();
  });
  const before = await scans();

  /* What the last scan came to is claimed already, by the service itself: the feed named a version it uses, and does not any more. */
  const own = await until('what the scan claims', { 'scan.dependencies': 'fail stale advisory_gone' });
  assert.match(own['scan.code'], /^(pass|fail|unknown) current$/, JSON.stringify(own));

  /*
   * A build that passed, while the feed's file is gone, as the step before left it, and was not read for minutes, which are
   * not waited for here: nobody would say if its runtime were named, so it is not said to hold.
   */
  await query(`UPDATE nv_advisory_feed SET read_at = read_at - interval '10 minutes'`);
  const qualified = recordOf(ROOT, { outcomes: { 'server.tests': 'pass', 'native.tests': 'pass', 'web.pages': 'pass' }, node: BEFORE, observedAt: ago(600) });
  const first = await add(qualified);
  assert.deepEqual([first.status, first.body.again], [CREATED, false], JSON.stringify(first.body));
  assert.deepEqual((await add(qualified)).body, { recordId: first.body.recordId, again: true }, 'the same record is one');
  await until('the build while no feed is read', { 'server.tests': 'pass unknown source_unread', 'native.tests': 'pass current' });

  /* A feed of today, which says nothing of the runtime. */
  putInPlace(file, feed(ago(50), []));
  const standing = { 'server.tests': 'pass current', 'native.tests': 'pass current', 'web.pages': 'pass current', 'deployed.runtime': 'unknown unknown not_observed' };
  await until('the results of the build', standing);
  await page.goto(`/workspace/security/code/assurance?repo=${asset}`);
  await chip('The server\'s tests pass', 'Holds as stated');

  /* An advisory names that runtime: what rests on it falls, on the page left open, and nothing else does. */
  const put = putInPlace(file, feed(ago(40), [record(ADVISORY, ago(45), 'node', '26.0.0', PATCHED, { aliases: ['CVE-2026-90002'] })]));
  const recalled = { ...standing, 'server.tests': 'pass stale advisory_affects', 'web.pages': 'pass stale advisory_affects', 'deployed.runtime': 'unknown stale advisory_affects not_observed' };
  await until('what the advisory recalls', recalled);
  const [{ at }] = await query(
    `SELECT (extract(epoch FROM max(at)) * 1000)::int8 AS at FROM nv_asset_audit WHERE asset_id = $1::uuid AND reason = 'claims_changed' AND claims_recalled = 2`, [asset]);
  await chip('The server\'s tests pass', 'To check again');
  const lag = { recalledMs: Number(at) - put, seenMs: Date.now() - put };
  await result('The server\'s tests pass').getByText(`Build with node ${PATCHED} or later`, { exact: false }).waitFor();
  await chip('The native core\'s tests pass', 'Holds as stated');
  await accessible(page, 'Assurance, after an advisory');
  await shoot(page, 'assurance-recalled');

  /* The plane killed: what was said, and all that became of it, is there when it is started again, and is not said twice. */
  const kept = await told();
  await restart(async () => {});
  await eventually('the plane again', async () => (await ask(route, { cookie })).status === 200);
  assert.deepEqual((await told()).claims, kept.claims, 'what was claimed and what became of it outlives the process');

  /* The patched build, checked again on the server's side alone. The core's own result still rests on what it did. */
  const patched = recordOf(ROOT, { outcomes: { 'server.tests': 'pass', 'web.pages': 'pass' }, node: PATCHED, observedAt: ago(1) });
  assert.equal((await add(patched)).status, CREATED);
  await until('the patched build', standing);
  await chip('The server\'s tests pass', 'Holds as stated');
  const all = (await told()).claims.filter(one => one.key === 'server.tests');
  const [now, then] = all;
  assert.deepEqual([all.length, then.state, then.replacedBy, then.outcome], [2, 'replaced', now.claimId, 'pass']);
  assert.deepEqual(then.changes.map(one => one.state), ['replaced', 'stale', 'current', 'unknown'], 'from the claim to the change, and to the newer evidence');
  assert.deepEqual([then.because[0].advisory, then.evidence.record.recordId === first.body.recordId], [ADVISORY, true]);
  await page.getByText('What became of each result', { exact: true }).click();
  await page.getByText('took its place, record', { exact: false }).first().waitFor();
  await shoot(page, 'assurance-history');

  /* Another workspace neither reads it, nor adds to it, nor takes its policy back. */
  assert.equal((await ask(route, { cookie: stranger })).status, NOT_FOUND);
  assert.equal((await add(patched, stranger)).status, NOT_FOUND);
  const policy = { policyId: qualified.policy.id, policyVersion: qualified.policy.version, reason: 'Synthetic: it let a runtime by.' };
  assert.equal((await ask('/api/code-security/v1/assurance/policies/revoke', { cookie: stranger, method: 'POST', body: policy })).status, NOT_FOUND);
  /* Its owner does, and every result made under it is to be made again; the scan's own stand. */
  assert.deepEqual((await ask('/api/code-security/v1/assurance/policies/revoke', { cookie, method: 'POST', body: policy })).body, { revoked: true, again: false });
  await until('what the policy recalls', { 'server.tests': 'pass stale policy_revoked', 'native.tests': 'pass stale policy_revoked', 'scan.code': own['scan.code'] });
  assert.equal(await scans(), before, 'no scan was made for any of it');
  return lag;
}

module.exports = { followAssurance };
