'use strict';

/*
 * What the Assurance page reads and says (NX-7, ADR-127): an answer the plane would not write is refused whole, a result
 * that something recalled is never worded as a pass, every reason has a sentence, and every result that does not stand
 * has one next step.
 */
const assert = require('node:assert/strict');
const model = require('../apps/web/src/features/code-security/assurance-model.ts');

const ASSET = '5a1b2c3d-0000-4000-8000-000000000003';
const SHA = 'a'.repeat(40);
const when = at => at.slice(0, 10);
const part = (layer, version, more = {}) => ({ layer, kind: 'npm', name: 'node', version, foundIn: version ? 'node -v' : 'nobody looked', watched: true, observedAt: '2026-12-21T10:00:00Z', ...more });
const RECORD = Object.freeze({
  recordId: 'r1', name: 'Release gate', digest: 'd'.repeat(64), artifact: `sha256:${'b'.repeat(64)}`, policyId: 'release-gate', policyVersion: 1, submittedAt: '2026-12-21T11:00:00Z', byYou: true
});
const claim = (more = {}) => ({
  claimId: 'c1', key: 'server.tests', title: 'The server\'s tests pass', scope: 'All of them.', outcome: 'pass', revision: SHA, engine: 'node', engineVersion: '26.15.0', engineDigest: null,
  observedAt: '2026-12-21T10:00:00Z', freshUntil: '2027-01-20T10:00:00Z', evidence: { scanId: null, record: RECORD }, restsOn: [part('installed', '26.15.0'), part('deployed', null)],
  state: 'current', since: '2026-12-21T11:00:05Z', because: [], replacedBy: null, changes: [], ...more
});
const reason = (why, more = {}) => ({ why, ...more });
const NAMED = Object.freeze({ id: 'GHSA-node', aliases: ['CVE-2026-1'], severity: 'high', summary: 'Synthetic.', withdrawn: false });
const answer = (claims, more = {}) => ({
  feed: null, truncated: false, advisories: [NAMED],
  assets: [{ assetId: ASSET, fullName: 'octo/payments', access: true, reviewedAt: '2026-12-21T11:00:05Z', claims, parts: [part('installed', '26.15.0'), part('deployed', null)], truncated: false }], ...more
});
const read = (...claims) => {
  const got = model.readAssurance(answer(claims));
  assert(got, 'the plane writes this');
  return got.assets[0].claims;
};
const AFFECTED = reason('advisory_affects', { layer: 'installed', kind: 'npm', name: 'node', then: '26.15.0', advisory: 'GHSA-node', fixed: '26.15.1' });

/* What the plane writes is read, and anything else refuses the whole answer. */
{
  const [one] = read(claim());
  assert.deepEqual([one.record.name, one.scanId, one.restsOn.length, one.state], ['Release gate', null, 2, 'current']);
  const wrong = [
    { outcome: 'ok' }, { state: 'holds' }, { state: 'stale' }, { state: 'unknown' }, { evidence: { scanId: null, record: null } }, { evidence: { scanId: 's', record: RECORD } }, { evidence: null },
    { because: [reason('because')] }, { because: null }, { restsOn: [part('running', '1')] }, { restsOn: [part('installed', '')] }, { observedAt: null }, { title: '' }, { changes: [{ seq: 1 }] }
  ];
  for (const more of wrong) assert.equal(model.readAssurance(answer([claim(), claim(more)])), null, JSON.stringify(more));
  for (const more of [{ truncated: 'no' }, { feed: 'none' }, { advisories: [{ id: 'x' }] }, { assets: null }]) assert.equal(model.readAssurance(answer([], more)), null, JSON.stringify(more));
  for (const body of [null, [], 'x']) assert.equal(model.readAssurance(body), null);
  assert.deepEqual(model.readTaken({ recordId: 'r', again: false }), { again: false });
  assert.equal(model.readTaken({ recordId: 'r' }), null);
}

/* A state is worded for what may be said now. Only a pass that stands holds; nothing else is worded, or marked, as good. */
{
  const seen = new Map();
  for (const outcome of ['pass', 'fail', 'unknown']) {
    for (const state of [null, 'current', 'stale', 'requalifying', 'unknown', 'replaced']) {
      const { label, look } = model.verdictOf({ state, outcome });
      seen.set(`${outcome} ${state}`, label);
      const good = outcome === 'pass' && state === 'current';
      assert.equal(model.holds({ state, outcome }), good);
      assert.equal(look.tone === 'good' || look.glyph === 'check', good, `${outcome} ${state}`);
      assert.equal(/hold|pass/i.test(label), good, label);
    }
  }
  assert.deepEqual(['pass current', 'fail current', 'unknown current', 'pass stale', 'pass requalifying', 'pass unknown', 'pass null', 'fail replaced'].map(key => seen.get(key)),
    ['Holds', 'Failed', 'Could not say', 'To check again', 'Being checked again', 'Not known', 'Not asked yet', 'Replaced by a newer check']);
  assert.equal(model.cameText(read(claim())[0], when), 'It passed on 2026-12-21, at commit aaaaaaa, by node 26.15.0.');
}

/* Every reason has its sentence, with what it is about; and one next step, by who made the check. */
{
  const about = { layer: 'installed', kind: 'npm', name: 'node', then: '26.15.0' };
  const reasons = {
    access_ended: [{}, /may not read this repository now/, /Verify the connection/, /Verify the connection/],
    advisory_affects: [{ ...about, advisory: 'GHSA-node', fixed: '26.15.1' }, /^GHSA-node names node 26\.15\.0, which it rests on\. Fixed in 26\.15\.1\.$/, /Build with node 26\.15\.1 or later, check again/, /Move to node 26\.15\.1, then scan again/],
    advisory_may_affect: [{ ...about, advisory: 'GHSA-node' }, /may name node 26\.15\.0.*is not known/, /Find out whether node 26\.15\.0 is affected/, /which version is installed/],
    component_changed: [{ ...about, now: '26.15.1' }, /^node, installed in the build, was 26\.15\.0 when this was checked, and has been seen at 26\.15\.1 since\.$/, /which of the two/, /Scan the repository again/],
    revision_moved: [{ then: SHA, now: 'b'.repeat(40) }, /moved on, from aaaaaaa to bbbbbbb/, /check again/, /Scan the repository again/],
    engine_changed: [{ then: 'x', now: 'y' }, /other rules/, /check again/, /Scan the repository again/],
    policy_revoked: [{ then: 'release-gate 1' }, /taken back: release-gate 1/, /under the policy that is in force/, /Scan the repository again/],
    advisory_gone: [{}, /No advisory names these versions any more/, /check again/, /Scan the repository again/],
    aged: [{}, /until 2027-01-20/, /check again/, /Scan the repository again/],
    not_observed: [{ layer: 'deployed', kind: 'npm', name: 'node' }, /^Nobody observed node, deployed\. The record says: nobody looked$/, /Look at node, deployed, and add a record/, /Scan the repository again/],
    source_missing: [{}, /has no feed of advisories/, /current feed/, /current feed/],
    source_unread: [{}, /not read any more/, /current feed/, /current feed/],
    source_old: [{}, /more than a week old/, /current feed/, /current feed/]
  };
  for (const [why, [more, says, byRecord, byScan]] of Object.entries(reasons)) {
    const because = [reason(why, more)];
    const [ofRecord, ofScan] = read(claim({ state: 'stale', because }), claim({ claimId: 'c2', key: 'scan.code', evidence: { scanId: 's1', record: null }, state: 'stale', because }));
    assert.match(model.reasonText(ofRecord.because[0], ofRecord, when), says, why);
    assert.match(model.nextStep(ofRecord, ASSET).text, byRecord, why);
    assert.match(model.nextStep(ofScan, ASSET).text, byScan, why);
    assert.doesNotMatch(model.nextStep(ofRecord, ASSET).text, /undefined|null/);
    assert.doesNotMatch(model.reasonText(ofRecord.because[0], ofRecord, when), /undefined|null/, why);
  }
  const unfixed = read(claim({ state: 'stale', because: [{ ...AFFECTED, fixed: null }] }))[0];
  assert.match(model.reasonText(unfixed.because[0], unfixed, when), /No fixed version is known here\.$/);
  assert.match(model.nextStep(unfixed, ASSET).text, /a version of node that is not named/);
  /* What stands, and what a newer check took the place of, ask for nothing. */
  assert.equal(model.nextStep(read(claim())[0], ASSET), null);
  assert.equal(model.nextStep(read(claim({ state: 'replaced', because: [AFFECTED], replacedBy: 'c9' }))[0], ASSET), null);
  assert.match(model.nextStep(read(claim({ state: 'requalifying', because: [AFFECTED] }))[0], ASSET).text, /under way/);
  /* A version that is named is not said to be reachable. */
  const { advisories } = model.readAssurance(answer([]));
  assert.equal(model.advisoryText(AFFECTED, advisories), 'GHSA-node (rated high; also CVE-2026-1): Synthetic.');
  assert.equal(model.advisoryText(reason('aged'), advisories), null);
  assert.match(model.NAMED_NOT_REACHED, /not said here/);
}

/* A repository at a glance: what asks for something is said first, and what was replaced is not counted. */
{
  const stale = claim({ claimId: 'c2', key: 'b', title: 'B', state: 'stale', because: [AFFECTED] });
  const failed = claim({ claimId: 'c3', key: 'c', title: 'C', outcome: 'fail' });
  const unsure = claim({ claimId: 'c4', key: 'd', title: 'D', state: 'unknown', because: [reason('not_observed', { layer: 'deployed', kind: 'npm', name: 'node' })] });
  const gone = claim({ claimId: 'c5', key: 'b', title: 'B', state: 'replaced', because: [AFFECTED], replacedBy: 'c2' });
  const all = read(claim(), failed, unsure, stale, gone);
  assert.deepEqual(model.tally(all), { holds: 1, failed: 1, again: 1, unknown: 1, all: 4 });
  assert.deepEqual(model.inOrder(all).map(one => one.claimId), ['c2', 'c3', 'c4', 'c1']);
  const verdict = (...claims) => model.tallyVerdict(model.tally(read(...claims))).label;
  assert.equal(verdict(claim(), failed, unsure, stale), '1 to check again');
  assert.equal(verdict(claim(), failed, unsure), '1 failed');
  assert.equal(verdict(claim(), unsure), '1 not known');
  assert.equal(verdict(claim(), claim({ claimId: 'c6', key: 'e' })), 'All 2 hold');
  assert.equal(verdict(claim()), 'It holds');
  assert.equal(verdict(), 'Nothing checked');
  assert.equal(verdict(claim({ outcome: 'unknown' })), '1 not known', 'a check that could not say is not one that holds');
}

/* The build in four layers, never one for another: a layer nobody named is not stated, and one nobody looked at is not observed. */
{
  const [asset] = model.readAssurance(answer([claim()])).assets;
  const [row] = model.partRows([...asset.parts, { ...asset.parts[0], kind: 'toolchain', name: 'node' }]);
  assert.deepEqual(model.LAYERS.map(layer => model.partText(row.layers[layer])), ['Not stated', 'Not stated', '26.15.0', 'Not observed']);
  assert.equal(model.partRows([...asset.parts, { ...asset.parts[0], kind: 'toolchain', name: 'node' }]).length, 2, 'the same name of another kind is another part');
}

/* The policies that can still be taken back: each once, of the newest results, and not one that was. */
{
  const under = (claimId, policyVersion, more = {}) => claim({ claimId, key: claimId, evidence: { scanId: null, record: { ...RECORD, policyVersion } }, ...more });
  const revoked = { state: 'stale', because: [reason('policy_revoked', { then: 'release-gate 1' })] };
  assert.deepEqual(model.policiesOf(read(under('a', 2), under('b', 2), under('c', 1, revoked), under('d', 3, { state: 'replaced', replacedBy: 'a' }))), [{ id: 'release-gate', version: 2 }]);
}

/* A file is sent only when it is a JSON object of the size that is taken. */
{
  assert.deepEqual(model.readFile('{"schema":"x"}'), { document: { schema: 'x' } });
  assert.match(model.readFile('{').problem, /not JSON/);
  for (const text of ['[]', '"x"', 'null']) assert.match(model.readFile(text).problem, /no qualification record/);
  assert.match(model.readFile(JSON.stringify({ x: 'é'.repeat(16_400) })).problem, /longer than 32 KiB/, 'counted in bytes');
}

console.log('assurance model tests passed');
