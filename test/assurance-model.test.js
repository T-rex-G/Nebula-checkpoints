'use strict';

/*
 * What the Assurance page reads and says (NX-7, ADR-127): an answer the plane would not write is refused whole, a result
 * that something recalled is never worded as a pass, every reason has a sentence, and every result that does not stand
 * has one next step. What this service checked, what somebody signed and what a record only states are never worded, marked
 * or counted as each other (NX-9).
 */
const assert = require('node:assert/strict');
const model = require('../apps/web/src/features/code-security/assurance-model.ts');

const ASSET = '5a1b2c3d-0000-4000-8000-000000000003';
const SHA = 'a'.repeat(40);
const when = at => at.slice(0, 10);
const part = (layer, version, more = {}) => ({ layer, kind: 'npm', name: 'node', part: 'node', version, foundIn: version ? 'node -v' : 'nobody looked', watched: true, observedAt: '2026-12-21T10:00:00Z', signed: false, ...more });
const RECORD = Object.freeze({
  recordId: 'r1', name: 'Release gate', digest: 'd'.repeat(64), artifact: `sha256:${'b'.repeat(64)}`, policyId: 'release-gate', policyVersion: 1, submittedAt: '2026-12-21T11:00:00Z', byYou: true,
  revisionScanned: true, signature: null
});
const SIGNATURE = Object.freeze({
  signer: 'Release builder', keyId: 'c'.repeat(64), receivedAt: '2026-12-21T11:00:00Z', standing: 'trusted', since: '2026-12-21T11:00:00Z', revokedSince: null, revokedWhy: null
});
/* What each of the three ways in which a signature does not count is told by. */
const REVOKED = Object.freeze({ standing: 'revoked', since: '2026-12-23T09:00:00Z', revokedSince: '2026-12-20T00:00:00Z', revokedWhy: 'The runner was taken over' });
const UNLISTED = Object.freeze({ standing: 'unlisted', since: '2026-12-23T09:00:00Z' });
const UNSAID = Object.freeze({ standing: 'unsaid', since: '2026-12-23T09:00:00Z' });
/* The evidence of a record that somebody signed. */
const by = (more = {}) => ({ evidence: { scanId: null, record: { ...RECORD, signature: { ...SIGNATURE, ...more } } } });
const claim = (more = {}) => ({
  claimId: 'c1', key: 'server.tests', title: 'The server\'s tests pass', scope: 'All of them.', outcome: 'pass', revision: SHA, engine: 'node', engineVersion: '26.15.0', engineDigest: null,
  observedAt: '2026-12-21T10:00:00Z', freshUntil: '2027-01-20T10:00:00Z', evidence: { scanId: null, record: RECORD }, restsOn: [part('installed', '26.15.0'), part('deployed', null)],
  state: 'current', since: '2026-12-21T11:00:05Z', because: [], replacedBy: null, changes: [], ...more
});
/* The same of a scan of this service, and of no record. */
const SCANNED = Object.freeze({ evidence: { scanId: 's1', record: null }, restsOn: [] });
const reason = (why, more = {}) => ({ why, ...more });
const NAMED =Object.freeze({ id: 'GHSA-node', aliases: ['CVE-2026-1'], severity: 'high', summary: 'Synthetic.', withdrawn: false });
const repository = (claims, more = {}) => ({
  assetId: ASSET, fullName: 'octo/payments', access: true, counted: true, asked: true, reviewedAt: '2026-12-21T11:00:05Z', recorded: true, claims, parts: [part('installed', '26.15.0'), part('deployed', null)],
  uncompared: false, truncated: false, partsTruncated: false, ...more
});
const answer = (claims, more = {}) => ({ feed: null, truncated: false, advisories: [NAMED], assets: [repository(claims)], ...more });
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
    { evidence: { scanId: null, record: { ...RECORD, revisionScanned: undefined } } }, { evidence: { scanId: null, record: { ...RECORD, revisionScanned: 'yes' } } },
    { evidence: { scanId: null, record: { ...RECORD, signature: undefined } } }, by({ signer: '' }), by({ keyId: null }), by({ receivedAt: undefined }), by({ since: null }), by({ standing: 'verified' }),
    /* It says since when a key is taken back where it is, and nowhere else; and no pass stands by a signature that does not count. */
    { outcome: 'fail', ...by({ ...REVOKED, revokedSince: null }) }, by({ revokedSince: '2026-12-20T00:00:00Z' }), by(REVOKED), by(UNLISTED), by(UNSAID),
    { state: 'unknown', because: [reason('signature_uncounted', { then: 'Release builder' })] }, { state: 'unknown', because: [reason('signature_uncounted', { now: 'revoked' })] },
    { state: 'unknown', because: [reason('signature_uncounted', { then: 'Release builder', now: 'trusted' })] }, { restsOn: [part('installed', '1', { signed: undefined })] },
    { because: [reason('because')] }, { because: [reason('aged', { ranged: 'yes' })] }, { because: null }, { restsOn: [part('running', '1')] }, { restsOn: [part('installed', '')] }, { restsOn: [part('installed', '1', { part: undefined })] }, { observedAt: null }, { title: '' }, { changes: [{ seq: 1 }] }
  ];
  for (const more of wrong) assert.equal(model.readAssurance(answer([claim(), claim(more)])), null, JSON.stringify(more));
  for (const more of [{ truncated: 'no' }, { feed: 'none' }, { advisories: [{ id: 'x' }] }, { assets: null }]) assert.equal(model.readAssurance(answer([], more)), null, JSON.stringify(more));
  for (const more of [{ asked: undefined }, { asked: 1 }, { truncated: null }, { partsTruncated: undefined }, { uncompared: undefined }, { recorded: undefined }, { counted: undefined }, { access: 'yes' }]) assert.equal(model.readAssurance(answer([], { assets: [repository([], more)] })), null, JSON.stringify(more));
  /* A result that is said to stand while the service says it has not asked is no answer. */
  assert.equal(model.readAssurance(answer([], { assets: [repository([claim()], { asked: false })] })), null);
  assert(model.readAssurance(answer([], { assets: [repository([claim({ state: null, since: null })], { asked: false })] })));
  for (const body of [null, [], 'x']) assert.equal(model.readAssurance(body), null);
  const taken = (more = {}) => model.readTaken({ recordId: 'r', again: false, ...more });
  assert.deepEqual(taken(), { again: false, signers: [], others: [] });
  assert.equal(model.takenText(taken()), 'the record was added. What it says is asked about now.');
  assert.equal(model.takenText(taken({ again: true })), 'this record had been added before, and changes nothing.');
  /* By whose signatures it was taken, and what each other one is worth nothing for. */
  const [one1, two] = ['Release builder', 'Nightly builder'].map(signer => ({ signer, keyId: 'c'.repeat(64) }));
  assert.equal(model.takenText(taken({ signed: { by: [one1], others: [] } })), 'the record was added, signed by Release builder. What it says is asked about now.');
  assert.equal(model.takenText(taken({ signed: { by: [one1, two], others: ['PROVENANCE_SIGNER_UNKNOWN', 'PROVENANCE_OF_LATER'] } })),
    'the record was added, signed by Release builder and by Nightly builder. What it says is asked about now. A signature on it counts for nothing: its key is not trusted for this repository. A signature on it counts for nothing: why is not known here.');
  assert.match(model.takenText(taken({ again: true, signed: { by: [one1], others: ['PROVENANCE_SIGNED_TWICE'] } })), /^this record had been added before, .* the same key signed it already\.$/);
  for (const more of [{ recordId: undefined }, { again: 1 }, { signed: null }, { signed: { by: [], others: [] } }, { signed: { by: [one1] } }, { signed: { by: [{}], others: [] } }]) assert.equal(taken(more), null, JSON.stringify(more));
}

/*
 * A state is worded for what may be said now. Only a pass that stands holds; nothing else is worded, or marked, as good.
 * And only what this service checked itself is marked so: what a record says is its author's word, whoever it says made the check.
 */
{
  const seen = new Map(), looks = new Map();
  for (const [whose, record] of [['scan', null], ['record', RECORD], ['signed', by().evidence.record]]) {
    for (const outcome of ['pass', 'fail', 'unknown']) {
      for (const state of [null, 'current', 'stale', 'requalifying', 'unknown', 'replaced']) {
        const { label, look } = model.verdictOf({ state, outcome, record });
        seen.set(`${whose} ${outcome} ${state}`, label);
        looks.set(`${whose} ${outcome} ${state}`, `${look.tone} ${look.glyph}`);
        const good = outcome === 'pass' && state === 'current';
        assert.equal(model.holds({ state, outcome }), good);
        assert.equal(look.tone === 'good' || look.glyph === 'check', good && whose === 'scan', `${whose} ${outcome} ${state}`);
        assert.equal(look.glyph === 'key', good && whose === 'signed', `${whose} ${outcome} ${state}`);
        assert.equal(/current|pass/i.test(label), good, label);
      }
    }
  }
  const labels = whose => ['pass current', 'fail current', 'unknown current', 'pass stale', 'pass requalifying', 'pass unknown', 'pass null', 'fail replaced'].map(key => seen.get(`${whose} ${key}`));
  const others = ['Could not say', 'Requalification required', 'Requalification under way', 'Unknown', 'Pending reassessment', 'Another check took its place'];
  assert.deepEqual(labels('scan'), ['Current', 'Failed', ...others]);
  assert.deepEqual(labels('record'), ['Current, author-stated', 'Failed, author-stated', ...others]);
  assert.deepEqual(labels('signed'), ['Current, signed by Release builder', 'Failed, signed by Release builder', ...others]);
  /* Three marks for the three, none of a severity but where it failed. */
  assert.deepEqual(['scan', 'signed', 'record'].map(whose => looks.get(`${whose} pass current`)), ['good check', 'info key', 'neutral dot']);
  assert.deepEqual(['scan', 'signed', 'record'].map(whose => looks.get(`${whose} fail current`)), ['critical cross', 'critical cross', 'critical cross']);
  /* What failed did whoever says so: where its signature counts no more it is told as stated, with why. A pass is not told by it at all. */
  for (const more of [REVOKED, UNLISTED, UNSAID]) assert.equal(model.verdictOf({ state: 'current', outcome: 'fail', ...by(more).evidence }).label, 'Failed, author-stated');
  assert.equal(model.verdictOf({ state: 'current', outcome: 'pass', ...by(REVOKED).evidence }).label, 'Current, signed by Release builder', 'of a moment at which it stood, what is told is of then');
  const whose = more => model.whoseText({ signature: more && { ...SIGNATURE, ...more } }, when);
  const received = 'Release builder signed it with the key ccccccc, and it was received on 2026-12-21.';
  assert.equal(whose(null), 'It is its author\'s word: nobody signed it, and this service did not check it.');
  assert.equal(whose({}), `${received} This service did not check what it says.`);
  /* A signature that does not count is told by its key, and not as the deed of whoever the key was given to. */
  const keyed = 'It was signed with the key ccccccc of Release builder, and it was received on 2026-12-21.';
  assert.equal(whose(REVOKED), `${keyed} That signature does not count now: that key was taken back as of 2026-12-20 (The runner was taken over).`);
  assert.match(whose(UNLISTED), /does not count now: that key is not named here for this repository, or not for the time that the record is of\./);
  assert.match(whose(UNSAID), /does not count now: nobody has read which builders are trusted since 2026-12-23\./);
  /* What a signature is worth is said, and with it what it is not. */
  assert.match(model.WHAT_SIGNED_SAYS, /who wrote a record, and that nobody changed it since\. It does not say that it is so, nor how the build was made, nor what is deployed\.$/);
  assert.equal(model.cameText(read(claim(SCANNED))[0], when), 'It passed on 2026-12-21, at commit aaaaaaa, by node 26.15.0.');
  /* That no advisory was named when the scan ended is no pass by a feed that left packages out: it is said of when they are, and that they are compared again. */
  const packages = more => model.cameText(read(claim({ ...SCANNED, key: 'scan.dependencies', ...more }))[0], when);
  assert.equal(packages({}), 'Its packages are those of the scan of 2026-12-21, at commit aaaaaaa, and are compared again whenever the feed of advisories changes.');
  assert.match(packages({ outcome: 'fail' }), /^It failed on 2026-12-21/);
  /* An earlier inventory is compared no more, nor is one of a repository that may not be read: neither is said to be watched. */
  const those = 'Its packages are those of the scan of 2026-12-21, at commit aaaaaaa.';
  assert.equal(packages({ state: 'replaced', replacedBy: 'later' }), those);
  assert.equal(packages({ state: 'unknown', because: [reason('aged'), reason('access_ended')] }), those);
  assert.match(packages({ state: 'stale', because: [reason('aged')] }), / are compared again whenever the feed of advisories changes\.$/);
  const engine = { engine: 'uranus', engineVersion: '3.0.0' };
  assert.equal(model.cameText(read(claim(engine))[0], when), 'The record says that it passed on 2026-12-21, at commit aaaaaaa, by uranus 3.0.0.', 'a record may name this service\'s engine, and is a record all the same');
  /* That this service scanned the commit says where the commit is, and nothing of what came out: the result is worded and marked as before. */
  const [known, unknown] = [true, false].map(revisionScanned => read(claim({ evidence: { scanId: null, record: { ...RECORD, revisionScanned } } }))[0]);
  assert.equal(model.commitText(known.record), 'This service has scanned the commit that the record names: it is one of this repository.');
  assert.equal(model.commitText(unknown.record), 'This service has not scanned the commit that the record names, so whether it is one of this repository is not known here.');
  assert.deepEqual([model.verdictOf(known), model.cameText(known, when), model.standingOf(known)], [model.verdictOf(unknown), model.cameText(unknown, when), model.standingOf(unknown)]);
}

/* Every reason has its sentence, with what it is about; and one next step, by who made the check. */
{
  const about = { layer: 'installed', kind: 'npm', name: 'node', then: '26.15.0' };
  const reasons = {
    access_ended: [{}, /may not read this repository now/, /Verify the connection/, /Verify the connection/],
    advisory_affects: [{ ...about, advisory: 'GHSA-node', fixed: '26.15.1' }, /^GHSA-node names node 26\.15\.0, installed in the build, which it rests on\. Fixed in 26\.15\.1\.$/, /Build with node 26\.15\.1 or later, check again/, /Move to node 26\.15\.1, then scan again/],
    advisory_may_affect: [{ ...about, layer: 'declared', advisory: 'GHSA-node' }, /^GHSA-node may name node 26\.15\.0, declared, which it rests on\..*is not known/, /Find out whether node 26\.15\.0 is affected/, /^Find out whether node 26\.15\.0 is affected\. If it is, or you cannot tell, move to another version, then scan again\.$/],
    component_changed: [{ ...about, now: '26.15.1' }, /^node, installed in the build, was 26\.15\.0 when this was checked, and a record that is no older has it at 26\.15\.1\.$/, /which of the two/, /Scan the repository again/],
    revision_moved: [{ then: SHA, now: 'b'.repeat(40) }, /moved on, from aaaaaaa to bbbbbbb/, /check again/, /Scan the repository again/],
    engine_changed: [{ then: '3.0.0', now: 'c'.repeat(64) }, /^It was checked by other rules \(3\.0\.0\) than those in force now \(ccccccc\)\.$/, /check again/, /Scan the repository again/],
    policy_revoked: [{ then: 'release-gate 1' }, /was revoked: release-gate 1/, /under the policy that is in force/, /Scan the repository again/],
    advisory_gone: [{}, /No advisory names these versions any more/, /check again/, /Scan the repository again/],
    aged: [{}, /until 2027-01-20/, /check again/, /Scan the repository again/],
    push_told: [{ then: SHA, now: 'c'.repeat(40) }, /^A push says that the branch went to ccccccc, and nobody has looked there since\. This is of aaaaaaa\.$/, /check again/, /Scan the repository again/],
    not_observed: [{ layer: 'deployed', kind: 'npm', name: 'node', foundIn: 'nobody looked' }, /^node, deployed, was not observed when this was checked\. The record says: nobody looked$/, /^Look at node, deployed, check again, and add the new record here\.$/, /Scan the repository again/],
    rules_unsaid: [{}, /^For minutes nobody has said by which rules this service checks, so whether these are still those is not known\.$/, /why the service does not say by which rules it checks/, /why the service does not say by which rules it checks/],
    source_missing: [{}, /has no feed of advisories/, /current feed/, /current feed/],
    branch_changed: [{ then: 'main', now: 'develop' }, /^The default branch is develop now, and nobody has looked there yet\. This is of main\.$/, /check again/, /Scan the repository again/],
    source_unread: [{}, /^Nobody has compared it with the feed of advisories for minutes/, /why the feed is not read, or not compared/, /why the feed is not read, or not compared/],
    source_old: [{}, /more than a week old/, /current feed/, /current feed/],
    not_covered: [{ ...about, name: 'left-pad' }, /^The feed of advisories does not say that it covers left-pad, so nobody would say if an advisory named what it rests on\.$/, /has the feed cover these packages too/, /has the feed cover these packages too/]
  };
  /* The runtime goes by the name of a package, and no source that can be imported has all of its advisories. So nobody is told to have a feed cover it, whatever else is left out. */
  for (const more of [[], [reason('not_covered', { ...about, layer: 'resolved', name: 'left-pad' })]]) {
    const [ofRuntime] = read(claim({ state: 'unknown', because: [...more, reason('not_covered', about)] }));
    assert.equal(model.nextStep(ofRuntime, ASSET).text, 'No source that this service can be given has every advisory of Node.js, so no feed covers the runtime. Whoever runs it compares its version with the security releases that the Node.js project announces.');
  }
  /* Of what is no runtime a wider feed is the way, and of a package of that name elsewhere too. */
  for (const over of [{ name: 'node-fetch' }, { kind: 'pypi' }]) {
    const [other] = read(claim({ state: 'unknown', because: [reason('not_covered', { ...about, ...over })] }));
    assert.match(model.nextStep(other, ASSET).text, /has the feed cover these packages too/, JSON.stringify(over));
  }
  for (const [why, [more, says, byRecord, byScan]] of Object.entries(reasons)) {
    const because = [reason(why, more)];
    const [ofRecord, ofScan] = read(claim({ state: 'stale', because }), claim({ claimId: 'c2', key: 'scan.code', evidence: { scanId: 's1', record: null }, state: 'stale', because }));
    assert.match(model.reasonText(ofRecord.because[0], ofRecord, when), says, why);
    assert.match(model.nextStep(ofRecord, ASSET).text, byRecord, why);
    assert.match(model.nextStep(ofScan, ASSET).text, byScan, why);
    assert.doesNotMatch(model.nextStep(ofRecord, ASSET).text, /undefined|null/);
    assert.doesNotMatch(model.reasonText(ofRecord.because[0], ofRecord, when), /undefined|null/, why);
    /* The service scans again by itself where the branch or the rules are others, and for no other reason. */
    assert.equal(/does so itself/.test(model.nextStep(ofScan, ASSET).text), ['revision_moved', 'engine_changed', 'push_told', 'branch_changed'].includes(why), why);
  }
  /* One more scan is no help where nobody compares what it lists. */
  /* Of an inventory: how many of how many, that it covers none, and that it does not say. */
  const uncovered = more => read(claim({ ...SCANNED, key: 'scan.dependencies', state: 'unknown', because: [reason('not_covered', { of: 5, ...more })] }))[0];
  assert.deepEqual([{ covered: 3 }, { covered: 0 }, {}, { covered: 0, of: 1 }].map(uncovered).map(one => model.reasonText(one.because[0], one, when)), [
    'The feed of advisories covers 3 of its 5 packages, so nobody would say if an advisory named one of the others.',
    'The feed of advisories covers none of its 5 packages, so nobody would say if an advisory named one of them.',
    'The feed of advisories does not say which packages it covers, so nobody would say if an advisory named one of its 5 packages.',
    'The feed of advisories covers none of its 1 package, so nobody would say if an advisory named one of them.'
  ]);
  assert.deepEqual([model.verdictOf(uncovered({ covered: 3 })).label, model.holds(uncovered({ covered: 3 }))], ['Unknown', false], 'and it is not said to hold');
  assert.match(model.nextStep(uncovered({ covered: 3 }), ASSET).link.to, /dependencies\?repo=/, 'where each that was not compared is listed');
  /* A pass by a signature that does not count is not known to hold. It is never told as if it were only stated, and says whose it was, and what has to happen. */
  const doubted = (now, more) => read(claim({ ...by(more), state: 'unknown', because: [reason('signature_uncounted', { then: 'Release builder', now })] }))[0];
  for (const [now, more, says, step] of [
    ['revoked', REVOKED, 'It was signed with a key of Release builder that was taken back as of before it was received here, so whose word it is is not known.', /^Make the check again, have it signed by a key that is trusted for this repository, and add that here\.$/],
    ['unlisted', UNLISTED, 'It was signed with a key of Release builder that whoever runs this deployment does not name for this repository, or not for the time that it is of.', /^Make the check again, have it signed/],
    ['unsaid', UNSAID, 'For minutes nobody could read which builders are trusted, so whether the signature of Release builder counts is not known.', /^Whoever runs this deployment finds out why the file of trusted builders is not read\.$/]
  ]) {
    const one = doubted(now, more);
    assert.deepEqual([model.verdictOf(one).label, model.standingOf(one), model.holds(one)], ['Unknown', 'unknown', false], now);
    assert.equal(model.reasonText(one.because[0], one, when), says);
    assert.match(model.nextStep(one, ASSET).text, step);
    assert.equal(model.nextStep(one, ASSET).link, null);
  }
  for (const more of [{ of: null }, { name: 'node' }, { covered: -1 }, { covered: 'all' }]) {
    assert.equal(model.readAssurance(answer([claim({ ...SCANNED, state: 'unknown', because: [reason('not_covered', { of: 5, covered: 3, ...more })] })])), null, JSON.stringify(more));
  }
  const [late] = read(claim({ ...SCANNED, state: 'stale', because: [reason('revision_moved', { then: SHA, now: 'b'.repeat(40) }), reason('source_unread')] }));
  assert.match(model.nextStep(late, ASSET).text, /why the feed is not read, or not compared/);
  /* Of all repositories at once, a part that nobody observed is told without the record's own words where it has none. */
  const [bare] = read(claim({ state: 'unknown', restsOn: [], because: [reason('not_observed', { layer: 'deployed', kind: 'npm', name: 'node' })] }));
  assert.equal(model.reasonText(bare.because[0], bare, when), 'node, deployed, was not observed when this was checked.');
  const unfixed = read(claim({ state: 'stale', because: [{ ...AFFECTED, fixed: null }] }))[0];
  assert.match(model.reasonText(unfixed.because[0], unfixed, when), /No fixed version is known here\.$/);
  assert.match(model.nextStep(unfixed, ASSET).text, /a version of node that is not named/);
  /* What stands, and what another check took the place of, ask for nothing. */
  assert.equal(model.nextStep(read(claim())[0], ASSET), null);
  assert.equal(model.nextStep(read(claim({ state: 'replaced', because: [AFFECTED], replacedBy: 'c9' }))[0], ASSET), null);
  assert.match(model.nextStep(read(claim({ state: 'requalifying', because: [AFFECTED] }))[0], ASSET).text, /under way/);
  /* What a lockfile says is told as that, and not as what is installed. */
  const [locked] = read(claim({ ...SCANNED, state: 'stale', because: [reason('advisory_affects', { layer: 'resolved', kind: 'npm', name: 'lodash', then: '4.17.20', advisory: 'GHSA-node', fixed: null })] }));
  assert.match(model.reasonText(locked.because[0], locked, when), /^GHSA-node names lodash 4\.17\.20, as it was resolved, which it rests on\./);
  /* A range is declared from a version on, and not at it. There, and only there, a lockfile that is committed would say more. */
  const maybe = more => read(claim({ ...SCANNED, state: 'unknown', because: [reason('advisory_may_affect', { kind: 'npm', name: 'left-pad', then: '1.0.0', advisory: 'GHSA-node', ...more })] }))[0];
  const ranged = maybe({ layer: 'declared', ranged: true });
  assert.match(model.reasonText(ranged.because[0], ranged, when), /^GHSA-node may name left-pad, from 1\.0\.0 on as declared, which it rests on\./);
  assert.equal(model.nextStep(ranged, ASSET).text, 'Commit its lockfile, which says what that is resolved to, then scan again.');
  assert.doesNotMatch(model.nextStep(maybe({ layer: 'resolved' }), ASSET).text, /lockfile/);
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
  assert.deepEqual(model.tally(all), { holds: 1, stated: 1, signed: 0, failed: 1, failedStated: 1, failedSigned: 0, again: 1, unasked: 0, unknown: 1, all: 4 });
  const words = ({ stated, signed, failedStated, failedSigned }) => [stated, signed, failedStated, failedSigned];
  assert.deepEqual(words(model.tally(read(claim(SCANNED), { ...failed, ...SCANNED }))), [0, 0, 0, 0], 'what a scan came to is nobody\'s word');
  assert.deepEqual(words(model.tally(read(claim(by()), { ...failed, ...by() }))), [0, 1, 0, 1], 'and what somebody signed is counted as that alone');
  assert.deepEqual(words(model.tally(read({ ...failed, ...by(REVOKED) }))), [0, 0, 1, 0], 'a failure is stated where its signature counts no more');
  assert.deepEqual(model.inOrder(all).map(one => one.claimId), ['c2', 'c3', 'c4', 'c1']);
  const verdictOf = (claims, more = {}) => model.tallyVerdict(model.readAssurance(answer([], { assets: [repository(claims, more)] })).assets[0]);
  const verdict = (...claims) => verdictOf(claims).label;
  /* Nothing good is said of a repository that was not asked about, or of which not all is here; what is wrong already is said all the same. */
  const waiting = claim({ state: null, since: null });
  assert.equal(verdictOf([waiting], { asked: false }).label, 'Pending reassessment');
  assert.equal(verdictOf([], { asked: false }).label, 'Pending reassessment');
  assert.equal(verdictOf([waiting, stale], { asked: false }).label, '1 requires requalification');
  const scanned = claim({ ...SCANNED, claimId: 'c7', key: 'scan.code' });
  assert.equal(verdictOf([scanned], { truncated: true }).label, '1 current, not all are listed');
  assert.equal(verdictOf([claim()], { truncated: true }).label, '1 current, author-stated, not all are listed');
  /* Of one repository the replaced are told too, after all others: where one of them is, only older ones are left out. */
  assert.equal(verdictOf([scanned, gone], { truncated: true }).label, 'Current');
  for (const more of [{ asked: false }, { truncated: true }]) assert.notEqual(verdictOf(more.asked === false ? [waiting] : [scanned], more).look.tone, 'good', JSON.stringify(more));
  assert.equal(verdict(claim(), failed, unsure, stale), '1 requires requalification');
  assert.equal(verdict(claim(), failed, unsure), '1 failed, author-stated');
  const found = claim({ ...SCANNED, claimId: 'c9', key: 'scan.code', outcome: 'fail' });
  assert.equal(verdict(claim(), found), '1 failed');
  assert.equal(verdict(claim(), failed, found), '2 failed, 1 author-stated');
  assert.equal(verdict(claim(), unsure), '1 unknown');
  /* All is well only where this service checked all of it: what records say is counted, and said to be that. */
  const packages = claim({ ...SCANNED, claimId: 'c8', key: 'scan.packages' });
  const told = (...claims) => { const { label, look } = verdictOf(claims); return [label, look.tone]; };
  assert.deepEqual(told(scanned, packages), ['All 2 current', 'good']);
  assert.deepEqual(told(scanned), ['Current', 'good']);
  assert.deepEqual(told(claim()), ['Current, author-stated', 'neutral']);
  assert.deepEqual(told(claim(), claim({ claimId: 'c6', key: 'e' })), ['All 2 current, author-stated', 'neutral']);
  assert.deepEqual(told(scanned, packages, claim()), ['All 3 current, 1 author-stated', 'neutral']);
  /* What somebody signed is said to be that, and the mark of all is of the least sure of them. */
  const signed = claim({ ...by(), claimId: 'c10', key: 'f' });
  assert.deepEqual(told(signed), ['Current, signed', 'info']);
  assert.deepEqual(told(scanned, signed), ['All 2 current, 1 signed', 'info']);
  assert.deepEqual(told(scanned, signed, claim()), ['All 3 current, 1 signed, 1 author-stated', 'neutral']);
  assert.equal(verdict(claim(), failed, { ...failed, ...by(), claimId: 'c11' }), '2 failed, 1 signed, 1 author-stated');
  /* Nor where the packages of its latest scan are still to be compared with the feed, whether or not a result of its own says so. */
  const waits = { uncompared: true };
  const { label: uncompared, look: unsaid } = verdictOf([scanned, packages], waits);
  assert.deepEqual([uncompared, unsaid.tone], ['2 current, packages not compared yet', 'neutral'], 'what is not known has no severity, and wears the tone of none');
  assert.equal(verdictOf([scanned], waits).label, '1 current, packages not compared yet');
  assert.equal(verdictOf([scanned, claim()], waits).label, '2 current, 1 author-stated, packages not compared yet');
  assert.deepEqual([verdictOf([scanned, stale], waits).label, verdictOf([scanned, waiting], waits).label, verdictOf([], waits).label], ['1 requires requalification', 'Pending reassessment', 'Nothing checked']);
  assert.equal(verdict(), 'Nothing checked');
  assert.equal(verdict(claim({ outcome: 'unknown' })), '1 unknown', 'a check that could not say is not one that holds');
}

/* What became of a result begins with its first change. Where some were left out, or all of them, that is said. */
{
  const change = seq => ({ seq, at: '2026-12-21T11:00:05Z', state: 'current', because: [], replacedBy: null });
  const cut = (state, ...seqs) => model.isHistoryCut({ state, changes: seqs.map(change) });
  assert.deepEqual([cut('current', 2, 1), cut('current', 3, 2), cut('stale'), cut(null)], [false, true, true, false]);
}

/* The page asks again while something is about to be known, and says so where the service has not been able to ask for minutes. */
{
  const told = '2026-12-21T11:00:05.000Z';
  const later = ms => new Date(Date.parse(told) + ms).toISOString();
  assert.equal(model.overdueText(null, told), null, 'nothing is late that was asked about');
  assert.equal(model.overdueText(told, null), null);
  assert.equal(model.overdueText(told, told), null, 'while nobody reads, nothing is known of the service');
  assert.equal(model.overdueText(told, later(299_000)), null, 'seconds are no delay');
  assert.match(model.overdueText(told, later(301_000)), /has changed, and for minutes .*none is said to hold\.$/);
  /* The details are read again for whatever else is said of a result, and not for the same said once more. */
  const base = repository([claim()]);
  const others = [{ asked: false }, { reviewedAt: '2026-12-21T11:00:06Z' }, { claims: [claim({ state: 'stale' })] }, { claims: [claim(), claim({ claimId: 'c2' })] }];
  assert.equal(model.asOf(base), model.asOf(structuredClone(base)));
  for (const more of others) assert.notEqual(model.asOf({ ...base, ...more }), model.asOf(base), JSON.stringify(more));
  const open = (claims, more, feed = { lookedAt: true }) => model.isOpen(repository(claims, more), feed);
  assert.deepEqual([open([claim()]), open([claim()], { asked: false }), open([claim({ state: null })]), open([claim({ state: 'requalifying', because: [AFFECTED] })])], [false, true, true, true]);
  /* Packages are compared only where the feed is read, and of a repository that may be. Nothing is about to be known of any other. */
  const waits = { uncompared: true };
  assert.deepEqual([open([claim()], waits), open([claim()], { ...waits, access: false }), open([claim()], waits, { lookedAt: false }), open([claim()], waits, null)], [true, false, false, false]);
}

/* The build in four layers, never one for another: a layer nobody named is not stated, and one nobody looked at is not observed. */
{
  const [asset] = model.readAssurance(answer([claim()])).assets;
  const [row] = model.partRows([...asset.parts, { ...asset.parts[0], kind: 'toolchain', name: 'node' }]);
  assert.deepEqual(model.LAYERS.map(layer => model.partText(row.layers[layer])), ['Not stated', 'Not stated', '26.15.0', 'Not observed']);
  assert.equal(model.partRows([...asset.parts, { ...asset.parts[0], kind: 'toolchain', name: 'node' }]).length, 2, 'the same name of another kind is another part');
  /* What is told of one layer alone fills no other: a version that a lockfile resolved was not seen installed, and one that was installed was not seen deployed. */
  for (const [at, layer] of model.LAYERS.entries()) {
    const [only] = model.partRows([part(layer, '1.2.3')]);
    assert.deepEqual(model.LAYERS.map(one => model.partText(only.layers[one])), model.LAYERS.map((_, place) => (place === at ? '1.2.3' : 'Not stated')), layer);
  }
  /* One part, however each layer spells it. */
  const spelt = [part('declared', '6.0.1', { kind: 'pypi', name: 'Py.YAML', part: 'py-yaml' }), part('installed', '6.0.2', { kind: 'pypi', name: 'py-yaml', part: 'py-yaml' })];
  const [yaml, ...more] = model.partRows(spelt);
  assert.deepEqual([yaml.layers.declared.version, yaml.layers.installed.version, more.length], ['6.0.1', '6.0.2', 0]);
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
  /* One in an envelope is longer, by as much as the envelope takes, and no more. */
  const around = payload => JSON.stringify({ payloadType: 'application/vnd.in-toto+json', payload, signatures: [] });
  const envelope = length => around('A'.repeat(length - around('').length));
  assert.equal(model.readFile(envelope(65_536)).document.signatures.length, 0);
  assert.match(model.readFile(envelope(65_537)).problem, /longer than 64 KiB/);
}

/* All of a workspace's results at once (NX-8, ADR-128): each counted once, a record's word apart from this service's, and what asks for something first. */
{
  const { STANDINGS, byUrgency, countedText, standingNamed, standingOf, standingText, standings } = model;
  const [stale, waiting, failed, unasked, unsure, stated, held, replaced, signed] = read(
    claim({ claimId: 'a', state: 'stale', because: [AFFECTED] }), claim({ claimId: 'b', state: 'requalifying', because: [AFFECTED] }), claim({ claimId: 'c', outcome: 'fail' }),
    claim({ claimId: 'd', state: null, since: null }), claim({ claimId: 'e', state: 'unknown', because: [reason('source_missing')] }), claim({ claimId: 'f' }),
    claim({ claimId: 'g', ...SCANNED }), claim({ claimId: 'h', state: 'replaced', replacedBy: 'a' }), claim({ claimId: 's', ...by() })
  );
  assert.deepEqual([stale, waiting, failed, unasked, unsure, stated, held, replaced, signed].map(standingOf), ['again', 'again', 'failed', 'unknown', 'unknown', 'stated', 'holds', null, 'signed']);
  const all = [{ claims: [stale, waiting, held] }, { claims: [failed, unasked, unsure, stated, replaced] }];
  assert.deepEqual(standings(all).map(({ key, count }) => [key, count]), [['again', 2], ['failed', 1], ['unknown', 2], ['stated', 1], ['signed', 0], ['holds', 1]]);
  assert.deepEqual(standings([{ claims: [signed] }]).find(({ count }) => count), { key: 'signed', label: 'Signed', look: model.SIGNED, isUnsure: false, count: 1 });
  assert.deepEqual(standings([]).map(({ count }) => count), STANDINGS.map(() => 0), 'and a state that none is in keeps its place');
  const looks = Object.fromEntries(standings(all).map(({ key, look: { tone, glyph } }) => [key, `${tone} ${glyph}`]));
  assert.equal(new Set(Object.values(looks)).size, STANDINGS.length, 'no two look alike');
  assert.deepEqual([looks.holds, looks.signed, looks.stated], ['good check', 'info key', 'neutral dot'], 'what a record says never wears the mark of what was checked here');
  assert.deepEqual(standings(all).filter(({ isUnsure }) => isUnsure).map(({ key }) => key), ['unknown']);
  assert.equal(standingText(all), '2 of 7 results are current, 1 of them author-stated; 1 pending reassessment.');
  /* What is being asked about is not said to stand, and not that it does not. */
  assert.equal(standingText([{ claims: [unasked] }]), 'The only result is pending reassessment.');
  assert.match(standingText([{ claims: [unasked, { ...unasked, claimId: 'i' }, replaced] }]), /^All 2 results are pending reassessment\.$/);
  /* What was checked of a repository that was given up is in no figure, and that it is there is said. */
  const [kept, left] = [{ claims: [held, stale], counted: true }, { claims: [held], counted: false }];
  assert.equal(countedText([kept]), standingText([kept]));
  assert.equal(countedText([kept, left]), '1 of 2 results is current. 1 repository is no longer selected or listed: what was checked of it is kept below, and is not counted.');
  assert.equal(countedText([left, left]), '2 repositories are no longer selected or listed: what was checked of them is kept below, and is not counted.');
  assert.equal(countedText([kept, left], true), '1 of 2 results is current. 1 repository is no longer selected or listed: what was checked of it is not shown while a kind is chosen, and is not counted.');
  assert.match(countedText([{ claims: [replaced], counted: true }, left]), /^No repository that is selected and listed now has a result yet\. 1 repository is no longer /, 'there are results, though none is counted');
  assert.equal(countedText([]), standingText([]));
  assert.equal(standingText([{ claims: [stated] }]), 'The only result is current, author-stated.');
  assert.equal(standingText([{ claims: [signed] }]), 'The only result is current, signed by a trusted builder.');
  assert.equal(standingText([{ claims: [signed, { ...signed, claimId: 't' }] }]), '2 of 2 results are current, signed by a trusted builder.');
  assert.equal(standingText([{ claims: [signed, held, stated, stale] }]), '3 of 4 results are current, 1 of them signed by a trusted builder and 1 of them author-stated.');
  assert.equal(standingText([{ claims: [held, stale] }]), '1 of 2 results is current.');
  assert.equal(standingText([{ claims: [failed, stale] }]), 'None of 2 results is current.');
  assert.equal(standingText([{ claims: [stale, replaced] }]), 'The only result is not current.', 'one that was replaced is not counted');
  assert.equal(standingText([{ claims: [replaced] }]), standingText([]), 'nor is there anything to rely on where all were');
  const named = (fullName, claims) => ({ fullName, claims });
  assert.deepEqual(byUrgency([named('z/none', []), named('b/holds', [held]), named('a/holds', [held]), named('y/fails', [held, failed]), named('x/again', [held, stale])]).map(({ fullName }) => fullName),
    ['x/again', 'y/fails', 'a/holds', 'b/holds', 'z/none']);
  assert.deepEqual(['?state=again', '?repo=x&state=stated', '?state=signed', '?state=toString', '?state=AGAIN', ''].map(standingNamed), ['again', 'stated', 'signed', null, null, null]);
}

/* ---- A row: why in one line, and what is next in a few words ---- */
{
  const { whyText, nextStep } = model;
  const reason = over => ({ why: 'advisory_affects', layer: 'resolved', kind: 'npm', name: 'lodash', then: '4.17.20', now: null, advisory: 'GHSA-a', fixed: '4.17.21', foundIn: null, ranged: false, covered: null, of: null, ...over });
  const whys = ['access_ended', 'advisory_affects', 'component_changed', 'revision_moved', 'engine_changed', 'policy_revoked', 'signature_uncounted', 'advisory_gone', 'aged', 'push_told', 'branch_changed', 'advisory_may_affect',
    'not_observed', 'rules_unsaid', 'source_missing', 'source_unread', 'source_old', 'not_covered'];
  const said = whys.map(why => whyText({ state: 'stale', outcome: 'pass', because: [reason({ why, now: 'c'.repeat(40) })] }));
  assert.equal(new Set(said).size, whys.length, 'no two reasons are told alike');
  for (const one of said) assert.doesNotMatch(one, /undefined|null|reach|exploit/, one);
  assert.equal(whyText({ state: 'stale', outcome: 'pass', because: [reason(), reason({ why: 'aged' })] }), 'GHSA-a names lodash 4.17.20, and 1 more', 'the others are counted, and stand under it');
  assert.equal(whyText({ state: 'stale', outcome: 'pass', because: [reason({ why: 'advisory_may_affect', ranged: true })] }), 'GHSA-a may name lodash from 4.17.20');
  assert.match(whyText({ state: null, outcome: 'pass', because: [] }), /^Not asked about since/);
  assert.match(whyText({ state: 'current', outcome: 'pass', because: [] }), /is known to have changed$/, 'never that nothing did');
  assert.match(whyText({ state: 'current', outcome: 'fail', because: [] }), /failed at this commit/);
  /* What is next never says less than who has to do it, and leads where the sentence does. */
  const step = (why, over = {}, scanId = 's') => nextStep({ state: 'stale', outcome: 'pass', scanId, record: null, because: [reason({ why, ...over })] }, 'asset');
  assert.deepEqual([step('advisory_affects').short, step('advisory_affects', { fixed: null }).short, step('revision_moved').short, step('aged', {}, null).short, step('source_missing').short],
    ['Move to 4.17.21', 'Change the version', 'Scan again', 'Add a new record', 'For the operator']);
  assert.equal(step('source_missing').link, null);
}

/* An investigation is offered of what a scan, a builder or an author says, and not of what only a taken-back key does. */
{
  const of = standing => model.isFollowed({ record: { signature: { standing } } });
  assert.deepEqual([model.isFollowed({ record: null }), model.isFollowed({ record: { signature: null } }), of('trusted'), of('unlisted'), of('unsaid'), of('revoked')], [true, true, true, true, true, false]);
}

console.log('assurance model tests passed');
