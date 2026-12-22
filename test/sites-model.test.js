'use strict';

/*
 * Domains & sites (ADR-119), the page's pure model: what it reads of the plane's answers, strictly; the plain sentence
 * each refusal gets; the proof each kind of site allows; the policy form held to the plane's bounds before it is sent;
 * findings in the order a reader needs them; and nothing read as clean that was not read. The fixture is the plane's
 * own form (test/fixtures/sites/sites.json).
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const m = require('../apps/web/src/features/sites/sites-model.ts');
const fixture = require('./fixtures/sites/sites.json');

const sites = m.readSites(fixture);
assert.ok(sites, 'the fixture reads');
const [proven, pending] = sites;
const [raw] = fixture.sites;

/* ---- Readers: the plane's form, or nothing ---- */
assert.equal(sites.length, 2);
assert.equal(proven.policy.classes.length, 3);
assert.deepEqual([pending.observations, pending.findings], [[], []]);
assert.deepEqual(m.readSite({ site: raw }), proven);
assert.deepEqual(m.readSite({ verdict: 'verified', site: raw }), proven, 'a verify answer carries the site');
const { observations: _o, findings: _f, unjudged: _u, checks: _k, challenge: _c, ...bare } = raw;
assert.deepEqual(m.readSiteRecord(bare)?.observations, [], 'absent observations are none recorded');
assert.deepEqual(m.readSiteRecord(bare)?.findings, [], 'and absent findings none judged');
assert.deepEqual([m.readSiteRecord(bare)?.unjudged, m.readSiteRecord(bare)?.checks, m.readSiteRecord(bare)?.challenge], [[], [], null],
  'and nothing said not judged, no standing of a check, and no challenge open');
const partly = { ...raw, unjudged: [{ class: 'security_headers', reason: 'home_page_status' }], challenge: { method: 'dns_txt', expiresAt: '2026-12-23T10:00:00Z' } };
assert.deepEqual([m.readSiteRecord(partly)?.unjudged, m.readSiteRecord(partly)?.challenge], [partly.unjudged, partly.challenge]);
const [finding] = raw.findings;
const [observation] = raw.observations;
const [standing] = raw.checks;
for (const [what, change] of [
  ['an observation with no identity', { observations: [{ ...observation, observationId: undefined }] }], ['a finding with no identity', { findings: [{ ...finding, findingId: '' }] }],
  ['a finding of no observation', { findings: [{ ...finding, observationId: null }] }], ['checks that are no list', { checks: {} }],
  ['a check not current for no reason', { checks: [{ ...standing, current: false, reason: null }] }], ['a check current and not', { checks: [{ ...standing, reason: 'aged' }] }],
  ['a check of a class the plane has not', { checks: [{ ...standing, class: 'ports' }] }], ['a check that does not say if it is due', { checks: [{ ...standing, due: undefined }] }],
  ['a try in a state the plane has not', { checks: [{ ...standing, lastAttempt: { ...standing.lastAttempt, state: 'lost' } }] }],
  ['a try that does not say when it ended', { checks: [{ ...standing, lastAttempt: { observationId: 'o', state: 'stale', admittedAt: 'x' } }] }],
  ['an unknown kind', { kind: 'url' }], ['an unknown state', { state: 'active' }], ['a negative epoch', { epoch: -1 }],
  ['an empty target', { target: '' }], ['a time that is no text', { verifiedAt: 7 }],
  ['a class no policy names', { policy: { ...raw.policy, classes: ['port_scan'] } }], ['an expiry that is no flag', { policy: { ...raw.policy, expired: 'no' } }],
  ['a policy that does not say if it is read on its own', { policy: { ...raw.policy, scheduled: undefined } }], ['a site that does not say if it is suspended', { suspended: undefined }],
  ['a site that does not say what is read of it', { reads: undefined }], ['a read of no kind the plane has', { reads: ['control_proof', 'ports'] }],
  ['a try that does not say who made it', { checks: [{ ...standing, lastAttempt: { ...standing.lastAttempt, scheduled: undefined } }] }],
  ['observations that are no list', { observations: {} }], ['an observation without a result', { observations: [{ class: 'tls_certificate', observedAt: 'x', result: null }] }],
  ['a severity the plane has not', { findings: [{ ...finding, severity: 'critical' }] }], ['a class the plane has not', { findings: [{ ...finding, class: 'ports' }] }],
  ['a check not judged for no reason', { unjudged: [{ class: 'tls_certificate' }] }], ['an open challenge of no method', { challenge: { method: 'email', expiresAt: 'x' } }],
  ['an open challenge that never ends', { challenge: { method: 'dns_txt' } }]
]) {
  assert.equal(m.readSites({ sites: [{ ...raw, ...change }] }), null, what);
}
for (const body of [{}, { sites: 'x' }, null, undefined, []]) assert.equal(m.readSites(body), null, JSON.stringify(body));
/* The page's list also says whether this deployment reads sites; one that does not say is not guessed at. */
for (const checks of ['on', 'off']) assert.deepEqual(m.readSiteList({ checks, sites: [] }), { checks, sites: [] });
for (const body of [{ sites: [] }, { checks: true, sites: [] }, { checks: 'on' }, { checks: 'on', sites: [{}] }, null]) {
  assert.equal(m.readSiteList(body), null, JSON.stringify(body));
}

const record = { challengeId: 'c1', method: 'dns_txt', expiresAt: '2026-12-21T09:00:00Z', instructions: { name: '_nebulavisory-challenge.example-fixture.com', value: 'nv1=c1.tok' } };
const file = { challengeId: 'c2', method: 'https_well_known', expiresAt: '2026-12-21T09:00:00Z', instructions: { url: 'https://h.example-fixture.com/.well-known/nebulavisory-verification/c2', body: 'tok' } };
assert.deepEqual(m.readChallenge(record)?.instructions, record.instructions);
assert.deepEqual(m.readChallenge(file)?.instructions, file.instructions);
for (const broken of [
  { ...record, instructions: file.instructions }, { ...file, instructions: record.instructions }, { ...record, method: 'email' },
  { challengeId: 'c1', method: 'dns_txt', instructions: record.instructions }
]) {
  assert.equal(m.readChallenge(broken), null, JSON.stringify(broken));
}
assert.deepEqual(m.readObserved({ observationId: 'o1', class: 'tls_certificate', state: 'recorded', result: { subject: 'x' } })?.result, { subject: 'x' });
assert.equal(m.readObserved({ observationId: 'o1', class: 'tls_certificate', state: 'unavailable', result: null })?.result, null);
for (const broken of [
  { observationId: 'o1', class: 'tls_certificate', state: 'recorded', result: null }, { observationId: 'o1', class: 'tls_certificate', state: 'pending' },
  { observationId: 'o1', class: 'x', state: 'unavailable' }
]) {
  assert.equal(m.readObserved(broken), null, JSON.stringify(broken));
}

/* ---- A check's history: every try with what came of it, a page at a time ---- */
const past = { ...standing.lastAttempt, class: 'tls_certificate', policyId: 'p', epoch: 2, result: { subject: 'x' }, findings: [finding], unjudged: [] };
const failedTry = { ...past, observationId: 'o2', state: 'unavailable', result: null, findings: [] };
const page = m.readHistory({ observations: [past, failedTry], nextCursor: 'c' });
assert.deepEqual([page?.attempts.map(one => [one.observationId, one.state, one.findings.length]), page?.nextCursor], [[[past.observationId, 'recorded', 1], ['o2', 'unavailable', 0]], 'c']);
assert.deepEqual(m.readHistory({ observations: [], nextCursor: null }), { attempts: [], nextCursor: null });
for (const [what, body] of [
  ['no list', { nextCursor: null }], ['no word on what follows', { observations: [] }], ['a read kept without what was read', { observations: [{ ...past, result: null }], nextCursor: null }],
  ['a result of a try that read nothing', { observations: [{ ...failedTry, result: {} }], nextCursor: null }]
]) assert.equal(m.readHistory(body), null, what);
assert.equal(m.historyPath('a/b', 'tls_certificate'), '/api/assets/v1/sites/a%2Fb/observations?class=tls_certificate&limit=10');
assert.equal(m.historyPath('x', 'dns_email_policy', '1_a'), '/api/assets/v1/sites/x/observations?class=dns_email_policy&limit=10&before=1_a');

/* ---- Every refusal the routes answer has its own plain sentence; anything else one fallback ---- */
const CODES = ['SITE_REQUEST_INVALID', 'SITE_TARGET_EMPTY', 'SITE_TARGET_TOO_LONG', 'SITE_TARGET_USERINFO', 'SITE_TARGET_PATH',
  'SITE_TARGET_IP_LITERAL', 'SITE_TARGET_PORT', 'SITE_TARGET_WILDCARD', 'SITE_TARGET_TRAILING_DOT', 'SITE_TARGET_CHARACTER',
  'SITE_TARGET_LABEL_LENGTH', 'SITE_TARGET_HYPHEN', 'SITE_TARGET_SINGLE_LABEL', 'SITE_TARGET_TOP_LEVEL', 'SITE_TARGET_RESERVED',
  'SITE_TARGET_LAB_ONLY', 'SITE_METHOD_UNFIT', 'SITE_POLICY_TERMS', 'SITE_EXISTS', 'SITE_NOT_VERIFIED', 'SITE_TICKET_USED',
  'SITE_OBSERVATION_STALE', 'SITE_CHALLENGE_REQUIRED', 'SITE_OBSERVATION_SITE_REMOVED', 'SITE_OBSERVATION_NOT_VERIFIED',
  'SITE_OBSERVATION_PROOF_EXPIRED', 'SITE_OBSERVATION_NO_POLICY', 'SITE_OBSERVATION_POLICY_EXPIRED', 'SITE_VERIFICATION_ABSENT',
  'SITE_VERIFICATION_MISMATCH', 'SITE_VERIFICATION_EXPIRED', 'SITE_VERIFICATION_CONSUMED', 'SITE_VERIFICATION_WRONG_TARGET',
  'SITE_OBSERVATION_SCOPE_EXPANSION', 'SITE_OBSERVATION_CLASS_NOT_ALLOWED', 'ASSET_OWNER_ONLY', 'SITE_OBSERVATION_TOO_SOON',
  'SITE_OBSERVATION_BUDGET_SPENT', 'SITE_VERIFICATION_UNAVAILABLE', 'ACCOUNT_SIGNED_OUT', 'ACCOUNT_REVERIFY', 'ASSET_NOT_FOUND',
  'ASSETS_UNAVAILABLE', 'SITE_CHECKS_OFF', 'SITE_LIMIT', 'SITE_DAILY_LIMIT', 'SITE_VERIFICATION_UNDER_WAY', 'SITE_VERIFICATION_LIMIT',
  'SITE_READS_UNDER_WAY', 'SITE_READ_LIMIT', 'SITE_SUSPENDED'];
assert.deepEqual([...m.REFUSAL_CODES].sort(), [...CODES].sort(), 'every code the routes answer, and no other');
const said = CODES.map(code => m.refusalText({ status: 409, body: { code, error: 'the server\'s words', correlationId: 'nvx-00000000000000ff' } }));
assert.equal(new Set(said).size, CODES.length, 'each code its own sentence');
for (const sentence of said) {
  assert.ok(sentence.length > 10, sentence);
  assert.doesNotMatch(sentence, /status|the server's words|nvx-/, 'the page\'s words, not the status, the server\'s or the reference');
}
const sentenceOf = code => m.refusalText({ status: 409, body: { code } });
/*
 * A challenge stays open until it is proven, twenty reads prove nothing, or it expires (nv_authority::site Verdict::ends):
 * a read that proves nothing sends the reader back to what they published, and a verdict that ends it to a new one.
 */
const site = fs.readFileSync(path.join(__dirname, '..', 'native', 'crates', 'nv-authority', 'src', 'site.rs'), 'utf8');
const [, mostReads] = /MAX_CHALLENGE_READS: i32 = (\d+);/.exec(site) ?? [];
assert.equal(mostReads, '20');
for (const code of ['SITE_VERIFICATION_ABSENT', 'SITE_VERIFICATION_MISMATCH', 'SITE_VERIFICATION_UNAVAILABLE']) {
  assert.match(sentenceOf(code), /verify again/, code);
  assert.match(sentenceOf(code), /read twenty times in all/, code);
  assert.doesNotMatch(sentenceOf(code), /issue a new/i, code);
}
for (const code of ['SITE_VERIFICATION_EXPIRED', 'SITE_VERIFICATION_CONSUMED', 'SITE_VERIFICATION_WRONG_TARGET']) {
  assert.match(sentenceOf(code), /issue a new challenge/i, code);
}
const [, mostSites] = /MAX_LIVE_SITES: i64 = (\d+);/.exec(site) ?? [];
assert.ok(sentenceOf('SITE_LIMIT').includes(` ${mostSites} sites`), 'the cap the plane keeps');
assert.match(sentenceOf('SITE_VERIFICATION_LIMIT'), /Issuing a new challenge does not change this/, 'a limit no new challenge resets');
assert.match(sentenceOf('SITE_DAILY_LIMIT'), /still revoke a policy or remove a site/, 'a limit never keeps an owner from stopping');
assert.match(sentenceOf('SITE_OBSERVATION_TOO_SOON'), /a try counts whether or not it could be read/);
assert.doesNotMatch(sentenceOf('SITE_OBSERVATION_BUDGET_SPENT'), /today|tomorrow/i, 'the budget is of any 24 hours, not of a day');
assert.match(sentenceOf('ASSETS_UNAVAILABLE'), /not known whether anything changed/, 'an outage does not say what it cannot know');
/* The value shown once stays shown while its challenge is the one open, and goes when it ended or another replaced it. */
const shownOnce = m.readChallenge(record);
const holding = challenge => ({ ...pending, challenge });
assert.equal(m.stillOpen(holding({ method: 'dns_txt', expiresAt: record.expiresAt }), shownOnce), true);
for (const other of [null, { method: 'https_well_known', expiresAt: record.expiresAt }, { method: 'dns_txt', expiresAt: '2026-12-22T09:00:00Z' }]) {
  assert.equal(m.stillOpen(holding(other), shownOnce), false, JSON.stringify(other));
}
assert.match(m.CHECKS_OFF, /control of it cannot be proven/);
assert.match(m.CHECKS_OFF, /Publish nothing/);
assert.equal(m.refusalText({ status: 500, body: { code: 'SOMETHING_NEW', correlationId: 'nvx-00000000000000ff' } }),
  'The request was not completed (status 500), so nothing is known to have changed. Try again. Support reference: nvx-00000000000000ff.');
assert.equal(m.refusalText({ status: 502, body: null }), 'The request was not completed (status 502), so nothing is known to have changed. Try again.');
assert.match(m.refusalText({ status: 400, body: { code: 'toString' } }), /^The request was not completed \(status 400\)/, 'own keys only');

/* ---- A domain is proven by DNS only; a host by DNS or a file ---- */
assert.deepEqual([...m.methodsFor('domain')], ['dns_txt']);
assert.deepEqual([...m.methodsFor('host')], ['dns_txt', 'https_well_known']);
assert.equal(m.methodLabel('dns_txt'), 'DNS TXT record');
assert.equal(m.methodLabel('carrier_pigeon'), 'carrier_pigeon');
assert.match(m.KIND_HELP.domain, /DNS TXT record/);

/* ---- The policy form, held to the plane's bounds before it leaves ---- */
assert.deepEqual(m.checkPolicy(m.POLICY_DEFAULTS), { ok: false, problems: { classes: 'Choose at least one check.' } }, 'no check is approved that the owner did not choose');
assert.deepEqual(m.checkPolicy({ ...m.POLICY_DEFAULTS, classes: [...m.CLASSES].reverse() }), {
  ok: true, body: { classes: ['tls_certificate', 'dns_email_policy', 'security_headers'], intervalSeconds: 86400, dailyBudget: 3, lifetimeSeconds: 2592000, scheduled: false }
});
assert.deepEqual(m.checkPolicy({ classes: ['security_headers', 'tls_certificate'], intervalHours: '1', dailyBudget: '1', lifetimeDays: '1', scheduled: false }), {
  ok: true, body: { classes: ['tls_certificate', 'security_headers'], intervalSeconds: 3600, dailyBudget: 1, lifetimeSeconds: 86400, scheduled: false }
}, 'at the lower bounds, and the classes in their own order');
assert.deepEqual(m.checkPolicy({ classes: ['dns_email_policy'], intervalHours: '168', dailyBudget: '24', lifetimeDays: '90', scheduled: true }), {
  ok: true, body: { classes: ['dns_email_policy'], intervalSeconds: 604800, dailyBudget: 24, lifetimeSeconds: 7776000, scheduled: true }
}, 'at the upper bounds: a week, 24 a day, 90 days');
for (const [field, outside, sentence] of [
  ['intervalHours', ['0', '169'], 'Enter a whole number from 1 to 168.'], ['dailyBudget', ['0', '25'], 'Enter a whole number from 1 to 24.'],
  ['lifetimeDays', ['0', '91'], 'Enter a whole number from 1 to 90.']
]) {
  for (const value of [...outside, '', '1.5', '-1', '1e3', ' 3', '0x10']) {
    const checked = m.checkPolicy({ ...m.POLICY_DEFAULTS, [field]: value });
    assert.equal(checked.ok, false, `${field} ${JSON.stringify(value)}`);
    assert.equal(checked.problems[field], sentence);
  }
}
const all = m.checkPolicy({ classes: [], intervalHours: '0', dailyBudget: '25', lifetimeDays: '91' });
assert.deepEqual(Object.keys(all.problems).sort(), ['classes', 'dailyBudget', 'intervalHours', 'lifetimeDays']);
assert.equal(all.problems.classes, 'Choose at least one check.');
assert.deepEqual([3600, 7200, 86400, 172800, 5400].map(m.intervalText), ['every hour', 'every 2 hours', 'every day', 'every 2 days', 'every 5400 seconds']);
assert.equal(m.termsText(proven.policy), 'TLS certificate, DNS email policy, Security headers: each at most every day, and at most 3 observations in any 24 hours in all. Read only when you choose Observe now.');
assert.match(m.termsText({ ...proven.policy, scheduled: true }), /Read on its own as often as that, and when you choose Observe now\.$/);
assert.deepEqual([...m.allowedClasses(proven)], ['tls_certificate', 'dns_email_policy', 'security_headers']);
assert.deepEqual([...m.allowedClasses({ ...proven, suspended: true })], [], 'one an operator suspended is not read, whatever its policy says');
assert.deepEqual([...m.allowedClasses({ ...proven, reads: ['control_proof', 'tls_certificate'] })], ['tls_certificate'], 'nor is a check this deployment does not read');
/* Where a site can be proven, and where anything of it is read. */
for (const [change, can, read] of [[{}, true, true], [{ suspended: true }, false, false], [{ reads: [] }, false, false], [{ reads: ['tls_certificate'] }, false, true], [{ state: 'removed' }, false, true]]) {
  assert.deepEqual([m.provable({ ...proven, ...change }), m.isRead({ ...proven, ...change })], [can, read], JSON.stringify(change));
}
/* A proof goes on only while it stands under a policy read on its own, and the page says from when it cannot. */
const alone = { ...proven, policy: { ...proven.policy, scheduled: true }, provenAt: '2026-12-20T08:10:00Z', verifiedAt: '2027-01-14T08:10:00Z' };
assert.match(m.proofText(alone, at => at), /the proof goes on if it is still there\. From 2027-03-20T08:10:00\.000Z you prove control again\.$/, 'counted from the owner\'s own answer');
/* At its ninetieth day the plane carries it no further, so neither does the page: the last block of a proof says it ends. */
const lastBlock = { verifiedUntil: '2027-03-20T08:10:00Z' };
for (const change of [{ state: 'expired' }, { suspended: true }, { reads: [] }, { policy: proven.policy }, { policy: { ...alone.policy, expired: true } }, { policy: null }, lastBlock, { provenAt: null }]) {
  assert.equal(m.proofText({ ...alone, ...change }, at => at), m.PROOF_LASTS, JSON.stringify(change));
}
/* Where a site is on its way, as its record has it; one step at most is the next, and none is done that is not. */
{
  const at = Date.parse('2026-12-21T00:00:00Z');
  const states = (change, now = at, reading = true) => m.siteSteps({ ...proven, ...change }, now, reading).map(step => step.state);
  const unread = { observations: [], findings: [], checks: proven.checks.map(one => ({ ...one, current: false, reason: 'never_read', lastAttempt: null })) };
  const late = Date.parse(proven.verifiedUntil) - 3_600_000;
  const watched = { ...proven.policy, scheduled: true };
  for (const [what, got, wanted] of [
    ['read and current', states({}), ['done', 'done', 'done', 'done']],
    ['never proven', states({ state: 'pending', policy: null, ...unread }), ['done', 'current', 'upcoming', 'upcoming']],
    ['proven, nothing approved', states({ policy: null, ...unread }), ['done', 'done', 'current', 'upcoming']],
    ['approved, nothing read', states(unread), ['done', 'done', 'done', 'current']],
    ['a policy that ended', states({ policy: { ...proven.policy, expired: true } }), ['done', 'done', 'attention', 'upcoming']],
    ['a proof that ended, its policy standing', states({ state: 'expired' }), ['done', 'attention', 'done', 'upcoming']],
    ['a proof that ended, and its policy', states({ state: 'expired', policy: { ...proven.policy, expired: true } }), ['done', 'attention', 'upcoming', 'upcoming']],
    ['a proof in its last block, whatever its policy', states({ ...alone, ...lastBlock }, Date.parse(lastBlock.verifiedUntil) - 3_600_000), ['done', 'attention', 'done', 'done']],
    ['approved for more than is read here', states({ reads: ['control_proof', 'tls_certificate'] }), ['done', 'done', 'done', 'unavailable']],
    ['a proof about to end', states({}, late), ['done', 'attention', 'done', 'done']],
    ['a proof about to end that goes on', states({ policy: watched }, late), ['done', 'done', 'done', 'done']],
    ['suspended', states({ state: 'pending', policy: null, suspended: true }), ['done', 'unavailable', 'upcoming', 'upcoming']],
    ['a deployment that reads nothing', states({}, at, false), ['done', 'done', 'done', 'unavailable']]
  ]) assert.deepEqual(got, wanted, what);
  assert.deepEqual([{}, { state: 'pending' }, { state: 'expired' }, { state: 'removed' }].map(change => m.needsProof({ ...proven, ...change }, at)), [false, true, true, false]);
  assert.match(m.siteSteps({ ...proven, state: 'pending', challenge: { method: 'dns_txt', expiresAt: '2026-12-23T00:00:00Z' } }, at, true)[1].detail, /^Publish what the challenge showed/);
  const last = change => m.siteSteps({ ...proven, ...change }, at, true)[3].detail;
  assert.equal(last({ reads: ['control_proof', 'tls_certificate'] }), 'Each check read here has a current reading. 2 checks the policy allows are not read here.');
  assert.match(last({ ...unread, reads: ['control_proof', 'tls_certificate', 'dns_email_policy'] }), /^2 checks without a current reading\..* 1 check the policy allows is not read here\.$/);
  assert.doesNotMatch(m.siteSteps({ ...proven, suspended: true }, at, true)[2].detail, /are read/, 'what was approved is never said to be read while reads are suspended');
}
/* The form opens with the terms that stand, so an owner who changes one keeps the others; a first approval opens with no check chosen. */
const standingTerms = { ...proven.policy, classes: ['security_headers'], intervalSeconds: 7200, dailyBudget: 5, approvedAt: '2026-12-20T08:00:00Z', expiresAt: '2027-01-09T08:00:00Z', scheduled: true };
assert.deepEqual(m.policyForm({ ...proven, policy: standingTerms }), { classes: ['security_headers'], intervalHours: '2', dailyBudget: '5', lifetimeDays: '20', scheduled: true });
assert.deepEqual(m.policyForm({ ...proven, policy: null }), { classes: [], intervalHours: '24', dailyBudget: '3', lifetimeDays: '30', scheduled: false });
assert.deepEqual([...m.allowedClasses({ ...proven, policy: { ...proven.policy, expired: true } })], [], 'an expired policy allows nothing');
assert.deepEqual([...m.allowedClasses({ ...proven, state: 'expired' })], [], 'nor does a proof past its days');
assert.deepEqual([...m.allowedClasses(pending)], []);

/* ---- Findings: most severe first, then by check, rule and newest; nothing read is never clean ---- */
assert.deepEqual(m.groupFindings(proven.findings).map(group => [group.severity, group.findings.map(one => one.rule)]), [
  ['medium', ['certificate_expiring', 'spf_missing']],
  ['low', ['dmarc_monitor_only', 'csp_missing', 'framing_unrestricted', 'hsts_short']]
]);
const twice = [{ ...proven.findings[1], observedAt: '2026-12-20T09:00:00Z' }, { ...proven.findings[1], observedAt: '2026-12-20T10:00:00Z' }];
assert.deepEqual(m.groupFindings(twice)[0].findings.map(one => one.observedAt), ['2026-12-20T10:00:00Z', '2026-12-20T09:00:00Z']);
assert.deepEqual(m.groupFindings([]), []);
assert.deepEqual(m.findingCounts(proven), { high: 0, medium: 2, low: 4 });
assert.equal(m.findingSummary(proven), '2 medium, 4 low');
assert.equal(m.findingSummary(pending), 'Not observed');
assert.equal(m.findingSummary({ ...proven, observations: [], findings: [] }), 'Not observed yet');
assert.equal(m.findingSummary({ ...proven, findings: [] }), 'Nothing found in what was read');
/* A proof that ended keeps what was last read, said as that; what could not be judged is said with what was found. */
assert.equal(m.findingSummary({ ...proven, state: 'expired' }), 'Proof expired. Last read: 2 medium, 4 low');
assert.equal(m.findingSummary({ ...proven, state: 'expired', findings: [] }), 'Proof expired. Last read: nothing found');
assert.equal(m.findingSummary({ ...proven, state: 'expired', findings: [], observations: [] }), 'Not observed');
assert.equal(m.findingSummary({ ...proven, state: 'removed' }), 'Not observed');
const twoReasons = [{ class: 'tls_certificate', reason: 'certificate_end' }, { class: 'tls_certificate', reason: 'certificate_names' }];
assert.equal(m.findingSummary({ ...proven, findings: [], unjudged: twoReasons }), 'Nothing found in what was read; 1 check not judged in full', 'one check, whatever its reasons');
assert.equal(m.findingSummary({ ...proven, unjudged: [...twoReasons, { class: 'security_headers', reason: 'fact_cut' }] }), '2 medium, 4 low; 2 checks not judged in full');

/* ---- A reading that is not what the site shows now is never said without that ---- */
const standingAs = (...reasons) => ({ ...proven, checks: proven.checks.map((one, at) => (reasons[at] ? { ...one, current: false, reason: reasons[at] } : one)) });
assert.equal(m.findingSummary(standingAs('last_read_failed')), '2 medium, 4 low; 1 check with no current reading');
assert.equal(m.findingSummary({ ...standingAs('aged', 'policy_replaced'), findings: [] }), 'Nothing found in what was read; 2 checks with no current reading');
assert.equal(m.findingSummary({ ...standingAs('proof_ended', 'proof_ended', 'proof_ended'), state: 'expired' }), 'Proof expired. Last read: 2 medium, 4 low', 'an ended proof is said once');
assert.deepEqual(m.notCurrent(proven), []);
assert.deepEqual(m.notCurrent(standingAs(null, 'aged')).map(one => [one.class, one.reason]), [['dns_email_policy', 'aged']]);
/* The reasons and the ends of a try are the plane's, read from its source, so neither can gain one the page has no words for. */
const store = fs.readFileSync(path.join(__dirname, '..', 'native', 'crates', 'nv-authority-pg', 'src', 'sites.rs'), 'utf8');
const [, notCurrentCodes] = /impl NotCurrent \{[\s\S]*?match self \{([\s\S]*?)\n {8}\}/.exec(site) ?? [];
const WHY = [...(notCurrentCodes ?? '').matchAll(/=> "([a-z_]+)"/g)].map(([, code]) => code);
assert.equal(WHY.length, 9, WHY.join(', '));
const reasonWords = WHY.map(reason => m.notCurrentText({ ...standing, current: false, reason }));
assert.equal(new Set(reasonWords).size, WHY.length);
for (const words of reasonWords) assert.doesNotMatch(words, /_|What was read is not what the site shows now/, words);
assert.equal(m.notCurrentText({ ...standing, current: false, reason: 'new_reason' }), 'What was read is not what the site shows now: new reason.');
assert.equal(m.notCurrentText(standing), '');
for (const state of m.ATTEMPT_STATES) {
  assert.ok(store.includes(`'${state}'`) || store.includes(`"${state}"`), `${state} is the store's`);
  assert.doesNotMatch(m.attemptText(state), /_/, state);
}
assert.equal(new Set(m.ATTEMPT_STATES.map(m.attemptText)).size, m.ATTEMPT_STATES.length);
/* When a check may be read again: at once when it is due, from its time when it has one, and otherwise not known. */
const at = '2026-12-21T09:00:00Z';
assert.equal(m.mayRead(standing, 0), true);
assert.deepEqual([-1, 0, 1].map(by => m.mayRead({ ...standing, due: false, nextDue: at }, Date.parse(at) + by)), [false, true, true]);
assert.equal(m.mayRead({ ...standing, due: false, nextDue: null }, Date.parse(at)), false, 'no time given is not a time passed');

/* The rules, their bounds and the reasons are the store's (site_findings.rs), read from its source, so neither can gain one the page has no words for. */
const judged = fs.readFileSync(path.join(__dirname, '..', 'native', 'crates', 'nv-authority-pg', 'src', 'site_findings.rs'), 'utf8');
const RULES = [...new Set([...judged.matchAll(/"([a-z_]+)",\s*Severity::/g)].map(([, rule]) => rule))];
assert.equal(RULES.length, 16, RULES.join(', '));
const explained = RULES.map(m.explainFinding);
assert.ok(explained.every(one => one.title && one.why && one.fix && !one.why.includes('no explanation')), 'every rule the store judges is explained, with what to do');
assert.equal(new Set(explained.map(one => one.title)).size, RULES.length);
const numberOf = name => Number((new RegExp(`${name}: \\w+ = ([\\d_]+);`).exec(judged) ?? [])[1]?.replaceAll('_', ''));
const DAY_SECONDS = 86_400;
const MICROS = 1e6;
for (const [rule, bound] of [['certificate_expiring', 'EXPIRING_MICROS'], ['certificate_expiring_soon', 'EXPIRING_SOON_MICROS']]) {
  assert.ok(m.explainFinding(rule).title.includes(`within ${numberOf(bound) / MICROS / DAY_SECONDS} days`), `${rule} says the days it is judged by`);
}
assert.ok(m.explainFinding('hsts_short').why.includes(`under ${numberOf('MIN_HSTS_SECONDS') / DAY_SECONDS} days`));
for (const rule of RULES.filter(one => one.startsWith('certificate_'))) {
  assert.match(m.explainFinding(rule).title, /last read/, `${rule} speaks of the certificate that was read, not of the one served now`);
  assert.match(m.explainFinding(rule).fix, /observe the site again/, rule);
}
const REASONS = ['home_page_status', 'certificate_start', 'certificate_end', 'certificate_names', 'email_records', 'fact_cut'];
for (const reason of REASONS) {
  assert.ok(judged.includes(`"${reason}"`), `${reason} is the store's`);
  assert.doesNotMatch(m.unjudgedText({ class: 'tls_certificate', reason }), /_/, reason);
}
assert.equal(new Set(REASONS.map(reason => m.unjudgedText({ class: 'tls_certificate', reason }))).size, REASONS.length);
assert.equal(m.unjudgedText({ class: 'tls_certificate', reason: 'new_reason' }), 'Not judged in full: new reason.');
assert.equal(m.explainFinding('new_rule').title, 'new rule');
assert.equal(m.evidenceText('no SPF record'), 'no SPF record');
assert.equal(m.evidenceText(null), '');

/* ---- What an observation shows: its own facts, by name ---- */
assert.deepEqual([...m.latestObservations(proven)].map(one => one.class), ['tls_certificate', 'dns_email_policy', 'security_headers']);
const tls = proven.observations.find(one => one.class === 'tls_certificate');
const older = { ...tls, observedAt: '2026-12-19T09:00:00Z', result: { subject: 'CN=older' } };
assert.equal(m.latestObservations({ ...proven, observations: [older, ...proven.observations] }).find(one => one.class === 'tls_certificate').result.subject,
  'CN=example-fixture.com', 'the newest of a class only');
assert.deepEqual(m.resultFacts(tls.result), [['Subject', 'CN=example-fixture.com'], ['Issuer', 'CN=Fixture CA'], ['Valid from', '2026-10-01T00:00:00Z'],
  ['Valid until', '2026-12-29T00:00:00Z'], ['Names it covers', 'example-fixture.com, www.example-fixture.com']]);
assert.deepEqual(m.resultFacts(proven.observations.find(one => one.class === 'dns_email_policy').result),
  [['SPF records', 'None published'], ['DMARC records', 'v=DMARC1; p=none']]);
assert.deepEqual(m.resultFacts({ status: 200, headers: {}, cut: ['content-security-policy', 'names'] }),
  [['Home page answered with status', '200'], ['Kept only in part', 'content-security-policy, Names it covers']], 'what was cut, by the names shown beside it');
assert.match(m.UNREADABLE_RESULT, /^Could not be read/);

/* ---- A read that fails says why, in the page's words ---- */
assert.equal(m.readAnswer(null, m.readSites, 'u').kind, 'failed');
assert.deepEqual(m.readAnswer({ status: 404, body: { code: 'ASSET_NOT_FOUND', error: 'No such asset.' } }, m.readSite, 'u'),
  { kind: 'failed', said: 'This workspace has no such site.' });
assert.deepEqual(m.readAnswer({ status: 200, body: {} }, m.readSites, 'unreadable'), { kind: 'failed', said: 'unreadable' });
assert.deepEqual(m.readAnswer({ status: 200, body: { sites: [] } }, m.readSites, 'u'), { kind: 'ready', value: [] });

/* ---- Words: the rules the page states, and where it asks ---- */
assert.deepEqual(['pending', 'verified', 'expired', 'removed'].map(m.stateLabel), ['Not yet proven', 'Verified', 'Proof expired', 'Removed']);
assert.equal(m.SITE_RULES.length, 3);
assert.match(m.SITE_RULES.join(' '), /proven/);
assert.match(m.SITE_RULES.join(' '), /No scan of arbitrary addresses/);
assert.match(m.SITE_RULES.join(' '), /when you choose Observe now, and on its own only for a site whose policy you approved for that/);
assert.match(m.SITE_RULES.join(' '), /For a name not yet proven, only the DNS record or file its challenge names is read/, 'verifying is a read of a name not proven, and is said');
assert.doesNotMatch(m.stateSentence('pending'), /nothing about it is read/, 'verifying reads the record or file');
assert.match(m.PROOF_LASTS, /seven days/);
assert.equal(m.sitePath('a/b'), '/api/assets/v1/sites/a%2Fb');
assert.equal(m.siteActionPath('x', 'observe'), '/api/assets/v1/sites/x/observe');

console.log(`sites model tests passed (${CODES.length} refusals, ${RULES.length} findings explained)`);
