'use strict';

/*
 * Domains & sites (ADR-119), the page's pure model: what it reads of the plane's answers, strictly; the plain sentence
 * each refusal gets; the proof each kind of site allows; the policy form held to the plane's bounds before it is sent;
 * findings in the order a reader needs them; and nothing read as clean that was not read. The fixture is the plane's
 * own form (test/fixtures/sites/sites.json).
 */
const assert = require('node:assert/strict');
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
const { observations: _o, findings: _f, ...bare } = raw;
assert.deepEqual(m.readSiteRecord(bare)?.observations, [], 'absent observations are none recorded');
assert.deepEqual(m.readSiteRecord(bare)?.findings, [], 'and absent findings none judged');
const [finding] = raw.findings;
for (const [what, change] of [
  ['an unknown kind', { kind: 'url' }], ['an unknown state', { state: 'active' }], ['a negative epoch', { epoch: -1 }],
  ['an empty target', { target: '' }], ['a time that is no text', { verifiedAt: 7 }],
  ['a class no policy names', { policy: { ...raw.policy, classes: ['port_scan'] } }], ['an expiry that is no flag', { policy: { ...raw.policy, expired: 'no' } }],
  ['observations that are no list', { observations: {} }], ['an observation without a result', { observations: [{ class: 'tls_certificate', observedAt: 'x', result: null }] }],
  ['a severity the plane has not', { findings: [{ ...finding, severity: 'critical' }] }], ['a class the plane has not', { findings: [{ ...finding, class: 'ports' }] }]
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
  'ASSETS_UNAVAILABLE', 'SITE_CHECKS_OFF'];
assert.deepEqual([...m.REFUSAL_CODES].sort(), [...CODES].sort(), 'every code the routes answer, and no other');
const said = CODES.map(code => m.refusalText({ status: 409, body: { code, error: 'the server\'s words', correlationId: 'nvx-00000000000000ff' } }));
assert.equal(new Set(said).size, CODES.length, 'each code its own sentence');
for (const sentence of said) {
  assert.ok(sentence.length > 10, sentence);
  assert.doesNotMatch(sentence, /status|the server's words|nvx-/, 'the page\'s words, not the status, the server\'s or the reference');
}
assert.equal(m.refusalText({ status: 409, body: { code: 'SITE_VERIFICATION_ABSENT' } }),
  'Nothing was published where the challenge asks. A challenge is read once, so issue a new one, publish its value exactly as shown, wait until it can be seen, then verify.');
/* The store uses a challenge up on its first read, whatever it shows: every verdict sends the reader to a new one, and nothing else drops the value shown once. */
const VERDICTS = CODES.filter(code => code.startsWith('SITE_VERIFICATION_'));
assert.equal(VERDICTS.length, 6);
for (const code of VERDICTS) {
  assert.match(m.refusalText({ status: 409, body: { code } }), /issue a new (one|challenge)/i, code);
  assert.doesNotMatch(m.refusalText({ status: 409, body: { code } }), /verify again|try again/i, code);
  assert.equal(m.spendsChallenge({ status: 409, body: { code } }), true, code);
}
for (const body of [{ code: 'ASSETS_UNAVAILABLE' }, { code: 'ACCOUNT_SIGNED_OUT' }, { code: 'SITE_CHECKS_OFF' }, { verdict: 'verified' }, null]) {
  assert.equal(m.spendsChallenge({ status: 409, body }), false, JSON.stringify(body));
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
assert.deepEqual(m.checkPolicy(m.POLICY_DEFAULTS), {
  ok: true, body: { classes: ['tls_certificate', 'dns_email_policy', 'security_headers'], intervalSeconds: 86400, dailyBudget: 3, lifetimeSeconds: 2592000 }
});
assert.deepEqual(m.checkPolicy({ classes: ['security_headers', 'tls_certificate'], intervalHours: '1', dailyBudget: '1', lifetimeDays: '1' }), {
  ok: true, body: { classes: ['tls_certificate', 'security_headers'], intervalSeconds: 3600, dailyBudget: 1, lifetimeSeconds: 86400 }
}, 'at the lower bounds, and the classes in their own order');
assert.deepEqual(m.checkPolicy({ classes: ['dns_email_policy'], intervalHours: '168', dailyBudget: '24', lifetimeDays: '90' }), {
  ok: true, body: { classes: ['dns_email_policy'], intervalSeconds: 604800, dailyBudget: 24, lifetimeSeconds: 7776000 }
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
assert.equal(m.termsText(proven.policy), 'TLS certificate, DNS email policy, Security headers: each at most every day, and at most 3 observations a day in all.');
assert.deepEqual([...m.allowedClasses(proven)], ['tls_certificate', 'dns_email_policy', 'security_headers']);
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
assert.equal(m.findingSummary({ ...proven, state: 'expired' }), 'Not observed');
const RULES = ['certificate_expired', 'certificate_expiring', 'certificate_expiring_soon', 'certificate_name_mismatch', 'hsts_missing', 'hsts_short',
  'csp_missing', 'nosniff_missing', 'framing_unrestricted', 'spf_missing', 'spf_multiple', 'spf_permissive', 'dmarc_missing', 'dmarc_monitor_only'];
const explained = RULES.map(m.explainFinding);
assert.ok(explained.every(one => one.title && one.why && one.fix), 'every rule the store judges is explained, with what to do');
assert.equal(new Set(explained.map(one => one.title)).size, RULES.length);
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
assert.equal(m.sitePath('a/b'), '/api/assets/v1/sites/a%2Fb');
assert.equal(m.siteActionPath('x', 'observe'), '/api/assets/v1/sites/x/observe');

console.log(`sites model tests passed (${CODES.length} refusals, ${RULES.length} findings explained)`);
