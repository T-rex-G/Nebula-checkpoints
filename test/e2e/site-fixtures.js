// @ts-check
'use strict';

/*
 * The plane's site routes for the workspace's browser tests, synthetic from end to end: a store of one test's sites,
 * starting from test/fixtures/sites/sites.json, that registers, challenges, verifies, polices, observes and removes
 * them as the native control plane answers (native/apps/nv-control-plane/src/sites.rs), refusals included. Nothing is
 * read of any name: what an observation shows is written here.
 */
const FIXTURE = require('../fixtures/sites/sites.json');

const DOMAIN = FIXTURE.sites[0].assetId;
const HOST = FIXTURE.sites[1].assetId;
const REGISTERED = '7d1b2c3d-0000-4000-8000-000000000103';
const CHALLENGE_ID = '9f1b2c3d-0000-4000-8000-000000000301';
const TOKEN = 'Q2hhbGxlbmdlVG9rZW5Ob3RSZWFsMDEyMzQ1Njc4OWF';
const AT = '2026-12-20T10:20:00Z';
const OPEN_UNTIL = '2026-12-23T10:00:00Z';
const OLDER = '1766220000000000_9a1b2c3d-0000-4000-8000-000000000401';

const ok = (status, body) => ({ status, body });
const refuse = (status, code) => ({ status, body: { error: 'Refused.', code, correlationId: 'nvx-00000000000000ff' } });

/* What each check shows of a site, and what the store judges from it; null where it could not be read. */
const SHOWN = {
  tls_certificate: target => ({
    result: { subject: `CN=${target}`, issuer: 'CN=Fixture CA', notBefore: '2026-10-01T00:00:00Z', notAfter: '2026-12-29T00:00:00Z', names: [target] },
    findings: [{
      findingId: 'tls_certificate/certificate_end/2026-12-29T00:00:00Z', rule: 'certificate_expiring', class: 'tls_certificate', severity: 'medium',
      evidence: 'notAfter 2026-12-29T00:00:00Z', observedAt: AT
    }]
  }),
  dns_email_policy: () => ({
    result: { spf: [], dmarc: ['v=DMARC1; p=none'] },
    findings: [
      { findingId: 'dns_email_policy/spf_missing', rule: 'spf_missing', class: 'dns_email_policy', severity: 'medium', evidence: 'no SPF record', observedAt: AT },
      { findingId: 'dns_email_policy/dmarc_monitor_only', rule: 'dmarc_monitor_only', class: 'dns_email_policy', severity: 'low', evidence: 'v=DMARC1; p=none', observedAt: AT }
    ]
  }),
  security_headers: () => null
};

/* Each check the policy allows or that was ever tried, as `held` says each stands: the plane's `checks`. */
const CLASSES = ['tls_certificate', 'dns_email_policy', 'security_headers'];
const standing = (site, held) => CLASSES.filter(one => site.policy?.classes.includes(one) || site.checks.some(seen => seen.class === one))
  .map(one => held(site.checks.find(seen => seen.class === one) ?? { class: one, current: false, reason: 'never_read', due: true, nextDue: null, lastAttempt: null }));

/* One site's action, as the plane answers it: a challenge stays open until it is proven, whatever a read of it shows short of that. */
function act(site, action, method, body) {
  if (action === 'challenge') {
    if (site.kind === 'domain' && body?.method !== 'dns_txt') return refuse(400, 'SITE_METHOD_UNFIT');
    site.challenge = { method: body.method, expiresAt: OPEN_UNTIL };
    return ok(201, {
      challengeId: CHALLENGE_ID, method: body.method, expiresAt: OPEN_UNTIL,
      instructions: body.method === 'dns_txt'
        ? { name: `_nebulavisory-challenge.${site.target}`, value: `nv1=${CHALLENGE_ID}.${TOKEN}` }
        : { url: `https://${site.target}/.well-known/nebulavisory-verification/${CHALLENGE_ID}`, body: TOKEN }
    });
  }
  if (action === 'verify') {
    if (!site.challenge) return refuse(409, 'SITE_CHALLENGE_REQUIRED');
    if (site.assetId === HOST) return refuse(409, 'SITE_VERIFICATION_ABSENT');
    Object.assign(site, {
      state: 'verified', verifiedMethod: site.challenge.method, provenAt: '2026-12-20T10:05:00Z', verifiedAt: '2026-12-20T10:05:00Z', verifiedUntil: '2026-12-27T10:05:00Z', epoch: site.epoch + 1, challenge: null
    });
    return ok(200, { verdict: 'verified', site });
  }
  if (action === 'policy') {
    if (method === 'DELETE') {
      site.policy = null;
      site.checks = standing(site, one => ({ ...one, current: false, reason: one.lastAttempt?.state === 'recorded' ? 'no_policy' : one.reason, due: false, nextDue: null }));
      return ok(200, { site });
    }
    if (site.state !== 'verified') return refuse(409, 'SITE_NOT_VERIFIED');
    site.policy = {
      policyId: '8e1b2c3d-0000-4000-8000-000000000202', classes: body.classes, intervalSeconds: body.intervalSeconds, dailyBudget: body.dailyBudget,
      approvedAt: '2026-12-20T10:10:00Z', expiresAt: '2027-01-19T10:10:00Z', expired: false, scheduled: body.scheduled
    };
    site.checks = standing(site, one => (one.current ? { ...one, current: false, reason: 'policy_replaced' } : one));
    return ok(200, { site });
  }
  if (!site.policy) return refuse(409, 'SITE_OBSERVATION_NO_POLICY');
  if (!site.policy.classes.includes(body?.class)) return refuse(403, 'SITE_OBSERVATION_CLASS_NOT_ALLOWED');
  const shown = SHOWN[body.class](site.target);
  const observationId = `9a1b2c3d-0000-4000-8000-0000000005${String(CLASSES.indexOf(body.class)).padStart(2, '0')}`;
  const state = shown ? 'recorded' : 'unavailable';
  const wasRead = site.observations.some(one => one.class === body.class);
  /* A day from now, as its policy's interval says: the same check is not offered again meanwhile. */
  const nextDue = `${new Date(Date.now() + site.policy.intervalSeconds * 1000).toISOString().slice(0, 19)}Z`;
  site.checks = standing(site, one => (one.class === body.class ? {
    class: one.class, current: Boolean(shown), reason: shown ? null : wasRead ? 'last_read_failed' : 'never_read', due: false, nextDue,
    lastAttempt: { observationId, state, admittedAt: AT, endedAt: AT, scheduled: false }
  } : one));
  if (!shown) return ok(200, { observationId, class: body.class, state, result: null });
  site.observations = [...site.observations.filter(one => one.class !== body.class), {
    observationId, class: body.class, policyId: site.policy.policyId, epoch: site.epoch, observedAt: AT, result: shown.result
  }];
  site.findings = [...site.findings.filter(one => one.class !== body.class), ...shown.findings.map(one => ({ ...one, observationId, rulesVersion: 2 }))];
  return ok(200, { observationId, class: body.class, state, result: shown.result });
}

/*
 * One check's history: its last try, then two older ones on a page of their own, so paging is met. An older try is of
 * another day; the oldest was never finished.
 */
function history(site, query) {
  const one = query.get('class');
  if (!CLASSES.includes(one)) return refuse(400, 'SITE_REQUEST_INVALID');
  const last = site.checks.find(seen => seen.class === one)?.lastAttempt;
  const past = attempt => {
    const kept = attempt.state === 'recorded' ? site.observations.find(seen => seen.class === one) : null;
    return {
      ...attempt, class: one, policyId: '8e1b2c3d-0000-4000-8000-000000000201', epoch: site.epoch, result: kept?.result ?? null,
      findings: kept ? site.findings.filter(seen => seen.class === one) : [], unjudged: []
    };
  };
  if (!last) return ok(200, { observations: [], nextCursor: null });
  if (!query.get('before')) return ok(200, { observations: [past(last)], nextCursor: OLDER });
  return ok(200, {
    observations: [
      past({ observationId: '9a1b2c3d-0000-4000-8000-000000000390', state: 'unavailable', admittedAt: '2026-12-19T09:00:00Z', endedAt: '2026-12-19T09:00:05Z', scheduled: true }),
      past({ observationId: '9a1b2c3d-0000-4000-8000-000000000389', state: 'abandoned', admittedAt: '2026-12-18T09:00:00Z', endedAt: null, scheduled: false })
    ],
    nextCursor: null
  });
}

/* The site routes over one test's own copy of the fixture, its sites as `change` leaves each: null for any other address. */
function siteStore({ checks = 'on', change = one => one } = {}) {
  /* What a deployment reads of a site: nothing, where its checks are off. */
  const reads = checks === 'off' ? [] : FIXTURE.sites[0].reads;
  const sites = new Map(FIXTURE.sites.map(one => [one.assetId, change({ ...structuredClone(one), reads })]));
  const live = () => [...sites.values()].filter(one => one.state !== 'removed');
  return (url, method, body) => {
    const { pathname, searchParams } = new URL(url, 'http://fixture.test');
    if (pathname === '/api/assets/v1/sites') {
      if (method === 'GET') return ok(200, { checks, sites: live() });
      if (!['domain', 'host'].includes(body?.kind)) return refuse(400, 'SITE_REQUEST_INVALID');
      if (body.target.includes('/')) return refuse(400, 'SITE_TARGET_PATH');
      if (live().some(one => one.target === body.target)) return refuse(409, 'SITE_EXISTS');
      const site = {
        assetId: REGISTERED, kind: body.kind, target: body.target, state: 'pending', verifiedMethod: null, verifiedAt: null, verifiedUntil: null,
        epoch: 1, registeredAt: '2026-12-20T10:00:00Z', policy: null, observations: [], findings: [], unjudged: [], checks: [], challenge: null, suspended: false,
        provenAt: null, reads
      };
      sites.set(REGISTERED, site);
      return ok(201, { site });
    }
    const [, id, action] = /^\/api\/assets\/v1\/sites\/([0-9a-f-]+)(?:\/(challenge|verify|policy|observe|observations))?$/.exec(pathname) ?? [];
    if (!id) return null;
    const site = sites.get(id);
    if (!site) return refuse(404, 'ASSET_NOT_FOUND');
    if (action === 'observations') return history(site, searchParams);
    if (checks === 'off' && ['challenge', 'verify', 'observe'].includes(action)) return refuse(409, 'SITE_CHECKS_OFF');
    if (action) return act(site, action, method, body);
    if (method !== 'DELETE') return ok(200, { site });
    Object.assign(site, { state: 'removed', policy: null, observations: [], findings: [], unjudged: [], checks: [], challenge: null });
    return ok(200, { state: 'removed' });
  };
}

module.exports = { siteStore, refuse, DOMAIN, HOST, REGISTERED, CHALLENGE_ID, TOKEN };
