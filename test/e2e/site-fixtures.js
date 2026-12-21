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

const ok = (status, body) => ({ status, body });
const refuse = (status, code) => ({ status, body: { error: 'Refused.', code, correlationId: 'nvx-00000000000000ff' } });

/* What each check shows of a site, and what the store judges from it; null where it could not be read. */
const SHOWN = {
  tls_certificate: target => ({
    result: { subject: `CN=${target}`, issuer: 'CN=Fixture CA', notBefore: '2026-10-01T00:00:00Z', notAfter: '2026-12-29T00:00:00Z', names: [target] },
    findings: [{ rule: 'certificate_expiring', class: 'tls_certificate', severity: 'medium', evidence: 'notAfter 2026-12-29T00:00:00Z', observedAt: AT }]
  }),
  dns_email_policy: () => ({
    result: { spf: [], dmarc: ['v=DMARC1; p=none'] },
    findings: [
      { rule: 'spf_missing', class: 'dns_email_policy', severity: 'medium', evidence: 'no SPF record', observedAt: AT },
      { rule: 'dmarc_monitor_only', class: 'dns_email_policy', severity: 'low', evidence: 'v=DMARC1; p=none', observedAt: AT }
    ]
  }),
  security_headers: () => null
};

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
      state: 'verified', verifiedMethod: site.challenge.method, verifiedAt: '2026-12-20T10:05:00Z', verifiedUntil: '2026-12-27T10:05:00Z', epoch: site.epoch + 1, challenge: null
    });
    return ok(200, { verdict: 'verified', site });
  }
  if (action === 'policy') {
    if (method === 'DELETE') { site.policy = null; return ok(200, { site }); }
    if (site.state !== 'verified') return refuse(409, 'SITE_NOT_VERIFIED');
    site.policy = {
      policyId: '8e1b2c3d-0000-4000-8000-000000000202', classes: body.classes, intervalSeconds: body.intervalSeconds, dailyBudget: body.dailyBudget,
      approvedAt: '2026-12-20T10:10:00Z', expiresAt: '2027-01-19T10:10:00Z', expired: false
    };
    return ok(200, { site });
  }
  if (!site.policy) return refuse(409, 'SITE_OBSERVATION_NO_POLICY');
  if (!site.policy.classes.includes(body?.class)) return refuse(403, 'SITE_OBSERVATION_CLASS_NOT_ALLOWED');
  const shown = SHOWN[body.class](site.target);
  if (!shown) return ok(200, { observationId: 'o-0', class: body.class, state: 'unavailable', result: null });
  site.observations = [...site.observations.filter(one => one.class !== body.class), { class: body.class, observedAt: AT, result: shown.result }];
  site.findings = [...site.findings.filter(one => one.class !== body.class), ...shown.findings];
  return ok(200, { observationId: `o-${site.observations.length}`, class: body.class, state: 'recorded', result: shown.result });
}

/* The site routes over one test's own copy of the fixture, its sites as `change` leaves each: null for any other address. */
function siteStore({ checks = 'on', change = one => one } = {}) {
  const sites = new Map(FIXTURE.sites.map(one => [one.assetId, change(structuredClone(one))]));
  const live = () => [...sites.values()].filter(one => one.state !== 'removed');
  return (url, method, body) => {
    const { pathname } = new URL(url, 'http://fixture.test');
    if (pathname === '/api/assets/v1/sites') {
      if (method === 'GET') return ok(200, { checks, sites: live() });
      if (!['domain', 'host'].includes(body?.kind)) return refuse(400, 'SITE_REQUEST_INVALID');
      if (body.target.includes('/')) return refuse(400, 'SITE_TARGET_PATH');
      if (live().some(one => one.target === body.target)) return refuse(409, 'SITE_EXISTS');
      const site = {
        assetId: REGISTERED, kind: body.kind, target: body.target, state: 'pending', verifiedMethod: null, verifiedAt: null, verifiedUntil: null,
        epoch: 1, registeredAt: '2026-12-20T10:00:00Z', policy: null, observations: [], findings: [], unjudged: [], challenge: null
      };
      sites.set(REGISTERED, site);
      return ok(201, { site });
    }
    const [, id, action] = /^\/api\/assets\/v1\/sites\/([0-9a-f-]+)(?:\/(challenge|verify|policy|observe))?$/.exec(pathname) ?? [];
    if (!id) return null;
    const site = sites.get(id);
    if (!site) return refuse(404, 'ASSET_NOT_FOUND');
    if (checks === 'off' && ['challenge', 'verify', 'observe'].includes(action)) return refuse(409, 'SITE_CHECKS_OFF');
    if (action) return act(site, action, method, body);
    if (method !== 'DELETE') return ok(200, { site });
    Object.assign(site, { state: 'removed', policy: null, observations: [], findings: [], unjudged: [], challenge: null });
    return ok(200, { state: 'removed' });
  };
}

module.exports = { siteStore, refuse, DOMAIN, HOST, REGISTERED, CHALLENGE_ID, TOKEN };
