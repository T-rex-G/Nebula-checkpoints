'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { questionOf, lookupTransport } = require('../apps/api/src/modules/uranus/application/scan-lookups.ts');
const { queryAdvisoryIds, fetchAdvisoryRecords, lookupPackages } = require('../apps/api/src/modules/uranus/client/advisory-lookup.ts');
const { lookupLicences } = require('../apps/api/src/modules/uranus/client/licence-lookup.ts');
const { lookupExploitIntel, createIntelCache } = require('../apps/api/src/modules/uranus/client/exploit-intel.ts');
const { LIMITS } = require('../apps/api/src/modules/uranus/domain/audit-files.ts');

const FIXTURES = path.join(__dirname, 'fixtures', 'dependency-lookups');
const fixture = name => fs.readFileSync(path.join(FIXTURES, name), 'utf8');
const SCAN = '00000000-0000-4000-8000-000000000001';
const LEASE = 'lease-0123456789abcdef0123456789';

/* A plane stand-in: answers each question from the recorded fixtures, and records what the worker sent. */
function plane(answers) {
  const sent = [];
  return {
    sent,
    async call(method, route, lease, body) {
      sent.push({ method, route, lease, body });
      const answer = answers(body);
      return { status: 200, body: answer };
    }
  };
}

test('the worker names only kinds and identifiers, never a host, a path or a body', () => {
  const osv = questionOf({ url: 'https://api.osv.dev/v1/querybatch', method: 'POST', body: JSON.stringify({ queries: [{ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' }, { package: { name: 'requests', ecosystem: 'PyPI' }, version: '2.0.0' }] }) });
  assert.deepEqual(osv, { kind: 'osv_query', identifiers: [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }, { ecosystem: 'pypi', name: 'requests', version: '2.0.0' }] });
  assert.deepEqual(questionOf({ url: 'https://api.osv.dev/v1/vulns/GHSA-xvch-5gv4-984h', method: 'GET' }), { kind: 'osv_record', identifiers: ['GHSA-xvch-5gv4-984h'] });
  assert.deepEqual(questionOf({ url: 'https://api.deps.dev/v3/systems/npm/packages/%40types%2Fnode/versions/1.0.0', method: 'GET' }), { kind: 'licence', identifiers: [{ ecosystem: 'npm', name: '@types/node', version: '1.0.0' }] });
  assert.deepEqual(questionOf({ url: 'https://api.first.org/data/v1/epss?cve=CVE-2021-44906,CVE-2021-23337&limit=2', method: 'GET' }), { kind: 'epss', identifiers: ['CVE-2021-44906', 'CVE-2021-23337'] });
  assert.deepEqual(questionOf({ url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', method: 'GET' }), { kind: 'kev', identifiers: [] });
  assert.deepEqual(questionOf({ url: 'https://registry.npmjs.org/@scope%2Fpkg', method: 'HEAD' }), { kind: 'registry', identifiers: [{ ecosystem: 'npm', name: '@scope/pkg' }] });
  for (const other of [
    { url: 'https://evil.example/v1/querybatch', method: 'POST', body: '{}' },
    { url: 'https://api.osv.dev/v1/querybatch', method: 'POST', body: '{"queries":[{"package":{"name":"a","ecosystem":"Hex"},"version":"1"}]}' },
    { url: 'https://api.osv.dev/v1/vulns/GHSA-1', method: 'DELETE' },
    { url: 'https://api.deps.dev/v3/systems/npm/packages/a', method: 'GET' },
    { url: 'https://api.github.com/repos/a/b', method: 'GET' }
  ]) assert.equal(questionOf(other), null, other.url);
});

test('recorded OSV and deps.dev answers reach the unchanged clients through the plane', async () => {
  const broker = plane(question => {
    if (question.kind === 'osv_query') return { status: 'checked', fromCache: false, statusCode: 200, body: fixture('osv-querybatch.json') };
    if (question.kind === 'osv_record') return { status: 'checked', fromCache: true, statusCode: 200, body: fixture(`osv-vuln-${question.identifiers[0]}.json`) };
    if (question.kind === 'licence') return { status: 'checked', fromCache: false, statusCode: 200, body: fixture('deps-dev-lodash-4.17.20.json') };
    return { status: 'not_asked' };
  });
  const { transport, tally, sources } = lookupTransport(broker, SCAN, LEASE);
  const entries = [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }, { ecosystem: 'npm', name: 'minimist', version: '1.2.5' }];
  const { ids, unknown } = await queryAdvisoryIds(entries, transport);
  assert.deepEqual([...ids.values()].flat().sort(), ['GHSA-29mw-wpgm-hmr9', 'GHSA-35jh-r3h4-6jhm', 'GHSA-r5fr-rjxr-66jc', 'GHSA-xvch-5gv4-984h', 'GHSA-xxjr-mmjv-4gpg']);
  assert.equal(unknown.size, 0);
  const records = await fetchAdvisoryRecords(['GHSA-xvch-5gv4-984h'], transport);
  assert.deepEqual(records.get('GHSA-xvch-5gv4-984h').aliases, ['CVE-2021-44906']);
  const licences = await lookupLicences([{ ecosystem: 'npm', name: 'lodash', version: '4.17.20', direct: true }], transport);
  assert.equal([...licences.answers.values()][0].value, 'MIT');
  assert.ok(broker.sent.every(call => call.method === 'POST' && call.route === `/internal/scans/v1/${SCAN}/lookups` && call.lease === LEASE));
  assert.ok(broker.sent.every(call => Object.keys(call.body).sort().join() === 'identifiers,kind'), 'only the kind and the identifiers');
  /* An advisory whose record is not answered has no fix and no severity: that the advisories were all answered is not so. */
  const unread = lookupTransport({ call: async () => ({ status: 200, body: { status: 'unavailable', statusCode: 503 } }) }, SCAN, LEASE);
  assert.equal((await fetchAdvisoryRecords(['GHSA-xvch-5gv4-984h'], unread.transport)).size, 0);
  assert.deepEqual(unread.sources.advisories, { answered: 0, missed: 1 });
  assert.equal(tally.checked, 3);
  assert.deepEqual(sources, { advisories: { answered: 1, missed: 0 }, licences: { answered: 1, missed: 0 }, registry: { answered: 0, missed: 0 } }, 'only the OSV query counts as an advisory question');
});

/* Findings are made of three sources' answers, and each is counted by itself: that a source has no such package is its answer, and no answer is not. */
test('what each source answered is counted apart, so that what was not looked for can be said', async () => {
  const broker = plane(question => (question.kind === 'registry' && question.identifiers[0].name === 'gone' ? { status: 'unknown', statusCode: 404, body: '' } : { status: 'rate_limited', statusCode: 429 }));
  const { transport, sources } = lookupTransport(broker, SCAN, LEASE);
  const { answers } = await lookupPackages([{ ecosystem: 'npm', name: 'gone' }, { ecosystem: 'npm', name: 'lodash' }], transport, { ...LIMITS, lookupConcurrency: 1 });
  assert.deepEqual([...answers.values()], ['missing', 'unknown']);
  const licences = await lookupLicences([{ ecosystem: 'npm', name: 'lodash', version: '4.17.20', direct: true }], transport);
  assert.deepEqual([...licences.answers.values()], ['unknown'], 'so no licence finding can come of it');
  assert.deepEqual(sources, { advisories: { answered: 0, missed: 0 }, licences: { answered: 0, missed: 1 }, registry: { answered: 1, missed: 1 } });
});

test('recorded EPSS and KEV answers reach the unchanged intel client through the plane', async () => {
  const broker = plane(question => {
    if (question.kind === 'epss') return { status: 'checked', fromCache: false, statusCode: 200, body: fixture('epss.json') };
    if (question.kind === 'kev') return { status: 'checked', fromCache: true, statusCode: 200, body: fixture('kev-subset.json') };
    return { status: 'not_asked' };
  });
  const { transport, tally } = lookupTransport(broker, SCAN, LEASE);
  const now = Date.parse('2026-12-21T00:00:00Z');
  const cache = createIntelCache();
  /* Scored already today, so the EPSS question is the recorded one: the two CVEs the fixture answers. */
  cache.epss.set('CVE-2026-152070', { at: now, value: null });
  const { answers, status } = await lookupExploitIntel(['CVE-2021-44906', 'CVE-2021-23337', 'CVE-2026-152070'], transport, { now, cache });
  assert.deepEqual(broker.sent.map(call => call.body).sort((a, b) => a.kind.localeCompare(b.kind)), [
    { kind: 'epss', identifiers: ['CVE-2021-44906', 'CVE-2021-23337'] }, { kind: 'kev', identifiers: [] }
  ], 'the recorded questions, and only CVE identifiers');
  assert.deepEqual(answers.get('CVE-2021-44906'), { epss: 0.04581, percentile: 0.92077, epssDate: '2026-12-20', kev: null });
  assert.deepEqual(answers.get('CVE-2021-23337'), { epss: 0.20608, percentile: 0.97642, epssDate: '2026-12-20', kev: null }, 'read, and not in the catalogue');
  assert.deepEqual(answers.get('CVE-2026-152070'), { epss: null, percentile: null, epssDate: null, kev: { added: '2026-12-18', due: '2027-01-01', ransomware: false } });
  assert.deepEqual({ ...status }, { cves: 3, asked: 3, kev: 'ok', kevVersion: '2026.12.18', kevCount: 2, kevStale: false, epss: 'ok', scored: 2, unscored: 1 });
  assert.equal(tally.checked, 2);
  /* Neither source answered: the catalogue is unknown, never "not exploited", and there is no score. */
  const down = lookupTransport({ call: async () => ({ status: 200, body: { status: 'unavailable', statusCode: 503 } }) }, SCAN, LEASE);
  const unread = await lookupExploitIntel(['CVE-2021-44906'], down.transport, { now, cache: createIntelCache() });
  assert.deepEqual(unread.answers.get('CVE-2021-44906'), { epss: null, percentile: null, epssDate: null, kev: undefined });
  assert.deepEqual([unread.status.kev, unread.status.epss], ['unavailable', 'unavailable']);
});

test('no consent is unknown to the clients, and the kind is not asked again', async () => {
  const broker = plane(() => ({ status: 'not_asked' }));
  const { transport, tally } = lookupTransport(broker, SCAN, LEASE);
  const packages = [{ ecosystem: 'npm', name: 'lodash' }, { ecosystem: 'npm', name: 'minimist' }, { ecosystem: 'pypi', name: 'requests' }];
  const { answers } = await lookupPackages(packages, transport, { ...LIMITS, lookupConcurrency: 1 });
  assert.deepEqual([...answers.values()], ['unknown', 'unknown', 'unknown'], 'never missing, never a finding');
  assert.equal(broker.sent.length, 1, 'a not_asked kind is settled for the scan');
  assert.equal(tally.not_asked, 3);
});

test('unavailable, rate-limited, exhausted and refused answers throw, so the clients count them unknown', async () => {
  for (const answer of [{ status: 200, body: { status: 'unavailable', statusCode: 503 } }, { status: 200, body: { status: 'rate_limited', statusCode: 429 } }, { status: 200, body: { status: 'quota_exhausted' } }, { status: 422, body: { code: 'SCAN_LOOKUP_REFUSED' } }, { status: 409, body: {} }]) {
    const { transport } = lookupTransport({ call: async () => answer }, SCAN, LEASE);
    await assert.rejects(transport({ url: 'https://api.osv.dev/v1/vulns/GHSA-xvch-5gv4-984h', method: 'GET' }));
  }
  const { transport } = lookupTransport({ call: async () => { throw new Error('never'); } }, SCAN, LEASE);
  await assert.rejects(transport({ url: 'https://evil.example/', method: 'GET' }), /No lookup stands/);
  /* A broker that cannot be reached is unavailable, and an advisory question it left unanswered counts as missed. */
  const unreachable = lookupTransport({ call: async () => { throw new Error('connect ECONNREFUSED'); } }, SCAN, LEASE);
  await assert.rejects(unreachable.transport({ url: 'https://api.osv.dev/v1/querybatch', method: 'POST', body: '{"queries":[{"package":{"name":"a","ecosystem":"npm"},"version":"1"}]}' }), /unavailable/);
  assert.deepEqual(unreachable.sources.advisories, { answered: 0, missed: 1 });
  /* An OSV query the source answers 404 (`unknown`) still reaches the client, but is not an answered advisory question. */
  const none = lookupTransport({ call: async () => ({ status: 200, body: { status: 'unknown', statusCode: 404, body: '' } }) }, SCAN, LEASE);
  assert.equal((await none.transport({ url: 'https://api.osv.dev/v1/querybatch', method: 'POST', body: '{"queries":[{"package":{"name":"a","ecosystem":"npm"},"version":"1"}]}' })).statusCode, 404);
  assert.deepEqual(none.sources.advisories, { answered: 0, missed: 1 });
  assert.equal(unreachable.tally.unavailable, 1);
});

/*
 * The plane refuses a whole batch for one identifier outside its grammar (lookups.rs), so the worker leaves those out,
 * and the engine reads their places as unknown. What it is given must hold one result for each package it asked about.
 */
test('a batch goes without the packages the plane would not take, and they alone stay unknown', async () => {
  const entries = [['a b', '1.0.0'], ['lodash', '4.17.20'], ['x'.repeat(257), '1'], ['minimist', '^1 || 2'], ['..', '1'], ['ms', '2.0.0'], ['q', 'v'.repeat(129)]]
    .map(([name, version]) => ({ ecosystem: 'npm', name, version }));
  const results = { results: [{ vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] }, {}] };
  const broker = plane(() => ({ status: 'checked', statusCode: 200, body: JSON.stringify(results) }));
  const { ids, unknown } = await queryAdvisoryIds(entries, lookupTransport(broker, SCAN, LEASE).transport);
  assert.deepEqual(broker.sent.map(call => call.body.identifiers.map(one => one.name)), [['lodash', 'ms']]);
  assert.deepEqual([...ids.values()], [['GHSA-35jh-r3h4-6jhm'], []]);
  assert.equal(unknown.size, 5, 'never no advisory');
  /* Seven results for two packages would answer for the wrong ones: nothing is read of them. */
  const wrong = plane(() => ({ status: 'checked', statusCode: 200, body: JSON.stringify({ results: entries.map(() => ({})) }) }));
  const misread = await queryAdvisoryIds(entries, lookupTransport(wrong, SCAN, LEASE).transport);
  assert.deepEqual([misread.ids.size, misread.unknown.size], [0, 7]);
  /* With none left, the plane is asked nothing. */
  const none = plane(() => assert.fail('asked'));
  const only = lookupTransport(none, SCAN, LEASE);
  assert.equal((await queryAdvisoryIds(entries.slice(0, 1), only.transport)).unknown.size, 1);
  assert.deepEqual([none.sent.length, only.sources.advisories], [0, { answered: 0, missed: 1 }]);
});

test('a source that limits the rate is left alone for the rest of the scan', async () => {
  const broker = plane(() => ({ status: 'rate_limited', statusCode: 429 }));
  const { transport, tally } = lookupTransport(broker, SCAN, LEASE);
  for (const id of ['GHSA-xvch-5gv4-984h', 'GHSA-35jh-r3h4-6jhm', 'GHSA-r5fr-rjxr-66jc']) await fetchAdvisoryRecords([id], transport);
  assert.equal(broker.sent.length, 1);
  assert.equal(tally.rate_limited, 3);
});

test('past the lookups\' time nothing is asked: each question is unavailable, an advisory one missed', async () => {
  const broker = plane(() => ({ status: 'checked', statusCode: 200, body: fixture('osv-querybatch.json') }));
  let over = false;
  const { transport, tally, sources } = lookupTransport(broker, SCAN, LEASE, () => over);
  const query = { url: 'https://api.osv.dev/v1/querybatch', method: 'POST', body: '{"queries":[{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}]}' };
  assert.equal((await transport(query)).statusCode, 200);
  over = true;
  await assert.rejects(transport(query), /unavailable/);
  await assert.rejects(transport({ url: 'https://api.osv.dev/v1/vulns/GHSA-xvch-5gv4-984h', method: 'GET' }), /unavailable/);
  assert.equal(broker.sent.length, 1, 'asked only within the time');
  assert.deepEqual(sources.advisories, { answered: 1, missed: 2 }, 'the query, and the record');
  assert.equal(tally.unavailable, 2);
});

test('every recorded fixture matches its provenance', () => {
  const crypto = require('node:crypto');
  const { entries } = JSON.parse(fixture('provenance.json'));
  for (const entry of entries.filter(item => item.file)) {
    assert.equal(crypto.createHash('sha256').update(fs.readFileSync(path.join(FIXTURES, entry.file))).digest('hex'), entry.sha256, entry.file);
    assert.ok(entry.url.startsWith('https://') && entry.recorded === '2026-12-21', entry.file);
  }
});
