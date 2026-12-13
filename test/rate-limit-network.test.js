'use strict';

/*
 * The network a request's address is counted as (ADR-105): an IPv4 address
 * is itself however it was spelled, an IPv6 address is counted with its /64,
 * and anything that is not an address has no network. Every spelling of an
 * IPv6 address -- compressed or not, upper or lower case, with or without a
 * zone -- is read to the same eight groups; a fuzz pass against the URL
 * parser's own reading of random addresses holds the reader to that.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { IPV6_NETWORK_PREFIX, rateLimitNetwork } = require('../apps/api/src/platform/rate-limit/rate-limit-network.ts');

const v4 = address => ({ family: 'ipv4', host: address, network: address });
const NONE = { family: '', host: '', network: '' };

assert.equal(IPV6_NETWORK_PREFIX, 64);
assert.deepEqual(rateLimitNetwork('192.0.2.7'), v4('192.0.2.7'));
for (const spelling of ['::ffff:192.0.2.7', '::FFFF:192.0.2.7', '::ffff:c000:207', '0:0:0:0:0:ffff:c000:0207', '64:ff9b::192.0.2.7', '64:ff9b::c000:207']) {
  assert.deepEqual(rateLimitNetwork(spelling), v4('192.0.2.7'), `${spelling} is the IPv4 client it carries`);
}
assert.deepEqual(rateLimitNetwork('2001:db8:a1:8:1::1'), {
  family: 'ipv6', host: '2001:0db8:00a1:0008:0001:0000:0000:0001', network: '2001:0db8:00a1:0008::/64'
});
const one = rateLimitNetwork('2001:db8:a1:8::1').network;
for (const sibling of ['2001:db8:a1:8:ffff:ffff:ffff:ffff', '2001:DB8:A1:8::2', '2001:0db8:00a1:0008:0:0:0:3', 'fe80::1%eth0'.replace('fe80::1', '2001:db8:a1:8::4')]) {
  assert.equal(rateLimitNetwork(sibling).network, one, `${sibling} is in the same /64`);
}
assert.notEqual(rateLimitNetwork('2001:db8:a1:9::1').network, one, 'the next /64 is another network');
assert.equal(rateLimitNetwork('fe80::1%eth0').host, rateLimitNetwork('fe80::1').host, 'a zone names an interface, not a host');
assert.equal(rateLimitNetwork('::1').network, '0000:0000:0000:0000::/64');
assert.equal(rateLimitNetwork('::1.2.3.4').family, 'ipv6', 'the retired IPv4-compatible form is not an IPv4 client');
for (const nothing of ['', 'unknown', 'localhost', '01.2.3.4', '1.2.3.4 ', ' 1.2.3.4', '256.1.1.1', '2001:db8::1::2', '2001:db8::1:2:3:4:5:6', ':::', null, undefined, 42, {}, '1'.repeat(65)]) {
  assert.deepEqual(rateLimitNetwork(nothing), NONE, `${JSON.stringify(nothing)} is no address`);
}

/* Random addresses, written in the URL parser's canonical (compressed) spelling, read back to the groups they were made from. */
let checked = 0;
for (let i = 0; i < 5000; i += 1) {
  const bytes = crypto.randomBytes(16);
  const groups = Array.from({ length: 8 }, (_, g) => bytes.readUInt16BE(g * 2));
  const zeros = crypto.randomInt(8);
  const run = crypto.randomInt(5);
  for (let g = zeros; g < Math.min(8, zeros + run); g += 1) groups[g] = 0;
  const written = new URL(`http://[${groups.map(group => group.toString(16)).join(':')}]/`).hostname.slice(1, -1);
  const read = rateLimitNetwork(i % 2 ? written.toUpperCase() : written);
  const mapped = groups.slice(0, 5).every(group => group === 0) && groups[5] === 0xffff;
  const translated = groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every(group => group === 0);
  if (mapped || translated) { assert.equal(read.family, 'ipv4', written); continue; }
  assert.equal(read.host, groups.map(group => group.toString(16).padStart(4, '0')).join(':'), written);
  assert.equal(read.network, `${groups.slice(0, 4).map(group => group.toString(16).padStart(4, '0')).join(':')}::/64`, written);
  checked += 1;
}
assert(checked > 4900, `${checked} addresses read`);

console.log('rate limit network: ok');
