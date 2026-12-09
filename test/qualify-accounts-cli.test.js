'use strict';

/* The account qualification's own rules: what it agrees to run against, and how it reads the page policy. No browser is started. */
const assert = require('node:assert/strict');
const { parseArgs, frontendApiOf, policyFindings } = require('../scripts/qualify-accounts.js');

const ALPHA = 'nv-alpha+clerk_test@example.com';
const BETA = 'nv-beta+clerk_test@example.com';
const args = (origin, alpha = ALPHA, beta = BETA) => ['--origin', origin, '--alpha', alpha, '--beta', beta];

/* Synthetic accounts on an HTTPS deployment, or a local server. */
assert.deepEqual({ ...parseArgs(args('https://staging.example.com')) }, { origin: 'https://staging.example.com', secure: true, alpha: ALPHA, beta: BETA, report: '', chromium: '', proxy: '' });
assert.equal(parseArgs([...args('https://staging.example.com'), '--proxy', 'http://127.0.0.1:3128']).proxy, 'http://127.0.0.1:3128');
assert.equal(parseArgs(args('http://localhost:4317')).secure, false);
for (const [argv, refused] of [
  [args('http://staging.example.com'), /https origin/],
  [args('https://staging.example.com/account'), /https origin/],
  [args('not a url'), /origin/],
  [args('https://staging.example.com', 'person@example.com'), /Clerk test address/],
  [args('https://staging.example.com', ALPHA, ALPHA.toUpperCase()), /two different accounts/],
  [[...args('https://staging.example.com'), '--token', 'x'], /Unknown argument/],
  [['--origin'], /needs a value/],
  [[...args('https://staging.example.com'), '--proxy', 'socks5://127.0.0.1:1080'], /proxy URL/]
]) {
  assert.throws(() => parseArgs(argv), refused, argv.join(' '));
}

/* The Frontend API is read from a development key only. */
const key = host => `pk_test_${Buffer.from(`${host}$`).toString('base64')}`;
assert.equal(frontendApiOf(key('fixture-12.clerk.accounts.dev')), 'https://fixture-12.clerk.accounts.dev');
assert.equal(frontendApiOf(key('attacker.example')), '');
assert.equal(frontendApiOf(`pk_live_${Buffer.from('clerk.example.com$').toString('base64')}`), '');
assert.equal(frontendApiOf(''), '');

/* The policy is Clerk's documented set: anything missing, and anything wider, is named. */
const API = 'https://fixture-12.clerk.accounts.dev';
const documented = [
  "default-src 'self'", `script-src 'self' ${API} https://challenges.cloudflare.com https://*.protect.clerk.com`, "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https://img.clerk.com", `connect-src 'self' ${API} https://*.protect.clerk.com:*`, "worker-src 'self' blob:", "object-src 'none'",
  "base-uri 'none'", "form-action 'self'", 'frame-src https://challenges.cloudflare.com https://*.protect.clerk.com', "frame-ancestors 'none'"
].join('; ');
assert.deepEqual(policyFindings(documented, API), []);
assert.deepEqual(policyFindings(documented.replace(" 'self' https://fixture-12", " 'self' https: https://fixture-12"), API), ['script-src also admits https:']);
assert.deepEqual(policyFindings(documented.replace(`connect-src 'self' ${API}`, "connect-src 'self'"), API), [`connect-src lacks ${API}`]);
assert.deepEqual(policyFindings(documented.replace("; frame-ancestors 'none'", ''), API), ['frame-ancestors is missing']);
assert(policyFindings(documented.replace("script-src 'self'", "script-src 'self' 'unsafe-eval'"), API).includes('the policy admits evaluation'));
assert(policyFindings(documented.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'"), API).includes('the policy admits inline script'));
assert(policyFindings(documented, 'https://other.clerk.accounts.dev').length > 0, 'another instance\'s policy is not this one\'s');

console.log('account qualification rules passed');
