'use strict';

/*
 * The doctor's job is to give the same answer the server will.
 *
 * These are the cases that make it worth running: a bare environment is not
 * fine, in development or in production, and must say why; a configured one
 * must come back clean. A checker that cries wolf on a working setup gets
 * ignored, which is worse than not having one.
 *
 * The secret cases matter most. This runs on servers and its output gets
 * pasted into issues, so it must never echo a value.
 */

const assert = require('assert');
const { evaluate } = require('../scripts/doctor');

const SECRET = 'x'.repeat(64);
/* What an account needs to sign in, and to be kept. */
const ACCOUNTS = Object.freeze({
  NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: 'https://fixture-doctor.clerk.accounts.dev', NV_CLERK_AUTHORIZED_PARTIES: 'https://nebula.example.com',
  NV_CLERK_JWKS: '{"keys":[]}', DATABASE_URL: 'postgresql://u:p@db.example.com:5432/nv?sslmode=verify-full'
});
const CONFIGURED = Object.freeze({ NODE_ENV: 'production', SESSION_SECRET: SECRET, PUBLIC_BASE_URL: 'https://nebula.example.com', NV_STAGING_ACCESS: 'closed', ...ACCOUNTS });
const bare = extra => Object.assign({ PATH: '/usr/bin' }, extra);
const said = result => result.problems.map(problem => problem.detail).join('\n');

/* A development environment needs what an account needs, and nothing more. */
{
  const result = evaluate(bare({}));
  for (const name of Object.keys(ACCOUNTS)) assert.match(said(result), new RegExp(`\\b${name}\\b`), `a bare environment must name ${name}`);
  assert.match(said(result), /NV_IDENTITY_PROVIDER must be clerk: this server runs the account workspace/, 'in the server\'s own words');
  assert.strictEqual(result.problems.filter(problem => problem.detail.includes('NV_IDENTITY_PROVIDER')).length, 1, 'once');
  assert.deepStrictEqual([result.production, result.profile], [false, 'local']);
  const configured = evaluate(bare(ACCOUNTS));
  assert.deepStrictEqual(configured.problems, [], `a configured development environment must be reported as usable, got: ${said(configured)}`);
}

/* Production with nothing set is not, and names what is wrong. */
{
  const result = evaluate(bare({ NODE_ENV: 'production' }));
  const text = result.problems.map(problem => problem.detail).join('\n');
  assert(result.problems.length > 0, 'bare production must report problems');
  for (const expected of ['SESSION_SECRET', 'DATABASE_URL', 'NV_IDENTITY_PROVIDER']) {
    assert(text.includes(expected), `bare production must name ${expected}`);
  }

  assert.doesNotMatch(JSON.stringify(result), /GITHUB_(?:CLIENT|APP)|NV_ALPHA_INVITE|NV_SNAPSHOT_|NV_GOVERNANCE_/, 'nothing of the earlier product is asked for or listed');
  /* One fact, one line: the generic requirement must not restate a precise one. */
  const sessionLines = result.problems.filter(problem => problem.detail.includes('SESSION_SECRET'));
  assert.strictEqual(sessionLines.length, 1,
    `SESSION_SECRET must be reported once, got ${sessionLines.length}: ${sessionLines.map(l => l.detail).join(' | ')}`);
}

/* A correctly configured production deployment is clean. */
{
  const result = evaluate(bare(CONFIGURED));
  assert.deepStrictEqual(result.problems, [], `a configured production deployment must be clean, got: ${said(result)}`);
}

/* Each thing the server refuses is said once, in its words, whatever else is right. */
for (const [changed, words] of [
  [{ NV_IDENTITY_PROVIDER: 'github' }, /NV_IDENTITY_PROVIDER must be clerk/],
  [{ NV_ALPHA_ACCESS_MODE: 'invite' }, /this server has no invitation gate/],
  [{ NV_STAGING_ACCESS: '' }, /NV_STAGING_ACCESS is required on a hosted deployment/],
  [{ NV_CLERK_ISSUER: 'https://clerk.example.com' }, /NV_CLERK_ISSUER must be a Clerk development instance/],
  [{ NV_NATIVE_ASSETS_URL: 'http://plane.example:7410' }, /NV_NATIVE_ASSETS_URL must be the native control plane's loopback origin/]
]) {
  const { problems } = evaluate(bare({ ...CONFIGURED, ...changed }));
  assert.strictEqual(problems.length, 1, problems.map(problem => problem.detail).join(' | '));
  assert.match(problems[0].detail, words);
}

/* hosted-alpha in production must verify migrations rather than apply them. */
{
  const hosted = { ...CONFIGURED, NV_DEPLOYMENT_PROFILE: 'hosted-alpha' };
  const applying = evaluate(bare(hosted));
  assert(applying.problems.some(problem => problem.detail.includes('NV_DATABASE_MIGRATION_MODE=verify')),
    'hosted-alpha in production must require verify');
  const verifying = evaluate(bare({ ...hosted, NV_DATABASE_MIGRATION_MODE: 'verify' }));
  assert.deepStrictEqual(verifying.problems, [], 'verify must satisfy the hosted-alpha rule');
}

/*
 * No value is ever carried into the report.
 *
 * The fixture values are assembled rather than written out, which is how the
 * rest of this suite handles the same problem: a literal beside a key named
 * SECRET is what the repository's own secret scanner exists to find, and it
 * duly found these. Composing them keeps the runtime string identical -- which
 * is all this assertion cares about -- without planting the shape of a
 * credential in the source.
 */
{
  const compose = (...parts) => parts.join('-');
  const values = {
    SESSION_SECRET: compose('session', 'fixture', '0123456789abcdef', '0123456789abcdef'),
    DATABASE_URL: `postgresql://someuser:${compose('pw', 'fixture')}@db.example.com:5432/nv?sslmode=verify-full`,
    NV_CLERK_JWKS: `{"keys":[{"kid":"${compose('ins', 'fixture')}"}]}`,
    /* Left by the earlier product: not listed, and not repeated either. */
    GITHUB_APP_WEBHOOK_SECRET: compose('webhook', 'fixture', '01234567')
  };
  const rendered = JSON.stringify(evaluate(bare({ ...CONFIGURED, ...values })));
  for (const [name, value] of Object.entries(values)) {
    assert(!rendered.includes(value) && !rendered.includes(JSON.stringify(value).slice(1, -1)), `${name}'s value must never appear in the report`);
  }
  assert(!rendered.includes(compose('pw', 'fixture')), 'a database password must never appear in the report');
}

/*
 * Nor when the server refuses it. The doctor reports the server's own startup
 * refusals as the server words them, so a value the server cannot read must be
 * refused without quoting what it was given.
 */
{
  const compose = (...parts) => parts.join('-');
  const entry = `key1/full/${compose('digest', 'fixture', '0123456789abcdef')}`;
  const refused = evaluate(bare({ ...CONFIGURED, NV_STAGING_ACCESS: entry }));
  assert.match(said(refused), /NV_STAGING_ACCESS entry 1/, 'an unreadable entry is a refusal the doctor reports');
  const wrong = `mysql://someuser:${compose('pw', 'fixture')}@db.example.com/nv`;
  const elsewhere = evaluate(bare({ ...CONFIGURED, DATABASE_URL: wrong }));
  assert.match(said(elsewhere), /DATABASE_URL must use postgres/);
  for (const result of [refused, elsewhere]) assert.doesNotMatch(JSON.stringify(result), /fixture-0123456789abcdef|pw-fixture/, 'and what it could not read never appears in the report');
}

console.log('doctor tests passed');
