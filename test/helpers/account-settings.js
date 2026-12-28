'use strict';
/*
 * What a test's server needs to start: a Clerk development instance that is
 * nobody's, whose key is made here, and a database. Nothing reaches a real
 * provider: the server verifies a token against the keys it is given.
 */
const crypto = require('node:crypto');

const HOST = 'fixture-settings.clerk.accounts.dev';
const ISSUER = `https://${HOST}`;
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KEYS = JSON.stringify({ keys: [{ ...signing.publicKey.export({ format: 'jwk' }), kid: 'ins_fixture', alg: 'RS256', use: 'sig' }] });
/* Where nothing listens, for what must hold whatever the database does. */
const NO_DATABASE = 'postgresql://nobody@127.0.0.1:9/none?sslmode=disable';

const originOf = port => (port ? `http://127.0.0.1:${port}` : 'http://127.0.0.1');

function accountSettings({ port = 0, databaseUrl = NO_DATABASE } = {}) {
  return {
    NODE_ENV: 'test', PORT: String(port), SESSION_SECRET: crypto.randomBytes(40).toString('hex'), DATABASE_URL: databaseUrl, NV_DB_INSECURE: '1',
    NV_IDENTITY_PROVIDER: 'clerk', NV_CLERK_ISSUER: ISSUER, NV_CLERK_AUTHORIZED_PARTIES: originOf(port), NV_CLERK_JWKS: KEYS,
    NV_CLERK_PUBLISHABLE_KEY: `pk_test_${Buffer.from(`${HOST}$`).toString('base64')}`
  };
}

const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');

/* A session token as the instance would sign one for `sub`, for the page the server is told it serves. */
function accountToken({ port = 0, sub, sid, claims = {} }) {
  const now = Math.floor(Date.now() / 1000);
  const head = `${encode({ alg: 'RS256', typ: 'JWT', kid: 'ins_fixture' })}.${encode({
    iss: ISSUER, azp: originOf(port), sub, sid, iat: now - 1, nbf: now - 10, exp: now + 59, v: 2, jti: crypto.randomBytes(8).toString('hex'), ...claims
  })}`;
  return `${head}.${crypto.sign('sha256', Buffer.from(head), signing.privateKey).toString('base64url')}`;
}

module.exports = { accountSettings, accountToken, NO_DATABASE };
