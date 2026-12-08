'use strict';
/*
 * An account as a sign-in leaves it in a session: with the id its provider
 * gave it and the key that id derives. A fixture that names only a login is
 * given an id worked out from the login, so one login is one account across a
 * test. The key is the one a server without a database gives; a test against
 * the identity directory signs in through the server instead.
 */
const crypto = require('node:crypto');
const { providerIdentityKey } = require('../../apps/api/src/modules/identity-access/index.ts');

/* A provider id for a fixture login: a whole number above zero, the same for the same login. */
function fixtureId(login) {
  return 1 + crypto.createHash('sha256').update(String(login)).digest().readUInt32BE(0);
}

function signedIn(account) {
  const identified = account.authMethod === 'github-app'
    ? account
    : { providerAccountId: fixtureId(account.login), ...account };
  const identityKey = providerIdentityKey(identified, { perAuthorizer: true });
  if (!identityKey) throw new TypeError('A signed-in fixture account needs the ids its provider gives');
  return { ...identified, identityKey };
}

module.exports = { fixtureId, signedIn };
