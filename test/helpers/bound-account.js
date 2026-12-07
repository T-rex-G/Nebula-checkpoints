'use strict';
/*
 * For a test that writes a database's sessions itself, or keeps rows under a
 * key of its own choosing: what the identity directory would hold after the
 * sign-in the test skips. The directory is the real one, so the database's
 * own rules about scopes and sessions are met rather than stepped around.
 */
const { createIdentityDirectory, providerSubject } = require('../../apps/api/src/modules/identity-access/index.ts');
const { fixtureId, signedIn } = require('./signed-in-account');

/* The directory over a pool, or over one connection that a test holds. */
function directoryOver(database) {
  const pool = typeof database.totalCount === 'number' ? database : {
    query: (...args) => database.query(...args),
    connect: async () => ({ query: (...args) => database.query(...args), release() {} })
  };
  return createIdentityDirectory({ pool: () => pool });
}

/* The account as a sign-in leaves it in a session: its scope, its principal and that principal's session epoch. */
async function boundAccount(database, account) {
  const identified = signedIn(account);
  const admission = await directoryOver(database).admit({ subject: providerSubject(identified), issuedKey: identified.identityKey, legacyKeys: [] });
  return { ...identified, identityKey: admission.scopeKey, principalId: admission.principalId, sessionEpoch: admission.sessionEpoch };
}

/* A scope under a key the test chose, owned by a principal of its own, for a test about what is kept under a key. */
async function ownedScope(database, scopeKey, label = scopeKey) {
  const id = fixtureId(`scope:${label}`);
  return directoryOver(database).admit({
    subject: { provider: 'github', authority: 'github.com', subject: String(id), login: `fixture-${id}`, connection: `account:${id}` },
    issuedKey: scopeKey, legacyKeys: []
  });
}

/*
 * The principals that own the scopes given, as a session row names them. The database refuses a standard session
 * that does not name the owner of every scope it carries, which is how it tells a release that asks the directory
 * from one that does not. The argument is the position of the keys among the statement's values.
 */
const namedOwners = position => `ARRAY(SELECT DISTINCT principal_id FROM nv_identity_scopes WHERE scope_key=ANY($${position}::text[]) AND principal_id IS NOT NULL)`;

module.exports = { boundAccount, namedOwners, ownedScope };
