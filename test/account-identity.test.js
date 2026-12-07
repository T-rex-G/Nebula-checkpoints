'use strict';
/*
 * Who an account is and which accounts are served
 * (identity-access/domain/account-identity.ts), and how a hosted session
 * written by two requests at once is merged (domain/hosted-session-merge.ts).
 */
const assert = require('assert');
const {
  identityKey, carriesIdentity, legacyNameKeys, providerIdentityKey, providerSubject, currentBinding, sameProviderAccount, providerAuthority,
  assertGithubAccount, isGithubAccount, githubSession, persistedSession, mergeHostedSessionValue, hostedAccountKey, recomputeHostedSessionMutation
} = require('../apps/api/src/modules/identity-access/index.ts');
const { hashJson } = require('../apps/api/src/platform/values/stable-hash.ts');

/* The identity key is the one the account carries. An account that carries none, or one out of shape, has no identity: nothing is worked out from its names. */
{
  const own = 'a'.repeat(64);
  const unbound = error => { assert.deepStrictEqual([error.status, error.code], [401, 'IDENTITY_UNBOUND']); return true; };
  assert.strictEqual(identityKey({ identityKey: own, login: 'alice' }), own);
  assert.strictEqual(carriesIdentity({ identityKey: own }), true);
  for (const account of [
    { login: 'alice' }, null, undefined, {}, { identityKey: 'A'.repeat(64), login: 'alice' }, { identityKey: own.slice(1), login: 'alice' },
    { provider: 'github', login: 'alice' }, { login: 'alice', providerAccountId: 42 },
    { login: 'alice', authMethod: 'github-app', installationId: '12', authorizedByLogin: 'Alice' }
  ]) {
    assert.throws(() => identityKey(account), unbound, `no key carried, no identity: ${JSON.stringify(account)}`);
    assert.strictEqual(carriesIdentity(account), false);
  }
  /* An account of a retired provider, which nobody can sign in with again, is read by the digest its session was written under. */
  const retired = { provider: 'gitea', baseUrl: 'https://git.example', login: 'bob' };
  assert.strictEqual(identityKey(retired), hashJson({ provider: 'gitea', baseUrl: 'https://git.example', login: 'bob' }));
  assert.strictEqual(identityKey({ provider: 'gitlab', login: 'bob' }), hashJson({ provider: 'gitlab', baseUrl: '', login: 'bob' }));
  assert.strictEqual(identityKey({ ...retired, identityKey: own }), own, 'and by its own key where it carries one');
  assert.strictEqual(carriesIdentity(retired), false);
  assert.strictEqual(isGithubAccount(retired), false, 'no request acts through it');
}

/* The digests an earlier release computed from names: read to find held history, and equal to no key an account is given. */
{
  assert.deepStrictEqual(legacyNameKeys({ login: 'alice' }), [hashJson({ provider: 'github', baseUrl: '', login: 'alice' })]);
  assert.deepStrictEqual(legacyNameKeys({ provider: 'gitea', baseUrl: 'https://git.example', login: 'bob' }), [hashJson({ provider: 'gitea', baseUrl: 'https://git.example', login: 'bob' })]);
  assert.deepStrictEqual(legacyNameKeys({ login: 'alice', authMethod: 'github-app', installationId: '12', authorizedByLogin: 'Alice' }),
    [hashJson({ provider: 'github', baseUrl: '', login: 'alice', authMethod: 'github-app', installationId: 12, authorizedByLogin: 'alice' })]);
  assert.notDeepStrictEqual(legacyNameKeys({ login: 'alice' }), legacyNameKeys({ login: 'Alice' }), 'a login was kept as it was written');
  assert.deepStrictEqual(legacyNameKeys({ login: '' }), [], 'no name, no digest');
  assert.deepStrictEqual(legacyNameKeys(null), []);
  const alice = { login: 'alice', providerAccountId: 42 };
  assert(!legacyNameKeys(alice).includes(providerIdentityKey(alice)), 'the key a provider id derives is never a digest of the name');
}

/* The person behind an account and the connection it is: the account's own id, or for an App connection whoever authorized it. */
{
  assert.deepStrictEqual(providerSubject({ login: 'alice', providerAccountId: 42 }), { provider: 'github', authority: 'github.com', subject: '42', login: 'alice', connection: 'account:42' });
  assert.deepStrictEqual(providerSubject({ login: 'renamed', providerAccountId: '42' }).connection, 'account:42', 'a rename changes neither the person nor the connection');
  assert.deepStrictEqual(
    providerSubject({ login: 'acme', authMethod: 'github-app', installationId: 10, installationAccountId: 5, authorizedByLogin: 'erin', authorizedById: 77 }),
    { provider: 'github', authority: 'github.com', subject: '77', login: 'erin', connection: 'app:10:5:77' }
  );
  for (const account of [
    null, {}, { login: 'alice' }, { login: 'alice', providerAccountId: 0 }, { login: 'alice', providerAccountId: 'x' },
    { provider: 'gitea', login: 'bob', providerAccountId: 4 },
    { authMethod: 'github-app', installationId: 10, installationAccountId: 5, authorizedByLogin: 'erin' },
    { authMethod: 'github-app', installationId: 10, authorizedById: 77 }, { authMethod: 'github-app', installationAccountId: 5, authorizedById: 77 }
  ]) assert.strictEqual(providerSubject(account), null, `no id, nobody: ${JSON.stringify(account)}`);
}

/* An account is current while the directory says its scope is owned by the principal it was issued to, in that principal's current epoch. */
{
  const account = { identityKey: 'a'.repeat(64), principalId: 'p-1', sessionEpoch: 3 };
  assert.strictEqual(currentBinding(account, { principalId: 'p-1', sessionEpoch: 3 }), true);
  assert.strictEqual(currentBinding(account, undefined), false, 'a scope the directory does not answer for');
  assert.strictEqual(currentBinding(account, { principalId: 'p-2', sessionEpoch: 3 }), false, 'a scope that is another principal\'s now');
  assert.strictEqual(currentBinding(account, { principalId: 'p-1', sessionEpoch: 4 }), false, 'a session issued before the principal\'s sessions were ended');
  assert.strictEqual(currentBinding({ ...account, sessionEpoch: 4 }, { principalId: 'p-1', sessionEpoch: 3 }), false, 'an epoch is equal or it is not current');
  assert.strictEqual(currentBinding({ ...account, sessionEpoch: '3' }, { principalId: 'p-1', sessionEpoch: 3 }), false);
  assert.strictEqual(currentBinding({ identityKey: account.identityKey }, { principalId: undefined, sessionEpoch: undefined }), false, 'an account the directory never bound');
  assert.strictEqual(currentBinding({ ...account, identityKey: '' }, { principalId: 'p-1', sessionEpoch: 3 }), false);
  assert.strictEqual(currentBinding(null, { principalId: 'p-1', sessionEpoch: 3 }), false);
}

/* The provider's host: github.com for GitHub, the base URL's host otherwise, nothing when it cannot be read. */
{
  assert.strictEqual(providerAuthority({}), 'github.com');
  assert.strictEqual(providerAuthority(null), 'github.com');
  assert.strictEqual(providerAuthority({ provider: 'github', baseUrl: 'https://ghe.example' }), 'github.com');
  assert.strictEqual(providerAuthority({ provider: 'gitea', baseUrl: 'https://Git.Example.com:8443/x' }), 'git.example.com:8443');
  assert.strictEqual(providerAuthority({ provider: 'gitea', baseUrl: 'not a url' }), '');
  assert.strictEqual(providerAuthority({ provider: 'gitea' }), '');
}

/*
 * The identity the provider gives: its own account id for a person, the installation for an App and, where asked,
 * the person who authorized it. A login takes no part in it, and where the provider did not say there is none.
 */
{
  const alice = { login: 'alice', providerAccountId: 42 };
  assert.strictEqual(providerIdentityKey(alice),
    hashJson({ domain: 'nv-alpha-provider-identity/account/v1', provider: 'github', authority: 'github.com', providerAccountId: 42 }));
  assert.strictEqual(providerIdentityKey(alice, { perAuthorizer: true }), providerIdentityKey(alice), 'a person is keyed alike with invitations on or off');
  assert.strictEqual(providerIdentityKey({ login: 'renamed', providerAccountId: '42' }), providerIdentityKey(alice), 'a renamed login is the same person');
  assert.notStrictEqual(providerIdentityKey({ login: 'alice', providerAccountId: 43 }), providerIdentityKey(alice), 'another account that took the login is another person');
  assert.notStrictEqual(providerIdentityKey(alice), legacyNameKeys({ login: 'alice' })[0], 'and neither is the digest of the login');
  assert.notStrictEqual(providerIdentityKey({ ...alice, provider: 'gitea', baseUrl: 'https://git.example' }), providerIdentityKey(alice), 'an id is one provider\'s');
  for (const providerAccountId of [0, -3, 1.5, 2 ** 60, 'x', '', null, undefined, Number.NaN, {}]) {
    assert.strictEqual(providerIdentityKey({ login: 'alice', providerAccountId }), null, `no id, no identity: ${String(providerAccountId)}`);
  }
  assert.strictEqual(providerIdentityKey(null), null);
  assert.strictEqual(providerIdentityKey({ identityKey: 'a'.repeat(64), login: 'alice' }), null, 'a key an account carries is not the provider speaking');

  const app = { login: 'erin', authMethod: 'github-app', installationId: '10', installationAccountId: 5, authorizedByLogin: 'x', authorizedById: 77 };
  assert.strictEqual(providerIdentityKey(app), hashJson({
    domain: 'nv-alpha-provider-identity/github-app/v1', provider: 'github', authority: 'github.com',
    authMethod: 'github-app', installationId: 10, installationAccountId: 5
  }));
  assert.strictEqual(providerIdentityKey({ ...app, authorizedByLogin: 'someone else', authorizedById: 78, login: 'other' }), providerIdentityKey(app),
    'in the alpha an installation is the same identity whoever authorized it: the tester holds them apart');
  assert.strictEqual(providerIdentityKey(app, { perAuthorizer: true }), hashJson({
    domain: 'nv-provider-identity/github-app-connection/v1', provider: 'github', authority: 'github.com',
    authMethod: 'github-app', installationId: 10, installationAccountId: 5, authorizedById: 77
  }));
  assert.strictEqual(providerIdentityKey({ ...app, authorizedByLogin: 'renamed', login: 'erin-renamed' }, { perAuthorizer: true }), providerIdentityKey(app, { perAuthorizer: true }),
    'outside it a connection is its installation and the person, under whatever logins');
  assert.notStrictEqual(providerIdentityKey({ ...app, authorizedById: 78 }, { perAuthorizer: true }), providerIdentityKey(app, { perAuthorizer: true }),
    'and two people who authorize one installation are two connections');
  assert.notStrictEqual(providerIdentityKey(app, { perAuthorizer: true }), providerIdentityKey(app), 'the two are never one key');
  for (const missing of ['installationId', 'installationAccountId']) {
    for (const value of [0, -1, 'x', undefined]) {
      assert.strictEqual(providerIdentityKey({ ...app, [missing]: value }), null, `${missing} ${String(value)}`);
      assert.strictEqual(providerIdentityKey({ ...app, [missing]: value }, { perAuthorizer: true }), null, `${missing} ${String(value)}, per authorizer`);
    }
  }
  for (const authorizedById of [0, -1, 'x', undefined]) {
    assert.strictEqual(providerIdentityKey({ ...app, authorizedById }, { perAuthorizer: true }), null, `no authorizer, no connection: ${String(authorizedById)}`);
    assert.notStrictEqual(providerIdentityKey({ ...app, authorizedById }), null, 'the alpha does not read the authorizer');
  }
  assert.strictEqual(providerIdentityKey({ ...app, providerAccountId: 42 }), providerIdentityKey(app), 'an App connection is never keyed as a person');
}

/* One provider account under two logins is one account; two accounts under one login are two. */
{
  assert.strictEqual(sameProviderAccount({ login: 'alice', providerAccountId: 42 }, { login: 'renamed', providerAccountId: '42' }), true);
  assert.strictEqual(sameProviderAccount({ login: 'alice', providerAccountId: 42 }, { login: 'alice', providerAccountId: 43 }), false);
  assert.strictEqual(sameProviderAccount({ login: 'alice', providerAccountId: 42 }, { login: 'alice', providerAccountId: 42, provider: 'gitea' }), false);
  for (const id of [0, undefined, 'x', -1]) {
    assert.strictEqual(sameProviderAccount({ login: 'alice', providerAccountId: id }, { login: 'alice', providerAccountId: id }), false, `no id says nothing: ${String(id)}`);
  }
  assert.strictEqual(sameProviderAccount(null, null), false);
}

/* Served accounts: GitHub on github.com, by refusal codes a request can be given. */
{
  for (const account of [{}, { provider: 'github' }, { baseUrl: 'https://github.com' }, { provider: 'github', baseUrl: '' }]) {
    assert.doesNotThrow(() => assertGithubAccount(account));
    assert.strictEqual(isGithubAccount(account), true);
  }
  for (const account of [null, undefined, 'text', 7, [], ['github'], { provider: 'gitea' }, { provider: null }]) {
    assert.throws(() => assertGithubAccount(account), error => error.status === 401 && error.code === 'PROVIDER_UNSUPPORTED'
      && error.message === 'Only GitHub accounts are supported. Sign in with GitHub.', JSON.stringify(account));
    assert.strictEqual(isGithubAccount(account), false);
  }
  assert.throws(() => assertGithubAccount({ baseUrl: 'https://ghe.example' }),
    error => error.status === 401 && error.code === 'PROVIDER_AUTHORITY_UNSUPPORTED' && error.message === 'Custom Git server URLs are not supported');
}

/* The session as a request may act through it. */
{
  const alice = { login: 'alice' };
  const bob = { login: 'bob', provider: 'github' };
  const retired = { login: 'old', provider: 'gitea', baseUrl: 'https://git.example' };
  const whole = { accounts: [alice, bob], active: 1, security: { stepUp: { action: 'x' } } };
  assert.strictEqual(githubSession(whole), whole, 'a session of GitHub accounts only is returned as it is');
  assert.strictEqual(githubSession(null), null);
  assert.strictEqual(githubSession({ accounts: 'none' }), null);
  assert.strictEqual(githubSession({ accounts: [retired] }), null, 'nothing a request may act through');
  assert.deepStrictEqual(githubSession({ accounts: [retired, alice, bob], active: 2, security: { sessionNonce: 'n', stepUp: { action: 'x' } }, other: 1 }), {
    accounts: [alice, bob], active: 1, retiredSelection: false, security: { sessionNonce: 'n', stepUp: null }, other: 1
  }, 'a retired account is left out, the selection follows its account, and step-up is dropped');
  assert.deepStrictEqual(githubSession({ accounts: [alice, retired], active: 1 }), {
    accounts: [alice], active: 0, retiredSelection: true, security: { stepUp: null }
  }, 'a retired selection is said, not replaced');
  /* The selection is clamped into the list before it is followed: [alice, retired, bob] read as [alice, bob]. */
  for (const [active, expected, retiredSelection] of [[-1, 0, false], [0, 0, false], ['1', 0, true], [2, 1, false], [9, 1, false], [undefined, 0, false], [Number.NaN, 0, false]]) {
    const read = githubSession({ accounts: [alice, retired, bob], active });
    assert.deepStrictEqual([read.active, read.retiredSelection], [expected, retiredSelection], String(active));
  }
  assert.deepStrictEqual(persistedSession({ accounts: [alice], retiredSelection: true, active: 0 }), { accounts: [alice], active: 0 });
  const plain = { accounts: [alice] };
  assert.strictEqual(persistedSession(plain), plain);
  assert.strictEqual(persistedSession(null), null);
  assert.strictEqual(persistedSession('text'), 'text');
}

/* Merging a field: the request's changes to what it read win; what it left alone keeps the other request's value. */
{
  assert.deepStrictEqual(mergeHostedSessionValue({ a: 1 }, { a: 1 }, { a: 2, b: 3 }), { a: 2, b: 3 }, 'nothing changed: the current value');
  assert.deepStrictEqual(mergeHostedSessionValue({ a: 1, b: 1 }, { a: 5, b: 1 }, { a: 2, b: 9, c: 4 }), { a: 5, b: 9, c: 4 });
  assert.deepStrictEqual(mergeHostedSessionValue({ a: 1, b: 1 }, { b: 2 }, { a: 7, b: 1 }), { b: 2 }, 'a field the request removed is removed');
  assert.deepStrictEqual(mergeHostedSessionValue({ a: { x: 1, y: 1 } }, { a: { x: 2, y: 1 } }, { a: { x: 1, y: 3 } }), { a: { x: 2, y: 3 } }, 'objects within objects');
  assert.deepStrictEqual(mergeHostedSessionValue([1], [2], [3]), [2], 'a list is replaced, not merged');
  assert.deepStrictEqual(mergeHostedSessionValue({ a: 1 }, { a: 2 }, 'text'), { a: 2 });
  const current = { deep: { list: [1] } };
  const merged = mergeHostedSessionValue({ x: 1 }, { x: 1 }, current);
  assert.notStrictEqual(merged.deep, current.deep, 'the result shares nothing with its inputs');
}

/* Merging the accounts: by who they are, the request's order first, and the selection by its account. */
{
  const [a, b, c, d] = ['a', 'b', 'c', 'd'].map((login, index) => ({ login, identityKey: String(index + 1).repeat(64) }));
  assert.strictEqual(hostedAccountKey(a), `github\0${'1'.repeat(64)}`);
  assert.strictEqual(hostedAccountKey({ provider: 'gitea', login: 'renamed', identityKey: a.identityKey }), `gitea\0${a.identityKey}`, 'an account is placed by the key it carries, under any login');
  assert.strictEqual(hostedAccountKey({ provider: 'gitea', login: 'a' }), 'gitea\0name:a', 'one that carries none is placed by its name, which is no identity');
  assert.notStrictEqual(hostedAccountKey({ login: 'a' }), hostedAccountKey(a));
  const base = { accounts: [a, b], active: 0, theme: 'dark' };
  const desired = { accounts: [b, c], active: 1, theme: 'dark' };
  const current = { accounts: [a, b, d], active: 2, theme: 'light' };
  assert.deepStrictEqual(recomputeHostedSessionMutation(base, desired, current), {
    theme: 'light', accounts: [b, c, d], active: 1
  }, 'a removed, c added, d (the other request\'s) kept after; c selected where it now sits');
  const changed = { ...b, token: 'new' };
  assert.deepStrictEqual(recomputeHostedSessionMutation(base, { accounts: [a, changed], active: 0 }, { accounts: [a, { ...b, token: 'other' }] }).accounts,
    [a, changed], 'an account the request changed is written');
  assert.deepStrictEqual(recomputeHostedSessionMutation(base, { accounts: [a, b], active: 0 }, { accounts: [{ ...b, token: 'other' }, a] }).accounts,
    [a, { ...b, token: 'other' }], 'an account it left alone keeps the other request\'s value');
  assert.strictEqual(recomputeHostedSessionMutation(base, { accounts: [b], active: 0 }, { accounts: [] }).active, 0);
  assert.strictEqual(recomputeHostedSessionMutation(base, { accounts: [a], active: 4 }, { accounts: [a, d] }).active, 0, 'no selected account: the first');
  assert.deepStrictEqual(recomputeHostedSessionMutation(null, desired, current), desired, 'without a base, the request wins');
  assert.notStrictEqual(recomputeHostedSessionMutation({ accounts: 'none' }, desired, current), desired, 'a copy, not the request\'s object');
}

console.log('account identity tests passed');
