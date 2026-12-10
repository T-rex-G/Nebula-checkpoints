'use strict';

/*
 * The account page's lifecycle under interleavings (ADR-102), against a
 * stand-in for Clerk and the
 * server whose every answer the test releases by hand, so each ordering is
 * forced rather than hoped for.
 *
 *   - Signing out reports what actually happened: the server's session ended
 *     and Clerk's, or which of the two did not, with a way to try again. The
 *     workspace is hidden from the moment sign-out starts, and nothing signs
 *     the page in again while a sign-out is unresolved -- not a Clerk event,
 *     not a confirmation, not a reload.
 *   - An exchange answers for the Clerk session and user it was started for.
 *     A switch while it is on its way makes it obsolete: its answer is not
 *     shown, and the page exchanges again for the session that is current.
 *   - Signing out waits for an exchange already on its way to settle before
 *     ending the server's session, so the session that exchange may have set
 *     is the one that ends; and the exchange's answer is never shown.
 */
const assert = require('node:assert/strict');
const { loadPageModule } = require('./helpers/page-module');

const { createAccountFlow } = loadPageModule('apps/web/src/account/account-flow.ts', {});
const NOW = Date.parse('2026-12-09T12:00:00Z');
const at = minutes => new Date(NOW + minutes * 60_000).toISOString();
const body = (subject, workspace, providerSession) => ({
  account: { provider: 'clerk', subject },
  workspace: { id: workspace, kind: 'personal', role: 'owner', createdAt: at(-60) },
  session: { expiresAt: at(720), verifiedUntil: at(10), providerSession }
});
const A = body('user_fixtureAlpha', 'aaaaaaaa-0000-4000-8000-000000000001', 'sess_a');
const B = body('user_fixtureBeta', 'bbbbbbbb-0000-4000-8000-000000000002', 'sess_b');
const tick = async (n = 4) => { for (let i = 0; i < n; i += 1) await new Promise(resolve => setImmediate(resolve)); };
const deferred = () => { let resolve; let reject; const promise = new Promise((ok, no) => { resolve = ok; reject = no; }); return { promise, resolve, reject }; };

function fixture({ session = null, intent = false, coordinate = undefined, lastExchange = undefined } = {}) {
  const calls = [];
  const states = [];
  const pending = [];
  const listeners = [];
  const users = { sess_a: 'user_fixtureAlpha', sess_b: 'user_fixtureBeta' };
  const sessionOf = id => ({
    id,
    getToken(options) {
      calls.push(['token', id, options && options.skipCache]);
      const gate = deferred();
      pending.push({ kind: 'token', id, gate });
      return gate.promise;
    }
  });
  /* What the provider holds for this browser, and what the page's copy of it lists until it is read again. */
  const provider = new Set(session ? [session] : []);
  const client = {
    signedInSessions: [...provider],
    reloadUnreachable: false,
    /* A client whose shape no longer carries the list: nothing then confirms the provider's part. */
    listMissing: false,
    async reload() { calls.push(['clerk.reload']); if (!client.reloadUnreachable) client.signedInSessions = client.listMissing ? undefined : [...provider]; }
  };
  const slept = [];
  const clerk = {
    session: session ? sessionOf(session) : null,
    client,
    /* clerk-js's own word for how far it got: 'ready' once its client was read. */
    status: 'ready',
    get user() { return this.session ? { id: users[this.session.id], primaryEmailAddress: { emailAddress: `${users[this.session.id]}@example.com` } } : null; },
    signOutFails: false,
    /* clerk-js swallows a network failure while it removes the session: the call resolves and the session is still there. */
    signOutSwallows: false,
    /* What clerk-js 6.50.1 was seen to do in a real browser when its sign-out call failed: it resolves and forgets the session in the page, while the provider keeps it and the client still lists it. */
    signOutForgets: false,
    /* Another tab of this browser signs in at the moment of the sign-out: the provider lists a session this page has not seen. */
    signsInElsewhere: false,
    /* Clerk's sign-out call fails and Clerk is left degraded, holding a fresh client that lists no session, while the provider keeps it. */
    signOutDegrades: false,
    async load() {},
    mountSignIn() {},
    unmountSignIn() {},
    addListener(listener) { listeners.push(listener); },
    async signOut(callback) {
      calls.push(['clerk.signOut', typeof callback === 'function' ? 'no-navigation' : 'navigates']);
      if (clerk.signOutFails) throw new Error('provider unreachable');
      if (clerk.signOutSwallows) return;
      clerk.session = null;
      if (clerk.signOutDegrades) { clerk.status = 'degraded'; client.signedInSessions = []; client.reloadUnreachable = true; return; }
      if (!clerk.signOutForgets) { provider.clear(); client.signedInSessions = []; }
      if (clerk.signsInElsewhere) provider.add('sess_b');
      if (typeof callback === 'function') await callback();
    },
    /* A session appears, or the provider confirms this browser holds none (signed out here or in another tab). */
    emit(id) {
      clerk.session = id ? sessionOf(id) : null;
      if (id) provider.add(id); else provider.clear();
      client.signedInSessions = [...provider];
      for (const listener of listeners) listener({ session: clerk.session });
    },
    /* Clerk could not read its client (its Frontend API failed or was throttled): no session, and no word on whether there is one. */
    degrade() {
      clerk.status = 'loading';
      clerk.session = null;
      clerk.client = null;
      for (const listener of listeners) listener({ session: null });
    },
    /* Clerk loaded degraded: its client could not be read, and it holds a fresh one that lists no session -- which proves nothing. */
    degradeEmpty() {
      clerk.status = 'degraded';
      clerk.session = null;
      client.signedInSessions = [];
      for (const listener of listeners) listener({ session: null });
    },
    /* It reads its client again: the provider's own state, whatever it is. */
    recover(id) {
      clerk.status = 'ready';
      clerk.client = client;
      if (id) provider.add(id); else provider.clear();
      client.signedInSessions = [...provider];
      clerk.session = id ? sessionOf(id) : null;
      for (const listener of listeners) listener({ session: clerk.session });
    }
  };
  const api = (method, path, payload) => {
    calls.push([method, path, payload && payload.token]);
    const gate = deferred();
    pending.push({ kind: 'api', method, path, gate });
    return gate.promise;
  };
  const marks = { set: intent };
  const flow = createAccountFlow({
    clerk, api,
    onState: state => states.push(state.kind === 'signed-in' ? `signed-in:${state.body.account.subject}`
      : state.kind === 'sign-out-failed' ? `sign-out-failed:${state.server ? 'server-ok' : 'server-failed'}/${state.provider ? 'clerk-ok' : 'clerk-failed'}`
        : state.kind === 'refused' ? `refused:${state.refusal}` : state.kind === 'unavailable' ? `unavailable:${state.reason}` : state.kind),
    now: () => NOW,
    setTimer: () => ({}),
    clearTimer: () => {},
    intent: { read: () => marks.set, set: () => { marks.set = true; }, clear: () => { marks.set = false; } },
    sleep: async ms => { slept.push(ms); await tick(1); },
    random: () => 0,
    ...(coordinate ? { coordinate } : {}),
    ...(lastExchange ? { lastExchange } : {})
  });
  /* Release the oldest outstanding call of a kind with an answer. */
  const release = async (kind, answer, match = () => true) => {
    const index = pending.findIndex(each => each.kind === kind && match(each));
    assert(index >= 0, `no outstanding ${kind} call to release`);
    const [entry] = pending.splice(index, 1);
    if (answer instanceof Error) entry.gate.reject(answer); else entry.gate.resolve(answer);
    await tick();
  };
  const token = (id = undefined) => release('token', `token-${Math.random().toString(36).slice(2)}`, each => !id || each.id === id);
  /* Clerk's answer to a mint, as given: within one second it gives the same token again. */
  const tokenAs = value => release('token', value);
  const post = answer => release('api', answer, each => each.method === 'POST');
  const del = answer => release('api', answer, each => each.method === 'DELETE');
  const get = answer => release('api', answer, each => each.method === 'GET');
  return { flow, clerk, calls, states, pending, marks, token, tokenAs, post, del, get, slept };
}

/* One browser's exchange lock, as two tabs share it: whoever holds it runs; the next waits its turn. */
function sharedLock() {
  let tail = Promise.resolve();
  const held = { count: 0 };
  const coordinate = work => {
    const turn = tail.then(async () => { held.count += 1; try { return await work(); } finally { held.count -= 1; } });
    tail = turn.catch(() => undefined);
    return turn;
  };
  return { coordinate, held };
}
const USED = { status: 409, body: { code: 'ACCOUNT_TOKEN_USED', error: 'This sign-in was already used. Sign in again.' } };
const ok = value => ({ status: 200, body: value });
const NO_CONTENT = { status: 204, body: null };

process.exitCode = 1;
(async () => {
  /* T04. Signing out: every outcome named for what it is. */
  for (const [label, server, provider, expected] of [
    ['both end', NO_CONTENT, true, 'signed-out'],
    ['server refuses (500)', { status: 500, body: { code: 'INTERNAL' } }, true, 'sign-out-failed:server-failed/clerk-ok'],
    ['server throttled (429)', { status: 429, body: { code: 'RATE_LIMITED' } }, true, 'sign-out-failed:server-failed/clerk-ok'],
    ['server unavailable (503)', { status: 503, body: { code: 'DATABASE_UNAVAILABLE' } }, true, 'sign-out-failed:server-failed/clerk-ok'],
    ['server unreachable', new TypeError('Failed to fetch'), true, 'sign-out-failed:server-failed/clerk-ok'],
    ['Clerk refuses', NO_CONTENT, false, 'sign-out-failed:server-ok/clerk-failed'],
    ['Clerk resolves but keeps its session', NO_CONTENT, 'swallows', 'sign-out-failed:server-ok/clerk-failed'],
    ['Clerk forgets its session in the page but the provider keeps it', NO_CONTENT, 'forgets', 'sign-out-failed:server-ok/clerk-failed'],
    ['Clerk forgets its session and the provider cannot be read again', NO_CONTENT, 'forgets-unreachable', 'sign-out-failed:server-ok/clerk-failed'],
    ['the provider lists a session this page had not seen', NO_CONTENT, 'elsewhere', 'sign-out-failed:server-ok/clerk-failed'],
    ['Clerk\'s client no longer says which sessions it holds', NO_CONTENT, 'unlisted', 'sign-out-failed:server-ok/clerk-failed'],
    ['Clerk is left degraded with an empty list it could not read', NO_CONTENT, 'degrades', 'sign-out-failed:server-ok/clerk-failed'],
    ['both fail', new TypeError('Failed to fetch'), false, 'sign-out-failed:server-failed/clerk-failed']
  ]) {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token(); await f.post(ok(A)); await started;
    assert.deepEqual(f.states, ['opening', 'signed-in:user_fixtureAlpha'], label);
    f.clerk.signOutFails = provider === false;
    f.clerk.signOutSwallows = provider === 'swallows';
    f.clerk.signOutForgets = String(provider).startsWith('forgets');
    f.clerk.client.reloadUnreachable = provider === 'forgets-unreachable';
    f.clerk.signsInElsewhere = provider === 'elsewhere';
    f.clerk.client.listMissing = provider === 'unlisted';
    f.clerk.signOutDegrades = provider === 'degrades';
    f.states.length = 0;
    const out = f.flow.signOut();
    await tick();
    assert.deepEqual(f.states, ['signing-out'], `${label}: the workspace is hidden at once`);
    await f.del(server); await out;
    assert.deepEqual(f.states, ['signing-out', expected], label);
    assert.deepEqual(f.calls.filter(call => call[0] === 'clerk.signOut'), [['clerk.signOut', 'no-navigation']],
      `${label}: Clerk is asked once, without leaving the page, so its outcome can be reported`);
    assert.equal(f.marks.set, expected !== 'signed-out', `${label}: the intent to sign out is kept until both ended`);
    if (expected !== 'signed-out') {
      /* Nothing signs the page in again while the sign-out is unresolved: not a Clerk event, not a confirmation. */
      f.calls.length = 0;
      f.clerk.emit('sess_a');
      f.flow.confirm();
      f.flow.resumed();
      await tick();
      assert.deepEqual(f.calls.filter(call => call[0] === 'POST' || call[0] === 'token'), [], `${label}: no exchange while the sign-out is unresolved`);
      /* Trying again finishes it. */
      f.clerk.signOutFails = false;
      f.clerk.signOutSwallows = false;
      f.clerk.signOutForgets = false;
      f.clerk.client.reloadUnreachable = false;
      f.clerk.signsInElsewhere = false;
      f.clerk.client.listMissing = false;
      f.clerk.signOutDegrades = false;
      f.clerk.status = 'ready';
      const retry = f.flow.signOut();
      await f.del(NO_CONTENT); await retry;
      assert.equal(f.states.at(-1), 'signed-out', `${label}: trying again finishes the sign-out`);
      assert.equal(f.marks.set, false);
    }
  }

  /* T04. A reload with a sign-out unresolved finishes the sign-out rather than signing in. */
  {
    const f = fixture({ session: 'sess_a', intent: true });
    const started = f.flow.start();
    await tick();
    assert.deepEqual(f.calls.filter(call => call[0] === 'token' || call[0] === 'POST'), [], 'no exchange on a page that was signing out');
    await f.del(NO_CONTENT); await started;
    assert.deepEqual(f.states, ['signing-out', 'signed-out']);
    assert.equal(f.marks.set, false);
    /* After it, the person may sign in again on purpose: a Clerk session that appears now is a new sign-in. */
    f.clerk.emit('sess_b');
    await f.token(); await f.post(ok(B));
    assert.equal(f.states.at(-1), 'signed-in:user_fixtureBeta');
  }

  /* A switch while the token is being minted: the obsolete token is never sent, and the current session is exchanged. */
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await tick();
    f.clerk.emit('sess_b');
    await f.token('sess_a');
    assert(!f.calls.some(call => call[0] === 'POST'), 'the token minted for alpha\'s session, no longer current, is never sent');
    await f.token('sess_b'); await f.post(ok(B)); await started; await tick();
    assert(!f.states.includes('signed-in:user_fixtureAlpha'), 'alpha\'s workspace is never shown once beta is signed in to Clerk');
    assert.equal(f.states.at(-1), 'signed-in:user_fixtureBeta');
    assert.equal(f.flow.state().body.account.subject, 'user_fixtureBeta');
    assert.equal(f.calls.filter(call => call[0] === 'POST').length, 1, 'one exchange, for beta, so beta\'s is the cookie set');
  }

  /* A switch while the exchange is on its way to the server: the same. A -> B -> A ends on A. */
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token('sess_a');
    f.clerk.emit('sess_b');
    f.clerk.emit('sess_a');
    await f.post(ok(A));
    /* The answer was for sess_a, which is current again, but it was started before two switches: it is exchanged afresh. */
    for (let rounds = 0; rounds < 3 && f.pending.length; rounds += 1) {
      if (f.pending.some(each => each.kind === 'token')) await f.token();
      if (f.pending.some(each => each.kind === 'api' && each.method === 'POST')) await f.post(ok(f.clerk.session.id === 'sess_a' ? A : B));
    }
    await started; await tick();
    assert.equal(f.states.at(-1), 'signed-in:user_fixtureAlpha');
    assert.equal(f.flow.state().body.account.subject, f.clerk.user.id, 'what is shown is who Clerk says is signed in');
  }

  /* T05. An answer for another subject than Clerk's current user is never shown. */
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token(); await f.post(ok(B)); await started; await tick();
    assert(!f.states.some(state => state.startsWith('signed-in')), 'a workspace is shown only for the user Clerk says is signed in');
  }

  /* T05. Clerk signs out while the exchange is on its way: the answer is not shown and the server's session is ended after it settles. */
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token();
    f.clerk.emit(null);
    await tick();
    assert(!f.calls.some(call => call[0] === 'DELETE'), 'the server\'s session is not ended before the exchange that may set it has settled');
    await f.post(ok(A));
    assert(f.calls.some(call => call[0] === 'DELETE'), 'and then it is');
    await f.del(NO_CONTENT); await started; await tick();
    assert(!f.states.includes('signed-in:user_fixtureAlpha'));
    assert.equal(f.states.at(-1), 'signed-out');
  }

  /* Signing out while an exchange is on its way: DELETE follows the exchange, its answer is never shown, and no confirmation reopens it. */
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token();
    const out = f.flow.signOut();
    await tick();
    assert.deepEqual(f.states, ['opening', 'signing-out']);
    assert(!f.calls.some(call => call[0] === 'DELETE'), 'the sign-out waits for the exchange already on its way');
    await f.post(ok(A));
    const order = f.calls.filter(call => call[0] === 'POST' || call[0] === 'DELETE').map(call => call[0]);
    assert.deepEqual(order, ['POST', 'DELETE'], 'the server\'s session is ended after the exchange that may have set it');
    await f.del(NO_CONTENT); await out; await started; await tick();
    assert(!f.states.includes('signed-in:user_fixtureAlpha'), 'the exchange\'s answer is never shown');
    assert.equal(f.states.at(-1), 'signed-out');
    f.calls.length = 0;
    f.flow.confirm(); f.flow.resumed(); await tick();
    assert.deepEqual(f.calls, [], 'no confirmation reopens it');
  }

  /* A sign-out started twice is one sign-out. */
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token(); await f.post(ok(A)); await started;
    const [first, second] = [f.flow.signOut(), f.flow.signOut()];
    await f.del(NO_CONTENT); await Promise.all([first, second]);
    assert.equal(f.calls.filter(call => call[0] === 'DELETE').length, 1);
  }

  /*
   * Clerk loaded without reading its client: whether anyone is signed in is unknown, and nothing about the
   * server's session is decided from it -- no sign-out, no intent kept. When Clerk reads its client again the page acts on
   * the provider's own answer.
   */
  {
    const f = fixture({ session: null });
    f.clerk.degrade();
    f.flow.start(); await tick();
    assert.deepEqual(f.calls.filter(call => ['GET', 'DELETE', 'clerk.signOut'].includes(call[0])), [], 'no server call and no sign-out while the provider is unknown');
    assert.equal(f.states.at(-1), 'unavailable:provider');
    assert.equal(f.marks.set, false, 'no intent to sign out is kept');
    f.clerk.recover('sess_a');
    await f.token(); await f.post(ok(A)); await tick();
    assert.equal(f.states.at(-1), 'signed-in:user_fixtureAlpha', 'Clerk read its client again: the session it holds is exchanged');
  }
  {
    const f = fixture({ session: null });
    f.clerk.degrade();
    f.flow.start(); await tick();
    assert(!f.calls.some(call => call[0] === 'GET'), 'nothing is asked of the server while the provider is unknown');
    f.clerk.recover(null);
    await tick();
    await f.get(ok(A));
    assert(f.calls.some(call => call[0] === 'DELETE'), 'the provider confirms nobody is signed in: a server session that outlived Clerk\'s ends');
    await f.del(NO_CONTENT); await tick();
    assert.equal(f.states.at(-1), 'signed-out');
  }
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token(); await f.post(ok(A)); await started;
    f.calls.length = 0;
    f.clerk.degrade();
    await tick();
    assert.deepEqual(f.calls.filter(call => ['DELETE', 'clerk.signOut', 'GET'].includes(call[0])), [], 'losing the provider is not signing out');
    assert.equal(f.marks.set, false);
    assert.equal(f.states.at(-1), 'unavailable:provider');
    f.clerk.recover('sess_a');
    /* Its last mint was this very moment (the fixture's clock stands still): the page waits out Clerk's second before the next. */
    await tick();
    assert.deepEqual(f.slept, [1100]);
    await f.token(); await f.post(ok(A)); await tick();
    assert.equal(f.states.at(-1), 'signed-in:user_fixtureAlpha');
  }
  {
    /* Degraded rather than failed: a fresh client listing nobody is still not the provider saying nobody is signed in. */
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token(); await f.post(ok(A)); await started;
    f.calls.length = 0;
    f.clerk.degradeEmpty();
    await tick();
    assert.deepEqual(f.calls.filter(call => ['DELETE', 'clerk.signOut', 'GET'].includes(call[0])), [], 'a degraded Clerk is not a sign-out');
    assert.deepEqual([f.states.at(-1), f.marks.set], ['unavailable:provider', false]);
    const reloaded = fixture({ session: null });
    reloaded.clerk.status = 'degraded';
    reloaded.flow.start(); await tick();
    assert.deepEqual(reloaded.calls.filter(call => ['GET', 'DELETE', 'clerk.signOut'].includes(call[0])), [], 'nor, on a reload, a reason to end the server\'s session');
    assert.equal(reloaded.states.at(-1), 'unavailable:provider');
  }
  {
    /* A sign-out the person asked for still runs while Clerk is unknown, and says Clerk's part did not finish. */
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token(); await f.post(ok(A)); await started;
    f.clerk.degrade();
    const out = f.flow.signOut();
    await f.del(NO_CONTENT); await out;
    assert.equal(f.states.at(-1), 'sign-out-failed:server-ok/clerk-failed');
    assert.equal(f.marks.set, true);
  }

  /*
   * A token the server already spent -- another tab of this browser confirmed in the same second and Clerk
   * gave both the same token -- is not the end: the page waits past that second and mints again, a few times, and only
   * then says the provider is unavailable. Single use is never relaxed: no token is sent twice.
   */
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.token(); await f.post(USED);
    await f.token(); await f.post(USED);
    await f.token(); await f.post(ok(A)); await started; await tick();
    assert.equal(f.states.at(-1), 'signed-in:user_fixtureAlpha', 'a third mint in a later second is exchanged');
    assert(f.slept.length >= 2 && f.slept.every(ms => ms >= 1100), `each new mint waits past the second of the spent one: ${f.slept}`);
    const sent = f.calls.filter(call => call[0] === 'POST').map(call => call[2]);
    assert.equal(new Set(sent).size, sent.length, 'no token is sent twice');
  }
  {
    /* Clerk gives the spent token again (the same second): it is not sent; the next mint, a second later, is. */
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    await f.tokenAs('token-same'); await f.post(USED);
    await tick(); await f.tokenAs('token-same');
    await tick(); await f.tokenAs('token-next'); await f.post(ok(A)); await started; await tick();
    assert.deepEqual(f.calls.filter(call => call[0] === 'POST').map(call => call[2]), ['token-same', 'token-next'], 'the spent token is never sent again');
    assert.equal(f.states.at(-1), 'signed-in:user_fixtureAlpha');
  }
  {
    const f = fixture({ session: 'sess_a' });
    const started = f.flow.start();
    for (let n = 0; n < 3; n += 1) { await f.token(); await f.post(USED); }
    await started; await tick();
    assert.equal(f.states.at(-1), 'unavailable:provider', 'after its attempts the page says so');
    assert.equal(f.calls.filter(call => call[0] === 'POST').length, 3);
  }
  /* The browser's record of its last mint, as tabs share it: which tab made it is told apart. */
  const sharedClock = () => {
    const last = { at: 0, by: '', session: '' };
    return tab => ({
      read: () => last.at,
      byAnotherTab: () => last.at > 0 && last.by !== tab,
      session: () => last.session,
      write: (value, session) => { last.at = value; last.by = tab; last.session = session; }
    });
  };
  {
    /*
     * Two tabs of one browser take turns. The second asks for nothing until the first has settled, and then relies on
     * the session the first confirmed -- the server shows it verified, for this very Clerk session -- without minting.
     */
    const lock = sharedLock();
    const clock = sharedClock();
    const one = fixture({ session: 'sess_a', coordinate: lock.coordinate, lastExchange: clock('one') });
    const two = fixture({ session: 'sess_a', coordinate: lock.coordinate, lastExchange: clock('two') });
    const started = [one.flow.start(), two.flow.start()];
    await tick();
    assert.equal(one.pending.filter(each => each.kind === 'token').length, 1, 'the first tab mints');
    assert.equal(two.pending.length, 0, 'the second waits its turn: it has asked nothing');
    await one.token(); await one.post(ok(A)); await tick(6);
    assert.deepEqual(two.pending.map(each => each.kind === 'api' ? each.method : each.kind), ['GET'], 'the second asks the server what the shared cookie holds');
    await two.get(ok(A)); await Promise.all(started); await tick();
    assert.deepEqual([one.states.at(-1), two.states.at(-1)], ['signed-in:user_fixtureAlpha', 'signed-in:user_fixtureAlpha']);
    assert.equal(two.calls.filter(call => call[0] === 'token' || call[0] === 'POST').length, 0, 'and mints nothing');
    assert.equal(lock.held.count, 0, 'the lock is let go');
  }
  for (const [label, shown] of [
    ['another Clerk session', { ...A, session: { ...A.session, providerSession: 'sess_other' } }],
    ['another person', B],
    ['a session nearly due', { ...A, session: { ...A.session, verifiedUntil: at(1) } }],
    ['no session', { status: 401, body: { code: 'ACCOUNT_REVERIFY' } }]
  ]) {
    /* What the other tab left is relied on only for this Clerk session and person, comfortably verified; otherwise the tab confirms for itself. */
    const lock = sharedLock();
    const clock = sharedClock();
    const one = fixture({ session: 'sess_a', coordinate: lock.coordinate, lastExchange: clock('one') });
    const two = fixture({ session: 'sess_a', coordinate: lock.coordinate, lastExchange: clock('two') });
    const started = [one.flow.start(), two.flow.start()];
    await tick();
    await one.token(); await one.post(ok(A)); await tick(6);
    await two.get(shown.status ? shown : ok(shown)); await tick(6);
    assert(two.slept.some(ms => ms >= 1100), `${label}: the tab waits out the first tab's second`);
    await two.token(); await two.post(ok(A)); await Promise.all(started); await tick();
    assert.equal(two.states.at(-1), 'signed-in:user_fixtureAlpha', `${label}: the tab confirms for itself`);
    assert.equal(two.calls.filter(call => call[0] === 'POST').length, 1, label);
  }

  {
    /* The mint a tab records names the Clerk session it minted for. */
    const clock = sharedClock();
    const own = clock('one');
    const f = fixture({ session: 'sess_a', lastExchange: own });
    const started = f.flow.start();
    await f.token(); await f.post(ok(A)); await started;
    assert.equal(own.session(), 'sess_a', 'the shared record names the session minted for');
  }
  {
    /*
     * A tab whose Clerk read an empty client while another tab of this browser has just minted for the session the
     * server holds: this tab's Clerk speaks for itself alone, so the session every tab shares is not ended from here.
     * The page says the provider is unavailable; the server's verification window still bounds the session.
     */
    const clock = sharedClock();
    clock('one').write(NOW - 1000, 'sess_a');
    const f = fixture({ session: null, lastExchange: clock('two') });
    f.flow.start(); await tick();
    await f.get(ok(A)); await tick(6);
    assert.deepEqual(f.calls.filter(call => ['DELETE', 'clerk.signOut'].includes(call[0])), [], 'no sign-out for a session another tab holds');
    assert.equal(f.states.at(-1), 'unavailable:provider');
    assert.equal(f.marks.set, false, 'and no intent to sign out is kept');
  }
  for (const [label, mint] of [
    ['for another Clerk session', { by: 'one', session: 'sess_other', ago: 1000 }],
    ['by this very tab', { by: 'two', session: 'sess_a', ago: 1000 }],
    ['longer ago than the verification window', { by: 'one', session: 'sess_a', ago: 600_001 }],
    ['naming no session', { by: 'one', session: '', ago: 1000 }]
  ]) {
    /* Otherwise a server session that outlived Clerk's ends with it, as before. */
    const clock = sharedClock();
    clock(mint.by).write(NOW - mint.ago, mint.session);
    const f = fixture({ session: null, lastExchange: clock('two') });
    f.flow.start(); await tick();
    await f.get(ok(A)); await tick(6);
    assert(f.calls.some(call => call[0] === 'DELETE'), `a mint ${label} does not hold the session: it ends`);
    await f.del(NO_CONTENT); await tick();
    assert.equal(f.states.at(-1), 'signed-out', label);
  }

  process.exitCode = 0;
  console.log('account flow lifecycle tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
