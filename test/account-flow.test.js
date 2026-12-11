'use strict';

/*
 * The account page's flow (ADR-102), against a stand-in for Clerk and for the
 * server: every state it shows is one Clerk or the server answered, each
 * exchange spends a token Clerk minted fresh, and the server's session never
 * outlives, or stands in for, Clerk's.
 */
const assert = require('node:assert/strict');
const { loadPageModule } = require('./helpers/page-module');

const { createAccountFlow, accountBody } = loadPageModule('apps/web/src/account/account-flow.ts', {});
const NOW = Date.parse('2026-12-09T12:00:00Z');
const at = minutes => new Date(NOW + minutes * 60_000).toISOString();
const BODY = Object.freeze({
  account: { provider: 'clerk', subject: 'user_fixtureAlpha' },
  workspace: { id: 'f3c4a3a2-6f1b-4c1e-9d55-6a1f6f0e2b10', kind: 'personal', role: 'owner', createdAt: at(-60) },
  session: { expiresAt: at(720), verifiedUntil: at(10), providerSession: 'sess_a1' }
});
const tick = () => new Promise(resolve => setImmediate(resolve));

function fixture({ session = null, answers = [] } = {}) {
  const calls = [];
  const states = [];
  const timers = [];
  let minted = 0;
  const listeners = [];
  const sessionOf = id => ({
    id,
    async getToken(options) {
      calls.push(['token', id, options && options.skipCache]);
      if (clerk.tokenFails === 'null') return null;
      if (clerk.tokenFails === 'throw') throw new Error('offline');
      minted += 1;
      return `token-${id}-${minted}`;
    }
  });
  const clerk = {
    session: session ? sessionOf(session) : null,
    /* Clerk's user is the session's: a session id starting sess_b belongs to beta, any other to alpha. */
    get user() {
      if (!this.session) return null;
      return this.session.id.startsWith('sess_b')
        ? { id: 'user_fixtureBeta', primaryEmailAddress: { emailAddress: 'beta+clerk_test@example.com' } }
        : { id: 'user_fixtureAlpha', primaryEmailAddress: { emailAddress: 'alpha+clerk_test@example.com' } };
    },
    tokenFails: '',
    /* clerk-js's own word for how far it got: it read its client. */
    status: 'ready',
    async load() {},
    mountSignIn() {},
    unmountSignIn() {},
    addListener(listener) { listeners.push(listener); },
    client: { signedInSessions: session ? [session] : [], async reload() {} },
    async signOut(callback) { calls.push(['clerk.signOut']); clerk.session = null; clerk.client.signedInSessions = []; if (typeof callback === 'function') await callback(); },
    emit(id) { clerk.session = id ? sessionOf(id) : null; clerk.client.signedInSessions = id ? [id] : []; for (const listener of listeners) listener({ session: clerk.session }); }
  };
  const queue = [...answers];
  const api = async (method, path, body) => {
    calls.push([method, path, body && body.token]);
    const next = queue.shift();
    if (!next) throw new Error(`unexpected ${method} ${path}`);
    if (next === 'offline') throw new TypeError('Failed to fetch');
    return next;
  };
  const flow = createAccountFlow({
    clerk, api, onState: state => states.push(state.kind === 'refused' ? `refused:${state.refusal}` : state.kind === 'unavailable' ? `unavailable:${state.reason}` : state.kind),
    now: () => NOW,
    setTimer: (callback, ms) => { const timer = { callback, ms, cleared: false }; timers.push(timer); return timer; },
    clearTimer: timer => { timer.cleared = true; },
    sleep: async () => {}
  });
  return { flow, clerk, calls, states, timers, queue };
}
const ok = (body = BODY) => ({ status: 200, body });
const refused = (status, code) => ({ status, body: { code } });

process.exitCode = 1;
(async () => {
  /* The server's answer is read only in the shape the routes write. */
  assert.deepEqual(JSON.parse(JSON.stringify(accountBody(BODY))), BODY);
  for (const broken of [null, 'text', {}, { ...BODY, workspace: { ...BODY.workspace, id: 7 } }, { ...BODY, session: null }]) {
    assert.equal(accountBody(broken), null);
  }

  /* 1. Nobody signed in anywhere: the sign-in form. */
  {
    const { flow, states, calls } = fixture({ answers: [refused(401, 'ACCOUNT_SIGNED_OUT')] });
    await flow.start();
    assert.deepEqual(states, ['signed-out']);
    assert.deepEqual(calls, [['GET', '/api/account', undefined]]);
  }

  /* 2. A server session that outlived Clerk's ends with it, on the server and with Clerk. */
  {
    const { flow, states, calls } = fixture({ answers: [ok(), { status: 204, body: '' }] });
    await flow.start();
    assert.deepEqual(states, ['signing-out', 'signed-out']);
    assert.deepEqual(calls.map(call => call.slice(0, 2)), [['GET', '/api/account'], ['DELETE', '/api/account/session'], ['clerk.signOut']]);
  }

  /* 3. A Clerk session: exchanged with a token minted for this request, never a cached one; confirmed 90 seconds before the server would ask. */
  {
    const { flow, states, calls, timers } = fixture({ session: 'sess_a1', answers: [ok()] });
    await flow.start();
    assert.deepEqual(states, ['opening', 'signed-in']);
    assert.deepEqual(calls, [['token', 'sess_a1', true], ['POST', '/api/account/session', 'token-sess_a1-1']]);
    const shown = flow.state();
    assert.equal(shown.email, 'alpha+clerk_test@example.com');
    assert.equal(timers.length, 1);
    assert.equal(timers[0].ms, 10 * 60_000 - 90_000);

    /* The confirmation spends another fresh token, and stays on the workspace while it does. */
    const second = fixture({ session: 'sess_a1', answers: [ok(), ok({ ...BODY, session: { ...BODY.session, verifiedUntil: at(20) } })] });
    await second.flow.start();
    second.calls.length = 0; second.states.length = 0;
    second.timers[0].callback();
    await tick(); await tick();
    assert.deepEqual(second.calls, [['token', 'sess_a1', true], ['POST', '/api/account/session', 'token-sess_a1-2']]);
    assert.deepEqual(second.states, ['signed-in'], 'a confirmation does not flash the opening state');
    assert.equal(second.timers[1].ms, 20 * 60_000 - 90_000);
  }

  /* 4. A session already past its confirmation is confirmed no sooner than 15 seconds on, never in a tight loop. */
  {
    const { flow, timers } = fixture({ session: 'sess_a1', answers: [ok({ ...BODY, session: { ...BODY.session, verifiedUntil: at(-5) } })] });
    await flow.start();
    assert.equal(timers[0].ms, 15_000);
  }

  /* 5. A token the server has seen already (another tab): another fresh token, a few times, never the same one twice. */
  {
    const { flow, states, calls } = fixture({ session: 'sess_a1', answers: [refused(409, 'ACCOUNT_TOKEN_USED'), ok()] });
    await flow.start();
    assert.deepEqual(states, ['opening', 'signed-in']);
    assert.deepEqual(calls.filter(call => call[0] === 'POST').map(call => call[2]), ['token-sess_a1-1', 'token-sess_a1-2']);
    const used = refused(409, 'ACCOUNT_TOKEN_USED');
    const thrice = fixture({ session: 'sess_a1', answers: [used, used, used] });
    await thrice.flow.start();
    assert.deepEqual(thrice.states, ['opening', 'unavailable:provider']);
    assert.equal(thrice.calls.filter(call => call[0] === 'POST').length, 3);
  }

  /* 6. Each refusal in the words its code means; a refusal never shows the sign-in form, which Clerk would skip while its session lives. */
  for (const [code, shown] of [['ACCOUNT_SUSPENDED', 'refused:suspended'], ['ACCOUNT_CLOSED', 'refused:closed'], ['IDENTITY_SCOPE_HELD', 'refused:held'],
    ['ACCOUNT_TOKEN_INVALID', 'refused:unverified'], ['ACCOUNT_SIGNED_OUT', 'refused:unverified']]) {
    const { flow, states, timers } = fixture({ session: 'sess_a1', answers: [refused(code === 'IDENTITY_SCOPE_HELD' ? 403 : 401, code)] });
    await flow.start();
    assert.deepEqual(states, ['opening', shown], code);
    assert.equal(timers.length, 0, `${code}: nothing is scheduled`);
  }

  /* 7. Faults are named as what failed: the server, or the way to Clerk. */
  for (const [answers, setup, shown] of [
    [['offline'], null, 'unavailable:service'],
    [[{ status: 503, body: { code: 'DATABASE_UNAVAILABLE' } }], null, 'unavailable:service'],
    [[{ status: 429, body: { code: 'RATE_LIMITED' } }], null, 'unavailable:service'],
    [[{ status: 200, body: { account: {} } }], null, 'unavailable:provider'],
    [[], 'null', 'unavailable:provider'],
    [[], 'throw', 'unavailable:provider']
  ]) {
    const { flow, states, clerk, calls } = fixture({ session: 'sess_a1', answers });
    clerk.tokenFails = setup || '';
    await flow.start();
    assert.deepEqual(states, ['opening', shown], JSON.stringify(answers));
    if (setup) assert(!calls.some(call => call[0] === 'POST'), 'without a token nothing is sent');
  }
  {
    const { flow, states } = fixture({ answers: ['offline'] });
    await flow.start();
    assert.deepEqual(states, ['unavailable:service']);
  }

  /* 8. Clerk's events: a finished sign-in opens the workspace; the same session refreshing its token changes nothing; another person's session is exchanged afresh; signing out of Clerk ends the server's session. */
  {
    const { flow, states, calls, clerk } = fixture({ answers: [refused(401, 'ACCOUNT_SIGNED_OUT'), ok()] });
    await flow.start();
    clerk.emit('sess_a1');
    await tick(); await tick();
    assert.deepEqual(states, ['signed-out', 'opening', 'signed-in']);
    calls.length = 0;
    clerk.emit('sess_a1');
    await tick();
    assert.deepEqual(calls, [], 'a token refresh of the same session asks nothing');
  }
  {
    const { flow, states, calls, clerk, timers, queue } = fixture({ session: 'sess_a1', answers: [ok()] });
    await flow.start();
    queue.push(ok({ ...BODY, account: { provider: 'clerk', subject: 'user_fixtureBeta' } }));
    calls.length = 0;
    clerk.emit('sess_b1');
    await tick(); await tick();
    assert.deepEqual(calls, [['token', 'sess_b1', true], ['POST', '/api/account/session', 'token-sess_b1-2']], 'another session is exchanged, and the server ends the last one');
    assert.equal(flow.state().body.account.subject, 'user_fixtureBeta');
    queue.push({ status: 204, body: '' });
    calls.length = 0; states.length = 0;
    clerk.emit(null);
    await tick(); await tick();
    assert.deepEqual(calls.map(call => call.slice(0, 2)), [['DELETE', '/api/account/session'], ['clerk.signOut']]);
    assert.deepEqual(states, ['signing-out', 'signed-out']);
    assert(timers.every(timer => timer.cleared), 'no confirmation is left scheduled after signing out');
  }
  {
    /* A refused account signed out of Clerk returns to the form without asking the server for anything. */
    const { flow, states, calls, clerk } = fixture({ session: 'sess_a1', answers: [refused(401, 'ACCOUNT_SUSPENDED')] });
    await flow.start();
    calls.length = 0;
    clerk.emit(null);
    assert.deepEqual(states.slice(-1), ['signed-out']);
    assert.deepEqual(calls, []);
  }

  /* 9. One exchange at a time: a due confirmation and a Clerk event arriving together share one request. */
  {
    const { flow, calls, clerk, timers, queue } = fixture({ session: 'sess_a1', answers: [ok()] });
    await flow.start();
    queue.push(ok());
    calls.length = 0;
    timers[0].callback();
    clerk.emit('sess_a2');
    await tick(); await tick(); await tick();
    assert.equal(calls.filter(call => call[0] === 'POST').length, 1);
  }

  /* 10. Back in view: a confirmation that fell due while the page was hidden happens now, and one that is not due waits. */
  {
    const fresh = fixture({ session: 'sess_a1', answers: [ok()] });
    await fresh.flow.start();
    fresh.calls.length = 0;
    fresh.flow.resumed();
    await tick();
    assert.deepEqual(fresh.calls, []);
    const due = fixture({ session: 'sess_a1', answers: [ok({ ...BODY, session: { ...BODY.session, verifiedUntil: at(1) } }), ok()] });
    await due.flow.start();
    due.calls.length = 0;
    due.flow.resumed();
    await tick(); await tick();
    assert.equal(due.calls.filter(call => call[0] === 'POST').length, 1);
  }

  process.exitCode = 0;
  console.log('account flow tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
