/*
 * The session a request's account value opens, asked of the database once per
 * request (A1).
 *
 * The rate limit asks first, to count a live session as its principal; the
 * route's guard asks second, to admit it. Both are given the one answer the
 * database gave for that request and that value, so attributing a request to
 * its principal costs no read the route would not have made anyway, and the
 * two can never disagree about whose session it was. An answer is kept for the
 * request it was asked for and goes with it: nothing is remembered between
 * requests, so a session ended between two requests opens nothing to the
 * second.
 */
import type { AccountSessions, AccountSessionState, SupersededSession } from '../persistence/account-sessions.ts';

export type AccountSessionAnswer = AccountSessionState | SupersededSession | null;
export type AccountSessionLookup = (request: object, value: string) => Promise<AccountSessionAnswer>;

export function accountSessionLookup(sessions: Pick<AccountSessions, 'session'>): AccountSessionLookup {
  const asked = new WeakMap<object, { readonly value: string; readonly answer: Promise<AccountSessionAnswer> }>();
  return function sessionFor(request: object, value: string): Promise<AccountSessionAnswer> {
    const held = asked.get(request);
    if (held && held.value === value) return held.answer;
    const answer = sessions.session(value);
    asked.set(request, { value, answer });
    return answer;
  };
}
