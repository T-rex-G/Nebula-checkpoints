/*
 * Who an API request is counted as, for the rate admission step (ADR-105).
 *
 * The step decides; this says what it decides about, from what the request
 * can show. Everything it hands over is a keyed digest under the rate limit's
 * own key: no address, cookie, session, token or principal id leaves here.
 *
 *   - Where accounts sign in with the identity provider, a session value the
 *     server issued (its tag says so, with no read) is credentialed traffic,
 *     bounded apart from the network's anonymous traffic, and is counted as its
 *     principal once the database finds the session live and confirmed -- one
 *     read, which the route's guard reuses. A value that opens nothing --
 *     replaced, signed out, expired, waiting for confirmation, its principal
 *     suspended -- is counted as its network, and is remembered for a window as
 *     opening nothing, since no such value ever opens anything again. A value
 *     the server did not issue is not looked up at all. GitHub's session cookie
 *     opens nothing there, and counts for nothing.
 *   - A sign-in is counted as the provider subject its token names, by its
 *     route once the token verified; until then only this process's bounds
 *     apply. A sign-out is counted as the logical session it ends, named by
 *     the lineage of the issued value it presents.
 *   - Where GitHub signs people in, a session the server sealed is counted as
 *     itself, as it always was.
 *   - Anything else is counted as its network.
 */
import type { Request } from 'express';
import { IDENTITY_KINDS, rateLimitIdentity, rateLimitKey, type IdentityKind } from '../platform/rate-limit/rate-limit-identity.ts';
import { rateLimitNetwork } from '../platform/rate-limit/rate-limit-network.ts';
import { API_RATE_WINDOW_MS, LOCAL_ADMISSION_CEILING, NETWORK_LOCAL_CEILING, type AdmissionBound, type AdmissionClaim } from '../http/pipeline/index.ts';
import type { AccountSessionAnswer } from '../modules/identity-access/index.ts';

/*
 * The sign-in route (POST) and sign-out (DELETE) as the router matches them: in any letter case, with or without one
 * trailing slash (Express's default routing), so every spelling the route answers is classified as the route. Its route
 * counts a sign-in as its subject however the request was classified (`admitDeferred`); this keeps every spelling of one
 * on the same bounds as the others.
 */
const SIGN_IN_PATH = /^\/api\/account\/session\/?$/i;
/*
 * A sign-in's body is one token, a few kilobytes at most; a request declaring more, or not declaring, is counted as its
 * network when it arrives -- before its body is read -- and as its subject by the route all the same.
 */
export const SIGN_IN_BODY_BYTES = 16 * 1024;
/* Values found to open nothing, remembered at most. */
const DEAD_VALUES_KEPT = 5000;

export interface RequestAttributionDeps {
  /* The rate limit's own derived key. */
  readonly hmacKey: Buffer;
  readonly readCookie: (req: Request, name: string) => string | null;
  /* GitHub's sealed session, read where GitHub signs people in. */
  readonly unseal: (value: string) => unknown;
  /* Where accounts sign in with the identity provider; null where they do not. */
  readonly accounts: null | {
    readonly cookieName: () => string;
    /* Whether the server issued the value, by its tag alone. */
    readonly issued: (value: string) => boolean;
    readonly lineageOf: (value: string) => string | null;
    /* The session the value opens, asked once per request (the route's guard reuses the answer). */
    readonly sessionFor: (req: Request, value: string) => Promise<AccountSessionAnswer>;
  };
  readonly now?: () => number;
}

export interface RequestAttribution {
  classify(req: Request): AdmissionClaim;
  /* The caller a verified sign-in is counted as: the provider subject its token names. */
  subjectKey(signIn: { readonly authority: string; readonly subject: string }): string;
}

function declaredSmall(req: Request): boolean {
  const declared = req.headers['content-length'];
  return typeof declared === 'string' && /^\d{1,9}$/.test(declared) && Number(declared) <= SIGN_IN_BODY_BYTES;
}

export function createRequestAttribution(deps: RequestAttributionDeps): RequestAttribution {
  const now = deps.now || Date.now;
  const key = (kind: IdentityKind, parts: readonly unknown[]) => rateLimitKey({ kind, parts, hmacKey: deps.hmacKey, namespace: 'api' });
  const dead = new Map<string, number>();

  function openedNothing(credential: string): void {
    dead.delete(credential);
    dead.set(credential, now() + API_RATE_WINDOW_MS);
    for (const oldest of dead.keys()) { if (dead.size <= DEAD_VALUES_KEPT) break; dead.delete(oldest); }
  }
  function knownToOpenNothing(credential: string): boolean {
    const until = dead.get(credential);
    if (until === undefined) return false;
    if (until > now()) return true;
    dead.delete(credential);
    return false;
  }

  function classify(req: Request): AdmissionClaim {
    const { network } = rateLimitNetwork(req.ip);
    const aggregate = key(IDENTITY_KINDS.NETWORK, [network || 'unattributed']);
    /* The network itself, or the one bucket for requests nobody can tell apart: the identity anonymous traffic is counted as. */
    const anonymous = rateLimitIdentity({ address: req.ip, hmacKey: deps.hmacKey, namespace: 'api' }).key;
    const credentialed: AdmissionBound = { key: `${aggregate}#credentialed`, ceiling: NETWORK_LOCAL_CEILING };
    const asItsNetwork: AdmissionClaim = {
      network: aggregate, bounds: [{ key: `${aggregate}#anonymous`, ceiling: LOCAL_ADMISSION_CEILING }], identity: () => anonymous
    };

    const accounts = deps.accounts;
    if (!accounts) {
      const sealed = deps.unseal(deps.readCookie(req, 'nv_session') || '');
      if (!sealed) return asItsNetwork;
      const own = rateLimitIdentity({ session: sealed, address: req.ip, hmacKey: deps.hmacKey, namespace: 'api' });
      if (own.kind !== IDENTITY_KINDS.SESSION && own.kind !== IDENTITY_KINDS.ACCOUNT) return asItsNetwork;
      return { network: aggregate, bounds: [credentialed, { key: own.key, ceiling: LOCAL_ADMISSION_CEILING }], identity: () => own.key };
    }

    const value = deps.readCookie(req, accounts.cookieName()) || '';
    const issued = value !== '' && accounts.issued(value);
    const atSignIn = SIGN_IN_PATH.test(`${req.baseUrl}${req.path}`);
    const credential = issued ? key(IDENTITY_KINDS.CREDENTIAL, [value]) : '';
    const presented: AdmissionBound[] = issued ? [credentialed, { key: credential, ceiling: LOCAL_ADMISSION_CEILING }] : [];

    if (req.method === 'POST' && atSignIn && declaredSmall(req)) {
      /*
       * Its caller is the subject its token names, counted by the route once the token verified. The value it presents is
       * bounded as a sign-in of its own, apart from that value's other requests: a principal over its allowance still
       * confirms its session, which costs that allowance nothing.
       */
      return {
        network: aggregate,
        bounds: issued
          ? [credentialed, { key: `${credential}#signing-in`, ceiling: LOCAL_ADMISSION_CEILING }]
          : [{ key: `${aggregate}#signing-in`, ceiling: NETWORK_LOCAL_CEILING }]
      };
    }
    if (!issued) return asItsNetwork;
    if (req.method === 'DELETE' && atSignIn) {
      const lineage = accounts.lineageOf(value);
      if (!lineage) return asItsNetwork;
      return { network: aggregate, bounds: presented, identity: () => key(IDENTITY_KINDS.LINEAGE, [lineage]), remember: [credential] };
    }
    return {
      network: aggregate, bounds: presented, remember: [credential],
      identity: async () => {
        if (knownToOpenNothing(credential)) return anonymous;
        const answer = await accounts.sessionFor(req, value);
        if (answer && !('superseded' in answer) && answer.verified) return key(IDENTITY_KINDS.PRINCIPAL, [answer.principalId]);
        openedNothing(credential);
        return anonymous;
      }
    };
  }

  return Object.freeze({
    classify,
    subjectKey: (signIn: { readonly authority: string; readonly subject: string }) => key(IDENTITY_KINDS.SUBJECT, ['clerk', signIn.authority, signIn.subject])
  });
}
