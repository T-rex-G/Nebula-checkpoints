/*
 * The connected-asset, site and code-security routes (NX-4, NX-5, ADR-112,
 * mission section 6), bridged to the native control plane, which serves them
 * on a loopback address.
 *
 * The browser talks only to this server. It keeps one origin and one session
 * cookie, and the pipeline's protections -- same-origin and the app header,
 * rate admission, the account route policy -- stand in front of every route
 * here as they stand in front of the rest. The bridge decides nothing: the
 * native plane authenticates the session from the database and makes each
 * decision itself. What crosses is fixed. In: the method, the path and query
 * as received, the cookie, a correlation id and a JSON body's type -- never
 * authorization. Out: the status, a fixed few headers and the body -- never a
 * cookie. Both bodies are bounded, and so is the time the plane may take.
 *
 * Each route is registered by its own literal call, so the route policy reads
 * it where it stands (test/oracles/route-policy.js).
 */
import express from 'express';
import type { Application, Request, Response } from 'express';
import { CORRELATION_HEADER } from '../../../../../packages/contracts/src/api-envelope.ts';
import type { AssetHalves } from '../../../../../packages/contracts/src/asset-halves.ts';
import { rateLimitNetwork } from '../../platform/rate-limit/rate-limit-network.ts';
import { member, read } from '../../platform/values/fields.ts';
import { createCorrelationId, sendFailure } from '../errors.ts';

export interface NativeAssetRouteDeps {
  /* The native control plane's loopback origin (NV_NATIVE_ASSETS_URL). */
  readonly target: URL;
  /* How the plane is reached: the platform's fetch, unless a test hands in another. */
  readonly fetch?: typeof fetch;
  /* How long the plane may take to answer, its body included: 15 seconds, unless a test shortens it. */
  readonly timeoutMs?: number;
}

/* 4 KiB: a scan request names one asset, a site request one name or policy, and nothing the page sends comes near this. */
const JSON_BODY_LIMIT = 4096;
/* 64 KiB, as the plane has it: a qualification record of 32 KiB at most, in the envelope that its builder signed, all of it in base64. */
const RECORD_BODY_LIMIT = 65_536;
/* 1 MiB, the plane's own limit for a delivery (WEBHOOK_LIMIT_BYTES), so a larger one is refused before it travels. */
const WEBHOOK_LIMIT = 1_048_576;
/* 4 MiB: the most of the plane's answer the bridge holds in memory to relay. */
const ANSWER_LIMIT = 4_194_304;
const TIMEOUT_MS = 15000;
const PAYLOAD_TOO_LARGE = 413;
const SERVICE_UNAVAILABLE = 503;
const TOO_MANY = 429;
/* What the plane reads from a delivery: the event, its id, the signature over its bytes, and their type. */
const WEBHOOK_HEADERS = Object.freeze(['x-github-event', 'x-github-delivery', 'x-hub-signature-256', 'content-type']);
/* What the browser is handed back besides the status and the body. */
const ANSWER_HEADERS = Object.freeze(['location', 'content-type', 'cache-control', CORRELATION_HEADER]);

const refusal = (status: number, code: string, message: string) => Object.assign(new Error(message), { status, code });
const UNAVAILABLE = () => refusal(SERVICE_UNAVAILABLE, 'ASSETS_UNAVAILABLE', 'Connected assets are unavailable right now.');
const TOO_LARGE = () => refusal(PAYLOAD_TOO_LARGE, 'ASSETS_BODY_TOO_LARGE', 'The request is larger than connected assets accept.');
const RATE_LIMITED = () => refusal(TOO_MANY, 'ASSETS_WEBHOOK_RATE_LIMITED', 'Webhook deliveries from this sender are arriving faster than they are accepted.');

/* Where GitHub delivers the plane's events, outside /api and /hooks: the route below names it literally, for the route policy's reader. */
export const NATIVE_ASSET_WEBHOOK_PATH = '/integrations/github/webhook';

/*
 * The bucket a delivery is counted in, beside its sender's address: the hook
 * GitHub says sent it, so deliveries of anyone's repository webhook pointed
 * here are not counted with the app's own. A value that is not a hook id is
 * counted as unidentified. Pushes have a bucket of their own: they come as
 * often as people work, one that is lost is found within the hour (ADR-123),
 * and they must never use up what a removal or a suspension needs.
 */
export function nativeDeliveryBucket(headers: Readonly<Record<string, unknown>>): string {
  const hook = headers['x-github-hook-id'];
  /* GitHub's numeric hook id: matches "512345678"; refuses "", "abc", "-1".
     https://regex101.com/?flavor=javascript&regex=%5E%5B0-9%5D%7B1%2C20%7D%24&testString=512345678%0Aabc%0A-1 */
  const known = typeof hook === 'string' && /^[0-9]{1,20}$/.test(hook) ? hook : 'unidentified';
  return `native-assets:${isPush(headers) ? 'push:' : ''}${known}`;
}
const isPush = (headers: Readonly<Record<string, unknown>>): boolean => headers['x-github-event'] === 'push';

/*
 * A delivery is held in memory until the plane has answered, before anyone knows who sent it. A network has 32 under way at
 * most, twice what the plane serves at a time, and half of them are pushes at most: from before one is counted, so what waits
 * for the database is as bounded, until the work on it ends, whether or not its sender is still there. One more is refused at once, unread. All together
 * hold 64 MiB: one that would pass it is dropped, and so is one whose body has not come in ten seconds, when GitHub too has
 * given up on it. That bound is of bytes that came, not of senders, so those that only wait keep no other network's out.
 */
const UNDER_WAY_A_NETWORK = 32;
const PUSHES_A_NETWORK = 16;
const WHOLE_DELIVERIES_HELD = 64;
const HELD_BYTES = WHOLE_DELIVERIES_HELD * WEBHOOK_LIMIT;
const DELIVERY_MS = 10000;

/* The webhook route's own admission: the sender's delivery rate, decided before the body is read. */
export interface NativeAssetWebhookDeps extends NativeAssetRouteDeps {
  readonly allow?: (req: Request) => Promise<boolean>;
  /* How long a delivery's body may take to come: ten seconds, unless a test shortens it. */
  readonly deliveryMs?: number;
}

interface Outgoing {
  readonly path: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: Buffer | string;
}

/* The plane's answer, read up to the limit; a longer one is not relayed at all. */
async function bounded(answer: globalThis.Response): Promise<Buffer> {
  const reader = answer.body?.getReader();
  const chunks: Uint8Array[] = [];
  const read = async (size: number): Promise<Buffer> => {
    const next = await reader?.read();
    if (!next || next.done) return Buffer.concat(chunks);
    if (size + next.value.byteLength > ANSWER_LIMIT) {
      await reader?.cancel();
      throw new Error('The native plane answered more than the bridge relays');
    }
    chunks.push(next.value);
    return read(size + next.value.byteLength);
  };
  return read(0);
}

/* Sends one request on and relays its answer; a plane that cannot be reached, or does not answer in time, is unavailable. */
function bridge(deps: NativeAssetRouteDeps) {
  const send = deps.fetch ?? fetch;
  const timeoutMs = deps.timeoutMs ?? TIMEOUT_MS;
  return async (req: Request, res: Response, outgoing: Outgoing): Promise<void> => {
    let answer: globalThis.Response;
    let body: Buffer;
    try {
      /* Joined, not resolved: whatever the path holds, it stays on the plane's origin. Redirects are the browser's to follow. */
      answer = await send(`${deps.target.origin}${outgoing.path}`, {
        method: req.method, headers: outgoing.headers, body: outgoing.body, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs)
      });
      body = await bounded(answer);
    } catch (error) {
      /* Why, as the platform names it ("ECONNREFUSED", "TimeoutError"): the answer says only that there was none. */
      const why = read(read(error, 'cause'), 'code') ?? read(error, 'name');
      console.error(JSON.stringify({ t: new Date().toISOString(), warn: 'the native plane gave no answer', correlationId: res.locals.correlationId, why }));
      sendFailure(res, UNAVAILABLE());
      return;
    }
    ANSWER_HEADERS.forEach(name => {
      const value = answer.headers.get(name);
      if (value !== null) res.setHeader(name, value);
    });
    res.status(answer.status).end(body);
  };
}

/* The browser's routes also say which halves they are of: a half the deployment does not serve has no route here. */
export interface NativeAssetHalvesDeps extends NativeAssetRouteDeps {
  readonly serves: AssetHalves;
  /* Follows the activity as it is recorded: Pulsar's stream, which asks the same plane with the same cookie, and is no single answer to relay. */
  readonly follow: (req: Request, res: Response) => Promise<void>;
}

/* The browser's routes, registered after the account's own where the deployment names a plane. */
export function registerNativeAssetRoutes(app: Application, deps: NativeAssetHalvesDeps): void {
  const forward = bridge(deps);
  const headers = (req: Request, res: Response): Record<string, string> => {
    const sent: Record<string, string> = { [CORRELATION_HEADER]: String(res.locals.correlationId || createCorrelationId()) };
    if (req.headers.cookie) sent.cookie = req.headers.cookie;
    return sent;
  };
  const relay = (req: Request, res: Response): void => {
    void forward(req, res, { path: req.originalUrl, headers: headers(req, res) });
  };
  /* The pipeline's JSON parser has read the body already: it goes on as JSON, within its own bound. */
  const relayWithin = (limit: number) => (req: Request, res: Response): void => {
    const body = JSON.stringify(req.body ?? {});
    if (Buffer.byteLength(body) > limit) {
      sendFailure(res, TOO_LARGE());
      return;
    }
    /* A client's retry key goes on as it came, so a retry is the same scan; the plane refuses one not well formed rather than start another. */
    const key = req.headers['idempotency-key'];
    const retry: Record<string, string> = typeof key === 'string' ? { 'idempotency-key': key } : {};
    void forward(req, res, { path: req.originalUrl, headers: { ...headers(req, res), ...retry, 'content-type': 'application/json' }, body });
  };
  const relayJson = relayWithin(JSON_BODY_LIMIT);
  const relayRecord = relayWithin(RECORD_BODY_LIMIT);

  if (deps.serves.repositories || deps.serves.sites) {
    app.get('/api/assets/v1/activity', relay);
    app.get('/api/assets/v1/activity/days', relay);
    app.get('/api/assets/v1/activity/stream', deps.follow);
  }
  if (deps.serves.sites) {
    app.get('/api/assets/v1/sites', relay);
    app.post('/api/assets/v1/sites', relayJson);
    app.get('/api/assets/v1/sites/:assetId', relay);
    app.delete('/api/assets/v1/sites/:assetId', relay);
    app.post('/api/assets/v1/sites/:assetId/challenge', relayJson);
    app.post('/api/assets/v1/sites/:assetId/verify', relay);
    app.post('/api/assets/v1/sites/:assetId/policy', relayJson);
    app.delete('/api/assets/v1/sites/:assetId/policy', relay);
    app.post('/api/assets/v1/sites/:assetId/observe', relayJson);
    app.get('/api/assets/v1/sites/:assetId/observations', relay);
  }
  if (deps.serves.repositories) {
    app.get('/api/assets/v1/overview', relay);
    app.post('/api/assets/v1/connections/github/start', relay);
    app.get('/api/assets/v1/connections/github/setup', relay);
    app.get('/api/assets/v1/connections/github/callback', relay);
    app.post('/api/assets/v1/connections/:connectionId/verify', relay);
    app.post('/api/assets/v1/connections/:connectionId/disconnect', relay);
    app.post('/api/assets/v1/repositories/:assetId/select', relay);
    app.post('/api/assets/v1/repositories/:assetId/deselect', relay);
    app.get('/api/code-security/v1/scans', relay);
    app.post('/api/code-security/v1/scans', relayJson);
    app.get('/api/code-security/v1/scans/:scanId', relay);
    app.post('/api/code-security/v1/scans/:scanId/cancel', relay);
    app.get('/api/code-security/v1/findings', relay);
    app.get('/api/code-security/v1/posture', relay);
    app.get('/api/code-security/v1/trends', relay);
    app.get('/api/code-security/v1/investigation', relay);
    app.get('/api/code-security/v1/assets/:assetId/findings/:findingId/decisions', relay);
    app.post('/api/code-security/v1/assets/:assetId/findings/:findingId/decisions', relayJson);
    app.get('/api/code-security/v1/assurance', relay);
    app.post('/api/code-security/v1/assurance/policies/revoke', relayJson);
    app.get('/api/code-security/v1/assets/:assetId/assurance', relay);
    app.post('/api/code-security/v1/assets/:assetId/assurance/records', relayRecord);
    app.get('/api/code-security/v1/assets/:assetId/dependencies', relay);
    app.get('/api/code-security/v1/assets/:assetId/dependencies/sbom', relay);
    app.post('/api/code-security/v1/assets/:assetId/dependencies/consent', relayJson);
    app.delete('/api/code-security/v1/assets/:assetId/dependencies/consent', relay);
    app.post('/api/code-security/v1/assets/:assetId/head', relay);
    app.get('/api/code-security/v1/watches', relay);
    app.get('/api/code-security/v1/assets/:assetId/watch', relay);
    app.post('/api/code-security/v1/assets/:assetId/watch', relayJson);
    app.delete('/api/code-security/v1/assets/:assetId/watch', relay);
    app.get('/api/code-security/v1/assets/:assetId/changes', relay);
    app.get('/api/code-security/v1/assets/:assetId/relationships', relay);
  }
}

/*
 * GitHub's deliveries for the plane's connections. Outside /api, whose unsafe
 * methods need the app header GitHub cannot send, and outside /hooks, which
 * account mode retires; registered before the JSON parser, and read raw and
 * whole, because the signature the plane checks is over these exact bytes.
 */
export function registerNativeAssetWebhook(app: Application, deps: NativeAssetWebhookDeps): void {
  const forward = bridge(deps);
  const readDelivery = express.raw({ type: () => true, limit: WEBHOOK_LIMIT, inflate: false });
  const allow = deps.allow ?? (async () => true);
  const underWay = new Map<string, number>();
  let heldBytes = 0;
  app.post('/integrations/github/webhook', async (req: Request, res: Response) => {
    const network = rateLimitNetwork(req.ip).network || 'unattributed';
    const places: readonly (readonly [string, number])[] = [
      [network, UNDER_WAY_A_NETWORK], ...(isPush(req.headers) ? [[`push ${network}`, PUSHES_A_NETWORK] as const] : [])
    ];
    places.forEach(([place]) => { underWay.set(place, (underWay.get(place) ?? 0) + 1); });
    const full = places.some(([place, most]) => (underWay.get(place) ?? 0) > most);
    let size = 0;
    try {
      /* Unanswerable is not permission: refused, and not applied. What it carried is caught by the day-long proof, or redelivered from the app's settings. */
      if (full || !(await allow(req).catch(() => false))) {
        sendFailure(res, RATE_LIMITED());
        return;
      }
      const late = setTimeout(() => { req.destroy(); }, deps.deliveryMs ?? DELIVERY_MS);
      req.on('data', (chunk: Buffer) => {
        /* Past the limit nothing is kept (express.raw), and nothing is counted. */
        const kept = Math.min(chunk.length, WEBHOOK_LIMIT - size);
        size += kept;
        heldBytes += kept;
        if (heldBytes > HELD_BYTES) req.destroy();
      });
      const error = await new Promise<unknown>(resolve => { readDelivery(req, res, resolve); });
      clearTimeout(late);
      if (error) {
        sendFailure(res, member(error, 'status') === PAYLOAD_TOO_LARGE ? TOO_LARGE() : error);
        return;
      }
      const headers = Object.fromEntries(WEBHOOK_HEADERS.map(name => [name, req.headers[name]])
        .filter((entry): entry is [string, string] => typeof entry[1] === 'string'));
      await forward(req, res, { path: '/api/assets/v1/webhooks/github', headers, body: Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0) });
    } finally {
      heldBytes -= size;
      places.forEach(([place]) => {
        const left = (underWay.get(place) ?? 1) - 1;
        if (left) underWay.set(place, left);
        else underWay.delete(place);
      });
    }
  });
}
