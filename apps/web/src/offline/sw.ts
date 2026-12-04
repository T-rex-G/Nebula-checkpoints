/// <reference lib="webworker" />
/* Nebulaverse-X service worker \u2014 versioned shell + opt-in scoped private reads. */
import * as POLICY from '../../../../packages/contracts/src/offline-cache-policy.ts';
import type { CacheDecision } from '../../../../packages/contracts/src/offline-cache-policy.ts';

declare const self: ServiceWorkerGlobalScope;

/*
 * The shell's file list and its version are written in by the build
 * (scripts/build-web.js), from the files it has just produced: every script,
 * stylesheet and chunk of the application, by its content-hashed name. The
 * list used to be kept by hand beside a version stamp, and a file added to
 * the page but not to the list was a file the offline shell did not have.
 * The version is a digest of what the list names, so a release that changes
 * nothing the shell holds keeps its cache.
 */
declare const __NV_SHELL_VERSION__: string;
declare const __NV_PRECACHE__: string[];
declare const __NV_WARM__: string[];
const VER = __NV_SHELL_VERSION__;
const STATIC = `nv-static-${VER}`;
const PRECACHE = __NV_PRECACHE__;
/*
 * Warmed, not required: the three interface faces. three.js and the artwork
 * modules are deliberately absent from both lists. They are about 750KB, and
 * warming them would spend that on every install -- including installs by
 * readers who never open a screen that draws them. The static branch of the
 * fetch handler caches them on first use instead, so a reader who has seen
 * the artwork keeps it offline and a reader who has not never pays for it.
 */
const WARM = __NV_WARM__;

/* The private cache's decision, once the policy has chosen to keep a reading. */
type Kept = Extract<CacheDecision, { readonly mode: 'private-cache' }>;

self.addEventListener('install', event => {
  event.waitUntil(caches.open(STATIC).then(cache => cache.addAll(PRECACHE)).then(async () => {
    const cache = await caches.open(STATIC);
    await Promise.allSettled(WARM.map(async url => {
      const response = await fetch(url, { cache: 'no-store' });
      if (response.ok) await cache.put(url, response);
    }));
  }).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(key =>
      (key.startsWith('nv-static-') && key !== STATIC) ||
      key === 'nv-api-perm' ||
      key === 'nv-api'
    ).map(key => caches.delete(key))
  )).then(() => self.clients.claim()));
});

self.addEventListener('message', event => {
  if (!event.data || event.data.type !== 'NV_PURGE_PRIVATE_DATA') return;
  event.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(key => key.startsWith('nv-api-')).map(key => caches.delete(key))
  )));
});

function offlineError(message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status: 503,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
  });
}

function metadataResponse(response: Response, body: ArrayBuffer, cachedAt: number): Response {
  const headers = new Headers(response.headers);
  headers.set('X-NV-Cached-At', String(cachedAt));
  headers.set('X-NV-Cache-Bytes', String(body.byteLength));
  headers.set('Cache-Control', 'private, max-age=0, must-revalidate');
  return new Response(body, { status: response.status, statusText: response.statusText, headers });
}

async function cacheEligibleResponse(decision: Kept, request: Request, response: Response): Promise<void> {
  if (!response.ok || response.status !== 200) return;
  if (!POLICY.responseMatchesBinding(response.headers, decision)) return;
  const contentType = String(response.headers.get('content-type') || '').toLowerCase();
  if (!contentType.includes('application/json') && !contentType.startsWith('text/')) return;
  const declared = Number(response.headers.get('content-length') || 0);
  if (Number.isFinite(declared) && declared > POLICY.MAX_RESPONSE_BYTES) return;
  const body = await response.clone().arrayBuffer();
  if (body.byteLength > POLICY.MAX_RESPONSE_BYTES) return;
  const cache = await caches.open(decision.cacheName);
  await cache.put(request, metadataResponse(response, body, Date.now()));
  await prunePrivateCache(decision.cacheName);
}

async function prunePrivateCache(cacheName: string): Promise<void> {
  const cache = await caches.open(cacheName);
  const keys = await cache.keys();
  const entries: { key: Request; cachedAt: number; bytes: number }[] = [];
  let total = 0;
  for (const key of keys) {
    const response = await cache.match(key);
    if (!response) continue;
    const cachedAt = Number(response.headers.get('x-nv-cached-at') || 0);
    const bytes = Number(response.headers.get('x-nv-cache-bytes') || 0);
    if (!POLICY.isFresh(cachedAt)) {
      await cache.delete(key);
      continue;
    }
    const safeBytes = Number.isFinite(bytes) && bytes >= 0 ? bytes : 0;
    entries.push({ key, cachedAt, bytes: safeBytes });
    total += safeBytes;
  }
  entries.sort((a, b) => a.cachedAt - b.cachedAt);
  while (entries.length > POLICY.MAX_ENTRIES || total > POLICY.MAX_TOTAL_BYTES) {
    const oldest = entries.shift();
    if (!oldest) break;
    await cache.delete(oldest.key);
    total -= oldest.bytes;
  }
}

async function cachedFallback(cacheName: string, request: Request): Promise<Response | null> {
  const cache = await caches.open(cacheName);
  const response = await cache.match(request);
  if (!response) return null;
  const cachedAt = Number(response.headers.get('x-nv-cached-at') || 0);
  if (!POLICY.isFresh(cachedAt)) {
    await cache.delete(request);
    return null;
  }
  return response;
}

async function privateNetworkFirst(request: Request, decision: Kept): Promise<Response> {
  try {
    const response = await fetch(request, { cache: 'no-store' });
    if (response.ok) cacheEligibleResponse(decision, request, response).catch(() => {});
    return response;
  } catch {
    return await cachedFallback(decision.cacheName, request) || offlineError('You are offline and this repository view is not cached');
  }
}

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  if (url.pathname.startsWith('/api/')) {
    const decision = POLICY.classifyApiRequest(url, request.method, request.headers);
    if (decision.mode === 'bypass') return;
    if (decision.mode === 'private-cache') {
      event.respondWith(privateNetworkFirst(request, decision));
      return;
    }
    event.respondWith(fetch(request, { cache: 'no-store' }).catch(() => offlineError('This view requires a live connection')));
    return;
  }

  if (request.mode === 'navigate') {
    event.respondWith(fetch(request, { cache: 'no-store' }).catch(() => caches.match('/').then(hit => hit || Response.error())));
    return;
  }

  event.respondWith(caches.match(request).then(hit => hit || fetch(request).then(async response => {
    if (response.ok) {
      const cache = await caches.open(STATIC);
      cache.put(request, response.clone()).catch(() => {});
    }
    return response;
  })));
});
