'use strict';

/*
 * Synthetic provider boundary for the identity isolation regressions. Each
 * credential answers GET /user: two provider accounts that hold one login in
 * turn, the first of them again under the login it was renamed to, a third
 * account of its own, and an answer that carries no account id. One credential
 * finds the provider failing. The application, its cookie codec and its
 * stores are real.
 */
const PEOPLE = {
  'fixture-first-holder': { id: 4101, login: 'isolation-fixture', avatar_url: '' },
  'fixture-second-holder': { id: 4202, login: 'isolation-fixture', avatar_url: '' },
  'fixture-first-holder-renamed': { id: 4101, login: 'isolation-renamed', avatar_url: '' },
  'fixture-third': { id: 4303, login: 'isolation-third', avatar_url: '' },
  'fixture-no-id': { login: 'isolation-nameless', avatar_url: '' }
};
const originalFetch = global.fetch;
global.fetch = async (input, options = {}) => {
  const url = new URL(String(input));
  if (url.hostname === '127.0.0.1') return originalFetch(input, options);
  const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'x-oauth-scopes': 'repo' } });
  if (url.origin === 'https://api.github.com' && url.pathname === '/user') {
    const credential = (new Headers(options.headers || {}).get('authorization') || '').replace(/^(token|Bearer)\s+/i, '');
    if (credential === 'fixture-provider-failing') return reply(503, { message: 'Service unavailable' });
    return Object.hasOwn(PEOPLE, credential) ? reply(200, PEOPLE[credential]) : reply(401, { message: 'Bad credentials' });
  }
  if (url.origin === 'https://api.github.com') return reply(404, { message: 'Not Found' });
  throw new Error('Unexpected provider request in identity isolation regression');
};
