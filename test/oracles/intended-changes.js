'use strict';
/*
 * The intended differences from the monolith the architecture oracles
 * recorded, each with its reason. A route or middleware listed as removed may
 * be absent now. A route listed as added is present, with exactly the guard
 * chain and place relative to the alpha boundary written here; it is
 * registered only where the deployment enables it, so the recorded server's
 * negative-request matrix, which runs without it, does not ask it, and its
 * own refusals are held by the test named with it. Nothing else about the
 * recorded surface may move. Read by
 * test/architecture-oracles.test.js, which holds the surface to the record,
 * and by every test that walks the baseline route inventory, so a retired
 * route is retired everywhere at once.
 */
const INTENDED_CHANGES = Object.freeze({
  removedRoutes: Object.freeze({
    'GET /vendor/*': 'The page imports its libraries and fonts from their pinned packages and its build bundles them; ' +
      'the copies in public/vendor and the route that served them, with its CDN fallback, are retired (ADR-091, Phase G).'
  }),
  addedRoutes: Object.freeze(Object.fromEntries([
    ['POST /api/account/session', []],
    ['GET /api/account', ['accountSession']],
    ['DELETE /api/account/session', []],
    ['GET /api/account/keys', []],
    ['GET /api/workspaces/current', ['accountSession']],
    ['GET /api/workspaces/:workspaceId', ['accountSession']],
    ['GET /account', []]
  ].map(([route, guards]) => [route, Object.freeze({
    guards: Object.freeze(guards), publicByPosition: false, heldBy: 'test/account-session-server.test.js',
    reason: 'An account signs in with an identity provider on its own page, holds a session of its own and reads its personal workspace (G1a, ADR-102). ' +
      'Registered only with NV_IDENTITY_PROVIDER=clerk.'
  })]))),
  removedMiddleware: Object.freeze({
    'stripped-public-assets': 'The browser build removes source comments and names every file by its content; ' +
      'the run-time stripper served files that no longer exist (Phase B2).'
  })
});

module.exports = { INTENDED_CHANGES };
