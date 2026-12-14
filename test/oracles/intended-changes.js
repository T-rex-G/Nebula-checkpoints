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
  addedRoutes: Object.freeze({
    ...Object.fromEntries([
      ['POST /api/account/session', []],
      ['GET /api/account', ['accountSession']],
      ['DELETE /api/account/session', []],
      ['GET /api/account/keys', []],
      ['GET /api/workspaces/current', ['workspaceContext']],
      ['GET /api/workspaces/:workspaceId', ['workspaceContext']],
      ['GET /account', []],
      ['GET /workspace', []],
      ['GET /workspace/*', []]
    ].map(([route, guards]) => [route, Object.freeze({
      guards: Object.freeze(guards), publicByPosition: false, heldBy: 'test/account-session-server.test.js',
      reason: 'An account signs in with an identity provider on its own page, holds a session of its own and reads its personal workspace (G1a, ADR-102). ' +
        'The page is served again at the workspace\'s own addresses, /workspace and the paths under it, for the signed-in shell (NX-2). ' +
        'Registered only with NV_IDENTITY_PROVIDER=clerk.'
    })])),
    'GET /api/workspaces/current/contract': Object.freeze({
      guards: Object.freeze(['workspaceContext']), publicByPosition: false, heldBy: 'test/account-route-policy-server.test.js',
      reason: 'The workspace contract (NX-2 N2.2): what the signed-in workspace may show, built from the session\'s own row and the ' +
        'features the deployment serves, never cached. Registered only with NV_IDENTITY_PROVIDER=clerk.'
    })
  }),
  removedMiddleware: Object.freeze({
    'stripped-public-assets': 'The browser build removes source comments and names every file by its content; ' +
      'the run-time stripper served files that no longer exist (Phase B2).'
  }),
  /*
   * A step added to the pipeline: present once, on its mount, directly after
   * the step named here. It is off or open in the recorded server's matrix
   * (no staging credential is configured and no database is), so its own
   * refusals are held by the test named with it.
   */
  addedMiddleware: Object.freeze({
    'staging-access': Object.freeze({
      mount: '/', after: 'security-headers', heldBy: 'test/staging-access-server.test.js',
      reason: 'A development deployment that runs accounts is reachable only with an operator-issued credential, ' +
        'enforced before every route, probe, file and page except liveness (ADR-103). Off unless configured; required where accounts run hosted.'
    }),
    'account-route-policy': Object.freeze({
      mount: '/api', after: 'api-rate-admission', heldBy: 'test/account-route-policy-server.test.js',
      reason: 'Where accounts sign in, every /api route is allowed through or refused with the answer it gives there, after admission and ' +
        'before the body, any guard or the database; a route the table does not name is the API\'s 404 (NX-2 S1). Open where accounts are off.'
    }),
    'retired-hook-intake': Object.freeze({
      mount: '/hooks', after: 'account-route-policy', heldBy: 'test/account-session-server.test.js',
      reason: 'Where accounts sign in, GitHub\'s deliveries to the hooks the application created are refused with 410 ROUTE_RETIRED before ' +
        'their body is read: hook creation is retired there (NX-2). Open where accounts are off.'
    }),
    'api-database-readiness': Object.freeze({
      mount: '/api', after: 'api-maintenance', heldBy: 'test/database-readiness-server.test.js',
      reason: 'The API refuses with 503 while the database is not ready or its schema does not match the release, ' +
        'instead of serving against it (ADR-103). Open where no database is configured.'
    })
  })
});

module.exports = { INTENDED_CHANGES };
