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
/* The NX-0 ledger's deferred repository writes, held under a capability no deployment serves (NX-2 closure). */
const HELD_WRITES = Object.freeze([
  'POST /api/repo/:owner/:repo/restore', 'POST /api/repo/:owner/:repo/restore-paths', 'POST /api/repo/:owner/:repo/reset',
  'POST /api/repo/:owner/:repo/restore-refs', 'POST /api/repo/:owner/:repo/revert'
]);

/* What api-same-origin answers: it stands before the route policy, so a caller it refuses meets its answer still. */
const SAME_ORIGIN = Object.freeze(['APP_HEADER_REQUIRED', 'CROSS_SITE_REQUEST']);

const INTENDED_CHANGES = Object.freeze({
  /*
   * Routes retired in every profile (NX-2 closure): the account route table's
   * `retired` decisions, the NX-0 ledger's retire rows. Each stays registered,
   * its code kept and its handler tested where it is registered directly; the
   * route policy answers it 410 ROUTE_RETIRED before its body or any guard,
   * for every caller, so the negative-request matrix expects that answer.
   */
  retiredRoutes: Object.freeze(Object.fromEntries([
    'POST /api/repo/:owner/:repo/live-events/connect', 'POST /api/repo/:owner/:repo/pulls', 'PUT /api/repo/:owner/:repo/pulls/:num/merge',
    'POST /api/repo/:owner/:repo/issues', 'POST /api/repo/:owner/:repo/issues/:num/comments', 'PATCH /api/repo/:owner/:repo/issues/:num',
    'GET /api/notifications', 'GET /api/repo/:owner/:repo/star', 'PUT /api/repo/:owner/:repo/star', 'DELETE /api/repo/:owner/:repo/star',
    'POST /api/repo/:owner/:repo/pulls/:num/reviews', 'POST /api/repo/:owner/:repo/actions/:runId/rerun', 'POST /api/repo/:owner/:repo/releases',
    'PUT /api/repo/:owner/:repo/file', 'DELETE /api/repo/:owner/:repo/file', 'POST /api/repo/:owner/:repo/rename', 'POST /api/repo/:owner/:repo/batch',
    'POST /api/repo/:owner/:repo/move-dir', 'POST /api/repos', 'DELETE /api/repo/:owner/:repo', 'GET /api/repo/:owner/:repo/zip',
    'POST /api/repo/:owner/:repo/branches', 'DELETE /api/repo/:owner/:repo/branches/:name', 'POST /api/repo/:owner/:repo/blob',
    'POST /api/repo/:owner/:repo/upload'
  ].map(route => [route, Object.freeze({ status: 410, code: 'ROUTE_RETIRED', answeredBefore: SAME_ORIGIN, heldBy: 'test/account-route-policy.test.js',
    reason: 'Editing, committing, branch and repository management, uploads, the inbox and stars are retired in every profile (NX-2 closure).' })]))),
  /*
   * A guard named differently since the record, with the guard it replaced.
   * Every other guard in each chain, and its order, is as recorded.
   */
  changedGuards: Object.freeze(Object.fromEntries(HELD_WRITES.map(route => [route, Object.freeze({
    from: "capabilityAccess('recovery')", to: "capabilityAccess('recovery.write')", heldBy: 'test/withdrawn-capabilities.test.js',
    reason: 'Restoring, resetting and reverting write to a repository. The NX-0 ledger defers them to the owner; until then they check ' +
      'recovery.write, which every deployment serves withdrawn, so each refuses before any provider call. Reading, comparing and ' +
      'signing snapshots stay under recovery.'
  })]))),
  /*
   * Routes whose capability every deployment now serves withdrawn: a caller
   * the steps before that guard let through (same origin, then the session)
   * meets 409 PROVIDER_CAPABILITY_UNAVAILABLE there, before any later check
   * or provider call; a caller they refuse meets their answer still.
   */
  refusedByWithdrawnCapability: Object.freeze(Object.fromEntries([...HELD_WRITES, 'GET /api/security/scanner-status'].map(route => [route, Object.freeze({
    status: 409, code: 'PROVIDER_CAPABILITY_UNAVAILABLE', answeredBefore: Object.freeze([...SAME_ORIGIN, 'AUTH_REQUIRED']),
    heldBy: 'test/withdrawn-capabilities.test.js',
    reason: route.endsWith('scanner-status')
      ? 'The upload scanner\'s status checks upload-security, withdrawn with the uploads it describes (NX-2 closure).'
      : 'A deferred repository write, held under recovery.write (changedGuards).'
  })]))),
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
    /* The routes the native control plane serves, bridged by apps/api/src/http/routes/native-assets.ts. */
    ...Object.fromEntries([
      'GET /api/assets/v1/overview', 'GET /api/assets/v1/activity', 'POST /api/assets/v1/connections/github/start', 'GET /api/assets/v1/connections/github/setup',
      'GET /api/assets/v1/connections/github/callback', 'POST /api/assets/v1/connections/:connectionId/verify',
      'POST /api/assets/v1/connections/:connectionId/disconnect', 'POST /api/assets/v1/repositories/:assetId/select',
      'POST /api/assets/v1/repositories/:assetId/deselect', 'GET /api/code-security/v1/scans', 'POST /api/code-security/v1/scans',
      'GET /api/code-security/v1/scans/:scanId', 'POST /api/code-security/v1/scans/:scanId/cancel', 'GET /api/code-security/v1/findings',
      'GET /api/code-security/v1/posture',
      'GET /api/code-security/v1/investigation',
      'GET /api/code-security/v1/assets/:assetId/findings/:findingId/decisions', 'POST /api/code-security/v1/assets/:assetId/findings/:findingId/decisions',
      'GET /api/code-security/v1/assets/:assetId/dependencies', 'GET /api/code-security/v1/assets/:assetId/dependencies/sbom',
      'POST /api/code-security/v1/assets/:assetId/dependencies/consent', 'DELETE /api/code-security/v1/assets/:assetId/dependencies/consent',
      'POST /api/code-security/v1/assets/:assetId/head', 'GET /api/code-security/v1/assets/:assetId/changes',
      'GET /api/code-security/v1/assets/:assetId/relationships',
      'GET /api/code-security/v1/watches', 'GET /api/code-security/v1/assets/:assetId/watch', 'POST /api/code-security/v1/assets/:assetId/watch',
      'DELETE /api/code-security/v1/assets/:assetId/watch',
      'GET /api/code-security/v1/assurance', 'GET /api/code-security/v1/assets/:assetId/assurance',
      'POST /api/code-security/v1/assets/:assetId/assurance/records', 'POST /api/code-security/v1/assurance/policies/revoke',
      'GET /api/assets/v1/sites', 'POST /api/assets/v1/sites', 'GET /api/assets/v1/sites/:assetId', 'DELETE /api/assets/v1/sites/:assetId',
      'POST /api/assets/v1/sites/:assetId/challenge', 'POST /api/assets/v1/sites/:assetId/verify',
      'POST /api/assets/v1/sites/:assetId/policy', 'DELETE /api/assets/v1/sites/:assetId/policy',
      'POST /api/assets/v1/sites/:assetId/observe', 'GET /api/assets/v1/sites/:assetId/observations',
      'POST /integrations/github/webhook'
    ].map(route => [route, Object.freeze({
      guards: Object.freeze([]), publicByPosition: route.endsWith('/webhook'), heldBy: 'test/native-assets-bridge.test.js',
      reason: 'A workspace owner connects GitHub, selects repositories and scans them; GitHub\'s signed deliveries narrow a connection ' +
        '(NX-4, NX-5, ADR-112); an owner has a selected repository followed, on pushes or a schedule, for ninety days at most (NX-7, ADR-123); ' +
        'an owner reads which earlier results still stand, hands in a qualification record and takes a policy back (NX-7, ADR-127); ' +
        'an owner registers a domain, proves control of it and scopes what may be observed (NX-6). ' +
        'The native control plane serves these and decides each one: it authenticates the account\'s session ' +
        'from the database and checks every delivery\'s signature. This server forwards the request, bounded, with only the cookie ' +
        'and a fixed allow-list of headers, behind its own same-origin, rate and route-policy steps; the delivery stands outside /api ' +
        'and /hooks and before the JSON parser, read raw. Registered only with NV_IDENTITY_PROVIDER=clerk and NV_NATIVE_ASSETS_URL.'
    })])),
    'GET /api/assets/v1/activity/stream': Object.freeze({
      guards: Object.freeze([]), publicByPosition: false, heldBy: 'test/activity-stream.test.js',
      reason: 'A workspace owner follows the workspace\'s activity as it is recorded (NX-7, ADR-124). This server asks the native control ' +
        'plane what came after the reader\'s cursor, again and again, with that reader\'s own cookie, and writes the answers as one event ' +
        'stream: the plane judges the session each time, and one that ended is told and closed within a step. The streams of an account and ' +
        'of the process are bounded. Registered with the routes above.'
    }),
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
  /* A setting made of the application since the record, once, with its reason. */
  addedSettings: Object.freeze({
    'set(\'query parser\', \'simple\')': Object.freeze({
      heldBy: 'test/composition.test.js',
      reason: 'A query is read as text or a list of texts. Read as nested objects, a value could throw where a handler made it a string, ' +
        'and a rejection no handler catches ends the process (NX-7).'
    })
  }),
  addedMiddleware: Object.freeze({
    'staging-access': Object.freeze({
      mount: '/', after: 'security-headers', heldBy: 'test/staging-access-server.test.js',
      reason: 'A development deployment that runs accounts is reachable only with an operator-issued credential, ' +
        'enforced before every route, probe, file and page except liveness (ADR-103). Off unless configured; required where accounts run hosted.'
    }),
    'account-route-policy': Object.freeze({
      mount: '/api', after: 'api-rate-admission', heldBy: 'test/account-route-policy-server.test.js',
      reason: 'Where accounts sign in, every /api route is allowed through or refused with the answer it gives there, after admission and ' +
        'before the body, any guard or the database; a route the table does not name is the API\'s 404 (NX-2 S1). Where accounts are off ' +
        'it applies only the table\'s retirements (retiredRoutes below; NX-2 closure).'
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
    }),
    'failed-request': Object.freeze({
      mount: '/', after: 'GET *', heldBy: 'test/request-log-server.test.js',
      reason: 'What a step or a route threw is answered as every failure is. Express\'s own last word wrote the error to the log, ' +
        'and the parser\'s message holds what a malformed body began with (NX-8). It refuses nothing by itself.'
    })
  })
});

/* A route's guard chain as recorded, with any intended renaming applied: what it must be now. */
function intendedGuards(route, recorded) {
  const changed = INTENDED_CHANGES.changedGuards[route];
  if (!changed) return [...recorded];
  if (recorded.filter(guard => guard === changed.from).length !== 1) throw new Error(`${route} was not recorded with ${changed.from}`);
  return recorded.map(guard => (guard === changed.from ? changed.to : guard));
}

module.exports = { INTENDED_CHANGES, intendedGuards };
