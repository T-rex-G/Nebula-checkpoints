'use strict';
/*
 * The intended differences from the monolith the architecture oracles
 * recorded, each with its reason. A route or middleware listed here may be
 * absent now; nothing else about the recorded surface may move. Read by
 * test/architecture-oracles.test.js, which holds the surface to the record,
 * and by every test that walks the baseline route inventory, so a retired
 * route is retired everywhere at once.
 */
const INTENDED_CHANGES = Object.freeze({
  removedRoutes: Object.freeze({
    'GET /vendor/*': 'The page imports its libraries and fonts from their pinned packages and its build bundles them; ' +
      'the copies in public/vendor and the route that served them, with its CDN fallback, are retired (ADR-091, Phase G).'
  }),
  removedMiddleware: Object.freeze({
    'stripped-public-assets': 'The browser build removes source comments and names every file by its content; ' +
      'the run-time stripper served files that no longer exist (Phase B2).'
  })
});

module.exports = { INTENDED_CHANGES };
