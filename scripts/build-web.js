'use strict';
/*
 * Builds the browser application into dist/web:
 *
 *  1. the page and its modules, with Vite (apps/web/vite.config.js);
 *  2. theme-boot.js, the one classic script, without its source comments.
 *
 * It writes no service worker: nothing is kept for use offline. What /sw.js
 * answers is the server's, and only retires the worker that the earlier
 * product installed (apps/api/src/http/routes/retiring-service-worker.ts).
 *
 * dist/ is never committed and never part of the release fingerprint. What
 * the server serves from it is attested separately, as servedAssetsSha256 in
 * /api/version, so the build must be deterministic: the same tree builds the
 * same bytes. `node scripts/build-web.js --check-determinism` builds twice and
 * fails if the digests differ.
 */
const fs = require('fs');
const path = require('path');
const { stripJsComments } = require('../src/public-assets');
const { servedAssetsDigest } = require('../apps/api/src/platform/release/web-build.ts');

const ROOT = path.resolve(__dirname, '..');
const WEB = path.join(ROOT, 'apps', 'web');
const OUT = path.join(ROOT, 'dist', 'web');

async function buildApplication(vite) {
  await vite.build({ configFile: path.join(WEB, 'vite.config.js'), mode: 'production' });
}

function stripThemeBoot() {
  const file = path.join(OUT, 'theme-boot.js');
  fs.writeFileSync(file, stripJsComments(fs.readFileSync(file, 'utf8')));
}

async function build() {
  const vite = await import('vite');
  await buildApplication(vite);
  stripThemeBoot();
  return servedAssetsDigest(OUT);
}

async function main() {
  const first = await build();
  if (process.argv.includes('--check-determinism')) {
    const second = await build();
    if (second !== first) {
      console.error(`the browser build is not deterministic: ${first} then ${second}`);
      process.exit(1);
    }
    console.log(`browser build is deterministic: servedAssetsSha256 ${first}`);
    return;
  }
  console.log(`built dist/web: servedAssetsSha256 ${first}`);
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
