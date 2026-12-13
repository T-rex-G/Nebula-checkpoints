'use strict';
/*
 * A module of the server as the runtime under test has it: apps/api/src as
 * written, or, with NV_SERVER_RUNTIME=compiled, what scripts/build-server.js
 * emitted for it into dist/server (ADR-088), which must have been built. A
 * test that takes the server's modules from here holds both runtimes to the
 * same behaviour, as test/helpers/server-entry.js does for a started server.
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');

function serverModule(relative) {
  if (process.env.NV_SERVER_RUNTIME === 'compiled') {
    const file = path.join(ROOT, 'dist', 'server', relative.replace(/\.ts$/, '.js'));
    if (!fs.existsSync(file)) throw new Error(`NV_SERVER_RUNTIME=compiled, but ${relative} is not built: run npm run build:server`);
    return require(file);
  }
  return require(path.join(ROOT, relative));
}

module.exports = { serverModule };
