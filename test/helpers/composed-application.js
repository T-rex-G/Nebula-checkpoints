'use strict';
/*
 * The composed application, built in a test's own process: the function
 * main.ts listens with (apps/api/src/composition/application.ts), listening
 * on a port the system picks. A test asks it how the server behaves -- how a
 * route it registered answers, what it writes to its log -- rather than reading
 * how the source is written. What a test asks of the server as a process of
 * its own, it starts through test/helpers/server-entry.js.
 *
 * The application reads process.env, as the server does, so the environment
 * it is built from is this process's own: the helper replaces it with the one
 * given, keeping the path, before anything is built. Each test program is a
 * process of its own, so nothing leaks into another. With
 * NV_SERVER_RUNTIME=compiled it builds the compiled tree's application, as
 * test/helpers/server-entry.js starts the compiled server.
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');

/* The tree the application runs from, and its application module, in the runtime under test. */
function applicationTree() {
  if (process.env.NV_SERVER_RUNTIME === 'compiled') {
    const tree = path.join(ROOT, 'dist', 'server');
    const module = path.join(tree, 'apps', 'api', 'src', 'composition', 'application.js');
    if (!fs.existsSync(module)) throw new Error('NV_SERVER_RUNTIME=compiled, but the compiled server is not built: run npm run build:server');
    return { tree, module };
  }
  return { tree: ROOT, module: path.join(ROOT, 'apps', 'api', 'src', 'composition', 'application.ts') };
}

async function composedApplication(environment) {
  const { tree, module } = applicationTree();
  const runtime = process.env.NV_SERVER_RUNTIME;
  for (const name of Object.keys(process.env)) if (name !== 'PATH') delete process.env[name];
  Object.assign(process.env, environment, runtime ? { NV_SERVER_RUNTIME: runtime } : {});
  const app = require('express')();
  const composed = require(module).registerApplication(app, tree, () => server);
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve, reject) => {
    server.once('listening', resolve);
    server.once('error', reject);
  });
  return {
    ...composed,
    url: `http://127.0.0.1:${server.address().port}`,
    /* The server and its connections, then the pool, as the server's own shutdown closes them. */
    async close() {
      server.closeAllConnections();
      await new Promise(resolve => server.close(resolve));
      await composed.core.database.close();
    }
  };
}

module.exports = { composedApplication };
