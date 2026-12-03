'use strict';
const assert = require('node:assert/strict');

module.exports = function checkKoa(analyseFlows) {
  const helper = { path: 'lib/name.ts', text: 'export function choose(value) { return value; }' };
  function run(factory, handler, pkg = 'koa') {
    const text = [
      "import { choose } from './lib/name.js';",
      "import { readFile as load } from 'node:fs/promises';",
      'const Server = require(' + JSON.stringify(pkg) + ');',
      'const web = ' + factory + ';',
      'web.use(' + handler + ');'
    ].join('\n');
    return analyseFlows([{ path: 'routes.ts', text }, helper]);
  }
  const generator = "function *() {\nconst alias = this;\nconst selection = choose(alias.request.url);\nalias.redirect(selection);\nload(selection);\n}";
  const witnessed = run('Server()', generator);
  for (const rule of ['SEC-020', 'SEC-022']) {
    const flow = witnessed.flows.find(f => f.rule === rule);
    assert.equal(flow?.verdict, 'needs-validation', rule);
    assert.equal(flow.trace[0].line, 7);
    assert(flow.trace.some(s => s.path === helper.path));
  }
  for (const [factory, handler, pkg] of [
    ['Server()', generator, 'alternate-middleware'],
    ['new Server()', '() => { this.redirect(this.request.url); }'],
    ['Server()', 'function *() { function inner() { this.redirect(this.url); } inner(); }'],
    ['new Server()', 'ctx => { ctx.redirect = log; ctx.redirect(ctx.request.url); }'],
    ['new Server()', 'ctx => { ctx.request.url = "fixed"; ctx.redirect(ctx.request.url); }'],
    ['new Server()', 'ctx => { ctx.redirect("/reports/" + ctx.query.name); }']
  ]) {
    // Check the compiler model even when the existing lexical tracer recognizes
    // a conventional name, then independently exercise an unnamed receiver role.
    assert(!run(factory, handler, pkg).flows.some(f => f.blocker?.reason === 'redirect-authority'), handler);
    assert(!run(factory, handler.replaceAll('ctx', 'incoming'), pkg).flows.some(f => f.rule === 'SEC-020'), handler);
  }
  const modern = run('new Server()', 'async incoming => { incoming.redirect(choose(incoming.query.next)); }');
  assert(modern.flows.some(f => f.rule === 'SEC-020' && f.trace.some(s => s.path === helper.path)));
  const unknown = run('new Server()', 'incoming => { incoming.redirect(configuredOrigin() + incoming.request.url); }');
  assert(!unknown.flows.some(f => f.rule === 'SEC-020'));
  assert(unknown.stats.semantic.unresolvedOperations > 0);
};
