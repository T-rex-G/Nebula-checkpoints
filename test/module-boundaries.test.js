'use strict';
/*
 * The module system and the boundaries between the parts, as tests (ADR-088,
 * ADR-089, ADR-094).
 *
 *  - The root package stays CommonJS; apps/ and packages/ are ES-module scopes
 *    declared by a package.json that says nothing else.
 *  - Nothing under apps/ or packages/ awaits at the top level: a CommonJS test
 *    or tool that require()s such a graph fails with ERR_REQUIRE_ASYNC_MODULE.
 *  - A worker or child-process entry file is named in one place,
 *    apps/api/src/entrypoint.ts, anywhere in the server, so the native and
 *    compiled runtimes resolve the same file.
 *  - The page never imports the server, the server never imports the page,
 *    and the shared contracts import neither.
 *  - A module of the server is reached through its index, by the other
 *    modules and by the CommonJS server code that remains, or through its
 *    domain.ts for its decisions alone: that surface re-exports the module's
 *    domain layer and nothing else. A domain layer imports no transport,
 *    persistence or process package -- neither itself nor through anything it
 *    loads -- none of its own module's other layers, and another module only
 *    through that module's domain.ts: a decision does not depend on how it is
 *    fetched or kept.
 *  - The analysis worker, which reads a customer's source, loads none of the
 *    server's transport, sessions, persistence or provider clients, and only
 *    the packages named below, each for a reason.
 *  - The platform imports only the platform and the shared contracts: the
 *    modules stand on it, so it depends on none of them, nor on the server
 *    code still in src/.
 *  - No dependency cycle anywhere in the backend: one graph over src, apps
 *    and packages, so a cycle that runs through a TypeScript module and back
 *    into the CommonJS code still in src/ is seen as well.
 *  - The design's WebGL pieces are reached only through their loader, and
 *    only when it asks for them: the loader probes the device and the
 *    reader's data saver first, so a page that imported a piece itself would
 *    download three.js for a device that cannot draw it, into the first
 *    paint. three.js is imported by the pieces alone.
 */
const assert = require('assert/strict');
const fs = require('fs');
const path = require('path');
const ts = require('typescript');

const root = path.resolve(__dirname, '..');
const rel = file => path.relative(root, file).split(path.sep).join('/');

/*
 * The baseline had one cycle, N-01: the mutation gateway, governance
 * simulation, enforcement and exceptions, each requiring the next. D2 broke it
 * -- the gateway is handed its policy port and imports no policy module, and
 * policy reads the action catalogue from the mutation contract -- so the
 * record is empty and any cycle fails.
 */
const RECORDED_CYCLES = Object.freeze([]);

const DOMAIN_FORBIDDEN = /^(?:node:)?(?:child_process|cluster|dgram|dns|fs|fs\/promises|http|https|http2|net|tls|worker_threads)$|^(?:express|pg|playwright-core)$/;

function walk(directory, out = []) {
  if (!fs.existsSync(directory)) return out;
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== 'node_modules') walk(full, out);
    } else if (/\.(?:[cm]?[jt]sx?)$/.test(entry.name) && !entry.name.endsWith('.d.ts')) {
      out.push(full);
    }
  }
  return out;
}

function parse(file) {
  const kind = file.endsWith('.tsx') ? ts.ScriptKind.TSX : file.endsWith('.ts') ? ts.ScriptKind.TS : ts.ScriptKind.JS;
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, kind);
}

/* Static imports and re-exports (the edges that order evaluation), and dynamic import() targets. */
function importsOf(source) {
  const statics = [];
  const dynamics = [];
  const requires = [];
  /* Loaders whose target the graph cannot read (audit R3): a computed name, or a require made by createRequire. */
  const loaders = [];
  const literal = argument => argument && ts.isStringLiteral(argument);
  const visit = node => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      if (callee.kind === ts.SyntaxKind.ImportKeyword && !literal(node.arguments[0])) loaders.push('computed import()');
      else if (ts.isIdentifier(callee) && callee.text === 'require' && !literal(node.arguments[0])) loaders.push('computed require()');
      else if (ts.isIdentifier(callee) && callee.text === 'createRequire') loaders.push('createRequire()');
      else if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'resolve' && ts.isMetaProperty(callee.expression) &&
        callee.expression.keywordToken === ts.SyntaxKind.ImportKeyword && !literal(node.arguments[0])) loaders.push('computed import.meta.resolve()');
    }
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      if (!(ts.isImportDeclaration(node) && node.importClause && node.importClause.isTypeOnly)) statics.push(node.moduleSpecifier.text);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments[0] && ts.isStringLiteral(node.arguments[0])) {
      dynamics.push(node.arguments[0].text);
    } else if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'resolve' &&
        ts.isMetaProperty(node.expression.expression) && node.expression.expression.keywordToken === ts.SyntaxKind.ImportKeyword &&
        node.arguments[0] && ts.isStringLiteral(node.arguments[0])) {
      // Explicit local module resolution is also an edge, including when an ES module is loaded synchronously.
      dynamics.push(node.arguments[0].text);
    } else if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'require' && node.arguments[0] && ts.isStringLiteral(node.arguments[0])) {
      requires.push(node.arguments[0].text);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return { statics, dynamics, requires, loaders };
}

function resolveRelative(from, specifier) {
  if (!specifier.startsWith('.')) return null;
  const base = path.resolve(path.dirname(from), specifier);
  for (const candidate of [base, `${base}.js`, `${base}.ts`, `${base}.tsx`, `${base}.json`, path.join(base, 'index.ts'), path.join(base, 'index.js')]) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
  }
  return null;
}

function topLevelAwait(source) {
  let found = null;
  const visit = node => {
    if (found) return;
    if (ts.isFunctionLike(node) || ts.isClassLike(node)) return;
    if (ts.isAwaitExpression(node) || (ts.isForOfStatement(node) && node.awaitModifier)) {
      found = node;
      return;
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(source, visit);
  return found;
}

function entryPathLiterals(source) {
  const hits = [];
  const literalPath = node => node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && /\.(?:[cm]?[jt]s)$/.test(node.text);
  const literalSpecifier = node => node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && /^\.\.?\//.test(node.text);
  /* Constants the file declares, so an entry held in one (`const WORKER = path.join(...)`) is still seen where it is started. */
  const constants = new Map();
  const collect = node => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) constants.set(node.name.text, node.initializer);
    ts.forEachChild(node, collect);
  };
  collect(source);
  /*
   * A literal path, this file (`__filename`), a file beside it
   * (`path.join(__dirname, 'x.js')`) or a module resolved by name
   * (`require.resolve('./x')`).
   */
  const entryPath = (node, depth = 0) => {
    if (!node) return null;
    if (ts.isIdentifier(node) && constants.has(node.text) && depth < 4) return entryPath(constants.get(node.text), depth + 1);
    if (literalPath(node)) return node.text;
    if (ts.isIdentifier(node) && node.text === '__filename') return '__filename';
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const { expression: owner, name } = node.expression;
      if (['join', 'resolve'].includes(name.text) && !(ts.isIdentifier(owner) && owner.text === 'require')) {
        const last = node.arguments[node.arguments.length - 1];
        if (literalPath(last)) return last.text;
      }
      if (name.text === 'resolve' && ts.isIdentifier(owner) && owner.text === 'require' && literalSpecifier(node.arguments[0])) {
        return node.arguments[0].text;
      }
    }
    return null;
  };
  /* An entry passed directly, or as an element of the argument list (`spawn(process.execPath, [entry])`). */
  const entryIn = args => {
    for (const arg of args || []) {
      const direct = entryPath(arg);
      if (direct) return direct;
      const list = arg && ts.isIdentifier(arg) && constants.has(arg.text) ? constants.get(arg.text) : arg;
      if (list && ts.isArrayLiteralExpression(list)) {
        const element = list.elements.map(element => entryPath(element)).find(Boolean);
        if (element) return element;
      }
    }
    return null;
  };
  const STARTERS = ['fork', 'spawn', 'spawnSync', 'execFile', 'execFileSync'];
  const visit = node => {
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && ['URL', 'Worker', 'spawn'].includes(node.expression.text) &&
        node.arguments && entryPath(node.arguments[0])) hits.push(entryPath(node.arguments[0]));
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : '';
      if (STARTERS.includes(name) && entryIn(node.arguments)) hits.push(entryIn(node.arguments));
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return hits;
}

/*
 * An error class that declares fields names itself first. The JavaScript it
 * replaced assigned `this.name` before its other properties, and a field
 * declaration is defined as soon as `super()` returns, so a `this.name`
 * assigned in the constructor -- or a `name` field after another -- would
 * move the name behind them, in the order the error's properties serialize.
 */
function errorsNamedLate(source) {
  const out = [];
  const visit = node => {
    const extendsError = ts.isClassLike(node) && (node.heritageClauses || [])
      .some(clause => clause.token === ts.SyntaxKind.ExtendsKeyword && clause.types.some(type => /Error$/.test(type.expression.getText(source))));
    if (extendsError) {
      const fields = node.members.filter(member => ts.isPropertyDeclaration(member)
        && !(ts.getModifiers(member) || []).some(modifier => [ts.SyntaxKind.StaticKeyword, ts.SyntaxKind.DeclareKeyword].includes(modifier.kind)));
      const label = node.name ? node.name.text : 'an anonymous error class';
      const named = fields.findIndex(field => field.name.getText(source) === 'name');
      if (named > 0) out.push(`${label} declares its name after another field`);
      let assigned = false;
      const assigns = inner => {
        if (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isPropertyAccessExpression(inner.left)
          && inner.left.expression.kind === ts.SyntaxKind.ThisKeyword && inner.left.name.text === 'name') assigned = true;
        if (!ts.isClassLike(inner)) ts.forEachChild(inner, assigns);
      };
      for (const member of node.members) if (ts.isConstructorDeclaration(member) && member.body) assigns(member.body);
      if (assigned && fields.length) out.push(`${label} assigns this.name after its fields are defined`);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return out;
}

function stronglyConnected(edges) {
  let index = 0;
  const stack = [];
  const on = new Set();
  const indices = new Map();
  const lows = new Map();
  const components = [];
  const strong = node => {
    indices.set(node, index); lows.set(node, index); index += 1;
    stack.push(node); on.add(node);
    for (const next of edges.get(node) || []) {
      if (!indices.has(next)) { strong(next); lows.set(node, Math.min(lows.get(node), lows.get(next))); }
      else if (on.has(next)) lows.set(node, Math.min(lows.get(node), indices.get(next)));
    }
    if (lows.get(node) === indices.get(node)) {
      const component = [];
      let member;
      do { member = stack.pop(); on.delete(member); component.push(member); } while (member !== node);
      if (component.length > 1) components.push(component.sort());
    }
  };
  for (const node of edges.keys()) if (!indices.has(node)) strong(node);
  return components.sort((a, b) => (a[0] < b[0] ? -1 : 1));
}

/* --- module scopes --------------------------------------------------------- */

assert.strictEqual(JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).type, 'commonjs',
  'the root package must stay CommonJS: every test, script and CI tool is CommonJS');
for (const scope of ['apps', 'packages']) {
  assert.deepStrictEqual(JSON.parse(fs.readFileSync(path.join(root, scope, 'package.json'), 'utf8')), { type: 'module' },
    `${scope}/package.json must declare the ES-module scope and nothing else`);
}
console.log('  ok  the root stays CommonJS; apps/ and packages/ are ES-module scopes');

/* --- the new code ---------------------------------------------------------- */

const scoped = [...walk(path.join(root, 'apps')), ...walk(path.join(root, 'packages'))]
  .filter(file => !/[/\\](?:public|dist)[/\\]/.test(file) && !/vite\.config\.js$/.test(file));
const DOMAIN_FILE = /^apps\/api\/src\/modules\/([^/]+)\/domain\//;
/* The two ways into a module from outside it: everything it offers, or its decisions alone. */
const MODULE_SURFACES = new Set(['index.ts', 'domain.ts']);
const DOMAIN_SURFACE = /^apps\/api\/src\/modules\/[^/]+\/domain\.ts$/;
const ARTWORK = /^apps\/web\/src\/visualizations\/nebula-(?:galaxy|singularity)\.(?:js|ts)$/;
const ARTWORK_LOADER = 'apps/web/src/visualizations/nebula-visuals.ts';
const artworkImports = [];
const threeImporters = [];
const edges = new Map();
/* What evaluating a file loads: its static edges, and what it imports or resolves on demand. */
const loads = new Map();
const packagesOf = new Map();
const forbiddenPackages = new Map();
const violations = [];
const loaderSites = [];
for (const file of scoped) {
  const name = rel(file);
  const source = parse(file);
  const awaited = topLevelAwait(source);
  if (awaited) violations.push(`${name}: top-level await at line ${source.getLineAndCharacterOfPosition(awaited.getStart(source)).line + 1}`);
  if (name !== 'apps/api/src/entrypoint.ts') {
    for (const literal of entryPathLiterals(source)) violations.push(`${name}: names the entry file ${literal}; only apps/api/src/entrypoint.ts may`);
  }
  for (const late of errorsNamedLate(source)) violations.push(`${name}: ${late}`);
  if (DOMAIN_SURFACE.test(name)) {
    for (const statement of source.statements) {
      const specifier = ts.isExportDeclaration(statement) && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) ? statement.moduleSpecifier.text : '';
      if (!specifier.startsWith('./domain/')) violations.push(`${name}: a module's domain surface re-exports its domain layer and does nothing else`);
    }
  }
  const { statics, dynamics, requires, loaders } = importsOf(source);
  loaderSites.push(...loaders.map(loader => `${name}: ${loader}`));
  if (requires.length) violations.push(`${name}: require() in an ES module (${requires.join(', ')})`);
  const targets = [];
  const loaded = [];
  const packages = [];
  for (const specifier of [...statics, ...dynamics]) {
    const target = resolveRelative(file, specifier);
    if (!target) {
      if (specifier.startsWith('.')) violations.push(`${name}: ${specifier} does not resolve`);
      else packages.push(specifier);
      if (specifier === 'three' || specifier.startsWith('three/')) threeImporters.push(name);
      if (DOMAIN_FORBIDDEN.test(specifier)) {
        forbiddenPackages.set(name, [...(forbiddenPackages.get(name) || []), specifier]);
        if (DOMAIN_FILE.test(name)) violations.push(`${name}: domain code imports ${specifier}`);
      }
      continue;
    }
    const to = rel(target);
    if (ARTWORK.test(to)) artworkImports.push({ name, to, statically: statics.includes(specifier) });
    if (name.startsWith('packages/') && to.startsWith('apps/')) violations.push(`${name}: the contracts import ${to}`);
    if (name.startsWith('apps/web/') && to.startsWith('apps/api/')) violations.push(`${name}: the page imports the server (${to})`);
    if (name.startsWith('apps/api/') && to.startsWith('apps/web/')) violations.push(`${name}: the server imports the page (${to})`);
    if (name.startsWith('apps/api/src/platform/') && !/^(?:apps\/api\/src\/platform\/|packages\/contracts\/src\/)/.test(to) && to !== 'package.json') {
      violations.push(`${name}: the platform imports ${to}; it may import only the platform and the contracts`);
    }
    const fromModule = /^apps\/api\/src\/modules\/([^/]+)\//.exec(name);
    const toModule = /^apps\/api\/src\/modules\/([^/]+)\/(.+)$/.exec(to);
    if (toModule && (!fromModule || fromModule[1] !== toModule[1]) && !MODULE_SURFACES.has(toModule[2])) {
      violations.push(`${name}: reaches into module ${toModule[1]} past its index (${to})`);
    }
    const fromDomain = DOMAIN_FILE.exec(name);
    if (fromDomain && toModule && toModule[1] === fromDomain[1] && !toModule[2].startsWith('domain/')) {
      violations.push(`${name}: domain code imports its own module's ${toModule[2].split('/')[0]} layer (${to})`);
    }
    if (fromDomain && toModule && toModule[1] !== fromDomain[1] && toModule[2] !== 'domain.ts') {
      violations.push(`${name}: domain code reaches module ${toModule[1]} through ${toModule[2]}; another module's decisions are reached through its domain.ts`);
    }
    if (statics.includes(specifier)) targets.push(to);
    loaded.push(to);
  }
  edges.set(name, targets);
  loads.set(name, loaded);
  packagesOf.set(name, packages);
}
/* What a domain file loads, at any depth, is held to the domain's rule too. */
for (const name of edges.keys()) {
  if (!DOMAIN_FILE.test(name)) continue;
  const seen = new Set([name]);
  const pending = [...edges.get(name)];
  while (pending.length) {
    const next = pending.pop();
    if (seen.has(next)) continue;
    seen.add(next);
    for (const specifier of forbiddenPackages.get(next) || []) {
      violations.push(`${name}: domain code loads ${next}, which imports ${specifier}`);
    }
    pending.push(...(edges.get(next) || []));
  }
}
assert.deepStrictEqual(violations, [], `module rules broken:\n- ${violations.join('\n- ')}`);
assert.deepStrictEqual(stronglyConnected(edges), [], 'a dependency cycle in apps/ or packages/');

/*
 * The graph above follows written names only (audit R3). A loader it cannot follow is named here with why it is
 * safe; a new one, or one that is gone, stops the test. Type-only imports are left out of the runtime graph on purpose.
 */
const KNOWN_LOADERS = Object.freeze([
  /* Loads only its sibling uranus-ts-analysis (.ts, or .js when compiled), which import.meta.resolve names above as an edge. */
  'apps/api/src/modules/uranus/domain/uranus-flow.ts: createRequire()'
]);
assert.deepStrictEqual(loaderSites.sort(), [...KNOWN_LOADERS].sort(), 'a loader the import graph cannot follow appeared or went');
const probe = text => importsOf(ts.createSourceFile('probe.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)).loaders;
assert.deepStrictEqual(
  probe("await import(name); require(name); import.meta.resolve(name); createRequire(import.meta.url); await import('./x.ts'); import.meta.resolve('./y.ts');"),
  ['computed import()', 'computed require()', 'computed import.meta.resolve()', 'createRequire()'],
  'each loader the graph cannot follow is caught, and a written name is not'
);
console.log(`  ok  ${KNOWN_LOADERS.length} loader the graph cannot follow, named; each kind is caught`);
console.log(`  ok  ${scoped.length} ES modules: no top-level await, no stray entry paths, errors named first, boundaries held, no cycle`);

/*
 * The analysis worker reads a customer's source. It is started with an empty
 * environment (audit-worker.ts), and what it loads -- from its entry, through
 * the semantic layer it resolves on demand -- is held here: no module's index,
 * none of the server's transport, sessions, persistence or provider clients,
 * and no package but these, each loaded for the reason given.
 */
const WORKER_ENTRY = 'apps/api/src/modules/uranus/application/audit-worker.ts';
const WORKER_PACKAGES = Object.freeze({
  'node:worker_threads': 'the thread itself',
  'node:url': 'the entry and the semantic layer, found from their own location',
  'node:module': 'the semantic layer, loaded synchronously by its own path',
  'node:v8': 'the heap, read against the trace\'s ceiling',
  'node:crypto': 'finding identities and digests',
  'node:path': 'the in-memory compiler host\'s paths, never the disk',
  'node:zlib': 'archive members inflated in memory, with Quasar\'s decisions',
  'node:util': 'a candidate secret that prints redacted, with Quasar\'s decisions',
  typescript: 'the compiler the semantic layer reads the source with'
});
const WORKER_EXCLUDED = /^apps\/api\/src\/(?:modules\/[^/]+\/(?:index\.ts$|http\/|persistence\/|client\/)|composition\/|http\/|main\.ts$)/;
const workerFiles = new Set();
const workerPending = [WORKER_ENTRY];
while (workerPending.length) {
  const next = workerPending.pop();
  if (workerFiles.has(next)) continue;
  workerFiles.add(next);
  workerPending.push(...(loads.get(next) || []));
}
assert(workerFiles.has('apps/api/src/modules/uranus/domain/uranus-ts-analysis.ts'), 'the semantic layer the worker resolves on demand is followed');
const workerBreaches = [...workerFiles].sort().flatMap(file => [
  ...(WORKER_EXCLUDED.test(file) ? [`the analysis worker loads ${file}`] : []),
  ...(packagesOf.get(file) || []).filter(specifier => !Object.hasOwn(WORKER_PACKAGES, specifier)).map(specifier => `the analysis worker loads ${specifier} (${file})`)
]);
assert.deepStrictEqual(workerBreaches, [], `the analysis worker's contract broken:\n- ${workerBreaches.join('\n- ')}`);
const workerPackages = new Set([...workerFiles].flatMap(file => packagesOf.get(file) || []));
assert.deepStrictEqual(Object.keys(WORKER_PACKAGES).filter(specifier => !workerPackages.has(specifier)), [], 'a package named for the worker that it no longer loads is struck from the list');
console.log(`  ok  the analysis worker loads ${workerFiles.size} files and ${workerPackages.size} named packages: no module index, transport, session, persistence or provider client`);

/*
 * The GitHub webhook intake (ADR-110, NX-3 C2): retired where accounts sign
 * in, and kept in the GitHub profile only for hooks made before their route
 * was retired. A delivery is checked against its hook's sealed secret,
 * recorded and broadcast, and nothing more: what the intake loads is held
 * here to no provider client, no session or sign-in code, no repository write
 * path, no composition and no HTTP layer, so a delivery changes nothing at
 * GitHub and acts as nobody. Each exclusion is shown to bite.
 */
const INTAKE_ENTRY = 'apps/api/src/modules/pulsar/application/webhook-intake.ts';
const INTAKE_EXCLUDED = /^apps\/api\/src\/(?:modules\/(?:github-provider|identity-access|workbench)\/|modules\/corona\/(?:http\/|application\/recovery)|modules\/[^/]+\/(?:index\.ts$|client\/|http\/)|platform\/authorization\/|composition\/|http\/|main\.ts$)/;
const closureOf = entry => {
  const seen = new Set();
  const pending = [entry];
  while (pending.length) {
    const next = pending.pop();
    if (seen.has(next)) continue;
    seen.add(next);
    pending.push(...(loads.get(next) || []));
  }
  return seen;
};
const intakeFiles = closureOf(INTAKE_ENTRY);
assert(intakeFiles.has(INTAKE_ENTRY) && intakeFiles.size > 1, 'the intake and what it loads are followed');
const intakeBreaches = [...intakeFiles].filter(file => INTAKE_EXCLUDED.test(file)).sort();
assert.deepStrictEqual(intakeBreaches, [], `the webhook intake loads what could write or act for someone:\n- ${intakeBreaches.join('\n- ')}`);
for (const reached of ['apps/api/src/modules/github-provider/index.ts', 'apps/api/src/modules/identity-access/application/provider-sessions.ts', 'apps/api/src/modules/corona/application/recovery.ts', 'apps/api/src/modules/workbench/http/content-routes.ts', 'apps/api/src/http/errors.ts']) {
  assert(INTAKE_EXCLUDED.test(reached), `the intake's fence would miss ${reached}`);
}
console.log(`  ok  the webhook intake loads ${intakeFiles.size} files: no provider client, session, repository write path, composition or transport`);

/* The WebGL pieces, each asked for by the loader once it has probed the device, and three.js beneath them alone. */
const artworkFiles = [...new Set(artworkImports.map(entry => entry.to))].sort();
assert.equal(artworkFiles.length, 2, `both WebGL pieces are imported somewhere (found ${artworkFiles.join(', ') || 'none'})`);
assert.deepStrictEqual(artworkImports.filter(entry => entry.name !== ARTWORK_LOADER || entry.statically).map(entry => `${entry.name} -> ${entry.to}${entry.statically ? ' (static)' : ''}`), [],
  `only ${ARTWORK_LOADER} may import a WebGL piece, and only when it asks for one`);
assert.deepStrictEqual([...new Set(threeImporters)].filter(name => !ARTWORK.test(name)), [], 'three.js is imported by the WebGL pieces alone');
console.log('  ok  the WebGL pieces are reached only through their loader, and three.js only through them');

/* --- the CommonJS server code that remains in src/ -------------------------- */

const legacy = walk(path.join(root, 'src'));
const legacyEdges = new Map();
const legacyEntries = [];
const legacyLoaders = [];
for (const file of legacy) {
  const source = parse(file);
  for (const literal of entryPathLiterals(source)) legacyEntries.push(`${rel(file)}: names the entry file ${literal}; only apps/api/src/entrypoint.ts may`);
  const { requires, loaders } = importsOf(source);
  legacyLoaders.push(...loaders.map(loader => `${rel(file)}: ${loader}`));
  legacyEdges.set(rel(file), requires.map(specifier => resolveRelative(file, specifier)).filter(Boolean).map(rel)
    .filter(target => /^(?:src|apps|packages)\//.test(target)));
}
/* The server code still in src/ reaches a module through its index or its domain.ts, as the modules do. */
const legacyReaches = [...legacyEdges].flatMap(([name, targets]) => targets
  .map(target => /^apps\/api\/src\/modules\/([^/]+)\/(.+)$/.exec(target))
  .filter(match => match && !MODULE_SURFACES.has(match[2]))
  .map(match => `${name}: reaches into module ${match[1]} past its index (${match[0]})`));
assert.deepStrictEqual(legacyReaches, [], 'the CommonJS server reaches into a module past its index');
assert.deepStrictEqual(legacyLoaders, [], 'the CommonJS server loads a module the graph cannot follow');
const backend = new Map([...[...edges].filter(([name]) => !name.startsWith('apps/web/')), ...legacyEdges]);
assert.deepStrictEqual(stronglyConnected(backend), RECORDED_CYCLES.map(cycle => [...cycle].sort()),
  'the backend\'s dependency cycles changed: a new one appeared, or a recorded one is gone and must be struck from the list');
assert.deepStrictEqual(legacyEntries, [], 'a worker or child process started by a path written at its spawn site');
console.log(`  ok  ${legacy.length} CommonJS server files: no stray entry paths; ${backend.size} backend files, no dependency cycle`);
