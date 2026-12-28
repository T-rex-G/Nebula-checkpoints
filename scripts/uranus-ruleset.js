'use strict';

/*
 * Uranus's ruleset digest: the detector provenance a finding carries, and
 * what the merge gate and a coverage proof compare before they set one audit
 * beside another. It must move whenever what the analyzer reports could
 * change, and should not otherwise: the moment it moves, every audit kept
 * under the old digest stops counting as like-for-like and has to be run
 * again.
 *
 *  - The code is the compiler's resolved input graph from the analyzer's
 *    roots -- its engine, repository reader and worker, and the exposure
 *    reader -- type imports included. The engine reaches other modules
 *    through their domain.ts (test/module-boundaries.test.js), so an edit to
 *    a route, a session or a store does not move it.
 *  - Each source is read as the compiler prints it without comments: a
 *    comment or a reflow changes nothing the analyzer does, and every token,
 *    literal and directive still counts.
 *  - The run time is .nvmrc and, from package-lock.json, the entries of the
 *    packages that code imports to run, with what they depend on in turn --
 *    not a test or build tool's.
 *
 * Some of those files do no work any more. They were the earlier product's,
 * and the engine still reaches them through a domain.ts or by a type alone, so
 * they are inputs like the rest: taking one out, or changing what it says,
 * moves the digest, and the native plane then refuses the scan worker
 * (NV_SCAN_RULESET_DIGEST). They are kept as they are until the engine's next
 * version, which imports what it uses directly and lets them go:
 *
 *  - apps/api/src/modules: kepler/domain but code-audit-policy.ts;
 *    posture/domain but security-standards.ts; in quasar, exposure-archives,
 *    exposure-narration, readability-outcomes and verification-outcomes of
 *    domain/, and client/, which only the repository benchmark runs;
 *  - apps/api/src/platform: authorization/authorization-resolver.ts and
 *    repository-scope.ts, mutation-gateway, network and values/text.ts;
 *  - packages/contracts/src: actor, evidence, findings, mutation and scope;
 *  - in apps/api/src/entrypoint.ts, the entry `rendered-site-worker`, whose
 *    worker is gone: nothing starts it.
 *
 * At audit time the source files need not be present: the digest is written
 * into uranus-ruleset.ts with --write, and checked against it without.
 */
const crypto = require('node:crypto');
const { builtinModules } = require('node:module');
const path = require('node:path');
const ts = require('typescript');

const ROOT = path.resolve(__dirname, '..');
const uranus = 'apps/api/src/modules/uranus';
const generated = uranus + '/domain/uranus-ruleset.ts';
const ROOTS = Object.freeze([
  uranus + '/application/audit-engine.ts', uranus + '/application/audit-repository.ts',
  uranus + '/application/audit-worker.ts', 'apps/api/src/modules/quasar/client/exposure-reader.ts'
]);
const OPTIONS = Object.freeze({
  module: ts.ModuleKind.NodeNext, allowImportingTsExtensions: true, allowJs: true, noLib: true, noEmit: true, types: []
});

/* Should the graph reach the root manifest again, npm's test commands are no
 * part of the deployed analyzer. Keep build, install, start, and all other
 * metadata. */
function runtimeManifestText(text) {
  const manifest = JSON.parse(text);
  if (manifest.scripts) {
    for (const name of Object.keys(manifest.scripts)) {
      if (/^(?:pre|post)?test(?:$|:)/.test(name)) delete manifest.scripts[name];
    }
  }
  return JSON.stringify(manifest);
}

/* The package a bare specifier names: `@scope/name/sub` is `@scope/name`, `name/sub` is `name`. */
function packageOf(specifier) {
  const parts = specifier.split('/');
  return specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
}

/* The packages a source imports to run: a type import loads nothing. */
function runtimePackages(source) {
  const found = new Set();
  const visit = node => {
    let specifier = null;
    if (ts.isImportDeclaration(node) && !(node.importClause && node.importClause.isTypeOnly)) specifier = node.moduleSpecifier;
    else if (ts.isExportDeclaration(node) && node.moduleSpecifier && !node.isTypeOnly) specifier = node.moduleSpecifier;
    else if (ts.isCallExpression(node) && node.arguments.length
      && (node.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(node.expression) && node.expression.text === 'require'))) specifier = node.arguments[0];
    if (specifier && ts.isStringLiteralLike(specifier) && !/^[./]/.test(specifier.text) && !specifier.text.startsWith('node:')) {
      const name = packageOf(specifier.text);
      if (!builtinModules.includes(name)) found.add(name);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

/*
 * The lockfile's entries for those packages and everything they depend on,
 * each found as npm finds it: in the requiring package's own node_modules,
 * then outward to the root's. A package imported but not locked fails. Each
 * entry is one line, `[path, version, resolved, integrity]`, in path order.
 */
function lockEntries(lockText, packages) {
  const entries = JSON.parse(lockText).packages || {};
  const kept = new Map();
  const pending = [...packages].sort().map(name => ({ from: '', name, optional: false }));
  while (pending.length) {
    const { from, name, optional } = pending.shift();
    let at = null;
    for (let base = from; at === null; base = base.includes('/node_modules/') ? base.slice(0, base.lastIndexOf('/node_modules/')) : '') {
      const candidate = (base ? base + '/' : '') + 'node_modules/' + name;
      if (Object.hasOwn(entries, candidate)) at = candidate;
      else if (!base) break;
    }
    if (at === null) {
      if (optional) continue;
      throw new Error(`Uranus ruleset: ${name} is imported but package-lock.json does not lock it`);
    }
    if (kept.has(at)) continue;
    const entry = entries[at];
    kept.set(at, [at, entry.version, entry.resolved, entry.integrity]);
    for (const dependency of Object.keys(entry.dependencies || {})) pending.push({ from: at, name: dependency, optional: false });
    for (const dependency of Object.keys(entry.optionalDependencies || {})) pending.push({ from: at, name: dependency, optional: true });
  }
  return [...kept.keys()].sort().map(at => JSON.stringify(kept.get(at))).join('\n');
}

/*
 * What the digest is taken over, by name. `read` replaces the file system, so
 * a test can ask what an edit would do without making it.
 */
function rulesetInputs({ root = ROOT, read = file => ts.sys.readFile(file) } = {}) {
  const host = ts.createCompilerHost(OPTIONS);
  host.readFile = file => read(file);
  const program = ts.createProgram(ROOTS.map(file => path.join(root, file)), OPTIONS, host);
  const printer = ts.createPrinter({ removeComments: true, newLine: ts.NewLineKind.LineFeed });
  const inputs = new Map();
  const packages = new Set();
  for (const file of program.getSourceFiles()) {
    const name = path.relative(root, file.fileName).split(path.sep).join('/');
    if (name === generated || name.startsWith('../') || name.includes('node_modules/')) continue;
    if (name.endsWith('.json')) {
      inputs.set(name, (name === 'package.json' ? runtimeManifestText(file.text) : file.text).replace(/\r\n/g, '\n'));
      continue;
    }
    inputs.set(name, printer.printFile(file));
    for (const used of runtimePackages(file)) packages.add(used);
  }
  const required = name => {
    const text = read(path.join(root, name));
    if (typeof text !== 'string') throw new Error(`Uranus ruleset: ${name} is missing`);
    return text.replace(/\r\n/g, '\n');
  };
  inputs.set('.nvmrc', required('.nvmrc'));
  inputs.set('package-lock.json', lockEntries(required('package-lock.json'), packages));
  return inputs;
}

function digestOf(inputs) {
  const hash = crypto.createHash('sha256');
  for (const name of [...inputs.keys()].sort()) hash.update(name + '\0' + inputs.get(name) + '\0');
  return hash.digest('hex');
}

function rulesetDigest(options) {
  return digestOf(rulesetInputs(options));
}

if (require.main === module) {
  const digest = rulesetDigest();
  if (process.argv[2] === '--write') {
    const content = "// Generated by node scripts/uranus-ruleset.js --write\nexport const RULESET_DIGEST = '" + digest + "';\n";
    require('node:fs').writeFileSync(path.join(ROOT, generated), content);
  } else if (require('../apps/api/src/modules/uranus/domain/uranus-ruleset.ts').RULESET_DIGEST !== digest) {
    throw new Error('Uranus ruleset changed. Regenerate its digest with --write.');
  }
  console.log('Uranus ruleset ' + digest);
}
module.exports = { rulesetDigest, rulesetInputs, runtimeManifestText, lockEntries, ROOTS };
