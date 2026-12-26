'use strict';

/*
 * ci/native-dependency-policy.js over synthetic `cargo metadata` documents:
 * a graph shaped like the workspace passes, and each weakening the policy is
 * there for -- a decision crate that could reach a driver, the store that
 * could serve HTTP, a crate that leans on the control plane, sqlx with more
 * than PostgreSQL over tokio, a crate the policy does not place -- is
 * refused. The native CI job runs the same check on the real workspace.
 */
const assert = require('assert');
const { violations } = require('../ci/native-dependency-policy');

const WORKSPACE = ['nv-contracts', 'nv-codeowners', 'nv-manifests', 'nv-authority', 'nv-authority-pg', 'nv-github', 'nv-github-sim', 'nv-control-plane', 'nv-site-probe'];

/* Normal dependencies of each crate, shaped like the resolved workspace. */
const BASE = Object.freeze({
  'nv-contracts': ['serde', 'regex'],
  'nv-codeowners': ['serde', 'serde_json'],
  'nv-manifests': ['regex', 'serde_json'],
  'nv-authority': ['serde', 'sha2'],
  'nv-authority-pg': ['nv-authority', 'nv-manifests', 'sqlx', 'tokio'],
  'nv-github': ['hyper', 'rustls', 'tokio'],
  'nv-github-sim': ['nv-github', 'axum', 'tokio'],
  'nv-control-plane': ['nv-contracts', 'nv-codeowners', 'nv-manifests', 'nv-github', 'axum', 'tokio'],
  'nv-site-probe': ['nv-authority', 'axum', 'hyper', 'rustls', 'rustls-native-certs', 'tokio'],
  rustls: [],
  'rustls-native-certs': ['openssl-probe'],
  'openssl-probe': [],
  'openssl-sys': [],
  'native-tls': ['openssl-sys'],
  serde: ['serde_derive'],
  serde_derive: [],
  serde_json: ['serde'],
  regex: [],
  sha2: ['digest'],
  digest: [],
  sqlx: ['sqlx-core', 'sqlx-postgres'],
  'sqlx-core': ['tokio', 'rustls', 'rustls-native-certs'],
  'sqlx-postgres': ['sqlx-core'],
  tokio: ['mio'],
  'tokio-util': ['tokio'],
  tokiofoo: [],
  mio: [],
  axum: ['hyper', 'tower'],
  hyper: ['http'],
  http: [],
  tower: []
});

const SQLX = Object.freeze({ uses_default_features: false, features: ['postgres', 'runtime-tokio', 'tls-rustls-ring-native-roots'] });

/* A `cargo metadata --format-version 1` document for `graph`. */
function metadata(graph, { members = WORKSPACE, sqlx = SQLX, dev = {} } = {}) {
  const id = name => `${name} 0.1.0 (path+file:///${name})`;
  const names = new Set([...Object.keys(graph), ...Object.values(graph).flat(), ...Object.values(dev).flat()]);
  return {
    workspace_members: members.map(id),
    packages: [...names].map(name => ({
      id: id(name),
      name,
      dependencies: [
        ...(graph[name] || []).map(dep => ({ name: dep, kind: null, ...(dep === 'sqlx' ? sqlx : { uses_default_features: true, features: [] }) })),
        ...(dev[name] || []).map(dep => ({ name: dep, kind: 'dev', uses_default_features: true, features: [] }))
      ]
    })),
    resolve: {
      nodes: [...names].map(name => ({
        id: id(name),
        deps: [
          ...(graph[name] || []).map(dep => ({ pkg: id(dep), dep_kinds: [{ kind: null, target: null }] })),
          ...(dev[name] || []).map(dep => ({ pkg: id(dep), dep_kinds: [{ kind: 'dev', target: null }] }))
        ]
      }))
    }
  };
}

const withEdges = (edges, extra = {}) => {
  const graph = Object.fromEntries(Object.entries(BASE).map(([name, deps]) => [name, [...deps]]));
  for (const [name, deps] of Object.entries(edges)) graph[name] = [...(graph[name] || []), ...deps];
  return metadata(graph, extra);
};

/* The workspace's shape holds, and what only tests use does not count. */
assert.deepStrictEqual(violations(metadata(BASE)), []);
assert.deepStrictEqual(violations(metadata(BASE, { dev: { 'nv-authority': ['tokio', 'sqlx'] } })), []);
/* A crate family is a name or the name and a hyphen: tokiofoo is not tokio. */
assert.deepStrictEqual(violations(withEdges({ 'nv-authority': ['tokiofoo'] })), []);

/* Each weakening is refused, and named. */
const weakenings = [
  ['the authority takes a driver', withEdges({ 'nv-authority': ['sqlx'] }), ['nv-authority reaches sqlx (sqlx)', 'nv-authority depends on sqlx']],
  ['a decision crate reaches a runtime through another crate', withEdges({ serde: ['tokio'] }), ['nv-contracts reaches tokio (tokio)', 'nv-codeowners reaches tokio (tokio)', 'nv-authority reaches tokio (tokio)']],
  ['a family member is reached', withEdges({ 'nv-codeowners': ['tokio-util'] }), ['nv-codeowners reaches tokio-util (tokio)']],
  ['a decision crate reaches another workspace crate', withEdges({ 'nv-contracts': ['nv-authority'] }), ['nv-contracts reaches nv-authority']],
  ['the matcher the store calls could fetch', withEdges({ 'nv-manifests': ['tokio', 'nv-authority'] }), ['nv-manifests reaches tokio (tokio)', 'nv-manifests reaches nv-authority']],
  ['the store takes another decision crate', withEdges({ 'nv-authority-pg': ['nv-codeowners'] }), ['nv-authority-pg reaches nv-codeowners']],
  ['the store serves HTTP',withEdges({ 'nv-authority-pg': ['axum'] }), ['nv-authority-pg reaches axum (axum)', 'nv-authority-pg reaches hyper (hyper)']],
  ['the store leans on the control plane', withEdges({ 'nv-authority-pg': ['nv-control-plane'] }), ['nv-authority-pg reaches nv-control-plane', 'nv-authority-pg depends on nv-control-plane, which is a leaf']],
  ['sqlx with its defaults', metadata(BASE, { sqlx: { ...SQLX, uses_default_features: true } }), ['nv-authority-pg takes sqlx with its default features']],
  ['sqlx with its macros', metadata(BASE, { sqlx: { ...SQLX, features: ['macros', 'postgres', 'runtime-tokio', 'tls-rustls-ring-native-roots'] } }), ['nv-authority-pg takes sqlx with features macros, postgres, runtime-tokio, tls-rustls-ring-native-roots']],
  ['sqlx without its runtime', metadata(BASE, { sqlx: { ...SQLX, features: ['postgres', 'tls-rustls-ring-native-roots'] } }), ['nv-authority-pg takes sqlx with features postgres, tls-rustls-ring-native-roots']],
  ['sqlx without TLS', metadata(BASE, { sqlx: { ...SQLX, features: ['postgres', 'runtime-tokio'] } }), ['nv-authority-pg takes sqlx with features postgres, runtime-tokio']],
  ['sqlx over OpenSSL', metadata(BASE, { sqlx: { ...SQLX, features: ['postgres', 'runtime-tokio', 'tls-native-tls'] } }), ['nv-authority-pg takes sqlx with features postgres, runtime-tokio, tls-native-tls']],
  ['the store reaches OpenSSL', withEdges({ 'sqlx-core': ['tokio', 'native-tls'] }), ['nv-authority-pg reaches native-tls (native-tls)', 'nv-authority-pg reaches openssl-sys (openssl-sys)']],
  ['the adapter stores', withEdges({ 'nv-github': ['sqlx'] }), ['nv-github reaches sqlx (sqlx)', 'nv-github depends on sqlx']],
  ['the adapter serves', withEdges({ 'nv-github': ['axum'] }), ['nv-github reaches axum (axum)']],
  ['the adapter leans on the authority', withEdges({ 'nv-github': ['nv-authority'] }), ['nv-github reaches nv-authority']],
  ['the store reaches the provider adapter', withEdges({ 'nv-authority-pg': ['nv-github'] }), ['nv-authority-pg reaches nv-github', 'nv-authority-pg reaches hyper (hyper)']],
  ['something ships the simulator', withEdges({ 'nv-control-plane': ['nv-github-sim'] }), ['nv-control-plane reaches nv-github-sim', 'nv-control-plane depends on nv-github-sim, which is a leaf']],
  ['the prober reaches the database', withEdges({ 'nv-site-probe': ['nv-authority-pg'] }), ['nv-site-probe reaches nv-authority-pg', 'nv-site-probe reaches sqlx (sqlx)']],
  ['the control plane contains the prober', withEdges({ 'nv-control-plane': ['nv-site-probe'] }), ['nv-control-plane reaches nv-site-probe', 'nv-control-plane depends on nv-site-probe, which is a leaf']],
  ['the control plane takes sqlx itself', withEdges({ 'nv-control-plane': ['sqlx'] }), ['nv-control-plane depends on sqlx']],
  ['a crate the policy does not place', withEdges({ 'nv-extra': ['serde'] }, { members: [...WORKSPACE, 'nv-extra'] }), ['nv-extra is a workspace crate the policy does not place']],
  ['a placed crate leaves the workspace', metadata(BASE, { members: WORKSPACE.filter(name => name !== 'nv-codeowners') }), ['nv-codeowners is placed by the policy but is not in the workspace']]
];
for (const [name, document, expected] of weakenings) {
  const found = violations(document);
  for (const line of expected) assert(found.includes(line), `${name}: expected "${line}" in ${JSON.stringify(found)}`);
}

console.log(`native dependency policy tests passed (${weakenings.length} weakenings refused)`);
