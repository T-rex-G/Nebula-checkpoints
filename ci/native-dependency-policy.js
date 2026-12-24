#!/usr/bin/env node
'use strict';
/*
 * The native workspace's dependency edges, held to ADR-111 from what Cargo
 * itself resolves (`cargo metadata`), not from what a manifest says:
 *
 *  - the decision crates (contracts, CODEOWNERS, manifests, authority) reach no
 *    database driver, async runtime, network or HTTP crate, and no other crate
 *    of the workspace: they decide over facts handed in, and cannot fetch any;
 *  - the authority's store reaches the two whose decisions it writes in the
 *    transaction that read their facts (the authority, and what manifests and
 *    advisories say), and the database, over rustls as a client only: no HTTP
 *    crate, no OpenSSL and no other crate of the workspace;
 *  - the GitHub adapter reaches no database driver and no server crate, and
 *    no other workspace crate; its simulator reaches the adapter and no
 *    database driver, and nothing depends on it;
 *  - the control plane is a leaf: nothing depends on it;
 *  - sqlx is taken without its default features, with exactly PostgreSQL over
 *    tokio and TLS over rustls, ring and the platform's roots (no macros, no
 *    migrate, no OpenSSL), and only by the store;
 *  - every crate of the workspace has a place in this table, so a new one is
 *    refused until it is given one.
 *
 * Only normal dependencies count: what a crate's tests use never ships in it.
 * Cargo's metadata resolves features across the whole workspace and every
 * target, so the closures here are wider than any one build, never narrower.
 * test/native-dependency-policy.test.js holds every rule to a fixture it must
 * refuse. The native CI job runs this file against the real workspace.
 */
const { execFileSync } = require('child_process');
const path = require('path');

/* Crates no decision crate may reach: drivers, runtimes, sockets, HTTP, TLS. */
const INPUT_OUTPUT = Object.freeze(['sqlx', 'tokio', 'mio', 'socket2', 'axum', 'hyper', 'h2', 'http', 'tower', 'reqwest', 'rustls', 'openssl', 'native-tls', 'postgres', 'tokio-postgres']);
/* Crates the store may not reach: it reads a database, over rustls as a client, and serves nobody. */
const SERVING = Object.freeze(['axum', 'hyper', 'h2', 'http', 'tower', 'reqwest', 'openssl-sys', 'native-tls']);
/* Crates the provider adapter may not reach: it calls out, and stores and serves nothing. */
/* OpenSSL's bindings by name: openssl-probe, which only finds the platform's CA files for rustls, is not them (deny.toml bans the bindings too). */
const STORING = Object.freeze(['sqlx', 'postgres', 'tokio-postgres', 'openssl-sys', 'native-tls']);
const STORING_OR_SERVING = Object.freeze([...STORING, 'axum', 'tower-http']);

/* Every workspace crate: which workspace crates it may reach, and which crate families it may not. */
const CRATES = Object.freeze({
  'nv-contracts': { workspace: [], forbidden: INPUT_OUTPUT },
  'nv-codeowners': { workspace: [], forbidden: INPUT_OUTPUT },
  /* What a dependency lookup may name (ADR-114), and what an advisory says of it (ADR-125): it reads text it is handed, and nothing else. */
  'nv-manifests': { workspace: [], forbidden: INPUT_OUTPUT },
  'nv-authority': { workspace: [], forbidden: INPUT_OUTPUT },
  'nv-authority-pg': { workspace: ['nv-authority', 'nv-manifests'], forbidden: SERVING },
  /* The GitHub adapter (ADR-112): an HTTPS client and nothing that stores or serves. */
  'nv-github': { workspace: [], forbidden: STORING_OR_SERVING },
  /* The local simulator: the adapter's codec behind a server; nothing ships it. */
  'nv-github-sim': { workspace: ['nv-github'], forbidden: STORING, leaf: true },
  'nv-control-plane': { workspace: ['nv-contracts', 'nv-codeowners', 'nv-manifests', 'nv-authority', 'nv-authority-pg', 'nv-github'], forbidden: [], leaf: true },
  /* The public site prober (ADR-121): it reads sites, and holds no database, provider or other authority. */
  'nv-site-probe': { workspace: ['nv-authority'], forbidden: STORING, leaf: true }
});
const SQLX_USERS = Object.freeze(['nv-authority-pg']);
const SQLX_FEATURES = Object.freeze(['postgres', 'runtime-tokio', 'tls-rustls-ring-native-roots']);

/* `tokio` names tokio and tokio-util, never tokio_x or tokiofoo. */
const inFamily = (name, family) => name === family || name.startsWith(`${family}-`);

/* Every violation of the policy in one `cargo metadata --format-version 1` document. Empty means it holds. */
function violations(metadata) {
  const found = [];
  const packages = new Map(metadata.packages.map(item => [item.id, item]));
  const nodes = new Map(metadata.resolve.nodes.map(node => [node.id, node]));
  const members = new Map(metadata.workspace_members.map(id => [packages.get(id).name, id]));

  const closure = start => {
    const seen = new Set();
    const pending = [start];
    while (pending.length) {
      const node = nodes.get(pending.pop());
      for (const dep of node ? node.deps : []) {
        if (!dep.dep_kinds.some(kind => kind.kind === null) || seen.has(dep.pkg)) continue;
        seen.add(dep.pkg);
        pending.push(dep.pkg);
      }
    }
    return [...seen].map(id => packages.get(id).name);
  };

  for (const [name, id] of members) {
    const rule = CRATES[name];
    if (!rule) {
      found.push(`${name} is a workspace crate the policy does not place`);
      continue;
    }
    const reached = closure(id);
    for (const other of reached.filter(dep => members.has(dep))) {
      if (!rule.workspace.includes(other)) found.push(`${name} reaches ${other}`);
    }
    for (const dep of reached) {
      const family = rule.forbidden.find(item => inFamily(dep, item));
      if (family) found.push(`${name} reaches ${dep} (${family})`);
    }
    for (const declared of packages.get(id).dependencies.filter(dep => dep.name === 'sqlx' && dep.kind === null)) {
      if (!SQLX_USERS.includes(name)) found.push(`${name} depends on sqlx`);
      if (declared.uses_default_features) found.push(`${name} takes sqlx with its default features`);
      const features = [...declared.features].sort();
      if (JSON.stringify(features) !== JSON.stringify(SQLX_FEATURES)) found.push(`${name} takes sqlx with features ${features.join(', ') || 'none'}`);
    }
  }
  for (const [name, rule] of Object.entries(CRATES)) {
    if (!members.has(name)) {
      found.push(`${name} is placed by the policy but is not in the workspace`);
      continue;
    }
    if (!rule.leaf) continue;
    for (const [other, id] of members) {
      if (other !== name && closure(id).includes(name)) found.push(`${other} depends on ${name}, which is a leaf`);
    }
  }
  return found;
}

function main() {
  const root = path.resolve(__dirname, '..');
  const metadata = JSON.parse(execFileSync('cargo', ['metadata', '--format-version', '1', '--locked'], { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }));
  const found = violations(metadata);
  for (const line of found) console.error(`native dependency policy: ${line}`);
  if (found.length) process.exit(1);
  console.log(`native dependency policy holds for ${metadata.workspace_members.length} crates`);
}

if (require.main === module) main();

module.exports = { CRATES, SQLX_FEATURES, violations };
