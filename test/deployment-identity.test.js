'use strict';

/*
 * A deployment held to its candidate whole (apps/api/src/platform/release/
 * deployment-identity.ts, ADR-091): the source fingerprint, the bytes the page
 * builds to and, for a server that runs compiled, the compiled tree. What is
 * pinned:
 *
 *   - a candidate is read from its checkout, and refused while its page is
 *     unbuilt or while git-ignored scratch would change its fingerprint, unless
 *     the caller asks for the tree as it is; its builds never change its source
 *     fingerprint;
 *   - a deployment that differs in any one name is named by that name, and one
 *     that matches is not named at all;
 *   - a native server names no compiled tree, and a compiled one is matched
 *     only by the tree compiled in the candidate's checkout -- never when the
 *     candidate was not compiled;
 *   - an expectation is three digests, the third possibly null.
 */

const assert = require('assert/strict');
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { candidateIdentity, identityMismatches, isCandidateIdentity } = require('../apps/api/src/platform/release/deployment-identity.ts');
const { computeReleaseFingerprint } = require('../apps/api/src/platform/release/release-fingerprint.ts');
const { servedAssetsDigest } = require('../apps/api/src/platform/release/web-build.ts');
const { serverBuildDigest } = require('../apps/api/src/platform/release/server-runtime.ts');

const write = (root, file, text) => {
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.writeFileSync(path.join(root, file), text);
};

/* A candidate's checkout, outside any git work tree, so nothing is ignored and the fingerprint reads what is there. */
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-candidate-'));
try {
  write(root, 'package.json', '{"name":"candidate","private":true}\n');
  write(root, 'apps/api/src/main.ts', 'export {};\n');
  const source = computeReleaseFingerprint(root);

  /* ---- The candidate, from its checkout ---------------------------------- */
  assert.throws(() => candidateIdentity(root), /page is not built/, 'a candidate whose page is unbuilt names no served assets');

  write(root, 'dist/web/account.html', '<!doctype html><title>candidate</title>\n');
  write(root, 'dist/web/sw.js', 'self.addEventListener("fetch", () => {});\n');
  write(root, 'dist/web/build/app-0a1b2c3d.js', 'console.log(1);\n');
  const built = candidateIdentity(root);
  assert.deepStrictEqual(built, {
    releaseTreeSha256: source,
    servedAssetsSha256: servedAssetsDigest(path.join(root, 'dist', 'web')),
    serverBuildSha256: null
  }, 'a page built without a compiled server');
  assert.strictEqual(built.releaseTreeSha256, source, 'the build never enters the source fingerprint');
  assert.ok(Object.isFrozen(built));

  write(root, 'dist/server/apps/api/src/main.js', 'export {};\n');
  const compiled = candidateIdentity(root);
  assert.strictEqual(compiled.serverBuildSha256, serverBuildDigest(path.join(root, 'dist', 'server')));
  assert.strictEqual(compiled.releaseTreeSha256, source, 'nor does the compiled server');

  write(root, 'dist/web/build/app-0a1b2c3d.js', 'console.log(2);\n');
  assert.notStrictEqual(candidateIdentity(root).servedAssetsSha256, compiled.servedAssetsSha256, 'one changed byte of the page is another build');

  /*
   * A working tree whose git-ignored scratch would enter the fingerprint names
   * a candidate no deployment can match, so it is refused rather than compared
   * -- unless the caller asks for the tree as it is, as a server does at start.
   * Shown where git can answer; where it cannot, nothing is claimed either way.
   */
  if (spawnSync('git', ['-C', root, 'init', '-q']).status === 0) {
    write(root, '.gitignore', 'scratch/\n');
    write(root, 'scratch/notes.txt', 'local\n');
    assert.throws(() => candidateIdentity(root), /git-ignored files/, 'a working tree with ignored scratch is no clean checkout');
    assert.strictEqual(candidateIdentity(root, { requireClean: false }).servedAssetsSha256, servedAssetsDigest(path.join(root, 'dist', 'web')),
      'asked for as it is, the tree is read with its scratch');
    fs.rmSync(path.join(root, 'scratch'), { recursive: true });
    fs.rmSync(path.join(root, '.git'), { recursive: true });
    fs.rmSync(path.join(root, '.gitignore'));
  }

  /* ---- A deployment against it -------------------------------------------- */
  const native = { product: 'Nebulavisory', releaseTreeSha256: built.releaseTreeSha256, servedAssetsSha256: built.servedAssetsSha256, serverRuntime: 'native-ts' };
  assert.deepStrictEqual(identityMismatches(native, built), [], 'the candidate, served natively');
  assert.deepStrictEqual(identityMismatches({ ...native, releaseTreeSha256: 'e'.repeat(64) }, built), ['releaseTreeSha256']);
  assert.deepStrictEqual(identityMismatches({ ...native, servedAssetsSha256: 'e'.repeat(64) }, built), ['servedAssetsSha256'],
    'the candidate\'s source, serving a page built otherwise');
  assert.deepStrictEqual(identityMismatches({ ...native, serverBuildSha256: compiled.serverBuildSha256 }, compiled), ['serverBuildSha256'],
    'a native server names no compiled tree');

  const asCompiled = { ...native, serverRuntime: 'compiled', serverBuildSha256: compiled.serverBuildSha256 };
  assert.deepStrictEqual(identityMismatches(asCompiled, compiled), [], 'the candidate, served compiled');
  assert.deepStrictEqual(identityMismatches(asCompiled, built), ['serverBuildSha256'], 'a candidate that was not compiled matches no compiled deployment');
  assert.deepStrictEqual(identityMismatches({ ...asCompiled, serverBuildSha256: 'e'.repeat(64) }, compiled), ['serverBuildSha256']);
  const { serverBuildSha256: _unnamed, ...compiledUnnamed } = asCompiled;
  assert.deepStrictEqual(identityMismatches(compiledUnnamed, compiled), ['serverBuildSha256'], 'a compiled server must name its tree');
  assert.deepStrictEqual(identityMismatches({ ...asCompiled, serverBuildSha256: null }, built), ['serverBuildSha256'],
    'nor does a compiled deployment that names its tree as nothing match a candidate with none');

  const { serverRuntime: _runtime, ...noRuntime } = native;
  assert.deepStrictEqual(identityMismatches(noRuntime, built), ['serverRuntime'], 'an answer from before the runtime was named');
  assert.deepStrictEqual(identityMismatches({ ...native, serverRuntime: 'bundled' }, built), ['serverRuntime']);
  assert.deepStrictEqual(identityMismatches(null, built), ['releaseTreeSha256', 'servedAssetsSha256', 'serverRuntime']);
  assert.deepStrictEqual(identityMismatches('nothing', built), ['releaseTreeSha256', 'servedAssetsSha256', 'serverRuntime']);

  /* ---- An expectation ---------------------------------------------------- */
  const digest = 'a'.repeat(64);
  assert.ok(isCandidateIdentity({ releaseTreeSha256: digest, servedAssetsSha256: digest, serverBuildSha256: null }));
  assert.ok(isCandidateIdentity(compiled));
  assert.ok(!isCandidateIdentity({ releaseTreeSha256: digest, servedAssetsSha256: digest }), 'the third is null, never absent');
  assert.ok(!isCandidateIdentity({ releaseTreeSha256: digest, servedAssetsSha256: '', serverBuildSha256: null }), 'the served assets are required');
  assert.ok(!isCandidateIdentity({ releaseTreeSha256: digest.toUpperCase(), servedAssetsSha256: digest, serverBuildSha256: null }));
  assert.ok(!isCandidateIdentity({ releaseTreeSha256: '0'.repeat(64), servedAssetsSha256: digest, serverBuildSha256: null }), 'no all-zero digest');
  assert.ok(!isCandidateIdentity({ releaseTreeSha256: digest, servedAssetsSha256: digest, serverBuildSha256: 'b' }));
  assert.ok(!isCandidateIdentity(null));
  console.log('deployment identity tests passed');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
