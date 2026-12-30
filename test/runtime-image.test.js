'use strict';
/*
 * What the image of deploy/genesis/Dockerfile holds is a list, the COPY lines of its last stage: a file the programs
 * come to need can be left out of it, and only a start of the image would say so. This is that start without the image.
 * The folder the list makes (scripts/image-tree.js) holds every file its own code loads, the packages that are loaded
 * and no others, and the migrations; and from it, with nothing of the checkout beside it, the scan worker comes up, the
 * server answers with its page and by the digests that an operator is given for it, and a repository is analysed.
 * native/slice/vertical-slice.cjs runs the whole product from the same folder, the host with all of its programs.
 */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const { createRequire, isBuiltin } = require('node:module');
const path = require('node:path');
const ts = require('typescript');
const { accountSettings } = require('./helpers/account-settings');
const { freePort } = require('./helpers/free-port');
const { trackedPaths } = require('./helpers/tracked-paths');
const { COPIED, PLANE_SOURCES, REMOVED, ignored, imageTree, packagesKept, planeSources, within } = require('../scripts/image-tree.js');
const { issueStagingCredential } = require('../apps/api/src/platform/config/staging-access.ts');
const { loadBaseline, loadMigrations } = require('../apps/api/src/platform/persistence/migrations.ts');
const { shouldIncludeReleasePath } = require('../apps/api/src/platform/release/release-fingerprint.ts');

const ROOT = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(ROOT, name), 'utf8');

/* Waits until a program is up, which `isUp` is told by what it has said so far. */
async function starts(what, child, isUp) {
  let said = '';
  for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { said += chunk; });
  for (const deadline = Date.now() + 30_000; Date.now() < deadline && child.exitCode === null; await new Promise(resolve => setTimeout(resolve, 100))) {
    if (await isUp(said)) return;
  }
  throw new Error(`the ${what} does not start from what the image holds:\n${said}`);
}

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  const image = imageTree();
  const held = name => fs.existsSync(path.join(image, name));
  const children = [];
  const start = (args, env) => {
    const child = spawn(process.execPath, args, { cwd: image, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH, NODE_ENV: 'production', ...env } });
    children.push(child);
    return child;
  };
  const secret = () => crypto.randomBytes(32).toString('hex');
  try {
    /* ---- Nothing is lost on the way: a folder the list names arrives whole, whatever .dockerignore says ---- */
    const own = trackedPaths(ROOT).paths.filter(name => COPIED.some(folder => within(folder, name)));
    assert.deepEqual(own.filter(name => !held(name)), [], '.dockerignore keeps these from the image');

    /* ---- Every file its code names is there, early or late, and every package.json that says what kind of module a file is ---- */
    const loaded = new Set();
    for (const name of own.filter(file => /\.[jt]s$/.test(file))) {
      const file = path.join(image, name);
      for (const { fileName: asked } of ts.preProcessFile(fs.readFileSync(file, 'utf8'), true, true).importedFiles) {
        if (asked.startsWith('.')) assert.doesNotThrow(() => createRequire(file).resolve(asked), `${name} loads ${asked}, which the image does not hold`);
        else if (!isBuiltin(asked)) loaded.add(asked.split('/').slice(0, asked.startsWith('@') ? 2 : 1).join('/'));
      }
      for (let folder = path.dirname(name); folder !== '.'; folder = path.dirname(folder)) {
        const manifest = `${folder}/package.json`;
        assert(!fs.existsSync(path.join(ROOT, manifest)) || held(manifest), `${name} is read as ${manifest} says, which the image does not hold`);
      }
    }

    /* ---- The packages: what its code loads and what that needs in turn, and no others ---- */
    const { packages } = JSON.parse(read('package-lock.json'));
    const needed = new Set();
    const need = (name, from) => {
      /* As Node looks: beside the one that asks, then further up. */
      const found = `${from && `${from}/`}node_modules/${name}`;
      if (!packages[found]) { assert(from, `${name} is not in package-lock.json`); need(name, from.slice(0, Math.max(0, from.lastIndexOf('/node_modules/')))); return; }
      if (needed.has(found)) return;
      needed.add(found);
      for (const next of Object.keys({ ...packages[found].dependencies, ...packages[found].optionalDependencies })) need(next, found);
    };
    for (const name of loaded) need(name, '');
    assert.deepEqual(packagesKept().sort(), [...needed].sort(), 'deploy/genesis/Dockerfile takes out the packages that nothing in the image loads, and no others');
    for (const folder of REMOVED) assert(Object.entries(packages).some(([name, entry]) => !entry.dev && within(folder, name)), `the image's build has no ${folder} to take out, and stops there`);

    /* ---- The migrations: one that is missing says so only to a database, and a missing baseline says nothing at all ---- */
    for (const load of [loadMigrations, loadBaseline]) assert.deepEqual(load(path.join(image, 'db', 'migrations')), load(path.join(ROOT, 'db', 'migrations')));

    /* ---- The plane's sources: the digest that the image's build writes beside the program, by the build's own line, is the one worked out here ---- */
    const beside = path.join(image, 'tmp', 'native-stage');
    for (const name of PLANE_SOURCES) fs.cpSync(path.join(ROOT, name), path.join(beside, name), { recursive: true, filter: from => !ignored(path.relative(ROOT, from)) });
    const [, writes] = /^RUN (find .+) > plane\.sources$/m.exec(read('deploy/genesis/Dockerfile'));
    const built = execFileSync('sh', ['-c', writes], { cwd: beside, encoding: 'utf8' });
    assert.deepEqual([built, fs.readFileSync(path.join(image, 'bin/nv-control-plane.sources'), 'utf8')], [`${planeSources()}\n`, `${planeSources()}\n`]);
    assert.deepEqual(['bin/nv-control-plane.sources', 'bin/nv-control-plane'].map(shouldIncludeReleasePath), [true, false], 'the sources are counted, and the program is not');

    /* ---- What the list is read from has no line that is passed over: whatever else comes into the image is an error ---- */
    const reading = (...changes) => `const fs = require('node:fs'); const { readFileSync } = fs;
      fs.readFileSync = (file, ...how) => { const text = readFileSync(file, ...how); return String(file).endsWith('Dockerfile') ? ${JSON.stringify(changes)}.reduce((all, [from, to]) => all.replace(from, to), text) : text; };
      require('./scripts/image-tree.js');`;
    const refuses = (...changes) => assert.throws(() => execFileSync(process.execPath, ['-e', reading(...changes)], { cwd: ROOT, stdio: 'pipe' }), /in a way this file does not read/, JSON.stringify(changes));
    for (const line of ['COPY docs ./docs', 'ADD https://example.com/tool /app/bin/tool', 'COPY --from=native /build/native ./native', 'COPY --chown=nv-server --from=web /app/docs ./docs']) refuses(['\nEXPOSE', `\n${line}\nEXPOSE`]);
    /* The same of what the plane is built from, and of what its stage makes the digest of: more in the one, more in the other, and a folder whose files land beside it. */
    const more = ['COPY native ./native\n', 'COPY native ./native\nCOPY scripts ./scripts\n'];
    const counted = ['RUN find Cargo.toml Cargo.lock rust-toolchain.toml native ', 'RUN find Cargo.toml Cargo.lock rust-toolchain.toml native scripts '];
    refuses(more);
    refuses(counted);
    refuses(['COPY native ./native\n', 'COPY native ./native\nCOPY scripts ./\n'], counted);
    refuses(['COPY native ./native\n', 'COPY native ./native\nADD https://example.com/crate ./crate\n']);
    for (const changes of [[], [more, counted]]) execFileSync(process.execPath, ['-e', reading(...changes)], { cwd: ROOT });

    /* ---- What the image starts, what that starts, and what the guides have an operator run in it (DEPLOY_VPS.md) ---- */
    const [, host] = /^CMD \["node", "([\w./-]+)"\]$/m.exec(read('deploy/genesis/Dockerfile'));
    assert.match(execFileSync(process.execPath, ['scripts/db-role-grants.js', 'statements', 'nv_runtime', 'nv_owner', 'nebulavisory'], { cwd: image, encoding: 'utf8' }), /GRANT /);

    /* ---- The scan worker, as the host of the image starts it: nobody answers where it asks for work, so it says that it is up and goes on asking ---- */
    const secretFile = path.join(image, 'tmp', 'worker-secret');
    fs.writeFileSync(secretFile, secret(), { mode: 0o600 });
    const worker = start(require(path.join(image, host)).workerArguments(), { NV_SCAN_BROKER_URL: `http://127.0.0.1:${freePort()}`, NV_SCAN_WORKER_SECRET_FILE: secretFile });
    await starts('scan worker', worker, said => said.includes('"event":"scan-worker-started"'));

    /* ---- The server, from there: behind its staging boundary, as production has it, and with a database that is not there, which the page does not wait for ---- */
    const port = freePort();
    const base = `http://127.0.0.1:${port}`;
    /* The plane's program lies in the image and in no checkout: here something in its place, which no digest may count. */
    fs.writeFileSync(path.join(image, 'bin', 'nv-control-plane'), secret());
    const boundary = issueStagingCredential({ keyId: 'image', scope: 'full', expiresAt: Date.now() + 86400000 });
    const server = start(['apps/api/src/main.ts'], { ...accountSettings({ port }), NODE_ENV: 'production', NV_STAGING_ACCESS: boundary.entry });
    let told = '';
    server.stdout.on('data', chunk => { told += chunk; });
    await starts('server', server, () => fetch(`${base}/healthz`).then(response => response.ok, () => false));
    assert.equal(worker.exitCode, null, 'the worker is still up');
    const got = async asked => (await fetch(base + asked, { headers: { 'x-nv-staging-token': boundary.token } })).text();
    const page = await got('/');
    const script = /<script type="module" crossorigin src="(\/build\/[^"]+\.js)">/.exec(page)[1];
    for (const [asked, file] of [[script, script], ['/licenses.txt', '/licenses.txt']]) assert.equal(await got(asked), read(`dist/web${file}`), asked);
    /* An operator holds it to what the reviewed archive says of it, and by that it is known: as it says itself when it starts, and to whoever asks once it has its database. */
    const { releaseTreeSha256, servedAssetsSha256 } = JSON.parse(told.split('\n').find(line => line.includes('"event":"release"')));
    assert.equal(execFileSync(process.execPath, ['scripts/image-tree.js'], { cwd: ROOT, encoding: 'utf8' }),
      `NV_EXPECTED_RELEASE_TREE_SHA256=${releaseTreeSha256}\nNV_EXPECTED_SERVED_ASSETS_SHA256=${servedAssetsSha256}\n`);

    /* ---- An analysis on its thread, which loads the compiler when it is asked and not before ---- */
    const files = [
      { path: 'package.json', text: '{"dependencies":{"express":"^4.0.0"}}' },
      { path: 'app.js', text: "const { exec } = require('child_process');\nconst app = require('express')();\napp.get('/run', (req, res) => {\n  exec(req.query.cmd, (error, out) => res.send(out));\n});\n" }
    ];
    const { auditWorker } = require(path.join(image, 'apps/api/src/modules/uranus/index.ts'));
    const { engine, findings } = await auditWorker.analyseOffThread({ files, paths: files.map(file => file.path), registry: new Map(), advisories: new Map() });
    assert.deepEqual([engine.traced.semantic.files, engine.traced.semantic.complete], [1, true], 'the compiler read the file');
    assert(findings.some(finding => finding.path === 'app.js' && finding.line === 4), JSON.stringify(findings));

    console.log(`runtime image tests passed: ${own.length} files and ${needed.size} packages`);
    process.exitCode = 0;
  } finally {
    for (const child of children) child.kill();
    fs.rmSync(image, { recursive: true, force: true });
  }
})();
