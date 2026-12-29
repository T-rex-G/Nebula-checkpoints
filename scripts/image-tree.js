'use strict';
/*
 * The folder /app of the image deploy/genesis/Dockerfile makes, put together from the Dockerfile's own lines: what its
 * last stage copies from the stage that builds the page, less what .dockerignore keeps from that stage and what that
 * stage takes out again. A test then runs what production runs without building the image, and a file the list leaves
 * out is missing here first.
 *
 *   npm ci --include=dev && npm run build:web && node scripts/image-tree.js
 *
 * says, in the unpacked archive of a release, by which digests a deployment of its image is known at /api/version: what
 * scripts/check-deployment-readiness.js is given. A checkout's own are others, since the image holds a part of it.
 *
 * Only the forms the Dockerfile uses are read, and any other is an error: a line misread would prove nothing. The
 * plane's program is made by another stage and is not here, and no digest counts it (release-fingerprint.ts). The one
 * of its sources, which that stage writes beside it, is worked out here from the checkout, and is counted.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { candidateIdentity } = require('../apps/api/src/platform/release/deployment-identity.ts');

const ROOT = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(ROOT, name), 'utf8');
const within = (folder, name) => name === folder || name.startsWith(`${folder}/`);

/* Each stage's instructions, one line each. */
const stages = read('deploy/genesis/Dockerfile').replace(/^#.*\n/gm, '').replace(/\s*\\\n\s*/g, ' ').split(/^FROM /m).slice(1).map(stage => stage.split('\n'));

/* What the plane is built from: what its stage copies, each to its own name, and no other than what that stage makes the digest of. */
const native = stages.find(([from]) => from.endsWith(' AS native'));
const PLANE_SOURCES = Object.freeze(native.filter(line => /^\s*(?:COPY|ADD)\b/i.test(line)).flatMap(line => {
  const [, files, folder, to] = /^COPY (?:((?:[\w.-]+ )+)\.\/|([\w-]+) \.\/([\w-]+))$/.exec(line) || [];
  const alike = files ? files.trim().split(' ').every(name => fs.statSync(path.join(ROOT, name)).isFile()) : folder && folder === to;
  if (!alike) throw new Error(`deploy/genesis/Dockerfile brings something into the plane's build in a way this file does not read: ${line}`);
  return files ? files.trim().split(' ') : [folder];
}));
if (!native.some(line => line.startsWith(`RUN find ${PLANE_SOURCES.join(' ')} -type f `) && line.endsWith(' > plane.sources'))) {
  throw new Error('deploy/genesis/Dockerfile makes the digest of other sources than those it brings into the plane\'s build, in a way this file does not read');
}
/* Where that digest is said, and the lines by which it and the program come into the image. */
const SOURCES_SAID = 'bin/nv-control-plane.sources';
const OF_THE_PLANE = Object.freeze(['COPY --from=native /build/target/release/nv-control-plane /app/bin/nv-control-plane', `COPY --from=native /build/plane.sources /app/${SOURCES_SAID}`]);
const last = stages.at(-1).filter(line => /^\s*(?:COPY|ADD)\b/i.test(line) && !OF_THE_PLANE.includes(line));

/* What the last stage copies: each file and folder to the place it has here, because the programs find their files by where they are themselves. */
const COPIED = Object.freeze(last.flatMap(line => {
  if (!line.startsWith('COPY --from=web ')) throw new Error(`deploy/genesis/Dockerfile brings something into the image in a way this file does not read: ${line}`);
  const [to, ...from] = line.split(/\s+/).slice(2).reverse();
  return from.map(source => {
    const name = source.replace(/^\/app\//, '');
    const plain = /^[\w./-]+$/.test(name) && !name.startsWith('/');
    /* As Docker copies: a folder's contents into the place named, a file under its own name into a place that ends in a slash. */
    const lands = plain && path.posix.join(to, !to.endsWith('/') || fs.statSync(path.join(ROOT, name)).isDirectory() ? '' : path.posix.basename(name));
    if (lands !== name) throw new Error(`deploy/genesis/Dockerfile copies ${source} in a way this file does not read: ${line}`);
    return name;
  });
}));

/* The packages the page's stage takes out once the page is built, each by its folder or its scope's. */
const BUILT = /^RUN npm run build && npm prune --omit=dev && rm -r ((?:node_modules\/[\w.@/-]+ ?)+)$/m;
const REMOVED = Object.freeze(BUILT.exec(stages.find(([from]) => from.endsWith(' AS web')).join('\n'))[1].trim().split(' '));

/* What .dockerignore keeps out of the build: what a pattern names, and everything beneath it. */
const RULES = read('.dockerignore').split('\n').filter(line => line && !line.startsWith('#')).map(pattern => {
  const [, anywhere, name] = /^(\*\*\/)?((?!.*\*\*)[\w.*/-]+)$/.exec(pattern) || [];
  if (!name) throw new Error(`.dockerignore: ${pattern} is a form this file does not read`);
  return new RegExp(`^${anywhere ? '(?:.*/)?' : ''}${name.replaceAll('.', '\\.').replaceAll('*', '[^/]*')}(?:/|$)`);
});
const ignored = name => RULES.some(rule => rule.test(name));

/* The folders of the packages the image keeps, one for each entry of the lock file that is not for development alone. */
const packagesKept = () => Object.entries(JSON.parse(read('package-lock.json')).packages)
  .filter(([name, entry]) => name && !entry.dev && !REMOVED.some(folder => within(folder, name))).map(([name]) => name);

/* The digest of the plane's sources, as the image's build works it out: of `sha256sum`'s line for each file, in the order of their bytes. */
function planeSources() {
  const files = [];
  const visit = name => {
    if (ignored(name)) return;
    const file = path.join(ROOT, name);
    if (fs.lstatSync(file).isDirectory()) for (const entry of fs.readdirSync(file)) visit(`${name}/${entry}`);
    else if (fs.lstatSync(file).isFile()) files.push(name);
  };
  PLANE_SOURCES.forEach(visit);
  const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
  const lines = files.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))).map(name => `${sha256(fs.readFileSync(path.join(ROOT, name)))}  ${name}\n`);
  return sha256(lines.join(''));
}

/* Puts the folder together in a new temporary one, and says where: the caller removes it. */
function imageTree() {
  const image = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-image-'));
  /* A root host runs its processes as users of their own, who have to read it. */
  fs.chmodSync(image, 0o755);
  /* Copied and never linked: Node looks for a package from where a file really is, and would find what the image has not. */
  const take = (name, filter) => fs.cpSync(fs.realpathSync(path.join(ROOT, name)), path.join(image, name), { recursive: true, filter });
  for (const name of COPIED) {
    /* The packages and the page are made in the image's own build, which .dockerignore does not reach. */
    if (name === 'node_modules') for (const folder of packagesKept()) take(folder, from => path.basename(from) !== 'node_modules');
    else if (within('dist', name)) take(name);
    else take(name, from => !ignored(path.relative(ROOT, from)));
  }
  fs.mkdirSync(path.join(image, 'bin'));
  fs.writeFileSync(path.join(image, SOURCES_SAID), `${planeSources()}\n`);
  return image;
}

if (require.main === module) {
  const image = imageTree();
  try {
    const { releaseTreeSha256, servedAssetsSha256 } = candidateIdentity(image, { requireClean: false });
    process.stdout.write(`NV_EXPECTED_RELEASE_TREE_SHA256=${releaseTreeSha256}\nNV_EXPECTED_SERVED_ASSETS_SHA256=${servedAssetsSha256}\n`);
  } finally { fs.rmSync(image, { recursive: true, force: true }); }
}

module.exports = { COPIED, PLANE_SOURCES, REMOVED, ignored, imageTree, packagesKept, planeSources, within };
