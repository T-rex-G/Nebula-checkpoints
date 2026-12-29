'use strict';
/*
 * The folder /app of the image deploy/genesis/Dockerfile makes, put together from the Dockerfile's own lines: what its
 * last stage copies from the stage that builds the page, less what .dockerignore keeps from that stage and what that
 * stage takes out again. A test then runs what production runs without building the image, and a file the list leaves
 * out is missing here first.
 *
 *   npm ci && npm run build:web && node scripts/image-tree.js
 *
 * says, in the unpacked archive of a release, by which digests a deployment of its image is known at /api/version: what
 * scripts/check-deployment-readiness.js is given. A checkout's own are others, since the image holds a part of it.
 *
 * Only the forms the Dockerfile uses are read, and any other is an error: a line misread would prove nothing. The
 * plane's program is made by another stage and is not here, and no digest counts it (release-fingerprint.ts).
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { candidateIdentity } = require('../apps/api/src/platform/release/deployment-identity.ts');

const ROOT = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(ROOT, name), 'utf8');
const within = (folder, name) => name === folder || name.startsWith(`${folder}/`);

/* Each stage's instructions, one line each. */
const stages = read('deploy/genesis/Dockerfile').replace(/^#.*\n/gm, '').replace(/\s*\\\n\s*/g, ' ').split(/^FROM /m).slice(1).map(stage => stage.split('\n'));

/* What the last stage copies: each file and folder to the place it has here, because the programs find their files by where they are themselves. */
const COPIED = Object.freeze(stages.at(-1).filter(line => line.startsWith('COPY --from=web ')).flatMap(line => {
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
  return image;
}

if (require.main === module) {
  const image = imageTree();
  try {
    const { releaseTreeSha256, servedAssetsSha256 } = candidateIdentity(image, { requireClean: false });
    process.stdout.write(`NV_EXPECTED_RELEASE_TREE_SHA256=${releaseTreeSha256}\nNV_EXPECTED_SERVED_ASSETS_SHA256=${servedAssetsSha256}\n`);
  } finally { fs.rmSync(image, { recursive: true, force: true }); }
}

module.exports = { COPIED, REMOVED, ignored, imageTree, packagesKept, within };
