'use strict';

/*
 * The Uranus 3.1.0 candidate beside the pinned engine: readers for four lockfiles that had none (uv.lock, pdm.lock,
 * pylock.toml and Bun's bun.lock), as a patch that is never applied to this tree.
 *
 *   node scripts/uranus-lock-candidate.js check                            stage it, and hold it to its record
 *   node scripts/uranus-lock-candidate.js record                           write the record of the patch as it stands
 *   node scripts/uranus-lock-candidate.js compare <juice-shop> [--write]   everything it is held to, with both engines
 *
 * What it is held to was decided before it was measured (docs/architecture/mission/URANUS_3.1.0_CANDIDATE.md, sections 1,
 * 4 and 7). `compare` measures all of it and says what does not hold. Adopting the candidate is the owner's decision about
 * one digest. Nothing read here is run, and nothing is asked of a network.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { cases, filesOf } = require('./uranus-benchmark');
const { applicationCases } = require('./uranus-framework-inputs');
const { compareFindings, compareTree, engineAt, identityOf, releaseOf, staged, writeRecord, ROOT } = require('./uranus-candidate');
const { corpus } = require('./uranus-repository-benchmark');

const PATCH = path.join(ROOT, 'docs/architecture/mission/uranus-3.1.0.patch');
const RECORD = path.join(ROOT, 'docs/qualification/uranus-3.1.0-candidate.json');
const RESULTS = path.join(ROOT, 'docs/qualification/uranus-3.1.0-candidate-results.json');
const HELD_OUT = path.join(ROOT, 'docs/qualification/uranus-3.1.0-heldout-locks.json');
const BROKEN = path.join(ROOT, 'docs/qualification/uranus-3.1.0-broken-locks.json');
const SCANNED = 'apps/api/src/modules/uranus/application/scan-inventory.ts';

const FORMATS = Object.freeze(['uv.lock', 'pylock.toml', 'pdm.lock', 'bun.lock']);
/* The sets of projects, as they were made; the last alone decides, since the readers changed after the others were seen (sections 4 and 7). */
const SETS = Object.freeze([1, 2, 3, 4]), DECIDES = 4;
/* The formats that say what brings a package in; pylock.toml does not, so its reader calls nothing development's. */
const TELL_DEVELOPMENT = new Set(['uv.lock', 'pdm.lock', 'bun.lock']);
/* Section 1: of a hundred packages this many found, and of a hundred that are listed this many right. */
const FOUND = 98, RIGHT = 99;
/* The most text of one file that the engine takes, what reading it may cost, and how much longer than the release the analysis of it may take. */
const LARGEST = 512 * 1024;
const LARGE_MS = 250, LARGE_LISTS = 2000, HOSTILE_MS = 1000, MORE_MIB = 64, MORE_ANALYSIS_MS = 1000;
const KIB_IN_MIB = 1024;

const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const candidateOf = () => staged({ patch: PATCH, recordAt: RECORD });
const outOfHundred = (part, whole) => (whole ? Math.floor((100 * part) / whole) : 0);
const share = (part, whole) => (whole ? Number((part / whole).toFixed(4)) : null);
const sumOf = (rows, of) => rows.reduce((sum, row) => sum + of(row), 0);

/* ---- A tree as a scan has it --------------------------------------------------------------------- */

/* Whether a scan of these files says that its inventory is whole: the engine of a tree, and the worker's own watch and rule. */
function scanOf(root) {
  const { auditRepository } = engineAt(root);
  const { lockUnread, lockWatch } = require(path.join(root, SCANNED));
  return async files => {
    const { reader, lost } = lockWatch({
      resolveCommit: async () => ({ ref: 'main', commitSha: '0'.repeat(40) }),
      readTree: async () => ({ entries: files.map(({ path: at, text }, index) => ({ path: at, sha: String(index), size: Buffer.byteLength(text) })), skipped: [], truncated: false }),
      readBlob: async ({ sha }) => ({ text: files[Number(sha)].text })
    });
    const audit = await auditRepository({ reader, scope: 'held-out', ref: 'main', token: null });
    return audit.coverage.advisories.inventoryComplete && !lockUnread(files.map(file => file.path), lost);
  };
}

/* ---- The held-out projects ------------------------------------------------------------------- */

/* PyPI's names as one another; npm's as they are. */
const keyOf = (format, name, version) => `${format === 'bun.lock' ? name : name.toLowerCase().replace(/[-_.]+/g, '-')}@${version}`;
/*
 * One project by one engine: what of its lockfile it does not find, what it lists that is not there, what only the
 * manifests brought (counted apart: neither for the reader nor against it), how much is named in any way, what the project
 * itself needs and is called development's, how much of development's is told, and whether a scan calls the inventory
 * whole. Null where the package manager was not asked what is development's.
 */
async function readProject({ readDependencies }, scan, { files, format, truth, development }) {
  const { inventory } = readDependencies(files);
  const keys = rows => new Set(rows.map(({ name, version }) => keyOf(format, name, version)));
  const [all, listed, called] = [inventory, inventory.filter(({ source }) => source === 'lock'), inventory.filter(({ source, dev }) => source === 'lock' && dev)].map(keys);
  const [known, forDevelopment] = [new Set(truth), new Set(development ?? [])];
  return {
    truth: truth.length, listed: listed.size, missed: truth.filter(one => !listed.has(one)), wrong: [...listed].filter(one => !known.has(one)),
    declared: [...all].filter(one => !listed.has(one)), named: truth.filter(one => all.has(one)).length,
    calledDevelopment: development ? [...called].filter(one => !forDevelopment.has(one)) : null, development: forDevelopment.size, toldDevelopment: [...forDevelopment].filter(one => called.has(one)).length,
    whole: await scan(files)
  };
}
const projectOf = ({ id }) => id.split('/')[0];
async function judgeHeldOut(roots, projects = readJson(HELD_OUT).projects, { sets = SETS, decides = DECIDES } = {}) {
  const sides = Object.entries(roots).map(([side, root]) => ({ side, engine: engineAt(root), scan: scanOf(root) }));
  const rows = [];
  for (const one of projects) {
    const row = { id: one.id, format: one.format, set: one.set };
    for (const { side, engine, scan } of sides) row[side] = await readProject(engine, scan, one);
    rows.push(row);
  }
  const total = (some, side) => {
    const [truth, listed] = [sumOf(some, row => row[side].truth), sumOf(some, row => row[side].listed)];
    const [found, right] = [truth - sumOf(some, row => row[side].missed.length), listed - sumOf(some, row => row[side].wrong.length)];
    const [declaredOnly, named, asked] = [sumOf(some, row => row[side].declared.length), sumOf(some, row => row[side].named), some.filter(row => row[side].calledDevelopment)];
    return {
      truth, found, listed, right, recall: share(found, truth), precision: share(right, listed), f1: share(2 * right, truth + listed),
      declaredOnly, named, precisionOfAll: share(named, listed + declaredOnly),
      development: asked.length ? { files: asked.length, truth: sumOf(asked, row => row[side].development), told: sumOf(asked, row => row[side].toldDevelopment), wrong: sumOf(asked, row => row[side].calledDevelopment.length) } : null,
      projects: new Set(some.map(projectOf)).size, files: some.length, saidWhole: some.filter(row => row[side].whole).length
    };
  };
  const formats = FORMATS.flatMap(format => sets.map(set => ({ format, set, decides: set === decides, some: rows.filter(row => row.format === format && row.set === set) })))
    .filter(({ some }) => some.length).map(({ some, ...of }) => ({ ...of, ...Object.fromEntries(sides.map(({ side }) => [side, total(some, side)])) }));
  /* Only what is not right is written down one by one. */
  const differs = rows.filter(({ candidate: { missed, wrong, calledDevelopment, whole } }) => missed.length || wrong.length || calledDevelopment?.length || !whole)
    .map(({ id, format, set, candidate: { missed, wrong, calledDevelopment, whole } }) => ({ id, format, set, missed, wrong, calledDevelopment: calledDevelopment ?? [], whole }));
  return { formats, differs };
}
const holds = ({ truth, found, listed, right, development, files, saidWhole }) =>
  outOfHundred(found, truth) >= FOUND && outOfHundred(right, listed) >= RIGHT && !development?.wrong && files > 0 && saidWhole === files;

/* ---- Broken and whole files, made by hand ------------------------------------------------------ */

/* What may stand beside a lockfile: nothing, a manifest that names one of its packages with a version or without, or another lockfile that is whole. */
const beside = format => (format === 'bun.lock'
  ? [[], ...['^2.1.3', '*'].map(spec => [{ path: 'package.json', text: JSON.stringify({ name: 'demo', dependencies: { ms: spec } }) }]),
    [{ path: 'package-lock.json', text: JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/ms': { version: '2.1.3' } } }) }]]
  : [[], ...['>=3', ''].map(spec => [{ path: 'pyproject.toml', text: `[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["idna${spec}"]\n` }]),
    [{ path: 'Pipfile.lock', text: JSON.stringify({ _meta: {}, default: { idna: { version: '==3.10' } } }) }]]);
/*
 * Whether each file gives what another parser says is in it, and nothing where that refuses it; and whether a scan says
 * that its inventory is not whole where the file was refused or has a package without a version, and only there. One
 * that names no package is asked about alone: beside a manifest that asks for one it is out of date, which is no whole
 * inventory either.
 */
async function judgeBroken(root, rows = readJson(BROKEN).files) {
  const [{ readDependencies }, scan] = [engineAt(root), scanOf(root)];
  const judged = [];
  for (const { format, what, text, truth, lacks = false } of rows) {
    const refused = truth === null;
    const said = readDependencies([{ path: format, text }]).inventory.map(({ name, version }) => `${name}@${version}`).sort();
    const trees = beside(format).filter((_, index) => refused || lacks || truth.length || !index).map(files => [...files, { path: format, text }]);
    const whole = [];
    for (const files of trees) whole.push(await scan(files));
    judged.push({ format, what, refused, lacks, ok: JSON.stringify(said) === JSON.stringify(truth ?? []) && whole.every(one => one === !(refused || lacks)) });
  }
  return judged;
}

/* ---- What it costs ----------------------------------------------------------------------------- */

function fill(head, one, tail = '') {
  const parts = [head];
  let size = head.length + tail.length;
  for (let n = 0; ; n += 1) {
    const next = one(n);
    size += next.length;
    if (size > LARGEST) return parts.join('') + tail;
    parts.push(next);
  }
}
const again = (head, text, tail) => fill(head, () => text, tail);
/* A lockfile of the largest size that is well formed, and texts of that size that a reader could go astray in. */
const LARGE = 'as large as it may be';
/* What each package of the largest needs: two that are before it in the file. */
const needsOf = n => [...new Set([n >> 1, n >> 2])].map(one => `p${one}`);
const MANY = Array.from({ length: LARGEST / 32 }, (_, n) => `b${n}`), LONG = 'x'.repeat(16_384);
function costly(format) {
  if (format === 'bun.lock') {
    const open = '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "demo" } },\n  "packages": {\n';
    return {
      [LARGE]: fill(open, n => `    "p${n}": ["p${n}@1.${n}.0", "", { "dependencies": { ${needsOf(n).map(name => `"${name}": "^1.0.0"`).join(', ')} } }, "sha512-00=="],\n`, '  }\n}\n'),
      'places as deep as they may be': fill(open, n => `    "${`d${n}/`.repeat(14)}a": ["a@1.0.${n}", "", { "dependencies": { "b": "" } }],\n    "${`d${n}/`.repeat(14)}a/b": ["b@1.0.${n}", "", {}],\n`, '  }\n}\n'),
      'lists in lists': again('{"packages":', '['), 'objects in objects': again('', '{"a":'), 'comments that open': again('{', '/*'), 'comments and commas': again('{', ',//\n'),
      'a string without an end': again('{"', '\\"'), 'a place that is very deep': again('{"lockfileVersion":1,"packages":{"', 'a/', 'a":["a@1.0.0","",{},""]}}'), 'objects in a list': again('{"lockfileVersion":1,"x":[', '{"a":1},', '0]}'),
      'a member in a directory with a long name': fill(`{"lockfileVersion":1,"workspaces":{"":{},"${LONG}":{"name":"a"}},"packages":{`, n => `"a/b${n}":["b@1.0.${n}"],`, '}}'),
      'many peers, and many that are optional': `{"lockfileVersion":1,"workspaces":{"":{"peerDependencies":{${MANY.map(name => `"${name}":""`).join(',')}},"optionalPeers":[${MANY.map(name => `"o${name}"`).join(',')}]}},"packages":{}}`,
      'one name in many versions, which needs many': fill(`${open}    "a": ["a@1.0.0", "", { "optionalDependencies": { ${MANY.map(name => `"${name}": ""`).join(', ')} } }, ""],\n`, n => `    "${n}/a": ["a@1.0.${n}"],\n`, '  }\n}\n')
    };
  }
  const array = format === 'pylock.toml' ? 'packages' : 'package';
  const head = { 'uv.lock': 'version = 1\n', 'pdm.lock': '[metadata]\n', 'pylock.toml': 'lock-version = "1.0"\n' }[format];
  const from = format === 'uv.lock' ? 'source = { registry = "https://pypi.org/simple" }\n' : '';
  const list = names => `[${names.map(name => (format === 'pdm.lock' ? `"${name}"` : `{ name = "${name}" }`)).join(', ')}]`;
  const one = (name, version, names) => `\n[[${array}]]\nname = "${name}"\nversion = "${version}"\n${from}${names.length ? `dependencies = ${list(names)}\n` : ''}`;
  const many = MANY.slice(0, MANY.length / (format === 'pdm.lock' ? 1 : 2));
  return {
    [LARGE]: fill(head, n => one(`p${n}`, `1.${n}.0`, needsOf(n))),
    'lists in lists': again('x = ', '['), 'tables in tables': again('x = ', '{a='), 'tables in a list': again(`${head}x = [`, '{},', ']\n'), 'headings alone': again(head, `[[${array}]]\n`),
    'a key of many parts': again(head, 'a.', 'a = 1\n'), 'keys of as many parts as they may have': fill(head, n => `a${n}${'.b'.repeat(15)} = 1\n`),
    'a string without an end': again('x = "', '\\"'), 'texts of many lines': again('', 'x = """\n'), 'comments alone': again('', '#\n'), 'signs written out': again(`${head}x = "`, '\\u00e9', '"\n'),
    'a long name, and many extras of it': `${head}\n[[${array}]]\nname = "a"\nversion = "1"\nsource = { virtual = "." }\ndependencies = [{ name = "${LONG}", extra = [${MANY.map(name => `"${name}"`).join(', ')}] }]\n`,
    'one name in many versions': fill(head, n => one('a', String(n), ['p1', 'p7'])), 'one name in many versions, which needs many': fill(head + one('a', '0', many), n => one('a', String(n + 1), []))
  };
}
/*
 * What the engine of a tree needs for one file, in a process of its own: the time of reading it and of the whole analysis
 * of it, the middle and the slowest of five; or the most memory the process had, where the file is read twice, as a scan
 * reads it: by the worker's watch and by the engine. The candidate is held to its worst, against the middle of the release.
 * That stands in `release`, a tree of the candidate's own commit where this one is of another: what else a tree loads beside
 * its engine is no cost of the engine.
 */
const RUNS = `
const [root, at, name, what] = process.argv.slice(1);
const { analyse, readDependencies } = require(root + '/apps/api/src/modules/uranus/index.ts');
const { LOCK_PARSERS } = require(root + '/apps/api/src/modules/uranus/domain/dependencies.ts');
const text = require('node:fs').readFileSync(at, 'utf8');
if (what === 'memory') {
  LOCK_PARSERS[name]?.[1](text);
  readDependencies([{ path: name, text }]);
  console.log(process.resourceUsage().maxRSS);
} else {
  const run = given => (what === 'analysis' ? analyse({ files: [{ path: name, text: given }], paths: [name] }) : readDependencies([{ path: name, text: given }]));
  run('');
  const times = Array.from({ length: 5 }, () => { const from = performance.now(); run(text); return performance.now() - from; }).sort((a, b) => a - b);
  console.log(JSON.stringify([...[times[2], times[4]].map(Math.ceil), what === 'reading' ? run(text).inventory.length : 0]));
}`;
function costOf(root, release) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'uranus-locks-'));
  const file = path.join(directory, 'lock');
  const run = (engine, format, what) => JSON.parse(execFileSync(process.execPath, ['-e', RUNS, engine, file, format, what], { encoding: 'utf8' }));
  const memoryOf = (engine, format) => [1, 2, 3].map(() => run(engine, format, 'memory')).sort((a, b) => a - b).slice(1);
  try {
    return FORMATS.flatMap(format => Object.entries(costly(format)).map(([what, text]) => {
      fs.writeFileSync(file, text);
      const [, ms, listed] = run(root, format, 'reading');
      const [[analysisWasMs], [, analysisMs]] = [release, root].map(engine => run(engine, format, 'analysis'));
      const [[was], [, most]] = [release, root].map(engine => memoryOf(engine, format));
      const moreMib = Math.round((most - was) / KIB_IN_MIB);
      /* The largest is only measured where it is read: a refused one costs nothing. */
      const ok = (what === LARGE ? ms <= LARGE_MS && listed >= LARGE_LISTS : ms <= HOSTILE_MS) && moreMib <= MORE_MIB && analysisMs <= analysisWasMs + MORE_ANALYSIS_MS;
      return { format, what, bytes: Buffer.byteLength(text), listed, ms, moreMib, analysisMs, analysisWasMs, ok };
    }));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

/* ---- What changes besides ------------------------------------------------------------------------ */

const changesOf = ({ removed, added, changed }) => removed.length + added.length + changed.length;
async function findingsOf({ release, root }, checkout, record) {
  const [pinned, candidate] = [engineAt(release), engineAt(root)];
  const both = files => [pinned, candidate].map(({ analyse }) => analyse({ files, paths: files.map(file => file.path) }).findings);
  const differ = list => list.filter(({ files }) => changesOf(compareFindings(...both(files)))).map(({ id }) => id);
  const internal = cases().map(({ id, dir }) => ({ id, files: filesOf(dir) }));
  const paired = applicationCases(checkout).cases.map(({ id, path: file, text }) => ({ id, files: [{ path: file, text }] }));
  const trees = { 'juice-shop': await compareTree(checkout, corpus.revision, { release, root }), 'this repository': await compareTree(ROOT, record.base.commit, { release, root }) };
  return {
    internal: { programs: internal.length, differ: differ(internal) }, paired: { programs: paired.length, differ: differ(paired) },
    trees: Object.fromEntries(Object.entries(trees).map(([name, { report }]) => [name, { revision: report.revision, findings: report.pinned.findings, differ: changesOf(report.findings) }]))
  };
}

/*
 * The kinds that 3.0.0 reads, in whatever company: small trees of their manifests and lockfiles, whole, empty and broken,
 * made by chance from a fixed seed, by both engines. Everything that is said of a tree's dependencies has to be the same.
 */
const TREES = 5000;
function othersOf(engines, trees = TREES) {
  let seed = 7;
  const upTo = n => { seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648; return Math.floor((seed / 2_147_483_648) * n); };
  const pick = list => list[upTo(list.length)];
  const some = list => list.filter(() => upTo(2));
  const version = () => pick(['1.0.0', '1.3.0', '2.1.3', '2.0.0-rc.1']);
  const range = () => pick(['1.3.0', '^1.0.0', '*', '>=1 <3', 'latest', 'npm:ms@^2']);
  const table = (names, of) => Object.fromEntries(some(names).map(name => [name, of(name)]));
  const [npm, python] = [['ms', 'debug', 'left-pad', '@a/b'], ['idna', 'click', 'Zope.Interface']];
  const wants = () => some(python).map(name => `${name}${pick(['==1.0.0', '>=2', ''])}`);
  const make = {
    'package.json': () => JSON.stringify({ dependencies: table(npm, range), devDependencies: table(npm, range) }),
    'package-lock.json': () => pick(['', '<<<<<<< HEAD\n{}', JSON.stringify({ lockfileVersion: 3, packages: { '': {}, a: { version: '0.0.1' }, ...Object.fromEntries(some(npm).map(name => [`${pick(['', 'a/'])}node_modules/${name}`, { version: version(), dev: !upTo(2), dependencies: table(npm, range) }])) } }),
      JSON.stringify({ lockfileVersion: 1, dependencies: table(npm, () => ({ version: version(), dev: !upTo(2), requires: table(npm, range) })) })]),
    'yarn.lock': () => pick(['', `# yarn lockfile v1\n\n${some(npm).map(name => `"${name}@^1.0.0":\n  version "${version()}"\n  dependencies:\n    ms "*"\n`).join('\n')}`]),
    'pnpm-lock.yaml': () => `lockfileVersion: '9.0'\n\npackages:\n\n${some(npm).map(name => `  '${name}@${version()}':\n    resolution: {integrity: x}\n`).join('\n')}`,
    'pyproject.toml': () => `[project]\nname = "x"\ndependencies = ${JSON.stringify(wants())}\n\n[dependency-groups]\ndev = ${JSON.stringify(wants())}\n`,
    'requirements.txt': () => `${wants().join('\n')}\n`,
    'poetry.lock': () => `${some(python).map(name => `[[package]]\nname = "${name}"\nversion = "${version()}"\n\n`).join('')}[metadata]\n`,
    'Pipfile.lock': () => JSON.stringify({ _meta: {}, default: table(python, () => ({ version: `==${version()}` })), develop: table(python, () => ({ version: `==${version()}` })) }),
    'go.mod': () => `module x\n\ngo 1.22\n\nrequire example.test/b v${version()}\n`,
    'Cargo.lock': () => `[[package]]\nname = "serde"\nversion = "${version()}"\nsource = "registry+https://example.test"\n`
  };
  const said = ({ readDependencies }, files) => JSON.stringify(readDependencies(files), (key, value) => (value instanceof Map || value instanceof Set ? [...value] : value));
  const differ = Array.from({ length: trees }, () => ['', 'a/', 'a/b/'].flatMap(directory => some(Object.keys(make)).map(name => ({ path: `${directory}${name}`, text: make[name]() }))).sort((a, b) => (a.path < b.path ? -1 : 1)))
    .filter(files => said(engines.pinned, files) !== said(engines.candidate, files)).length;
  return { trees, differ };
}

/* What does not hold, by format; and what no format may do. What was not measured does not hold. */
function failuresOf({ heldOut, broken, cost, findings, others }) {
  const ofFormat = Object.fromEntries(FORMATS.map(format => {
    const [deciding, files, texts] = [heldOut.formats.find(one => one.format === format && one.decides)?.candidate, broken.filter(one => one.format === format), cost.filter(one => one.format === format)];
    const measured = deciding && files.length && texts.length && (!TELL_DEVELOPMENT.has(format) || deciding.development?.files === deciding.files);
    return [format, [
      ...(measured ? [] : ['was not measured whole']),
      ...(deciding && !holds(deciding) ? [`finds ${deciding.found} of ${deciding.truth}; ${deciding.right} of the ${deciding.listed} it lists are right; ${deciding.development?.wrong ?? 0} are called development's and are not; ${deciding.saidWhole} of ${deciding.files} are said to be whole`] : []),
      ...files.filter(({ ok }) => !ok).map(({ what }) => `is not read, or not told of, as another parser reads it: ${what}`),
      ...texts.filter(({ ok }) => !ok).map(({ what, ms, moreMib, analysisMs, analysisWasMs }) => `costs ${ms} ms and ${moreMib} MiB more, and its analysis ${analysisMs} ms for ${analysisWasMs}: ${what}`)
    ]];
  }));
  const all = [...findings.internal.differ, ...findings.paired.differ, ...Object.entries(findings.trees).filter(([, { differ }]) => differ).map(([name]) => name)].map(id => `the findings differ: ${id}`);
  if (!others.trees || others.differ) all.push(`the dependencies of other kinds differ in ${others.differ} of ${others.trees} trees`);
  return { ofFormat, all };
}

async function compare(checkout) {
  const { root, record, dispose } = candidateOf();
  const release = releaseOf(record);
  try {
    const measured = {
      heldOut: await judgeHeldOut({ pinned: release.root, candidate: root }), broken: await judgeBroken(root), cost: costOf(root, release.root),
      findings: await findingsOf({ release: release.root, root }, checkout, record), others: othersOf({ pinned: engineAt(release.root), candidate: engineAt(root) })
    };
    return {
      engines: { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } }, node: process.version,
      heldTo: { foundOfHundred: FOUND, rightOfHundred: RIGHT, largestMs: LARGE_MS, hostileMs: HOSTILE_MS, moreMib: MORE_MIB, moreAnalysisMs: MORE_ANALYSIS_MS }, ...measured, failures: failuresOf(measured)
    };
  } finally {
    release.dispose();
    dispose();
  }
}

async function main([command, checkout, flag, ...extra]) {
  if (command === 'check' && !checkout) {
    const { record, dispose } = candidateOf();
    dispose();
    const release = identityOf(ROOT);
    console.log(`Uranus candidate ${record.version} ${record.ruleset}: the patch applies and is the one recorded. The release runs ${release.version} ${release.ruleset}.`);
  } else if (command === 'record' && !checkout) {
    writeRecord({ patch: PATCH, recordAt: RECORD });
  } else if (command === 'compare' && checkout && !extra.length && (flag === undefined || flag === '--write')) {
    const result = await compare(checkout);
    const text = `${JSON.stringify(result, null, 2)}\n`;
    if (flag) fs.writeFileSync(RESULTS, text);
    else process.stdout.write(text);
    const failures = [...Object.entries(result.failures.ofFormat).flatMap(([format, some]) => some.map(one => `${format} ${one}`)), ...result.failures.all];
    failures.forEach(failure => console.error(`DOES NOT HOLD ${failure}`));
    if (failures.length) process.exitCode = 1;
  } else throw new Error('Usage: node scripts/uranus-lock-candidate.js check | record | compare <juice-shop-checkout> [--write]');
}

if (require.main === module) main(process.argv.slice(2)).catch(error => { console.error(error.message); process.exitCode = 1; });
module.exports = { candidateOf, judgeHeldOut, judgeBroken, costOf, othersOf, failuresOf, holds, FORMATS, PATCH, RECORD, RESULTS, HELD_OUT, BROKEN };
