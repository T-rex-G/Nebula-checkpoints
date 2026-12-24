'use strict';

/*
 * The Uranus 3.1.0 candidate beside the pinned engine: readers for four lockfiles that had none (uv.lock, pdm.lock,
 * pylock.toml and Bun's bun.lock), as a patch that is never applied to this tree.
 *
 *   node scripts/uranus-lock-candidate.js check                            stage it, and hold it to its record
 *   node scripts/uranus-lock-candidate.js record                           write the record of the patch as it stands
 *   node scripts/uranus-lock-candidate.js compare <juice-shop> [--write]   everything it is held to, with both engines
 *
 * What it is held to was decided before it was measured (docs/architecture/mission/URANUS_3.1.0_CANDIDATE.md, sections 1
 * and 3). `compare` measures all of it and says what does not hold. Adopting the candidate is the owner's decision about
 * one digest. Nothing read here is run, and nothing is asked of a network.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { cases, filesOf } = require('./uranus-benchmark');
const { applicationCases } = require('./uranus-framework-inputs');
const { compareFindings, compareTree, engineAt, identityOf, staged, writeRecord, ROOT } = require('./uranus-candidate');
const { corpus } = require('./uranus-repository-benchmark');

const PATCH = path.join(ROOT, 'docs/architecture/mission/uranus-3.1.0.patch');
const RECORD = path.join(ROOT, 'docs/qualification/uranus-3.1.0-candidate.json');
const RESULTS = path.join(ROOT, 'docs/qualification/uranus-3.1.0-candidate-results.json');
const HELD_OUT = path.join(ROOT, 'docs/qualification/uranus-3.1.0-heldout-locks.json');
const BROKEN = path.join(ROOT, 'docs/qualification/uranus-3.1.0-broken-locks.json');
const SCANNED = 'apps/api/src/modules/uranus/application/scan-inventory.ts';

/* Section 1: of a hundred packages this many found, and of a hundred that are listed this many right. */
const FOUND = 98, RIGHT = 99;
/* The most text of one file that the engine takes, and what reading it may cost. */
const LARGEST = 512 * 1024;
const LARGE_MS = 250, HOSTILE_MS = 1000, MORE_MIB = 64;
const MIB = 1024 * 1024;
/* Which of the two sets of projects decides for a format: Bun's own listing names an alias, so a second set was made for it (section 3). */
const DECIDES = Object.freeze({ 'uv.lock': 1, 'pylock.toml': 1, 'pdm.lock': 1, 'bun.lock': 2 });

const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const candidateOf = () => staged({ patch: PATCH, recordAt: RECORD });
const outOfHundred = (part, whole) => (whole ? Math.floor((100 * part) / whole) : 100);
const share = (part, whole) => (whole ? Number((part / whole).toFixed(4)) : null);

/* ---- The held-out projects ------------------------------------------------------------------- */

/* PyPI's names as one another; npm's as they are. */
const keyOf = (format, name, version) => `${format === 'bun.lock' ? name : name.toLowerCase().replace(/[-_.]+/g, '-')}@${version}`;
/*
 * One project by one engine: how many packages of its lockfile it finds, how many it lists, and how many of those are
 * right. In the second set what only a manifest declares is counted apart: no reader of a lockfile brings it.
 */
function readProject({ readDependencies }, { files, format, set, truth }) {
  const { inventory } = readDependencies(files);
  const keys = rows => new Set(rows.map(({ name, version }) => keyOf(format, name, version)));
  const all = keys(inventory);
  const listed = set === 1 ? all : keys(inventory.filter(({ source }) => source === 'lock'));
  const known = new Set(truth);
  return { missed: truth.filter(one => !all.has(one)), wrong: [...listed].filter(one => !known.has(one)), listed: listed.size, truth: truth.length };
}
function judgeHeldOut(pinned, candidate, projects = readJson(HELD_OUT).projects) {
  const rows = projects.map(one => ({ id: one.id, format: one.format, set: one.set, pinned: readProject(pinned, one), candidate: readProject(candidate, one) }));
  const total = (some, side) => {
    const { truth, found, listed, right } = some.reduce((sum, row) => ({
      truth: sum.truth + row[side].truth, found: sum.found + row[side].truth - row[side].missed.length,
      listed: sum.listed + row[side].listed, right: sum.right + row[side].listed - row[side].wrong.length
    }), { truth: 0, found: 0, listed: 0, right: 0 });
    return { truth, found, listed, right, recall: share(found, truth), precision: share(right, listed), f1: share(2 * right, truth + listed) };
  };
  const formats = Object.entries(DECIDES).flatMap(([format, decides]) => [1, 2].map(set => ({ format, set, decides: set === decides, some: rows.filter(row => row.format === format && row.set === set) })))
    .filter(({ some }) => some.length)
    .map(({ some, ...of }) => ({ ...of, projects: some.length, pinned: total(some, 'pinned'), candidate: total(some, 'candidate') }));
  /* Only what is not right is written down one by one. */
  const differs = rows.filter(({ candidate: { missed, wrong } }) => missed.length || wrong.length).map(({ id, format, set, candidate: { missed, wrong } }) => ({ id, format, set, missed, wrong }));
  return { formats, differs };
}
const holds = ({ truth, found, listed, right }) => outOfHundred(found, truth) >= FOUND && outOfHundred(right, listed) >= RIGHT;

/* ---- Broken and whole files, made by hand ------------------------------------------------------ */

/* A manifest that names one of the packages, with a version or without. */
const beside = (format, spec) => (format === 'bun.lock'
  ? { path: 'package.json', text: JSON.stringify({ name: 'demo', dependencies: { ms: spec ? '^2.1.3' : '*' } }) }
  : { path: 'pyproject.toml', text: `[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["idna${spec ? '>=3' : ''}"]\n` });
/* Whether each file gives what another parser says is in it, and nothing where that refuses it; and whether a scan then says that its inventory is not whole. */
function judgeBroken({ readDependencies }, lockUnread, rows = readJson(BROKEN).files) {
  return rows.map(({ format, what, text, truth }) => {
    const alone = readDependencies([{ path: format, text }]).inventory.map(({ name, version }) => `${name}@${version}`).sort();
    const told = [true, false].map(spec => {
      const files = [beside(format, spec), { path: format, text }];
      const { inventory } = readDependencies(files);
      return lockUnread({ components: inventory, coverage: { packages: { declared: 1 } } }, files.map(file => file.path));
    });
    const refused = truth === null;
    return { format, what, refused, ok: JSON.stringify(alone) === JSON.stringify(truth ?? []) && (!refused || told.every(Boolean)) };
  });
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
function costly(format) {
  if (format === 'bun.lock') {
    const open = '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "demo" } },\n  "packages": {\n';
    return {
      [LARGE]: fill(open, n => `    "p${n}": ["p${n}@1.${n}.0", "", { "dependencies": { "p${n + 1}": "^1.0.0", "p${n + 7}": "^1.0.0" } }, "sha512-00=="],\n`, '  }\n}\n'),
      'lists in lists': again('{"packages":', '['), 'objects in objects': again('', '{"a":'), 'comments that open': again('{', '/*'), 'comments and commas': again('{', ',//\n'),
      'a string without an end': again('{"', '\\"'), 'a place that is very deep': again('{"packages":{"', 'a/', 'a":["a@1.0.0","",{},""]}}')
    };
  }
  const array = format === 'pylock.toml' ? 'packages' : 'package';
  const from = format === 'uv.lock' ? 'source = { registry = "https://pypi.org/simple" }\n' : '';
  const needs = n => (format === 'pdm.lock' ? `["p${n + 1}>=1", "p${n + 7}"]` : `[{ name = "p${n + 1}" }, { name = "p${n + 7}" }]`);
  return {
    [LARGE]: fill('version = 1\n', n => `\n[[${array}]]\nname = "p${n}"\nversion = "1.${n}.0"\n${from}dependencies = ${needs(n)}\n`),
    'lists in lists': again('x = ', '['), 'tables in tables': again('x = ', '{a='), 'headings alone': again('', `[[${array}]]\n`), 'a key of many parts': again('', 'a.'),
    'a string without an end': again('x = "', '\\"'), 'texts of many lines': again('', 'x = """\n'), 'comments alone': again('', '#\n'),
    'one name in many versions': fill('', n => `[[${array}]]\nname = "a"\nversion = "${n}"\n${from}dependencies = ${needs(0)}\n`)
  };
}
/* Reads a file by the engine of a tree five times: the time in the middle, and the most memory the process had. */
const READS = `
const { readDependencies } = require(process.argv[1] + '/apps/api/src/modules/uranus/index.ts');
const text = require('node:fs').readFileSync(process.argv[2], 'utf8');
readDependencies([{ path: process.argv[3], text: '' }]);
const times = Array.from({ length: 5 }, () => { const from = performance.now(); readDependencies([{ path: process.argv[3], text }]); return performance.now() - from; });
console.log(JSON.stringify({ ms: times.sort((a, b) => a - b)[2], kib: process.resourceUsage().maxRSS }));`;
function costOf(root) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'uranus-locks-'));
  try {
    return Object.keys(DECIDES).flatMap(format => Object.entries(costly(format)).map(([what, text]) => {
      const file = path.join(directory, 'lock');
      fs.writeFileSync(file, text);
      const [was, is] = [ROOT, root].map(engine => JSON.parse(execFileSync(process.execPath, ['-e', READS, engine, file, format], { encoding: 'utf8' })));
      const [ms, moreMib] = [Math.ceil(is.ms), Math.round(((is.kib - was.kib) * 1024) / MIB)];
      return { format, what, bytes: Buffer.byteLength(text), ms, moreMib, ok: ms <= (what === LARGE ? LARGE_MS : HOSTILE_MS) && moreMib <= MORE_MIB };
    }));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

/* ---- What changes besides ------------------------------------------------------------------------ */

const changesOf = ({ removed, added, changed }) => removed.length + added.length + changed.length;
async function findingsOf(pinned, candidate, checkout, root, record) {
  const both = files => [pinned, candidate].map(({ analyse }) => analyse({ files, paths: files.map(file => file.path) }).findings);
  const differ = list => list.filter(({ files }) => changesOf(compareFindings(...both(files)))).map(({ id }) => id);
  const internal = cases().map(({ id, dir }) => ({ id, files: filesOf(dir) }));
  const paired = applicationCases(checkout).cases.map(({ id, path: file, text }) => ({ id, files: [{ path: file, text }] }));
  const trees = { 'juice-shop': await compareTree(checkout, corpus.revision, root), 'this repository': await compareTree(ROOT, record.base.commit, root) };
  return {
    internal: { programs: internal.length, differ: differ(internal) }, paired: { programs: paired.length, differ: differ(paired) },
    trees: Object.fromEntries(Object.entries(trees).map(([name, { report }]) => [name, { revision: report.revision, findings: report.pinned.findings, differ: changesOf(report.findings) }]))
  };
}

/* What does not hold, by format; and what no format may do. */
function failuresOf({ heldOut, broken, cost, findings }) {
  const ofFormat = Object.fromEntries(Object.keys(DECIDES).map(format => [format, [
    ...heldOut.formats.filter(one => one.format === format && one.decides && !holds(one.candidate))
      .map(({ candidate: { found, truth, right, listed } }) => `finds ${found} of ${truth}, and ${right} of the ${listed} it lists are right`),
    ...broken.filter(one => one.format === format && !one.ok).map(({ what }) => `is not read as another parser reads it: ${what}`),
    ...cost.filter(one => one.format === format && !one.ok).map(({ what, ms, moreMib }) => `costs ${ms} ms and ${moreMib} MiB more: ${what}`)
  ]]));
  const all = [...findings.internal.differ, ...findings.paired.differ, ...Object.entries(findings.trees).filter(([, { differ }]) => differ).map(([name]) => name)].map(id => `the findings differ: ${id}`);
  return { ofFormat, all };
}

async function compare(checkout) {
  const { root, record, dispose } = candidateOf();
  try {
    const [pinned, candidate] = [engineAt(ROOT), engineAt(root)];
    const { lockUnread } = require(path.join(root, SCANNED));
    const measured = {
      heldOut: judgeHeldOut(pinned, candidate), broken: judgeBroken(candidate, lockUnread), cost: costOf(root),
      findings: await findingsOf(pinned, candidate, checkout, root, record)
    };
    return {
      engines: { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } }, node: process.version,
      heldTo: { foundOfHundred: FOUND, rightOfHundred: RIGHT, largestMs: LARGE_MS, hostileMs: HOSTILE_MS, moreMib: MORE_MIB }, ...measured, failures: failuresOf(measured)
    };
  } finally {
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
module.exports = { candidateOf, judgeHeldOut, judgeBroken, failuresOf, holds, DECIDES, PATCH, RECORD, RESULTS, HELD_OUT, BROKEN, SCANNED };
