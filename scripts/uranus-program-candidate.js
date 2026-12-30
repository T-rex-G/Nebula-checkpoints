'use strict';

/*
 * The Uranus candidates that follow a value through a program's own functions and tests beside the pinned engine, each as a
 * patch that is never applied to this tree: 3.2.0, whose evidence stands as it was written, and 3.3.0, which mends what an
 * escape is worth once it is undone and what a list proves that others may add to.
 *
 *   node scripts/uranus-program-candidate.js check [--of=3.3.0]                            stage it, and hold it to its record
 *   node scripts/uranus-program-candidate.js record --of=3.3.0                             write the record of the patch as it stands
 *   node scripts/uranus-program-candidate.js compare <juice-shop> [--of=3.3.0] [--write]   everything it is held to, with both engines
 *
 * Without `--of` it is 3.2.0, as its page says; nothing writes over what is recorded of that one.
 *
 * What it is held to was decided before it was measured, and follows from what the pinned engine does on the same programs
 * (docs/architecture/mission/URANUS_3.2.0_CANDIDATE.md, sections 2 to 4). `compare` measures all of it and says what does not
 * hold. Adopting the candidate is the owner's decision about one digest. Nothing read here is run, and nothing is asked of
 * a network.
 */
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { baseOf, compareLabelled, engineAt, identityOf, regressionsOf, stage, staged, writeRecord, ROOT } = require('./uranus-candidate');
const locks = require('./uranus-lock-candidate');

const filesOf = version => ({
  PATCH: path.join(ROOT, `docs/architecture/mission/uranus-${version}.patch`),
  RECORD: path.join(ROOT, `docs/qualification/uranus-${version}-candidate.json`),
  RESULTS: path.join(ROOT, `docs/qualification/uranus-${version}-candidate-results.json`),
  PROGRAMS: path.join(ROOT, `docs/qualification/uranus-${version}-heldout-programs.json`)
});
/*
 * The sets of programs that each is asked, as they were made, and the one that decides: a set decides once, for an engine that
 * was fixed before it was opened. 3.2.0 was changed after the first two; to 3.3.0 the first three say only that nothing is lost.
 */
const CANDIDATES = Object.freeze({
  '3.2.0': { ...filesOf('3.2.0'), SETS: [1, 2, 3], DECIDES: 3, isClosed: true },
  '3.3.0': { ...filesOf('3.3.0'), SETS: [1, 2, 3, 4], DECIDES: 4, isClosed: false }
});
const { PATCH, RECORD, RESULTS, SETS, DECIDES } = CANDIDATES['3.2.0'];
const LOCKS = path.join(ROOT, 'docs/qualification/uranus-3.2.0-heldout-locks.json');
const LOCK_SET = 5;
/* The rules of each weakness: a page is markup that is sent, or markup that is written into one. */
const RULES = Object.freeze({
  'CWE-22': ['SEC-022'], 'CWE-78': ['SEC-011'], 'CWE-79': ['SEC-033', 'SEC-002'], 'CWE-89': ['SEC-001'], 'CWE-601': ['SEC-020'], 'CWE-918': ['SEC-021'], 'CWE-943': ['SEC-029']
});
/* What explains a finding that only one engine has, by its rule. A difference on any other rule has no explanation. */
const APART = 'a request that is taken apart in the parameters is followed';
const EXPLAINED = Object.freeze({
  'HYG-003': 'every manifest is judged by the lock that installs it (3.0.1)',
  'SCR-001': 'a store of keys is named by its extension, not opened (3.0.1)',
  'SEC-001': 'a name that is only ever one of the program\'s own constants is no input',
  'SEC-010': APART,
  'SEC-020': APART,
  'SEC-022': `that a name has no slash in it is no proof where a backslash separates too; the paths in an archive are its sender's; ${APART}`,
  'SEC-029': 'a value as the request sent it may be an operator in a filter; one whose type was tested is a text'
});
const becauseOf = ({ rule }) => EXPLAINED[rule] ?? null;

const readJson = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const candidateOf = (of = CANDIDATES['3.2.0']) => staged({ patch: of.PATCH, recordAt: of.RECORD });
/* The programs of a set, from whichever file has it. */
const programsOf = set => Object.values(CANDIDATES).flatMap(({ PROGRAMS }) => readJson(PROGRAMS).programs).filter(one => one.set === set);
const share = (part, whole) => (whole ? Number((part / whole).toFixed(4)) : null);

/* ---- The held-out programs ------------------------------------------------------------------------ */

/*
 * One answer for each program: whether a finding of the weakness stands within two lines of the place where the harm is
 * done, more than a warning (a redirect is never more, and counts), and whether its trace begins where the request is read.
 */
const NEAR = 2;
const isNear = (one, place) => one?.path === place.path && Math.abs(one.line - place.line) <= NEAR;
const PACKAGE = { path: 'package.json', text: '{"name":"program","version":"1.0.0"}' };
function answersOf(root, programs) {
  const { analyse } = engineAt(root);
  const times = [];
  const rows = programs.map(({ id, weakness, weak, files: given, sink, source }) => {
    const files = given.some(file => path.posix.basename(file.path) === PACKAGE.path) ? given : [...given, PACKAGE];
    const from = performance.now();
    const { findings } = analyse({ files, paths: files.map(file => file.path) });
    times.push(performance.now() - from);
    const said = findings.filter(one => RULES[weakness].includes(one.rule) && isNear(one, sink) && (one.severity !== 'warning' || one.rule === 'SEC-020'));
    return { id, weakness, weak, reported: said.length > 0, confirmed: said.some(({ verdict }) => verdict === 'confirmed'), evidence: said.some(({ trace }) => isNear(trace?.[0], source)) };
  });
  const at = part => Math.ceil(times.toSorted((a, b) => a - b)[Math.min(times.length - 1, Math.floor(times.length * part))]);
  return { rows, cost: { p50Ms: at(0.5), p95Ms: at(0.95), maxMs: at(1), peakMib: Math.round(process.resourceUsage().maxRSS / 1024) } };
}
/* An engine by itself, so that what it costs is its own. */
const readBy = (root, set) => JSON.parse(execFileSync(process.execPath, [__filename, 'read', root, String(set)], { encoding: 'utf8', maxBuffer: 1 << 26 }));

const countOf = (rows, is) => rows.filter(is).length;
function figuresOf(rows) {
  const [weak, right] = [rows.filter(row => row.weak), rows.filter(row => !row.weak)];
  const [found, reported] = [weak, right].map(some => countOf(some, row => row.reported));
  return {
    weak: weak.length, found, missed: weak.length - found, right: right.length, reported, confirmedRight: countOf(right, row => row.confirmed), confirmedWeak: countOf(weak, row => row.confirmed),
    recall: share(found, weak.length), precision: share(found, found + reported), evidence: share(countOf(weak, row => row.reported && row.evidence), found)
  };
}
const classesOf = rows => Object.fromEntries(Object.keys(RULES).map(weakness => [weakness, figuresOf(rows.filter(row => row.weakness === weakness))]));

/* The rule that was written down before any set was opened, on what the pinned engine does with the same programs. */
const MORE_RECALL = 0.15, ONE_CLASS = 0.2, EVIDENCE = 0.9, TIMES_P95 = 2, TIMES_PEAK = 1.5;
const gateOf = ({ all, cost }) => ({
  found: all.found + Math.ceil(MORE_RECALL * all.weak), precision: all.precision, reported: all.reported, confirmedRight: all.confirmedRight, lost: 0, evidence: EVIDENCE,
  p95Ms: TIMES_P95 * cost.p95Ms, peakMib: Math.round(TIMES_PEAK * cost.peakMib)
});
function missesOf({ gate, pinned, candidate, lost }) {
  const [was, is] = [pinned, candidate];
  const worse = Object.keys(RULES).filter(weakness => is.classes[weakness].recall < was.classes[weakness].recall);
  return [
    [is.all.found < gate.found, `finds ${is.all.found} of ${is.all.weak}, and ${gate.found} were asked for`],
    [is.all.precision < gate.precision, `is right in ${is.all.precision} of what it says, and the release in ${gate.precision}`],
    [is.all.reported > gate.reported, `reports ${is.all.reported} programs that are right, and the release ${gate.reported}`],
    [is.all.confirmedRight > gate.confirmedRight, `confirms ${is.all.confirmedRight} programs that are right, and the release ${gate.confirmedRight}`],
    [lost.length > gate.lost, `no longer finds ${lost.join(', ')}`],
    [worse.length > 0, `finds less of ${worse.join(', ')}`],
    [!Object.keys(RULES).some(weakness => is.classes[weakness].recall - was.classes[weakness].recall >= ONE_CLASS), 'finds no weakness that much better'],
    [is.all.evidence < gate.evidence, `begins ${is.all.evidence} of its traces where the request is read`],
    [is.cost.p95Ms > gate.p95Ms || is.cost.peakMib > gate.peakMib, `takes ${is.cost.p95Ms} ms and ${is.cost.peakMib} MiB, where ${gate.p95Ms} ms and ${gate.peakMib} MiB were allowed`]
  ].flatMap(([isMissed, what]) => (isMissed ? [what] : []));
}
function judgeSet(set, { pinned: was, candidate: is }, decides = DECIDES) {
  const sideOf = ({ rows, cost }) => ({ all: figuresOf(rows), classes: classesOf(rows), cost });
  const before = new Map(was.rows.map(row => [row.id, row]));
  const [pinned, candidate] = [was, is].map(sideOf);
  const [lost, gained] = [[true, false], [false, true]].map(([had, has]) => is.rows.filter(({ id, weak, reported }) => weak && before.get(id).reported === had && reported === has).map(({ id }) => id));
  const gate = gateOf(pinned);
  const judged = { set, decides: set === decides, pinned, candidate, lost, gained: gained.length, wrong: is.rows.filter(({ weak, reported }) => weak !== reported).map(({ id, weak }) => ({ id, weak })), gate };
  return { ...judged, misses: missesOf(judged) };
}
/* The middle of three runs, one engine after the other: a program takes a few milliseconds, and so does anything else that this machine does. */
function judgePrograms(root, of = CANDIDATES['3.2.0']) {
  return of.SETS.map(set => {
    const runs = [1, 2, 3].map(() => [ROOT, root].map(engine => readBy(engine, set)));
    const [pinned, candidate] = [0, 1].map(side => runs.map(run => run[side]).sort((a, b) => a.cost.p95Ms - b.cost.p95Ms)[1]);
    return judgeSet(set, { pinned, candidate }, of.DECIDES);
  });
}
const judgeLocks = root => locks.judgeHeldOut({ pinned: ROOT, candidate: root }, readJson(LOCKS).projects, { sets: [LOCK_SET], decides: LOCK_SET });

/* ---- Everything it is held to ---------------------------------------------------------------------- */

/* What the lock candidate's tool asks of all formats together is asked here of the labelled programs and the trees. */
const ELSEWHERE = { findings: { internal: { differ: [] }, paired: { differ: [] }, trees: {} }, others: { trees: 1, differ: 0 } };
const failuresOf = ({ programs, heldOut, broken, cost, internal, paired, expected, trees }) => ({
  programs: programs.find(({ decides }) => decides).misses,
  locks: locks.failuresOf({ heldOut, broken, cost, ...ELSEWHERE }).ofFormat,
  /* A false positive that the corpus knows of and that is gone is to be written there when the candidate is adopted. It is no loss. */
  regressions: regressionsOf({ internal: { ...internal, problems: internal.problems.filter(problem => !problem.startsWith('PROMOTE ')) }, paired, expected: expected.entries, trees })
});

async function compare(checkout, of) {
  const { root, record, dispose } = candidateOf(of);
  /* The engine in force, in a tree of the commit that the candidate was made for. */
  const release = stage({ patch: null, commit: baseOf(record) });
  try {
    if (release.digest !== record.base.ruleset) throw new Error(`The commit that the candidate was made for has the ruleset ${release.digest}, and the record names ${record.base.ruleset}`);
    const measured = {
      programs: judgePrograms(root, of), heldOut: await judgeLocks(root), broken: await locks.judgeBroken(root), cost: locks.costOf(root, release.root),
      ...await compareLabelled(checkout, { root, record }, becauseOf)
    };
    return { engines: { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } }, node: process.version, ...measured, failures: failuresOf(measured) };
  } finally {
    release.dispose();
    dispose();
  }
}

async function main(given) {
  const named = given.find(one => one.startsWith('--of='));
  const [command, checkout, flag, ...extra] = given.filter(one => one !== named);
  const of = CANDIDATES[named ? named.slice('--of='.length) : '3.2.0'];
  if (!of) throw new Error(`There is no such candidate. There are ${Object.keys(CANDIDATES).join(' and ')}.`);
  if (of.isClosed && (command === 'record' || flag === '--write')) throw new Error('What is recorded of this candidate stands as it is.');
  if (command === 'check' && !checkout) {
    const { record, dispose } = candidateOf(of);
    dispose();
    const release = identityOf(ROOT);
    console.log(`Uranus candidate ${record.version} ${record.ruleset}: the patch applies and is the one recorded. The release runs ${release.version} ${release.ruleset}.`);
  } else if (command === 'record' && !checkout) {
    writeRecord({ patch: of.PATCH, recordAt: of.RECORD });
  } else if (command === 'read' && programsOf(Number(flag)).length) {
    process.stdout.write(JSON.stringify(answersOf(checkout, programsOf(Number(flag)))));
  } else if (command === 'compare' && checkout && !extra.length && (flag === undefined || flag === '--write')) {
    const result = await compare(checkout, of);
    const text = `${JSON.stringify(result, null, 2)}\n`;
    if (flag) fs.writeFileSync(of.RESULTS, text);
    else process.stdout.write(text);
    const { programs, locks: ofFormat, regressions } = result.failures;
    const failures = [...programs, ...Object.entries(ofFormat).flatMap(([format, some]) => some.map(one => `${format} ${one}`)), ...regressions];
    failures.forEach(failure => console.error(`DOES NOT HOLD ${failure}`));
    if (failures.length) process.exitCode = 1;
  } else throw new Error('Usage: node scripts/uranus-program-candidate.js check | record | compare <juice-shop-checkout> [--write], each with [--of=<version>]');
}

if (require.main === module) main(process.argv.slice(2)).catch(error => { console.error(error.message); process.exitCode = 1; });
module.exports = { candidateOf, failuresOf, judgeLocks, judgePrograms, judgeSet, readBy, CANDIDATES, DECIDES, EXPLAINED, PATCH, RECORD, RESULTS, SETS };
