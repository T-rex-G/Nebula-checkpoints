'use strict';

/*
 * The Uranus 3.2.0 candidate beside the pinned engine: a value followed through a program's own functions and tests, what is
 * development's told from what the package manager says, and a bound on what one repository may cost, as a patch that is
 * never applied to this tree.
 *
 *   node scripts/uranus-program-candidate.js check                            stage it, and hold it to its record
 *   node scripts/uranus-program-candidate.js record                           write the record of the patch as it stands
 *   node scripts/uranus-program-candidate.js compare <juice-shop> [--write]   everything it is held to, with both engines
 *
 * What it is held to was decided before it was measured, and follows from what the pinned engine does on the same programs
 * (docs/architecture/mission/URANUS_3.2.0_CANDIDATE.md, sections 2 to 4). `compare` measures all of it and says what does not
 * hold. Adopting the candidate is the owner's decision about one digest. Nothing read here is run, and nothing is asked of
 * a network.
 */
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { compareLabelled, engineAt, identityOf, regressionsOf, staged, writeRecord, ROOT } = require('./uranus-candidate');
const locks = require('./uranus-lock-candidate');

const PATCH = path.join(ROOT, 'docs/architecture/mission/uranus-3.2.0.patch');
const RECORD = path.join(ROOT, 'docs/qualification/uranus-3.2.0-candidate.json');
const RESULTS = path.join(ROOT, 'docs/qualification/uranus-3.2.0-candidate-results.json');
const PROGRAMS = path.join(ROOT, 'docs/qualification/uranus-3.2.0-heldout-programs.json');
const LOCKS = path.join(ROOT, 'docs/qualification/uranus-3.2.0-heldout-locks.json');

/* The sets of programs as they were made. The engine was changed after the first two were opened: the third alone decides. */
const SETS = Object.freeze([1, 2, 3]), DECIDES = 3;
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
const candidateOf = () => staged({ patch: PATCH, recordAt: RECORD });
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
function judgeSet(set, { pinned: was, candidate: is }) {
  const sideOf = ({ rows, cost }) => ({ all: figuresOf(rows), classes: classesOf(rows), cost });
  const before = new Map(was.rows.map(row => [row.id, row]));
  const [pinned, candidate] = [was, is].map(sideOf);
  const [lost, gained] = [[true, false], [false, true]].map(([had, has]) => is.rows.filter(({ id, weak, reported }) => weak && before.get(id).reported === had && reported === has).map(({ id }) => id));
  const gate = gateOf(pinned);
  const judged = { set, decides: set === DECIDES, pinned, candidate, lost, gained: gained.length, wrong: is.rows.filter(({ weak, reported }) => weak !== reported).map(({ id, weak }) => ({ id, weak })), gate };
  return { ...judged, misses: missesOf(judged) };
}
/* The middle of three runs, one engine after the other: a program takes a few milliseconds, and so does anything else that this machine does. */
function judgePrograms(root) {
  return SETS.map(set => {
    const runs = [1, 2, 3].map(() => [ROOT, root].map(engine => readBy(engine, set)));
    const [pinned, candidate] = [0, 1].map(side => runs.map(run => run[side]).sort((a, b) => a.cost.p95Ms - b.cost.p95Ms)[1]);
    return judgeSet(set, { pinned, candidate });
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

async function compare(checkout) {
  const { root, record, dispose } = candidateOf();
  try {
    const measured = {
      programs: judgePrograms(root), heldOut: await judgeLocks(root), broken: await locks.judgeBroken(root), cost: locks.costOf(root),
      ...await compareLabelled(checkout, { root, record }, becauseOf)
    };
    return { engines: { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } }, node: process.version, ...measured, failures: failuresOf(measured) };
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
  } else if (command === 'read' && SETS.includes(Number(flag))) {
    process.stdout.write(JSON.stringify(answersOf(checkout, readJson(PROGRAMS).programs.filter(({ set }) => set === Number(flag)))));
  } else if (command === 'compare' && checkout && !extra.length && (flag === undefined || flag === '--write')) {
    const result = await compare(checkout);
    const text = `${JSON.stringify(result, null, 2)}\n`;
    if (flag) fs.writeFileSync(RESULTS, text);
    else process.stdout.write(text);
    const { programs, locks: ofFormat, regressions } = result.failures;
    const failures = [...programs, ...Object.entries(ofFormat).flatMap(([format, some]) => some.map(one => `${format} ${one}`)), ...regressions];
    failures.forEach(failure => console.error(`DOES NOT HOLD ${failure}`));
    if (failures.length) process.exitCode = 1;
  } else throw new Error('Usage: node scripts/uranus-program-candidate.js check | record | compare <juice-shop-checkout> [--write]');
}

if (require.main === module) main(process.argv.slice(2)).catch(error => { console.error(error.message); process.exitCode = 1; });
module.exports = { candidateOf, failuresOf, judgeLocks, judgePrograms, judgeSet, readBy, DECIDES, EXPLAINED, PATCH, RECORD, RESULTS, SETS };
