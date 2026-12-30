'use strict';

/*
 * The Uranus candidate 3.0.1 beside 3.0.0: a patch and its record, never applied to this tree.
 *
 *   node scripts/uranus-candidate.js check                            stage it, and hold it to its record
 *   node scripts/uranus-candidate.js record                           write the record of the patch as it stands
 *   node scripts/uranus-candidate.js compare <juice-shop> [--write]   read the same inputs with both engines
 *
 * `stage` unpacks the commit into a new directory outside this repository, applies the patch there and computes the
 * ruleset digest of what results. What is in force does not change by it: adopting a candidate is the owner's decision
 * about one digest. Nothing read here is run, and nothing is asked of a network.
 *
 * Every candidate was measured against 3.0.0, and 3.3.0 is in force since 30 December 2026. So 3.0.0 is read from a tree of
 * its own (`releaseOf`): of the commit that the candidate was made for, or, where that commit cannot be asked, of these files
 * with the adopted patch taken out again.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { rulesetDigest } = require('./uranus-ruleset');
const { runBenchmark, report } = require('./uranus-benchmark');
const { scoreCases } = require('./uranus-framework-benchmark');
const { applicationCases, git } = require('./uranus-framework-inputs');
const { auditCorpus, corpus } = require('./uranus-repository-benchmark');
const { adjudicate, cweOfEngine, setFor } = require('./uranus-expected-set');

const ROOT = path.resolve(__dirname, '..');
const PATCH = path.join(ROOT, 'docs/architecture/mission/uranus-3.0.1.patch');
const RECORD = path.join(ROOT, 'docs/qualification/uranus-3.0.1-candidate.json');
const RESULTS = path.join(ROOT, 'docs/qualification/uranus-3.0.1-candidate-results.json');
const HELD_OUT = path.join(ROOT, 'docs/qualification/uranus-3.0.1-heldout-cases.json');
const ENGINE = 'apps/api/src/modules/uranus';
/* The candidate that was adopted: the engine in force is what its patch makes of 3.0.0. */
const ADOPTED = { patch: path.join(ROOT, 'docs/architecture/mission/uranus-3.3.0.patch'), ruleset: '42c184e38f1f28782cb8bf320c83cef0ad26c89236d94ee599352aa726288876' };

const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const engineAt = root => require(path.join(root, ENGINE, 'index.ts'));
const identityOf = root => {
  const { ENGINE: { version, ruleset } } = require(path.join(root, ENGINE, 'domain/audit-catalog.ts'));
  return { version, ruleset };
};

/*
 * The candidate's own tree, or without a patch the one that it was made for. The directory's real path is used: the digest
 * leaves out what lies outside its root, and a temporary directory reached through a link would look as if everything did.
 * `base` is the ruleset that the tree has to have before the patch: where it has the adopted one instead, that is taken out.
 */
function stage({ patch = PATCH, commit = 'HEAD', base = null } = {}) {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'uranus-candidate-')));
  const dispose = () => fs.rmSync(directory, { recursive: true, force: true });
  try {
    const root = path.join(directory, 'tree');
    if (fs.existsSync(path.join(ROOT, '.git'))) {
      const archive = path.join(directory, 'tree.tar');
      execFileSync('git', ['-C', ROOT, 'archive', '--format=tar', '-o', archive, commit]);
      fs.mkdirSync(root);
      execFileSync('tar', ['-xf', archive, '-C', root]);
    } else {
      /* A release that was unpacked has no commit to ask: it is the commit's files, and what was installed beside them. */
      fs.cpSync(ROOT, root, { recursive: true, filter: from => path.relative(ROOT, from) !== 'node_modules' });
    }
    fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(root, 'node_modules'));
    /*
     * Applied to plain files: no repository is looked for above the directory, and none is made. A candidate's patch also
     * changes the engine's version in the test of the earlier application's report screens, which went with them (NX-9).
     */
    const apply = (file, ...how) => execFileSync('git', ['apply', '--whitespace=nowarn', '--exclude=test/code-audit-ui.test.js', ...how, path.resolve(file)], { cwd: root, env: { ...process.env, GIT_CEILING_DIRECTORIES: directory }, stdio: ['ignore', 'ignore', 'pipe'] });
    if (base && base !== ADOPTED.ruleset && rulesetDigest({ root }) === ADOPTED.ruleset) apply(ADOPTED.patch, '--reverse');
    if (patch) apply(patch);
    return { root, digest: rulesetDigest({ root }), dispose };
  } catch (error) {
    dispose();
    throw error;
  }
}

/* Writes down what a patch makes: its own checksum, the engine it says it is and is, and what it is of. */
function writeRecord({ patch = PATCH, recordAt = RECORD } = {}) {
  const tree = stage({ patch });
  try {
    const candidate = identityOf(tree.root);
    if (candidate.ruleset !== tree.digest) throw new Error(`The patch names the ruleset ${candidate.ruleset}, and what it makes is ${tree.digest}`);
    const record = { ...candidate, patchSha256: sha256(fs.readFileSync(patch)), base: { commit: git(ROOT, 'rev-parse', 'HEAD').trim(), ...identityOf(ROOT) } };
    fs.writeFileSync(recordAt, `${JSON.stringify(record, null, 2)}\n`);
  } finally { tree.dispose(); }
}

/*
 * The commit that a candidate was made for. Its evidence is of that one, and stands whatever the release changes later. A clone
 * that was cut off before it has this commit alone to try.
 */
function baseOf({ base: { commit } }) {
  try {
    execFileSync('git', ['-C', ROOT, 'cat-file', '-e', `${commit}^{commit}`], { stdio: 'ignore' });
    return commit;
  } catch { return 'HEAD'; }
}

/* The engine that a candidate is measured against, in a tree of its own, or a refusal: whatever is in force here. */
function releaseOf(record) {
  const tree = stage({ patch: null, commit: baseOf(record), base: record.base.ruleset });
  const { version, ruleset } = identityOf(tree.root);
  if (tree.digest !== record.base.ruleset || ruleset !== record.base.ruleset || version !== record.base.version) {
    tree.dispose();
    throw new Error(`What the candidate was made for is ${version} ${tree.digest}, and the record names ${record.base.version} ${record.base.ruleset}`);
  }
  return tree;
}

/* A staged candidate that is the one recorded, or a refusal that says what differs. */
function staged({ patch = PATCH, recordAt = RECORD } = {}) {
  const record = JSON.parse(fs.readFileSync(recordAt, 'utf8'));
  const found = sha256(fs.readFileSync(patch));
  if (found !== record.patchSha256) throw new Error(`The patch is not the one recorded: sha256 ${found}`);
  const tree = stage({ patch, commit: baseOf(record), base: record.base.ruleset });
  const { version, ruleset } = identityOf(tree.root);
  if (tree.digest !== record.ruleset || ruleset !== record.ruleset || version !== record.version) {
    tree.dispose();
    throw new Error(`The staged engine is ${version} ${tree.digest}, and the record names ${record.version} ${record.ruleset}`);
  }
  return { ...tree, record };
}

/* ---- Comparing ---------------------------------------------------------------------------- */

const FAMILIES = [['HYG-', 'hygiene'], ['DEP-', 'dependency'], ['SUP-', 'dependency'], ['LIC-', 'dependency'], ['SCR-', 'secret']];
const familyOf = rule => FAMILIES.find(([prefix]) => rule.startsWith(prefix))?.[1] ?? 'static evidence';
/* What the candidate changed, by the rule it can change. A difference on any other rule has no explanation. */
const CHANGES = Object.freeze({
  'SEC-022': 'a guard on a directory known at run time is read',
  'SEC-002': 'a created frame\'s sandbox is read',
  'HYG-003': 'every manifest is judged by the lock that installs it',
  'HYG-009': 'more test layouts are known, and markup is not source',
  'SCR-001': 'a store of keys is named by its extension, not opened'
});
/* Why each published weakness neither engine locates is missed. */
const MISSES = Object.freeze({
  'open-redirect': 'the allow-list is there and wrong: whether a check compares a substring or a host is not judged',
  'directory-listing': 'no rule says that serving a directory index without signing in is a weakness',
  'log-disclosure': 'no rule knows a served directory holds logs',
  'rate-limit-key': 'a rate limit is found; what it is keyed on is not read',
  'change-product': 'the check is commented out: only the intended authorization would show it is missing',
  'register-admin': 'the route is made from a model by a library, so no code shows which fields it takes',
  'exposed-metrics': 'no rule knows the route is meant for operators',
  'weak-password-hash': 'the digest is reached through a helper, and what is hashed is not known to be a password there',
  'vulnerable-image': 'it needs an advisory lookup for a container image, which no engine here makes'
});

const placeOf = ({ rule, path: file, line }) => `${rule}\n${file ?? ''}\n${line ?? ''}`;
const place = ({ rule, path: file, line }) => ({ rule, path: file ?? null, line: line ?? null });
const saidOf = ({ severity, verdict }) => ({ severity, verdict });
const byPlace = (a, b) => (placeOf(a) < placeOf(b) ? -1 : 1);
const changeOf = ({ rule }) => CHANGES[rule] ?? null;
/* Two audits of one input: findings only one has, and those both have that say something else, each with what explains it or null. A moved line is both. */
function compareFindings(before, after, because = changeOf) {
  const group = findings => findings.reduce((places, finding) => places.set(placeOf(finding), [...(places.get(placeOf(finding)) ?? []), finding]), new Map());
  const [old, now] = [group(before), group(after)];
  const removed = [], added = [], changed = [];
  for (const key of new Set([...old.keys(), ...now.keys()])) {
    const [was, is] = [old.get(key) ?? [], now.get(key) ?? []];
    for (let at = 0; at < Math.max(was.length, is.length); at += 1) {
      if (!is[at]) removed.push({ ...place(was[at]), was: saidOf(was[at]) });
      else if (!was[at]) added.push({ ...place(is[at]), is: saidOf(is[at]) });
      else if (was[at].severity !== is[at].severity || was[at].verdict !== is[at].verdict) changed.push({ ...place(was[at]), was: saidOf(was[at]), is: saidOf(is[at]) });
    }
  }
  const explained = list => list.sort(byPlace).map(one => ({ ...one, family: familyOf(one.rule), because: because(one) }));
  return { removed: explained(removed), added: explained(added), changed: explained(changed) };
}

/* What the candidate must not do: lose anything labelled that was found, or change what no change of its own explains. */
function regressionsOf({ cases = [], heldOut = { rows: [] }, internal, paired, expected = [], trees = {} }) {
  const lost = cases.filter(row => !row.ok).map(row => `case ${row.id}: ${JSON.stringify(row.was)} became ${JSON.stringify(row.is)}`);
  lost.push(...heldOut.rows.filter(row => (row.weak ? row.was.reported && !row.is.reported : !row.was.reported && row.is.reported))
    .map(row => `held-out ${row.id}: ${row.weak ? 'no longer reported' : 'reported now'}`));
  if (internal) {
    for (const field of ['fn', 'fp']) if (internal.candidate[field] > internal.pinned[field]) lost.push(`internal corpus: ${field} ${internal.pinned[field]} became ${internal.candidate[field]}`);
    lost.push(...internal.problems.map(problem => `internal corpus: ${problem}`));
  }
  for (const scope of paired ? ['all', 'confirmed'] : []) {
    const [was, is] = [paired.pinned[scope], paired.candidate[scope]];
    if (is.tp < was.tp || is.fp > was.fp) lost.push(`paired cases, ${scope}: ${was.tp} true and ${was.fp} false became ${is.tp} and ${is.fp}`);
  }
  for (const row of expected) for (const field of ['located', 'classified', 'confirmed']) if (row.pinned[field] && !row.candidate[field]) lost.push(`${row.id}: no longer ${field}`);
  for (const [name, { findings: { removed, added, changed } }] of Object.entries(trees)) {
    for (const one of [...removed, ...added, ...changed]) if (!one.because) lost.push(`${name}: ${one.rule} at ${one.path}:${one.line} changed and nothing explains it`);
  }
  return lost;
}

/* The cases written for the candidate: each serious under the release, and what each must be now. */
function judgeCases(pinned, candidate) {
  const read = ({ analyse }, { files, rule }) => analyse({ files, paths: files.map(file => file.path) }).findings.filter(finding => finding.rule === rule).map(saidOf);
  const severities = findings => JSON.stringify(findings.map(finding => finding.severity));
  return require('../test/helpers/uranus-candidate-cases').map(one => {
    const [was, is] = [read(pinned, one), read(candidate, one)];
    const right = one.kind === 'false-positive' ? severities(is) === JSON.stringify(one.now) : JSON.stringify(is) === JSON.stringify(was);
    return { id: one.id, group: one.group, kind: one.kind, rule: one.rule, was, is, ok: right && was.some(finding => finding.severity === 'serious') };
  });
}

/*
 * The held-out programs: whether each engine reports the rule in question, a path or markup finding when it is more than a
 * warning. A program is one answer, however many findings it draws.
 */
function judgeHeldOut(pinned, candidate) {
  const { cases } = JSON.parse(fs.readFileSync(HELD_OUT, 'utf8'));
  const read = ({ analyse }, { files, rule }) => {
    const found = analyse({ files, paths: files.map(file => file.path) }).findings.filter(finding => finding.rule === rule).map(saidOf);
    return { reported: found.some(finding => finding.severity !== 'warning' || familyOf(rule) === 'hygiene'), findings: found };
  };
  const rows = cases.map(one => ({ id: one.id, rule: one.rule, weak: one.weak, was: read(pinned, one), is: read(candidate, one) }));
  const totals = Object.fromEntries([...new Set(rows.map(row => row.rule))].map(rule => {
    const reported = (weak, side) => rows.filter(row => row.rule === rule && row.weak === weak && row[side].reported).length;
    const of = weak => rows.filter(row => row.rule === rule && row.weak === weak).length;
    return [rule, { weak: { programs: of(true), pinned: reported(true, 'was'), candidate: reported(true, 'is') }, right: { programs: of(false), pinned: reported(false, 'was'), candidate: reported(false, 'is') } }];
  }));
  return { reportedOf: totals, rows };
}

const count = (findings, field) => findings.reduce((all, finding) => ({ ...all, [finding[field]]: (all[finding[field]] ?? 0) + 1 }), {});
const summaryOf = ({ findings, analysisComplete, coverage: { filesInTree, eligible, read, rulesOnly, skipped } }) => ({
  findings: findings.length, byVerdict: count(findings, 'verdict'), bySeverity: count(findings, 'severity'), coverage: { filesInTree, eligible, read, rulesOnly, skipped, analysisComplete }
});
async function compareTree(checkout, revision, { release, root }, because = changeOf) {
  const [was, is] = [await auditCorpus(checkout, release, revision), await auditCorpus(checkout, root, revision)];
  return {
    was, is,
    report: { revision, tree: git(checkout, 'rev-parse', `${revision}^{tree}`).trim(), pinned: summaryOf(was), candidate: summaryOf(is), findings: compareFindings(was.findings, is.findings, because) }
  };
}

/* What both engines say of everything that was labelled before: this repository's corpus, the paired programs, and two whole trees, one with its published weaknesses. */
async function compareLabelled(checkout, { release, root, record }, because = changeOf) {
  const [pinned, candidate] = [engineAt(release), engineAt(root)];
  const [was, is] = [runBenchmark({ analyse: pinned.analyse }), runBenchmark({ analyse: candidate.analyse })];
  const figures = ({ totals: { cases: total, safeCases, tp, fn, fp, precision, recall } }) => ({ cases: total, safeCases, tp, fn, fp, precision, recall });
  const known = new Set(report(was).problems);
  const internal = { pinned: figures(was), candidate: figures(is), problems: report(is).problems.filter(problem => !known.has(problem)) };

  const { cases: twelve } = applicationCases(checkout);
  const overall = engine => scoreCases(twelve, engine.analyse).overall;
  const paired = { cases: twelve.length, positives: twelve.filter(one => one.positive).length, pinned: overall(pinned), candidate: overall(candidate) };

  const juice = await compareTree(checkout, corpus.revision, { release, root }, because);
  const self = await compareTree(ROOT, record.base.commit, { release, root }, because);
  const { set } = setFor(checkout);
  const [old, now] = [adjudicate(set, juice.was.findings, cweOfEngine(release)), adjudicate(set, juice.is.findings, cweOfEngine(root))];
  const said = ({ located, classified, confirmed }) => ({ located, classified, confirmed });
  const entries = old.rows.map((row, at) => ({ id: row.id, inScope: row.inScope, cwe: row.cwe, sameAs: set.entries[at].sameAs, pinned: said(row), candidate: said(now.rows[at]), ...(!now.rows[at].located && { missed: MISSES[row.id] }) }))
    .filter(row => row.inScope);
  const totals = ({ distinctWeaknesses, inScope, located, locatedDistinct, classified, confirmed, accounted }) => ({ places: inScope, distinctWeaknesses, located, locatedDistinct, classified, confirmed, findings: accounted });
  return { internal, paired, expected: { pinned: totals(old), candidate: totals(now), entries }, trees: { 'juice-shop': juice.report, 'this repository': self.report } };
}

async function compare(checkout) {
  const { root, record, dispose } = staged();
  const release = releaseOf(record);
  try {
    const [pinned, candidate] = [engineAt(release.root), engineAt(root)];
    const cases = judgeCases(pinned, candidate), heldOut = judgeHeldOut(pinned, candidate);
    const { internal, paired, expected, trees } = await compareLabelled(checkout, { release: release.root, root, record });
    return {
      engines: { pinned: record.base, candidate: { version: record.version, ruleset: record.ruleset, patchSha256: record.patchSha256 } },
      node: process.version,
      cohorts: {
        cases: 'written for the candidate from recorded verdicts and by attacking it: not held out',
        heldOut: 'written by an author who had read neither the engine nor its tests, labelled before it ran',
        internal: 'this repository\'s own labelled corpus, open to whoever writes a rule',
        paired: 'six published weaknesses and their upstream fixes, open since 3.0',
        'juice-shop': 'adjudicated before the engine ran, open since. A finding on no entry is not judged, so no precision is given',
        'this repository': 'unlabelled: only what differs is listed'
      },
      cases, heldOut, internal, paired, expected, trees,
      regressions: regressionsOf({ cases, heldOut, internal, paired, expected: expected.entries, trees })
    };
  } finally {
    release.dispose();
    dispose();
  }
}

async function main([command, checkout, flag, ...extra]) {
  if (command === 'check' && !checkout) {
    const { record, dispose } = staged();
    dispose();
    const release = identityOf(ROOT);
    console.log(`Uranus candidate ${record.version} ${record.ruleset}: the patch applies and is the one recorded. The release runs ${release.version} ${release.ruleset}.`);
  } else if (command === 'record' && !checkout) {
    writeRecord();
  } else if (command === 'compare' && checkout && !extra.length && (flag === undefined || flag === '--write')) {
    const result = await compare(checkout);
    const text = `${JSON.stringify(result, null, 2)}\n`;
    if (flag) fs.writeFileSync(RESULTS, text);
    else process.stdout.write(text);
    result.regressions.forEach(regression => console.error(`REGRESSION ${regression}`));
    if (result.regressions.length) process.exitCode = 1;
  } else throw new Error('Usage: node scripts/uranus-candidate.js check | record | compare <juice-shop-checkout> [--write]');
}

if (require.main === module) main(process.argv.slice(2)).catch(error => { console.error(error.message); process.exitCode = 1; });
module.exports = { releaseOf, stage, staged, writeRecord, identityOf, engineAt, compareFindings, compareTree, compareLabelled, regressionsOf, judgeCases, ROOT, PATCH, RECORD, RESULTS };
