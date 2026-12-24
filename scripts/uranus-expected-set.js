'use strict';

/*
 * Score one whole-repository audit of Juice Shop against an expected set adjudicated before the run.
 *
 * The set is docs/qualification/juice-shop-expected-set.json. Its entries come from the upstream
 * `vuln-code-snippet vuln-line` markers at the pinned revision; before scoring, the markers in the
 * checkout are read again and must match the set exactly, so the set cannot drift from the tree.
 * An in-scope entry is located when a finding lies in its file within the window of a marked line,
 * and classified when such a finding also carries the entry's CWE. Findings on no marker are
 * reported as unadjudicated: the set says nothing about them, so they are not counted as false.
 * Nothing in the corpus is run; the tree is read through the offline transport.
 */
const fs = require('node:fs');
const path = require('node:path');
const { git } = require('./uranus-framework-inputs');
const { auditCorpus, argumentsOf, commitOf, corpus } = require('./uranus-repository-benchmark');

const SET = path.join(__dirname, '..', 'docs', 'qualification', 'juice-shop-expected-set.json');
const MARKER = 'vuln-code-snippet vuln-line';
/* Challenge sources (fix candidates) and the marker parser itself carry the marker text without marking the application. */
const NOT_MARKERS = [':!data/static/codefixes', ':!lib/codingChallenges.ts'];

/* `revision:path:line:text` rows from git grep into { path, line, keys }. */
function markersOf(grepOutput) {
  return grepOutput.split('\n').filter(Boolean).map(row => {
    const [, file, line, text] = /^[^:]+:([^:]+):(\d+):(.*)$/.exec(row);
    return { path: file, line: Number(line), keys: text.slice(text.indexOf(MARKER) + MARKER.length).trim().split(/\s+/) };
  });
}

const within = (location, file) => file === location.path || file.startsWith(location.path + '/');

/* Every marker belongs to an entry that lists its key and file; every listed line is a marker of its entry. */
function checkSet(set, markers) {
  const problems = [];
  const ids = set.entries.map(entry => entry.id);
  if (new Set(ids).size !== ids.length) problems.push('entry ids repeat');
  for (const marker of markers) {
    for (const key of marker.keys) {
      const owned = set.entries.some(entry => entry.keys.includes(key) && entry.locations.some(at => within(at, marker.path)));
      if (!owned) problems.push(`unadjudicated marker ${marker.path}:${marker.line} ${key}`);
    }
  }
  for (const entry of set.entries) {
    if (entry.sameAs !== undefined && !set.entries.some(other => other.id === entry.sameAs && other !== entry && other.inScope && other.sameAs === undefined)) {
      problems.push(`${entry.id}: it repeats ${entry.sameAs}, which is no entry in scope of its own`);
    }
    if (entry.inScope !== (typeof entry.cwe === 'string')) problems.push(`${entry.id}: an entry in scope names a CWE, and only such an entry`);
    if (entry.inScope && entry.locations.some(at => !at.lines.length)) problems.push(`${entry.id}: an entry in scope names its lines`);
    for (const key of entry.keys) {
      if (!markers.some(marker => marker.keys.includes(key) && entry.locations.some(at => within(at, marker.path)))) {
        problems.push(`${entry.id}: no marker for ${key}`);
      }
    }
    for (const at of entry.locations) {
      for (const line of at.lines) {
        const marker = markers.find(row => row.path === at.path && row.line === line);
        if (!marker || !marker.keys.some(key => entry.keys.includes(key))) problems.push(`${entry.id}: ${at.path}:${line} is not its marker`);
      }
    }
  }
  return problems;
}

/* Which findings each entry claims; what is left is unadjudicated. cweOf(rule) gives the finding's CWE or null. */
function adjudicate(set, findings, cweOf) {
  const claimed = new Set();
  const near = (entry, finding) => entry.locations.some(at => within(at, finding.path) &&
    (!at.lines.length || at.lines.some(line => Math.abs(finding.line - line) <= set.window)));
  const hitsOf = new Map();
  const rows = set.entries.map(entry => {
    const hits = findings.filter(finding => near(entry, finding));
    hits.forEach(finding => claimed.add(finding));
    hitsOf.set(entry.id, hits);
    const shown = hits.map(({ path: file, line, rule, verdict }) => ({ path: file, line, rule, verdict, cwe: cweOf(rule) }));
    return {
      id: entry.id, inScope: entry.inScope, cwe: entry.cwe, hits: shown,
      located: entry.inScope && shown.length > 0,
      classified: entry.inScope && shown.some(hit => hit.cwe === entry.cwe),
      confirmed: entry.inScope && shown.some(hit => hit.cwe === entry.cwe && hit.verdict === 'confirmed')
    };
  });
  const scored = rows.filter(row => row.inScope);
  const count = predicate => scored.filter(predicate).length;
  /*
   * Entries whose windows overlap can be located by one finding. Credited once each -- an entry it classifies
   * first, then the set's order -- the findings locate this many entries.
   */
  const used = new Set();
  const free = (row, matching) => hitsOf.get(row.id).find(finding => !used.has(finding) && (!matching || cweOf(finding.rule) === row.cwe));
  const locatedDistinct = [...scored.filter(row => row.classified), ...scored.filter(row => !row.classified)].filter(row => {
    const finding = free(row, row.classified) ?? free(row, false);
    if (finding) used.add(finding);
    return Boolean(finding);
  }).length;
  const verdictsOf = list => {
    const byVerdict = {};
    for (const finding of list) byVerdict[finding.verdict] = (byVerdict[finding.verdict] || 0) + 1;
    return { findings: list.length, byVerdict };
  };
  const rest = findings.filter(finding => !claimed.has(finding));
  const { byVerdict } = verdictsOf(rest);
  /* The other unit: every finding once, by where it lies. An entry is counted by its hits, so one finding can locate two. */
  const onScored = new Set(scored.flatMap(row => hitsOf.get(row.id)));
  const accounted = {
    total: verdictsOf(findings), onEntriesInScope: verdictsOf([...onScored]),
    onOtherMarkers: verdictsOf([...claimed].filter(finding => !onScored.has(finding))), unadjudicated: verdictsOf(rest)
  };
  if (accounted.onEntriesInScope.findings + accounted.onOtherMarkers.findings + accounted.unadjudicated.findings !== findings.length) {
    throw new Error('The findings do not add up');
  }
  return {
    /* An entry that repeats another (`sameAs`) is a second place of one weakness. */
    distinctWeaknesses: set.entries.filter(entry => entry.inScope && entry.sameAs === undefined).length, accounted,
    inScope: scored.length, located: count(row => row.located), locatedDistinct, classified: count(row => row.classified),
    confirmed: count(row => row.confirmed), missed: scored.filter(row => !row.located).map(row => row.id),
    onOutOfScopeMarkers: rows.filter(row => !row.inScope).reduce((sum, row) => sum + row.hits.length, 0),
    unadjudicated: { findings: rest.length, byVerdict }, rows
  };
}

/* The set, with the markers of a checkout it was held to. */
function setFor(checkout) {
  const set = JSON.parse(fs.readFileSync(SET, 'utf8'));
  if (set.revision !== corpus.revision) throw new Error('The expected set is pinned to another revision than the corpus');
  const markers = markersOf(git(checkout, 'grep', '-n', '--fixed-strings', MARKER, corpus.revision, '--', '.', ...NOT_MARKERS));
  const problems = checkSet(set, markers);
  if (problems.length) throw new Error('The expected set does not match the tree:\n' + problems.join('\n'));
  return { set, markers };
}
/* The CWE an engine's own standards give a rule. */
const cweOfEngine = engine => {
  const { standardsFor } = require(path.join(path.resolve(engine || path.join(__dirname, '..')), 'apps/api/src/modules/posture/domain/security-standards.ts'));
  return rule => standardsFor(String(rule))?.cwe ?? null;
};

async function main() {
  const { checkout, selectedEngine } = argumentsOf(process.argv.slice(2),
    'Usage: node scripts/uranus-expected-set.js <juice-shop-checkout> [--trusted-engine <engine-checkout>]');
  const { set, markers } = setFor(checkout);
  const audit = await auditCorpus(checkout, selectedEngine);
  const result = adjudicate(set, audit.findings, cweOfEngine(selectedEngine));
  console.log(JSON.stringify({
    corpus, engineCommit: commitOf(selectedEngine), engine: audit.engine, coverage: audit.coverage, analysisComplete: audit.analysisComplete,
    markers: markers.length, findings: audit.findings.length, window: set.window, ...result
  }, null, 2));
}

if (require.main === module) main().catch(error => { console.error(error.message); process.exitCode = 1; });
module.exports = { markersOf, checkSet, adjudicate, setFor, cweOfEngine };
