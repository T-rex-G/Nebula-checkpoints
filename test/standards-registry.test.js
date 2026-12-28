'use strict';

/*
 * config/standards.json, the editions of outside standards: what it says of this repository is so.
 *
 * Asked here, and offline: that each entry has its fields and no others; that each copy of a publisher's file is the one whose
 * digest is written down, and that there is no copy without one; that a text which names an edition is where the entry says;
 * that the code names no edition which no entry has; and that what the code ranks, maps and reads by is what is said to be in
 * use. That a page was read long ago is no fault here: a test that fails on a day when nothing changed says nothing of the
 * change at hand. scripts/self-audit.js tells it.
 */
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const registry = require('../config/standards.json');
const { trackedPaths } = require('./helpers/tracked-paths');
const { CWE_TOP25 } = require('../packages/contracts/src/cwe-top25.ts');
const { OWASP_EDITION } = require('../apps/api/src/modules/posture/domain.ts');
const { isCycloneDx } = require('../apps/web/src/features/code-security/dependencies-model.ts');

const ROOT = path.join(__dirname, '..');
const NEEDED = ['id', 'name', 'edition', 'released', 'source', 'checkedOn', 'licence', 'use', 'requalifyWhen', 'reviewEveryDays'];
const MAY_HAVE = ['inUse', 'alsoReads', 'historical', 'files', 'statedIn', 'watch', 'note'];
const USES = ['writes', 'reads', 'classifies', 'measured-against', 'named-only'];
const COPIES = 'test/schemas';

/* How a source names an edition, by standard: what is in the brackets is the edition. */
const NAMED = {
  cyclonedx: [/specVersion\W{1,6}(\d+\.\d+)/g, /cyclonedx\+json; version=(\d+\.\d+)/g, /\/bom-(\d+\.\d+)\.schema/g, /CycloneDX`? (\d+\.\d+)/g],
  sarif: [/sarif(?:-schema)?-(\d+\.\d+\.\d+)/g, /SARIF (\d+\.\d+\.\d+)/g],
  spdx: [/SPDX[ -](\d+\.\d+(?:\.\d+)?)/g],
  asvs: [/\bv(\d+\.\d+\.\d+)-\d+\.\d+\.\d+\b/g],
  'owasp-top10': [/\bA(?:0[1-9]|10):(\d{4})\b/g, /OWASP Top 10:(\d{4})/g],
  'owasp-api': [/\bAPI\d{1,2}:(\d{4})\b/g],
  'owasp-llm': [/\bLLM\d\d:(\d{4})\b/g],
  'owasp-agentic': [/\bASI\d\d:(\d{4})\b/g],
  'cwe-top25': [/\b(\d{4}) CWE Top 25/g, /CWE_TOP25_(\d{4})/g]
};

/* Every file of the product that could name an edition: read for the editions alone, and for nothing of how it works. */
const tracked = trackedPaths(ROOT).paths;
const sources = tracked.filter(file => /^(?:apps|packages|native|scripts|config)\//.test(file) && !/\/tests?\//.test(file) && file !== 'config/standards.json');
const texts = new Map(sources.map(file => [file, fs.readFileSync(path.join(ROOT, file), 'utf8')]));
const contentOf = file => (fs.existsSync(path.join(ROOT, file)) ? fs.readFileSync(path.join(ROOT, file)) : null);
const isDay = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) && new Date(value).toISOString().startsWith(value);
const isText = value => typeof value === 'string' && value.length > 0;

function problemsOf({ schemaVersion, about, owner, standards, ...rest }, code = texts) {
  const said = [];
  const ask = (holds, words) => { if (!holds) said.push(words); };
  ask(schemaVersion === 1 && isText(about) && isText(owner) && !Object.keys(rest).length, 'the file is not of the form that is known');
  ask(new Set(standards.map(({ id }) => id)).size === standards.length, 'a standard has two entries');
  for (const one of standards) {
    const { id, edition, released, source, checkedOn, licence, use, note, reviewEveryDays } = one;
    const missing = NEEDED.filter(key => !(key in one));
    const strange = Object.keys(one).filter(key => !NEEDED.includes(key) && !MAY_HAVE.includes(key));
    ask(!missing.length && !strange.length, `${id} lacks ${missing.join(', ') || 'nothing'} and has ${strange.join(', ') || 'nothing'} that is not known`);
    ask(/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(id) && isText(one.name) && isText(one.requalifyWhen) && USES.includes(use), `${id} does not say what it is, how it is used or when it is to be looked at anew`);
    ask(/^https:\/\//.test(source) && Number.isInteger(reviewEveryDays) && reviewEveryDays > 0, `${id} names no page, or not how often it is to be read`);
    ask(isDay(checkedOn) && (released === null || (isDay(released) && released <= checkedOn)), `${id} has a day that is none, or that comes before its release`);
    ask((isText(edition) && released !== null) || isText(note), `${id} leaves its edition or its day open and does not say why`);
    ask((edition === null || isText(edition)) && (licence === null || isText(licence)) && one.inUse !== edition, `${id} says something of its edition or licence that says nothing`);
    for (const { path: file, sha256, url } of one.files ?? []) {
      const bytes = contentOf(file);
      ask(bytes && createHash('sha256').update(bytes).digest('hex') === sha256, `${file} is not the copy that ${id} names`);
      ask(/^https:\/\//.test(url) && [url, sha256].every(what => String(contentOf(`${path.dirname(file)}/SOURCE.txt`)).includes(what)), `${path.dirname(file)}/SOURCE.txt does not say where ${path.basename(file)} is from`);
    }
    for (const { path: file, text } of one.statedIn ?? []) ask(isText(text) && String(code.get(file)).includes(text), `${file} no longer has ${text}, which ${id} rests on`);
    const allowed = [edition, one.inUse, ...(one.alsoReads ?? []), ...(one.historical ?? [])];
    for (const [file, text] of code) {
      for (const [whole, named] of (NAMED[id] ?? []).flatMap(form => [...text.matchAll(form)])) ask(allowed.includes(named), `${file} names ${whole}, an edition that the entry of ${id} does not have`);
    }
  }
  const copies = standards.flatMap(one => (one.files ?? []).map(file => file.path));
  const unknown = tracked.filter(file => file.startsWith(`${COPIES}/`) && file.endsWith('.json') && !copies.includes(file));
  ask(!unknown.length, `no entry has the digest of ${unknown.join(', ')}`);
  return said;
}

assert.deepEqual(problemsOf(registry), []);

/* What the code goes by is what is said to be in use. */
const of = id => registry.standards.find(one => one.id === id);
assert.equal(OWASP_EDITION, of('owasp-top10').edition, 'the mapping of the rules is of the edition that is current');
assert.deepEqual(Object.keys(CWE_TOP25).reverse(), [of('cwe-top25').edition, ...of('cwe-top25').historical], 'and so is the newest list of weaknesses, with those of before beside it');
assert.deepEqual(['1.4', '1.5', '1.6', '1.7', '2.0'].filter(edition => isCycloneDx({ bomFormat: 'CycloneDX', specVersion: edition })), [...of('cyclonedx').alsoReads, of('cyclonedx').edition], 'and what the page reads');
for (const id of Object.keys(NAMED)) assert(of(id), `${id} has an entry`);

/* ---- Each fault is caught, and age is none ----------------------------------------------------------------------- */
const changed = change => { const copy = structuredClone(registry); change(Object.fromEntries(copy.standards.map(one => [one.id, one])), copy); return problemsOf(copy); };
for (const [what, change, says] of [
  ['a copy that is another', ({ cyclonedx }) => { cyclonedx.files[0].sha256 = '0'.repeat(64); }, /bom-1\.7\.schema\.json is not the copy/],
  ['a copy that no entry has', ({ sarif }) => { delete sarif.files; }, /no entry has the digest of test\/schemas\/sarif-2\.1\.0/],
  ['an edition that the code does not have any more', ({ cyclonedx }) => { cyclonedx.statedIn[0].text = '"specVersion": "2.0"'; }, /dependencies\.rs no longer has "specVersion": "2\.0"/],
  ['an entry that moved on without the code', entries => { entries['owasp-top10'].edition = '2029'; }, /security-standards\.ts names .*2025, an edition/],
  ['an edition with neither a day nor a word why', ({ purl }) => { delete purl.note; }, /purl leaves its edition or its day open/],
  ['a field that nobody knows', ({ slsa }) => { slsa.level = 3; }, /slsa lacks nothing and has level/],
  ['a field that is not there', ({ slsa }) => { delete slsa.source; }, /slsa lacks source/],
  ['a day that is none', ({ cwe }) => { cwe.checkedOn = '2026-02-30'; }, /cwe has a day that is none/]
]) assert.match(changed(change).join('\n'), says, what);
assert.match(problemsOf(registry, new Map([...texts, ['scripts/made-up.js', 'specVersion: \'1.6\'']])).join('\n'), /^scripts\/made-up\.js names specVersion: '1\.6, an edition that the entry of cyclonedx does not have$/, 'an edition in the code that no entry has');
assert.deepEqual(changed(entries => { Object.values(entries).forEach(one => { one.checkedOn = '2099-01-01'; one.reviewEveryDays = 1; }); }), [], 'how long ago a page was read is nothing that this fails for');

console.log(`standards registry tests passed (${registry.standards.length} standards, ${sources.length} sources read for the editions they name)`);
