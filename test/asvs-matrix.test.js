'use strict';

/*
 * config/asvs-5.0.0.json, how the product stands against OWASP's standard for applications: that it says something of every
 * requirement, once, and nothing without what it rests on. Whether a named test shows what its row says is not seen here:
 * each was opened and read when its row was written, by whoever wrote it, and has to be again when either changes.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const matrix = require('../config/asvs-5.0.0.json');

const ROOT = path.join(__dirname, '..');
const KEYS = ['id', 'level', 'applies', 'control', 'test', 'state', 'reason'];
const STATES = ['met', 'partly', 'not_met', 'not_applicable', 'not_known'];
/* The sections of edition 5.0.0, with how many requirements each has: numbers run without a gap. */
const SECTIONS = {
  1: [2, 10, 12, 3, 3], 2: [3, 3, 5, 2], 3: [1, 3, 5, 8, 8, 1, 5], 4: [5, 5, 2, 4], 5: [1, 6, 3, 3], 6: [3, 12, 8, 6, 8, 4, 2, 4], 7: [3, 4, 2, 5, 3, 2],
  8: [4, 4, 3, 2], 9: [3, 4], 10: [2, 3, 5, 16, 5, 2, 3], 11: [4, 5, 5, 4, 2, 2, 2], 12: [5, 2, 5], 13: [4, 6, 4, 7], 14: [2, 8, 3], 15: [5, 5, 7, 4], 16: [1, 5, 4, 3, 4], 17: [2, 8, 2]
};
const EVERY = Object.entries(SECTIONS).flatMap(([chapter, sizes]) => sizes.flatMap((size, at) => Array.from({ length: size }, (_, n) => `v5.0.0-${chapter}.${at + 1}.${n + 1}`)));
const LISTS = [['API', 1, '2023'], ['LLM', 2, '2026'], ['ASI', 2, '2026']];
const isText = value => typeof value === 'string' && value.trim().length > 0;
const isThere = file => isText(file) && !file.includes('..') && /^(?:test|native)\/.*\.(?:js|rs)$/.test(file) && fs.existsSync(path.join(ROOT, file));

function problemsOf({ edition, requirements, otherLists, agentControlStandard }) {
  const said = [];
  const ask = (holds, words) => { if (!holds) said.push(words); };
  ask(edition === '5.0.0' && requirements.map(({ id }) => id).join() === EVERY.join(), 'not every requirement is there once and in its order');
  for (const row of requirements) {
    const { id, level, applies, control, test, state, reason } = row;
    ask(Object.keys(row).join() === KEYS.join() && STATES.includes(state), `${id} has another form`);
    ask([1, 2, 3, null].includes(level), `${id} has a level that is none`);
    ask(test === null || isThere(test), `${id} names ${test}, which is not there`);
    ask(state === 'not_applicable' ? applies === false : applies === true || (state === 'not_known' && applies === null), `${id} is ${state} and says otherwise whether it applies`);
    ask(['met', 'partly'].includes(state) ? isText(control) : control === null && test === null, `${id} is ${state} and says otherwise what there is`);
    ask(state === 'met' ? isThere(test) && (reason === null || isText(reason)) : isText(reason), `${id} is ${state} and does not say why`);
  }
  const ids = LISTS.flatMap(([list, width, year]) => Array.from({ length: 10 }, (_, n) => `${list}${String(n + 1).padStart(width, '0')}:${year}`));
  ask(otherLists.risks.map(({ id }) => id).join() === ids.join(), 'a risk of the other lists is missing, or has no year');
  for (const { id, name, applies, rows, reason } of otherLists.risks) {
    ask(isText(name) && isText(reason) && rows.every(row => EVERY.includes(row)) && applies === rows.length > 0, `${id} does not say what answers it, or why nothing has to`);
  }
  ask(isText(agentControlStandard.version) && agentControlStandard.adopted === false && isText(agentControlStandard.why), 'the Agent Control Standard is said to be adopted, or nothing says why not');
  return said;
}

assert.equal(EVERY.length, 345);
assert.deepEqual(problemsOf(matrix), []);
assert.deepEqual([1, 2, 3].map(level => matrix.requirements.filter(row => row.level === level).length), [70, 183, 92], 'as many of each level as the edition has');

/* ---- Each fault is caught ---------------------------------------------------------------------------------------- */
const changed = change => { const copy = structuredClone(matrix); change(copy.requirements, copy); return problemsOf(copy).join('\n'); };
const first = state => rows => rows.find(row => row.state === state);
for (const [what, change, says] of [
  ['a row that is gone', rows => { rows.pop(); }, /not every requirement/],
  ['a row that is there twice', rows => { rows.splice(3, 0, rows[3]); }, /not every requirement/],
  ['an id without its edition', rows => { rows[0].id = '1.1.1'; }, /not every requirement/],
  ['met without a test', rows => { first('met')(rows).test = null; }, /is met and does not say why/],
  ['met by a test that is not there', rows => { first('met')(rows).test = 'test/made-up.test.js'; }, /names test\/made-up\.test\.js, which is not there/],
  ['partly without what is missing', rows => { first('partly')(rows).reason = ' '; }, /is partly and does not say why/],
  ['not applicable without a reason', rows => { first('not_applicable')(rows).reason = null; }, /is not_applicable and does not say why/],
  ['not applicable, and it applies', rows => { first('not_applicable')(rows).applies = true; }, /says otherwise whether it applies/],
  ['not met, with a control', rows => { first('not_met')(rows).control = 'something'; }, /says otherwise what there is/],
  ['a state that nobody knows', rows => { rows[0].state = 'certified'; }, /has another form/],
  ['a risk without its year', (_, { otherLists }) => { otherLists.risks[10].id = 'LLM01'; }, /has no year/]
]) assert.match(changed(change), says, what);

/* ---- What the roadmap says of it is counted here: each five figures with the number of rows that they are of -------------- */
const told = (rows, figures) => {
  const [met, partly, notMet, not, unknown] = STATES.map(state => figures.filter(row => row.state === state).length);
  return `${rows}${met} are met, ${partly} in part, ${notMet} not met, ${not} do not apply and ${unknown} are not known.`;
};
const upTo2 = matrix.requirements.filter(({ level }) => level <= 2);
const roadmap = fs.readFileSync(path.join(ROOT, 'docs/current/ROADMAP.md'), 'utf8').replace(/\s+/g, ' ');
for (const said of [told(`Of the ${upTo2.length} requirements of ASVS up to level 2, which is the aim, `, upTo2), told(`Of all ${matrix.requirements.length}, level 3 with them, `, matrix.requirements)]) {
  assert(roadmap.includes(said), `the roadmap does not say: ${said}`);
}

const count = state => upTo2.filter(row => row.state === state).length;
console.log(`asvs matrix tests passed (345 requirements; of the ${upTo2.length} up to level 2: ${STATES.map(state => `${count(state)} ${state}`).join(', ')})`);
