'use strict';

/*
 * What each credential rule means to a reader
 * (apps/api/src/modules/quasar/domain/rule-narration.ts). The engine writes
 * these sentences beside a finding, so every rule a scan runs has one, and no
 * sentence is kept for a rule that does not exist.
 */

const assert = require('assert');

const { RULES: GATE_RULES } = require('../apps/api/src/platform/release/secret-scanner.ts');
const { EXPOSURE_RULES, PATH_RULES, RULE_NARRATION } = require('../apps/api/src/modules/quasar/domain.ts');

/*
 * Every rule a scan actually runs: the gate's, the scan's own, and the rules
 * that recognise a file by its name. A narration table checked against only
 * the shared gate rules would let the scan's own rules -- the ones whose
 * wording matters most, because they are the ones a reader has never seen
 * before -- ship with no sentence at all.
 */
const RULES = Object.freeze([...GATE_RULES, ...EXPOSURE_RULES, ...PATH_RULES]);
assert(RULES.length >= 70, 'the rule set must be non-trivial for this to mean anything');

for (const { rule } of RULES) {
  const narration = Object.hasOwn(RULE_NARRATION, rule) ? RULE_NARRATION[rule] : null;
  assert(narration, `no narration for rule: ${rule}`);
  /*
   * The consequence first, in the reader's terms. "A GitHub personal access
   * token" is what it is; "anyone holding this can act as you on GitHub" is
   * what it means, and only the second tells somebody whether to stop what
   * they are doing.
   */
  assert(narration.consequence.length > 40, `${rule}: the consequence must be a sentence`);
  assert(narration.action.length > 20, `${rule}: a reader must be told what to do`);
  assert.match(narration.severity, /^(critical|serious|warning)$/, rule);
}

/*
 * And the table has no entries for rules that do not exist. An orphan entry
 * is a sentence nobody will ever read and, worse, a sentence a reviewer will
 * assume is reachable.
 */
const ruleNames = new Set(RULES.map(entry => entry.rule));
const declared = Object.keys(RULE_NARRATION);
assert.strictEqual(declared.length, RULES.length, `the table must have one entry per rule: ${declared.join(', ')}`);
assert.deepStrictEqual(declared.filter(name => !ruleNames.has(name)), [], 'the table must not describe a rule that does not exist');

console.log(`exposure narration tests passed (${RULES.length} rules)`);
