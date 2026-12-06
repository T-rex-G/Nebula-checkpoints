'use strict';

/*
 * The upload's choices, asked directly (features/workbench/upload-choices.ts):
 * the plan a file travels by under the deployment's limits, the words its
 * card is labelled with, the mode and transport chosen and let go when the
 * deployment withholds them, and the labels of the files queued read again
 * from what each was queued with. And the segmented controls they are made
 * with (components/segments.ts): one choice made, one stop for Tab, and the
 * arrow keys moving to the next choice that can be made.
 */

const assert = require('assert');
const { ROUTE_LABEL, transportPlan, routeLabel, createUploadChoices } = require('../apps/web/src/features/workbench/upload-choices.ts');
const { radioStep, selectSegment, settleSegment, segmentKey, installSegmentKeys } = require('../apps/web/src/components/segments.ts');
const appearance = require('../apps/web/src/features/shell/appearance.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const MB = 1048576;
const HOSTED = { nativePushMaxMb: 16, contentsMaxMb: 1 };
const SELF = { nativePushMaxMb: 64, contentsMaxMb: 40 };

check('a file travels by the plan its size and transport make under the deployment\'s limits', () => {
  assert.strictEqual(transportPlan(HOSTED, 'github', 10, 'auto').route, 'git-data');
  assert.strictEqual(transportPlan(HOSTED, 'github', 2 * MB, 'auto').route, 'git-push', 'over the Git Data limit, pushed');
  assert.strictEqual(transportPlan(HOSTED, 'github', 30 * MB, 'auto').route, 'lfs', 'over the push ceiling, by LFS');
  assert.strictEqual(transportPlan(SELF, 'github', 30 * MB, 'auto').route, 'git-data', 'the limits are the deployment\'s, not written here');
  assert.strictEqual(transportPlan(HOSTED, 'github', 10, 'lfs').route, 'lfs');
  assert.strictEqual(transportPlan(HOSTED, 'github', 16 * MB, 'git').route, 'git-push', 'the ceiling itself is pushed');
  const over = transportPlan(HOSTED, 'github', 16 * MB + 1, 'git');
  assert.deepStrictEqual([over.route, over.fallback && over.fallback.to], ['lfs', 'lfs']);
  assert.strictEqual(transportPlan(HOSTED, null, 10, 'lfs').route, 'lfs', 'no provider is GitHub');
  const elsewhere = transportPlan(HOSTED, 'gitlab', 10, 'lfs');
  assert.deepStrictEqual([elsewhere.route, elsewhere.fallback && elsewhere.fallback.to], ['git-data', 'git']);
  assert.ok(transportPlan(HOSTED, 'gitlab', 30 * MB, 'auto').refusal);
  assert.strictEqual(transportPlan({ nativePushMaxMb: '16', contentsMaxMb: '1' }, 'github', 2 * MB, 'auto').route, 'git-push', 'a limit sent as text is read as its number');
  for (const limits of [{}, { nativePushMaxMb: 16 }, { contentsMaxMb: 1 }, { nativePushMaxMb: null, contentsMaxMb: 1 }, { nativePushMaxMb: 0, contentsMaxMb: 1 }, { nativePushMaxMb: 16, contentsMaxMb: 'x' }]) {
    assert.throws(() => transportPlan(limits, 'github', 10, 'auto'), TypeError, `not planned under ${JSON.stringify(limits)}`);
  }
});

check('a queued file is labelled with its route, a swap named, and what is not known said so', () => {
  assert.deepStrictEqual(ROUTE_LABEL, { 'git-data': 'Git Data API', 'git-push': 'native git push', lfs: 'Git LFS \u2726' });
  assert.ok(Object.isFrozen(ROUTE_LABEL));
  const label = (limits, provider, size, transport) => routeLabel(() => transportPlan(limits, provider, size, transport));
  assert.strictEqual(label(HOSTED, 'github', 10, 'auto'), 'Git Data API');
  assert.strictEqual(label(HOSTED, 'github', 2 * MB, 'git'), 'native git push');
  assert.strictEqual(label(HOSTED, 'github', 10, 'lfs'), 'Git LFS \u2726');
  assert.strictEqual(label(HOSTED, 'github', 30 * MB, 'git'), 'Git LFS \u2726 \u2014 Git cannot carry this');
  assert.strictEqual(label(HOSTED, 'gitlab', 10, 'lfs'), 'Git Data API \u2014 Git LFS cannot carry this');
  assert.strictEqual(label(HOSTED, 'gitlab', 30 * MB, 'auto'), 'too large for this deployment');
  assert.strictEqual(label({}, 'github', 10, 'auto'), 'checking limits\u2026');
  assert.strictEqual(routeLabel(() => ({ route: 'contents', fallback: null, refusal: null })), 'contents', 'a route without a name is said as itself');
});

function choices(limits = HOSTED, provider = 'github', queued = []) {
  const painted = [];
  const made = createUploadChoices({ paint: (control, value) => painted.push([control, value]), limits: () => limits, provider: () => provider, queued: () => queued });
  return { made, painted };
}

check('the mode and transport chosen are the ones held, and shown', () => {
  const { made, painted } = choices();
  assert.deepStrictEqual([made.mode(), made.transport()], ['single', 'auto'], 'a commit for each file, by size, until chosen');
  made.chooseMode('batch');
  made.chooseTransport('lfs');
  assert.deepStrictEqual([made.mode(), made.transport()], ['batch', 'lfs']);
  made.chooseMode('single');
  made.chooseTransport('git');
  assert.deepStrictEqual([made.mode(), made.transport()], ['single', 'git']);
  made.chooseMode('both');
  made.chooseTransport('LFS');
  assert.deepStrictEqual([made.mode(), made.transport()], ['single', 'lfs'], 'what is not a mode is a commit for each file; a transport is read as the plan reads it');
  made.chooseTransport('carrier pigeon');
  assert.strictEqual(made.transport(), 'auto');
  assert.deepStrictEqual(painted, [['mode', 'batch'], ['transport', 'lfs'], ['mode', 'single'], ['transport', 'git'], ['mode', 'single'], ['transport', 'lfs'], ['transport', 'auto']]);
  assert.strictEqual(made.plan(30 * MB, 'auto').route, 'lfs');
  assert.strictEqual(made.label(30 * MB, 'auto'), 'Git LFS \u2726');
});

check('a plan and a label are made under the limits and the account as they are when asked', () => {
  let limits = {};
  let provider = 'github';
  const made = createUploadChoices({ paint: () => {}, limits: () => limits, provider: () => provider, queued: () => [] });
  assert.strictEqual(made.label(10, 'lfs'), 'checking limits\u2026');
  limits = HOSTED;
  assert.strictEqual(made.label(10, 'lfs'), 'Git LFS \u2726');
  provider = 'gitlab';
  assert.strictEqual(made.label(10, 'lfs'), 'Git Data API \u2014 Git LFS cannot carry this');
});

check('the files queued are labelled again from what each was queued with, not from the control', () => {
  let limits = {};
  const queued = [
    { dataset: { size: String(30 * MB), transport: 'git' }, textContent: 'checking limits\u2026' },
    { dataset: { size: String(30 * MB) }, textContent: 'checking limits\u2026' },
    { dataset: { size: 'x', transport: 'lfs' }, textContent: 'kept' },
    { dataset: { transport: 'lfs' }, textContent: 'kept too' }
  ];
  const made = createUploadChoices({ paint: () => {}, limits: () => limits, provider: () => 'github', queued: () => queued });
  made.chooseTransport('lfs');
  made.relabel();
  assert.deepStrictEqual(queued.map(q => q.textContent), ['checking limits\u2026', 'checking limits\u2026', 'kept', 'kept too'], 'still not known');
  limits = HOSTED;
  made.relabel();
  assert.deepStrictEqual(queued.map(q => q.textContent), ['Git LFS \u2726 \u2014 Git cannot carry this', 'Git LFS \u2726', 'kept', 'kept too'],
    'each as it was queued -- a file queued without a transport by size -- and one without a size left as it is');
});

check('a choice the deployment withholds is let go for the one always offered, and only then', () => {
  const { made, painted } = choices();
  made.offered({ batch: false, lfs: false });
  assert.deepStrictEqual(painted, [], 'nothing withheld was chosen');
  made.chooseMode('batch');
  made.chooseTransport('lfs');
  painted.length = 0;
  made.offered({ batch: true, lfs: true });
  made.offered({});
  assert.deepStrictEqual([made.mode(), made.transport(), painted], ['batch', 'lfs', []], 'offered, or not said, is kept');
  made.offered({ batch: false });
  assert.deepStrictEqual([made.mode(), made.transport()], ['single', 'lfs'], 'one withheld lets go of that one only');
  made.offered({ lfs: false });
  assert.deepStrictEqual([made.mode(), made.transport()], ['single', 'auto']);
  assert.deepStrictEqual(painted, [['mode', 'single'], ['transport', 'auto']]);
  made.chooseTransport('git');
  made.offered({ lfs: false });
  assert.strictEqual(made.transport(), 'git', 'Git is not let go when LFS is withheld');
});

/* ---------- the segmented control ---------- */

/* A radio group of choices, enough of the document for the keys: focus, press and withholding. */
function group(values, { checked = 0, withheld = [], groupWithheld = false, radio = true } = {}) {
  const log = [];
  const root = { dataset: groupWithheld ? { capabilityBlocked: 'true' } : {}, parentElement: null, role: 'radiogroup' };
  const choices = values.map((value, index) => {
    const attributes = { 'aria-checked': String(index === checked) };
    const choice = {
      value, tabIndex: 0, classes: new Set(index === checked ? ['active'] : []),
      dataset: { v: value, ...(withheld.includes(value) ? { capabilityBlocked: 'true' } : {}) },
      parentElement: root,
      classList: { toggle: (name, on) => (on ? choice.classes.add(name) : choice.classes.delete(name)) },
      setAttribute: (name, v) => { attributes[name] = v; },
      getAttribute: name => (name in attributes ? attributes[name] : null),
      closest: selector => {
        if (selector === '.seg-btn') return choice;
        if (selector === '.seg[role="radiogroup"] .seg-btn') return radio ? choice : null;
        return selector === '.seg[role="radiogroup"]' && radio ? root : null;
      },
      focus: () => log.push(['focus', value]),
      click: () => log.push(['click', value]),
      attributes
    };
    return choice;
  });
  root.querySelectorAll = selector => (selector === '.seg-btn' ? choices : []);
  root.closest = () => null;
  return { root, choices, log };
}
const state = g => g.choices.map(c => [c.value, c.attributes['aria-checked'], c.classes.has('active'), c.tabIndex]);

check('the arrow keys step on and back, and nothing else does', () => {
  assert.deepStrictEqual(['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp', 'Enter', ' ', 'Tab', 'Home', 'End'].map(radioStep), [1, 1, -1, -1, 0, 0, 0, 0, 0]);
  assert.strictEqual(appearance.radioStep, radioStep, 'the appearance settings step as the segmented controls do');
});

check('one choice is made, checked and the group\'s one stop for Tab', () => {
  const g = group(['auto', 'git', 'lfs']);
  selectSegment(g.root, choice => choice.dataset.v === 'git');
  assert.deepStrictEqual(state(g), [['auto', 'false', false, -1], ['git', 'true', true, 0], ['lfs', 'false', false, -1]]);
  selectSegment(g.root, (choice, index) => index === 2);
  assert.deepStrictEqual(state(g), [['auto', 'false', false, -1], ['git', 'false', false, -1], ['lfs', 'true', true, 0]]);
  selectSegment(g.root, () => false);
  assert.deepStrictEqual(state(g), [['auto', 'false', false, 0], ['git', 'false', false, -1], ['lfs', 'false', false, -1]], 'with none made, the first is still reached');
  selectSegment(g.root, (choice, index) => index !== 1);
  assert.deepStrictEqual(state(g).map(c => c[3]), [0, -1, -1], 'one stop, the first chosen, however many are');
  selectSegment(null, () => true);
  const drawn = group(['open', 'closed', 'all'], { checked: 1 });
  settleSegment(drawn.root);
  assert.deepStrictEqual(state(drawn), [['open', 'false', false, -1], ['closed', 'true', true, 0], ['all', 'false', false, -1]], 'as first drawn: the checked choice is the stop');
});

check('an arrow key moves to the next choice that can be made, round, and makes it', () => {
  const g = group(['auto', 'git', 'lfs']);
  assert.strictEqual(segmentKey(g.choices[0], 'ArrowRight'), true);
  assert.strictEqual(segmentKey(g.choices[2], 'ArrowDown'), true);
  assert.strictEqual(segmentKey(g.choices[0], 'ArrowLeft'), true);
  assert.strictEqual(segmentKey(g.choices[1], 'ArrowUp'), true);
  assert.deepStrictEqual(g.log, [['focus', 'git'], ['click', 'git'], ['focus', 'auto'], ['click', 'auto'], ['focus', 'lfs'], ['click', 'lfs'], ['focus', 'auto'], ['click', 'auto']]);
  g.log.length = 0;
  for (const key of ['Enter', ' ', 'Tab', 'a', 'Home']) assert.strictEqual(segmentKey(g.choices[0], key), false, key);
  assert.strictEqual(segmentKey(null, 'ArrowRight'), false);
  assert.strictEqual(segmentKey({}, 'ArrowRight'), false, 'not an element');
  assert.strictEqual(segmentKey({ closest: () => null }, 'ArrowRight'), false, 'not a choice in a radio group');
  const plain = group(['a', 'b'], { radio: false });
  assert.strictEqual(segmentKey(plain.choices[0], 'ArrowRight'), false, 'a row of buttons that is not a radio group keeps its keys');
  assert.deepStrictEqual(plain.log, []);
  assert.deepStrictEqual(g.log, []);
});

check('a choice the deployment withholds is passed over, and a group withheld whole is left as it is', () => {
  const g = group(['auto', 'git', 'lfs'], { withheld: ['lfs'] });
  segmentKey(g.choices[1], 'ArrowRight');
  segmentKey(g.choices[0], 'ArrowLeft');
  assert.deepStrictEqual(g.log, [['focus', 'auto'], ['click', 'auto'], ['focus', 'git'], ['click', 'git']]);
  const whole = group(['single', 'batch'], { groupWithheld: true });
  assert.strictEqual(segmentKey(whole.choices[0], 'ArrowRight'), true, 'the key is still the group\'s: the page does not scroll');
  assert.deepStrictEqual(whole.log, []);
  const alone = group(['auto', 'git'], { withheld: ['git'] });
  assert.strictEqual(segmentKey(alone.choices[0], 'ArrowRight'), true);
  assert.deepStrictEqual(alone.log, [], 'the only choice left is the one made: nothing pressed again');
});

check('the document answers the arrow keys for every group, and leaves a key with a modifier alone', () => {
  let run = null;
  installSegmentKeys({ addEventListener: (type, handler) => { assert.strictEqual(type, 'keydown'); run = handler; } });
  const g = group(['open', 'closed', 'all']);
  const press = (key, extra = {}) => {
    let prevented = false;
    run({ target: g.choices[0], key, altKey: false, ctrlKey: false, metaKey: false, ...extra, preventDefault: () => { prevented = true; } });
    return prevented;
  };
  assert.strictEqual(press('ArrowRight'), true);
  assert.deepStrictEqual(g.log, [['focus', 'closed'], ['click', 'closed']]);
  g.log.length = 0;
  assert.deepStrictEqual([press('ArrowRight', { altKey: true }), press('ArrowRight', { ctrlKey: true }), press('ArrowRight', { metaKey: true }), press('Enter')], [false, false, false, false]);
  assert.deepStrictEqual(g.log, []);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page upload choices: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
