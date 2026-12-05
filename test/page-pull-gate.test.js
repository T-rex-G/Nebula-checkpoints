'use strict';

/*
 * A pull request's audit gate, asked directly
 * (features/workbench/pull-gate.ts): every state the gate can be in, drawn
 * with its chip, its words, the reasons it holds, what each active policy
 * does with it, and the offer to audit the head where that is the cure --
 * all of it as text -- and the gate read for the pull request last opened,
 * in its repository, drawn only while its place is on the page, nothing
 * shown to a reader it refuses.
 */

const assert = require('assert');
const { createDocument } = require('./helpers/markup-dom');
const { GATE_REASON, GATE_EFFECT, renderPullGate, createPullGate } = require('../apps/web/src/features/workbench/pull-gate.ts');
const { GATE_REASONS } = require('../apps/api/src/modules/uranus/application/merge-gate.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);
const tick = () => new Promise(resolve => setTimeout(resolve, 0));

const PULL = { number: 7, head: 'feat/<x>', base: 'main<b>' };

function draw(answer, { known = true, pull = PULL } = {}) {
  const doc = createDocument();
  const host = doc.createElement('div');
  host.hidden = true;
  doc.body.appendChild(host);
  const audits = [];
  renderPullGate(doc, host, pull, answer, {
    ago: date => `ago(${date})`,
    moment: date => `moment(${date})`,
    branchKnown: name => (audits.push(['known?', name]), known),
    audit: head => audits.push(['audit', head])
  });
  const chip = host.querySelector('.pr-gate-chip');
  const lines = host.querySelectorAll('p').map(p => [p.className, p.textContent]);
  return { doc, host, chip: chip.textContent, tone: chip.dataset.tone, state: host.dataset.state, lines, audits, button: host.querySelector('button') };
}
const current = (gate = {}, extra = {}) => ({ available: true, gate: { state: 'current', blocking: [], grade: 'B<i>', auditedAt: 'T', commitSha: 'abcdef1234', open: {}, base: 'present', ...gate }, pull: { headSha: '1234567890' }, enforcement: { available: true, policies: [] }, ...extra });

check('the gate names exactly the reasons the audit gives for holding a merge', () => {
  assert.deepStrictEqual(Object.keys(GATE_REASON), [...GATE_REASONS]);
  assert.ok(Object.isFrozen(GATE_REASON) && Object.isFrozen(GATE_EFFECT));
  const said = reason => GATE_REASON[reason]({ exploited: 1, overdue: 1, introduced: 1 });
  assert.deepStrictEqual(GATE_REASONS.map(said), ['An open confirmed critical finding', 'Open confirmed serious findings', 'A dependency exploited in the wild, in code that ships', 'A credential in the code', '1 finding past its deadline', '1 serious or critical finding not on the base branch']);
  const many = GATE_REASON;
  assert.deepStrictEqual([many.exploited({ exploited: 3 }), many.overdue({ overdue: 2 }), many.introduced({ introduced: 4 })], ['3 dependencies exploited in the wild, in code that ships', '2 findings past their deadline', '4 serious or critical findings not on the base branch']);
  assert.deepStrictEqual(['block', 'warn', 'audit'].map(GATE_EFFECT.deny), ['refuses this merge', 'warns against this merge and records it', 'records that it would refuse this merge']);
  assert.deepStrictEqual(['block', 'warn', 'audit'].map(GATE_EFFECT['require-approval']), ['holds this merge for approval', 'warns that this merge needs approval', 'records that this merge would need approval']);
  assert.strictEqual(GATE_EFFECT.allow('block'), 'allows this merge');
});

check('a current audit that holds says how many reasons, each one, the grade and what is open', () => {
  const held = draw(current({ blocking: ['critical', 'overdue', 'unknown-reason'], overdue: 2, open: { critical: 1, serious: 0, warning: 3 } }));
  assert.deepStrictEqual([held.chip, held.tone, held.state], ['3 reasons to hold', 'critical', 'hold']);
  assert.strictEqual(held.host.querySelector('.pr-gate-title').textContent, 'Audit gate');
  assert.deepStrictEqual(held.host.querySelectorAll('.pr-gate-reasons li').map(li => li.textContent), ['An open confirmed critical finding', '2 findings past their deadline'], 'a reason the page has no words for is left out');
  const facts = held.host.querySelector('p');
  assert.strictEqual(facts.textContent, 'Grade B<i> \u00b7 audited ago(T) at abcdef1 \u00b7 1 critical, 3 warning open', 'as text');
  const when = facts.querySelector('time');
  assert.deepStrictEqual([when.getAttribute('datetime'), when.title], ['T', 'moment(T)']);
  assert.strictEqual(facts.querySelector('code').className, 'pr-gate-sha');
  assert.strictEqual(held.host.hidden, false);
  const one = draw(current({ blocking: ['secret'] }));
  assert.strictEqual(one.chip, '1 reason to hold');
  const pass = draw(current({ base: 'missing' }));
  assert.deepStrictEqual([pass.chip, pass.tone, pass.state], ['Passes', 'good', 'pass']);
  assert.strictEqual(pass.lines[0][1], 'Grade B<i> \u00b7 audited ago(T) at abcdef1 \u00b7 nothing open \u00b7 main<b> not audited, so nothing is compared with it');
  assert.strictEqual(pass.host.querySelector('.pr-gate-reasons'), null);
  const partial = draw(current({ complete: false }));
  assert.deepStrictEqual(partial.lines.pop(), ['pr-gate-line pr-gate-muted', 'Part of this audit could not be completed, so there may be more than this.']);
  assert.strictEqual(pass.button, null, 'a current audit offers no audit');
});

check('a head not audited, audited behind, or audited incompletely says so, and offers to audit it where the branch is here', () => {
  const missing = draw(current({ state: 'missing' }));
  assert.deepStrictEqual([missing.chip, missing.state, missing.tone], ['Not audited', 'missing', 'pending']);
  assert.strictEqual(missing.lines[0][1], 'You have not audited feat/<x>. Audit it before merging, so the merge is judged by what it brings in.');
  assert.strictEqual(missing.button.textContent, 'Audit this head');
  assert.strictEqual(missing.button.type, 'button');
  missing.button.click();
  assert.deepStrictEqual(missing.audits, [['known?', 'feat/<x>'], ['audit', 'feat/<x>']]);
  const fork = draw(current({ state: 'missing' }, { pull: { fork: true } }));
  assert.strictEqual(fork.lines[0][1], 'This pull request comes from a fork, so no audit of this repository describes its head.');
  assert.strictEqual(fork.button, null, 'a fork\'s head cannot be audited here');
  const stale = draw(current({ state: 'stale', commitSha: '1111111999' }, { pull: { headSha: '2222222999' } }));
  assert.deepStrictEqual([stale.chip, stale.state], ['Audit is behind the head', 'stale']);
  assert.strictEqual(stale.lines[0][1], 'Your latest audit of feat/<x> is of 1111111; the head is now 2222222. Audit it again before merging.');
  assert.ok(stale.button);
  const elsewhere = draw(current({ state: 'stale' }), { known: false });
  assert.strictEqual(elsewhere.button, null, 'a head with no branch here is not offered');
  const unrecorded = draw(current({ state: 'unavailable', complete: false, evidence: 'unrecorded', commitSha: 'abcdef1234' }));
  assert.deepStrictEqual([unrecorded.chip, unrecorded.state], ['Audit incomplete', 'incomplete']);
  assert.strictEqual(unrecorded.lines[0][1], 'Your audit of feat/<x> at abcdef1 was kept before audits recorded how complete they were. Audit it again so the gate can judge it; until then the merge waits on an approval.');
  assert.ok(unrecorded.button, 'an audit kept before completeness was recorded is cured by auditing again');
  const gap = draw(current({ state: 'unavailable', complete: false, evidence: 'recorded', commitSha: 'abcdef1234' }));
  assert.strictEqual(gap.lines[0][1], 'Part of your audit of feat/<x> at abcdef1 could not be completed: some files, findings or dependency answers are missing. The gate cannot clear this head on its own, so the merge waits on an approval.');
  assert.strictEqual(gap.button, null, 'a recorded gap waits on an approval');
});

check('a gate not read, a server with no history and audits that cannot be read are said, with nothing offered', () => {
  const unread = draw(null);
  assert.deepStrictEqual([unread.chip, unread.state, unread.tone], ['Not read', 'unavailable', 'pending']);
  assert.deepStrictEqual(unread.lines, [['pr-gate-line', 'The audit gate could not be read just now. The merge is still judged by any active policy when it runs.']]);
  const none = draw({ available: false });
  assert.deepStrictEqual([none.chip, none.lines], ['No history', [['pr-gate-line', 'This server keeps no audit history, so there is no audit of this head to judge it by.']]]);
  const lost = draw(current({ state: 'unavailable' }));
  assert.deepStrictEqual([lost.chip, lost.lines[0][1]], ['Not read', 'The kept audits could not be read just now.']);
  for (const quiet of [unread, none, lost]) assert.strictEqual(quiet.button, null);
});

check('each active policy says what it does with the gate, and a held gate with none says which template would', () => {
  const acting = draw(current({ blocking: ['critical'] }, { enforcement: { available: true, policies: [
    { policyKey: 'merge-gate', mode: 'block', effect: 'deny', rules: [{}, { description: 'Hold <criticals>' }] },
    { policyKey: 'reviews', mode: 'warn', effect: 'require-approval', rules: [] },
    { policyKey: 'open', mode: 'block', effect: 'allow', rules: [] },
    { policyKey: 'odd', mode: 'audit', effect: 'mystery', rules: [] }
  ] } }));
  const policies = acting.host.querySelectorAll('.pr-gate-policy');
  assert.deepStrictEqual(policies.map(p => p.textContent), [
    'Policy merge-gate (block) refuses this merge: Hold <criticals>',
    'Policy reviews (warn) warns that this merge needs approval.',
    'Policy odd (audit) allows this merge.'
  ], 'one that allows is not said; one the page has no words for is said as allowing');
  assert.deepStrictEqual(policies.map(p => [p.dataset.mode, p.dataset.effect]), [['block', 'deny'], ['warn', 'require-approval'], ['audit', 'mystery']]);
  for (const gate of [{ blocking: ['critical'] }, { state: 'missing' }, { state: 'stale' }, { state: 'unavailable', complete: false }]) {
    const quiet = draw(current(gate));
    assert.deepStrictEqual(quiet.lines.pop(), ['pr-gate-line pr-gate-muted', 'No active policy acts on the gate yet. The Audit merge gate template in Governance does.']);
  }
  for (const [gate, extra] of [[{}, {}], [{ blocking: ['critical'] }, { enforcement: { available: false } }], [{ state: 'unavailable' }, {}]]) {
    const plain = draw(current(gate, extra));
    assert.ok(!plain.lines.some(line => /No active policy/.test(line[1])), JSON.stringify(gate));
  }
});

check('a reason or an effect named as something every object has is not taken for one the page has words for', () => {
  const odd = draw(current({ blocking: ['toString', 'constructor', '__proto__', 'secret'] }, { enforcement: { available: true, policies: [
    { policyKey: 'p', mode: 'block', effect: 'toString', rules: [] },
    { policyKey: 'q', mode: 'warn', effect: 'constructor', rules: [] }
  ] } }));
  assert.deepStrictEqual(odd.host.querySelectorAll('.pr-gate-reasons li').map(li => li.textContent), ['A credential in the code']);
  assert.deepStrictEqual(odd.host.querySelectorAll('.pr-gate-policy').map(p => p.textContent), ['Policy p (block) allows this merge.', 'Policy q (warn) allows this merge.']);
});

check('the gate drawn again replaces what was there', () => {
  const doc = createDocument();
  const host = doc.createElement('div');
  const drawing = { ago: String, moment: String, branchKnown: () => true, audit() {} };
  renderPullGate(doc, host, PULL, current({ blocking: ['critical'] }), drawing);
  renderPullGate(doc, host, PULL, null, drawing);
  assert.strictEqual(host.querySelectorAll('.pr-gate-head').length, 1);
  assert.strictEqual(host.querySelector('.pr-gate-chip').textContent, 'Not read');
});

/* ---------- reading the gate ---------- */

function reader({ offered = true, answer = () => current() } = {}) {
  const doc = createDocument();
  const box = doc.createElement('div');
  box.innerHTML = '<div id="prGate" hidden></div>';
  doc.body.appendChild(box);
  const log = [];
  const at = { where: 'sandbox/demo' };
  const gate = createPullGate({
    offered: () => offered,
    where: () => at.where,
    read: async (where, number) => {
      log.push(['read', where, number]);
      const value = await answer(number);
      if (value instanceof Error) throw value;
      return value;
    },
    draw: (host, pull, drawn) => log.push(['draw', pull.number, drawn === null ? null : drawn.gate.state, host === box.querySelector('#prGate')])
  });
  return { doc, box, gate, log, at };
}
const holder = () => { const h = {}; h.promise = new Promise(resolve => { h.release = resolve; }); return h; };

check('the gate is read for the pull request and drawn into its detail, where the code audit is offered', async () => {
  const r = reader();
  await r.gate.paint({ number: 7 }, r.box);
  assert.deepStrictEqual(r.log, [['read', 'sandbox/demo', 7], ['draw', 7, 'current', true]]);
  const off = reader({ offered: false });
  await off.gate.paint({ number: 7 }, off.box);
  assert.deepStrictEqual(off.log, [], 'not offered, not asked');
  const noPlace = reader();
  await noPlace.gate.paint({ number: 7 }, noPlace.doc.createElement('div'));
  assert.deepStrictEqual(noPlace.log, [], 'a detail with no place for the gate asks nothing');
});

check('a gate that cannot be read is said so, and a reader it refuses is shown nothing', async () => {
  const failed = reader({ answer: () => new Error('down') });
  await failed.gate.paint({ number: 7 }, failed.box);
  assert.deepStrictEqual(failed.log.pop(), ['draw', 7, null, true]);
  const refused = reader({ answer: () => Object.assign(new Error('Forbidden'), { status: 403 }) });
  await refused.gate.paint({ number: 7 }, refused.box);
  assert.deepStrictEqual(refused.log.filter(entry => entry[0] === 'draw'), []);
});

check('a gate on its way when another is asked for, when its detail is gone, or for a repository left is drawn nowhere', async () => {
  const first = holder();
  const r = reader({ answer: number => (number === 1 ? first.promise : current({ state: 'missing' })) });
  const one = r.gate.paint({ number: 1 }, r.box);
  await r.gate.paint({ number: 2 }, r.box);
  first.release(current());
  await one;
  assert.deepStrictEqual(r.log.filter(entry => entry[0] === 'draw'), [['draw', 2, 'missing', true]]);
  const failing = holder();
  const f = reader({ answer: number => (number === 1 ? failing.promise : current()) });
  const failed = f.gate.paint({ number: 1 }, f.box);
  await f.gate.paint({ number: 2 }, f.box);
  failing.release(new Error('late'));
  await failed;
  assert.deepStrictEqual(f.log.filter(entry => entry[0] === 'draw').map(entry => entry[1]), [2], 'nor its failure');
  for (const [name, leave, value] of [
    ['its detail gone', r2 => r2.box.querySelector('#prGate').parent.childNodes.splice(0), current()],
    ['its detail gone, failing', r2 => r2.box.querySelector('#prGate').parent.childNodes.splice(0), new Error('late')],
    ['a repository left', r2 => { r2.at.where = 'sandbox/other'; }, current()]
  ]) {
    const late = holder();
    const r2 = reader({ answer: () => late.promise });
    const host = r2.box.querySelector('#prGate');
    const painting = r2.gate.paint({ number: 3 }, r2.box);
    leave(r2);
    if (name.startsWith('its detail gone')) host.parent = null;
    late.release(value);
    await painting;
    await tick();
    assert.deepStrictEqual(r2.log.filter(entry => entry[0] === 'draw'), [], name);
  }
});

check('the gate shown is read again as the pull requests are shown again, and drawn anew', async () => {
  let said = 'missing';
  const r = reader({ answer: () => current({ state: said }) });
  await r.gate.refresh();
  assert.deepStrictEqual(r.log, [], 'nothing painted, nothing read');
  await r.gate.paint({ number: 7 }, r.box);
  said = 'current';
  await r.gate.refresh();
  assert.deepStrictEqual(r.log, [['read', 'sandbox/demo', 7], ['draw', 7, 'missing', true], ['read', 'sandbox/demo', 7], ['draw', 7, 'current', true]]);
  const failing = reader({ answer: () => (said === 'down' ? new Error('down') : current()) });
  await failing.gate.paint({ number: 4 }, failing.box);
  said = 'down';
  await failing.gate.refresh();
  assert.deepStrictEqual(failing.log.pop(), ['draw', 4, null, true], 'a gate that cannot be read again says so');
  const off = reader();
  await off.gate.paint({ number: 7 }, off.box);
  const before = off.log.length;
  off.gate.refresh();
  off.gate.paint({ number: 8 }, off.box);
  await tick(); await tick();
  assert.deepStrictEqual(off.log.slice(before).filter(entry => entry[0] === 'draw').map(entry => entry[1]), [8], 'a refresh overtaken by another pull request draws nothing');
});

check('a gate whose detail was closed, drawn again, or left with its repository is not read again', async () => {
  for (const [name, leave] of [
    ['closed', r => { r.box.hidden = true; }],
    ['drawn again without a gate', r => { r.box.innerHTML = '<p>closed</p>'; r.box.querySelector('p'); }],
    ['drawn again for another', r => { r.box.innerHTML = '<div id="prGate" hidden></div>'; }],
    ['its gate moved elsewhere, the detail given another place', r => { const other = r.doc.createElement('section'); r.doc.body.appendChild(other); const host = r.box.querySelector('#prGate'); r.box.childNodes.splice(0); host.parent = other; other.childNodes.push(host); r.box.innerHTML = '<div id="prGate" hidden></div>'; }],
    ['taken off the page', r => { r.box.parent.childNodes.splice(r.box.parent.childNodes.indexOf(r.box), 1); r.box.parent = null; }],
    ['another repository', r => { r.at.where = 'sandbox/other'; }]
  ]) {
    const r = reader();
    await r.gate.paint({ number: 7 }, r.box);
    const old = r.box.querySelector('#prGate');
    leave(r);
    if (name.startsWith('drawn again')) old.parent = null;
    const before = r.log.length;
    await r.gate.refresh();
    assert.deepStrictEqual(r.log.slice(before), [], name);
  }
});

check('a gate that fails for a repository left is not said', async () => {
  const late = holder();
  const r = reader({ answer: () => late.promise });
  const painting = r.gate.paint({ number: 3 }, r.box);
  r.at.where = 'sandbox/other';
  late.release(new Error('late'));
  await painting;
  assert.deepStrictEqual(r.log.filter(entry => entry[0] === 'draw'), []);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    await run();
    console.log(`ok - ${name}`);
  }
  console.log(`page pull gate: ${checks.length} checks passed`);
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exit(1); });
