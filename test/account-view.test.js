'use strict';

/*
 * The account page's panel (apps/web/src/account/account-view.ts), drawn into
 * a stand-in document. The signed-in workspace is not the panel's: it is the
 * shell drawn in its place (WorkspaceShell.tsx, held by
 * test/workspace-routes.test.js and test/e2e/account-workspace.spec.js).
 *
 *   - Signed in, the panel draws no workspace, offers no control, mounts no
 *     sign-in form and does not take focus: the shell takes it.
 *   - Signed out, Clerk's form is mounted, once; any other state takes it
 *     away.
 *   - A refusal, a fault and a sign-out that did not finish each say what
 *     happened in the product's own name, take focus to the heading, and
 *     offer the one control that helps; a deployment not set up offers none.
 *   - Nothing is read as markup: text goes in as text.
 */
const assert = require('node:assert/strict');
const { createAccountView } = require('../apps/web/src/account/account-view.ts');
const { PRODUCT_NAME } = require('../packages/contracts/src/product.ts');

function standInDocument() {
  const focused = [];
  const make = tag => ({
    tag, id: '', className: '', textContent: '', hidden: false, href: '', type: '', children: [], attributes: {}, listeners: {},
    append(...nodes) { this.children.push(...nodes); },
    replaceChildren(...nodes) { this.children = nodes; },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    addEventListener(type, listener) { this.listeners[type] = listener; },
    focus() { focused.push(this.id || this.tag); }
  });
  const nodes = Object.fromEntries(['acctTitle', 'acctLead', 'acctStatus', 'acctSignIn', 'acctBody'].map(id => [id, Object.assign(make('div'), { id })]));
  return { doc: { createElement: make, getElementById: id => nodes[id] ?? null }, nodes, focused };
}

const walk = node => [node, ...node.children.flatMap(walk)];
const buttons = node => walk(node).filter(one => one.tag === 'button').map(one => one.textContent);

const { doc, nodes, focused } = standInDocument();
const pressed = { signOut: 0, retry: 0 };
const clerk = { mounted: 0, unmounted: 0, mountSignIn() { this.mounted += 1; }, unmountSignIn() { this.unmounted += 1; } };
const view = createAccountView(doc, { signOut: () => { pressed.signOut += 1; }, retry: () => { pressed.retry += 1; } });
view.attach(clerk);

/* Signed out: Clerk's form, once. */
view.render({ kind: 'signed-out' });
assert.equal(nodes.acctTitle.textContent, `Sign in to ${PRODUCT_NAME}`);
assert.equal(nodes.acctSignIn.hidden, false);
view.render({ kind: 'signed-out' });
assert.equal(clerk.mounted, 1, 'the form is mounted once');

/* Signed in: the panel draws nothing of the workspace, and leaves focus to the shell. */
view.render({
  kind: 'signed-in', email: '<b>fixture@example.test</b>',
  body: {
    account: { provider: 'clerk', subject: 'user_fixture' },
    workspace: { id: '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90', kind: 'personal', role: 'owner', createdAt: '2026-12-14T10:00:00.000Z' },
    session: { expiresAt: '2026-12-14T22:00:00.000Z', verifiedUntil: '2026-12-14T10:10:00.000Z', providerSession: 'sess_fixture' }
  }
});
assert.deepEqual([clerk.unmounted, nodes.acctSignIn.hidden], [1, true], 'the form is taken away');
assert.deepEqual(nodes.acctBody.children, [], 'no workspace is drawn in the panel');
assert.equal(nodes.acctTitle.textContent, 'Your workspace is open');
assert.deepEqual(focused, [], 'the shell, not the panel, takes focus');

/* What happened, in the product's own name, with the one control that helps. */
const cases = [
  [{ kind: 'refused', refusal: 'suspended' }, 'This account is suspended', ['Sign out'], 'signOut'],
  [{ kind: 'refused', refusal: 'unverified' }, 'Your sign-in could not be verified', ['Sign in again'], 'signOut'],
  [{ kind: 'sign-out-failed', server: false, provider: true }, 'Sign-out did not finish', ['Try again'], 'signOut'],
  [{ kind: 'unavailable', reason: 'service' }, `${PRODUCT_NAME} is not answering`, ['Try again', 'Sign out'], 'retry'],
  [{ kind: 'unavailable', reason: 'configuration' }, 'Sign-in is not set up here', [], null]
];
for (const [state, title, controls, handler] of cases) {
  const before = focused.length;
  view.render(state);
  assert.equal(nodes.acctTitle.textContent, title);
  assert.deepEqual(buttons(nodes.acctBody), controls, `${title}: ${controls.join(', ') || 'no control'}`);
  assert.deepEqual(focused.slice(before), ['acctTitle'], `${title} takes focus to the heading`);
  if (handler) {
    const count = pressed[handler];
    walk(nodes.acctBody).find(one => one.tag === 'button').listeners.click();
    assert.equal(pressed[handler], count + 1, `${title}: the first control is ${handler}`);
  }
}
view.render({ kind: 'sign-out-failed', server: false, provider: true });
assert.match(nodes.acctLead.textContent, new RegExp(`${PRODUCT_NAME} could not confirm`), 'which session did not end, in the product\'s name');

/* A state in progress says so in the live status, and takes no focus. */
const before = focused.length;
view.render({ kind: 'signing-out' });
assert.equal(nodes.acctStatus.hidden, false);
assert.equal(focused.length, before);

/* Text goes in as text. */
assert(!walk(nodes.acctBody).concat(walk(nodes.acctStatus)).some(node => 'innerHTML' in node), 'nothing is written as markup');

console.log(`account view tests passed (${cases.length} outcomes)`);
