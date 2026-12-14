'use strict';

/*
 * The account page's signed-in workspace (NX-2 S1), drawn into a stand-in
 * document.
 *
 *   - It says what the workspace holds, plainly: no assets, no integration,
 *     no repository access, no security check. It offers no capability and
 *     promises no release.
 *   - Every section the navigation names is drawn, in that order, and each
 *     is labelled by its own heading.
 *   - The account and session controls are there: who is signed in, the
 *     session's times, and a Sign out button that signs out.
 *   - Nothing the server says is read as markup: text goes in as text.
 */
const assert = require('node:assert/strict');
const { createAccountView, WORKSPACE_SECTIONS } = require('../apps/web/src/account/account-view.ts');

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
const textOf = node => walk(node).map(one => one.textContent).filter(Boolean).join(' ');

const signedIn = {
  kind: 'signed-in', email: '<b>fixture@example.test</b>',
  body: {
    account: { provider: 'clerk', subject: 'user_fixture' },
    workspace: { id: '6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90', kind: 'personal', role: 'owner', createdAt: '2026-12-14T10:00:00.000Z' },
    session: { expiresAt: '2026-12-14T22:00:00.000Z', verifiedUntil: '2026-12-14T10:10:00.000Z', providerSession: 'sess_fixture' }
  }
};

const { doc, nodes, focused } = standInDocument();
let signedOut = 0;
const view = createAccountView(doc, { signOut: () => { signedOut += 1; }, retry: () => {} });
view.render(signedIn);

const page = `${textOf(nodes.acctTitle)} ${textOf(nodes.acctLead)} ${textOf(nodes.acctBody)}`;
assert.equal(nodes.acctTitle.textContent, 'Your workspace');
assert.deepEqual(focused, ['acctTitle'], 'the heading takes focus, so a screen reader hears where the person is');

/* What the workspace holds, said as it is. */
for (const said of ['No assets yet. This workspace holds no repositories.', 'No integrations are connected. This workspace has no repository access.',
  'No security checks run in this workspace. Each one reads a repository, and this workspace has none.']) {
  assert(page.includes(said), `the page says: ${said}`);
}
assert.doesNotMatch(page, /release|coming soon|connect github|connect a repository|soon/i, 'no promise of a future release or a capability on offer');
assert.doesNotMatch(page, /Uranus|Exposure|Parallax|Pulsar|Kepler|Corona/, 'no engine is named as if it were usable here');

/* The sections the navigation names are the sections drawn, in order, each labelled by its own heading. */
const body = nodes.acctBody.children;
const nav = body[0];
assert.deepEqual([nav.tag, nav.attributes['aria-label']], ['nav', 'Workspace'], 'the workspace has a navigation landmark');
const links = walk(nav).filter(node => node.tag === 'a');
assert.deepEqual(links.map(link => [link.href, link.textContent]), WORKSPACE_SECTIONS.map(([id, label]) => [`#${id}`, label]), 'each link names a section');
const sections = body.slice(1);
assert.deepEqual(sections.map(node => node.id), WORKSPACE_SECTIONS.map(([id]) => id), 'every section the navigation names is drawn, in that order');
for (const node of sections) {
  const heading = walk(node).find(one => one.tag === 'h2');
  assert.equal(node.tag, 'section');
  assert.equal(node.attributes['aria-labelledby'], heading.id, `${node.id} is labelled by its own heading`);
}

/* The workspace's facts, and the account and session controls. */
const overview = sections.find(node => node.id === 'acctWorkspace');
assert(textOf(overview).includes(signedIn.body.workspace.id), 'the workspace names its id');
assert(textOf(overview).includes('You alone'), 'and that the person is its only member');
const account = sections.find(node => node.id === 'acctSession');
assert(textOf(account).includes(signedIn.email), 'who is signed in is shown');
assert.match(textOf(account), /Confirmed with Clerk until .+ · ends /, 'and when the session is confirmed until and ends');
const buttons = walk(nodes.acctBody).filter(node => node.tag === 'button');
assert.deepEqual(buttons.map(button => button.textContent), ['Sign out'], 'one control: signing out');
buttons[0].listeners.click();
assert.equal(signedOut, 1, 'which signs out');

/* Text goes in as text: an address that looks like markup is shown as it was given, in a text node. */
assert(walk(nodes.acctBody).some(node => node.textContent === signedIn.email), 'the address is set as text');
assert(!walk(nodes.acctBody).some(node => 'innerHTML' in node), 'nothing is written as markup');

/*
 * The same workspace confirmed again, as the flow does every few minutes: the
 * page stays as the person left it -- no focus moved, no section rebuilt and
 * re-announced -- and only the session's times change, in a part of the live
 * region that does not announce them.
 */
{
  const before = [...nodes.acctBody.children];
  const tomorrow = new Date(Date.now() + 26 * 3600 * 1000).toISOString();
  view.render({ ...signedIn, body: { ...signedIn.body, session: { ...signedIn.body.session, expiresAt: tomorrow } } });
  assert.deepEqual(focused, ['acctTitle'], 'focus stays where the person left it');
  assert.equal(nodes.acctBody.children.length, before.length);
  assert(nodes.acctBody.children.every((node, at) => node === before[at]), 'no section is drawn anew');
  const value = walk(nodes.acctBody).find(node => node.tag === 'dd' && /Confirmed with Clerk/.test(node.textContent));
  assert.equal(value.attributes['aria-live'], 'off', 'the times are not announced');
  assert.match(value.textContent, /· ends .+, /, `a session ending another day names the day: ${value.textContent}`);

  /* Another workspace, or any other state, draws the page anew. */
  view.render({ ...signedIn, body: { ...signedIn.body, workspace: { ...signedIn.body.workspace, id: '0a1b2c3d-0000-4000-8000-000000000000' } } });
  assert.notEqual(nodes.acctBody.children[1], before[1], 'another workspace is drawn anew');
  assert.deepEqual(focused, ['acctTitle', 'acctTitle']);
  view.render({ kind: 'signing-out' });
  view.render(signedIn);
  assert.equal(focused.length, 3, 'and a workspace shown after another state takes focus again');
}

console.log(`account view tests passed (${WORKSPACE_SECTIONS.length} sections)`);
