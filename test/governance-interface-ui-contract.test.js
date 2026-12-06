'use strict';
const assert = require('assert');
const { loadsInShell } = require('./helpers/web-shell');
const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'apps', 'web', 'index.html'), 'utf8');
const { rules } = require('./helpers/stylesheet');
for (const marker of [
  'data-tab="governance"', 'id="tab-governance"', 'id="govRoot"', 'id="govLive"',
  'aria-labelledby="govTabLabel"', 'data-act="governance"'
]) assert(html.includes(marker), `governance interface shell missing ${marker}`);
assert(loadsInShell('apps/web/src/features/governance/GovernanceView.tsx'), 'governance view must be part of the page');
assert(html.includes('role="status"') && html.includes('aria-live="polite"'), 'governance interface needs an ARIA live region');
/* The stylesheet as its syntax tree (test/helpers/stylesheet.js): each class styled by a rule of its own, and the governance rules held by the narrow and reduced-motion queries. */
const styled = rules();
const names = className => rule => rule.selectors.some(selector => new RegExp(`\\${className}(?![\\w-])`).test(selector));
for (const className of ['.gov-shell', '.gov-summary-grid', '.gov-policy-card', '.gov-banner', '.gov-history-grid']) {
  assert(styled.some(rule => names(className)(rule) && rule.declarations.length), `governance interface styles missing ${className}`);
}
const governance = styled.filter(rule => rule.selectors.some(selector => /\.gov-/.test(selector)));
assert(governance.some(rule => rule.within.some(query => /^media\s*\(max-width:\s*900px\)$/.test(query))), 'governance interface must participate in responsive styling');
assert(governance.some(rule => rule.within.some(query => /^media\s*\(prefers-reduced-motion:\s*reduce\)$/.test(query))), 'governance interface must respect reduced motion');
/* The shell's list is the build's, written into the worker as it is built: test/service-worker.test.js installs the worker as served and reads what it keeps. */

assert(html.includes('role="dialog"') && html.includes('aria-labelledby="modalTitle"'), 'governance workflows need a labelled modal dialog');
/* Tab with a dialog open is the dialog's to keep (features/workbench/workbench-layers.ts); the browser holds it to the dialog's own stops. */
{
  const { createPageKeys } = require('../apps/web/src/features/workbench/workbench-layers.ts');
  const kept = [];
  const keys = createPageKeys({
    screen: () => 'work', layers: [{ isOpen: () => true, close() {}, tab: () => { kept.push('layer'); return true; } }],
    dialog: { isOpen: () => true, tab: shift => { kept.push(shift ? 'dialog back' : 'dialog'); return true; }, close() {} },
    last() {}, toRepositories() {}, openPalette() {}, editing: () => false, editorShown: () => false, find() {}, stage() {}
  });
  const stopped = [false, true].map(shiftKey => keys.press({ key: 'Tab', ctrlKey: false, metaKey: false, shiftKey }));
  assert.deepStrictEqual([stopped, kept], [[true, true], ['dialog', 'dialog back']], 'modal workflows need a keyboard focus trap');
}
/* Focus goes back to what opened the dialog when it closes (components/modal.ts). */
{
  const { createModal } = require('../apps/web/src/components/modal.ts');
  const part = () => ({ textContent: '', hidden: false, scrollTop: 0, classList: { toggle() {} }, addEventListener() {}, contains: () => false });
  const parts = { scrim: part(), modal: part(), title: part(), body: { innerHTML: '', querySelector: () => null }, ok: part(), cancel: part(), close: null };
  const opener = { isConnected: true, focus() { active = opener; } };
  let active = opener;
  const frames = [];
  const dialog = createModal({ elements: () => parts, overlay: { openOverlay() {}, closeOverlay() {}, overlayOpen: () => true }, anchor() {}, epoch: () => 0, identity: () => null,
    activeElement: () => active, setTimeout() {}, requestAnimationFrame: run => frames.push(run) });
  dialog.open({ title: 'Policy', bodyHTML: '' });
  /* the dialog leaves, and focus with it */
  active = null;
  dialog.close(false);
  frames.forEach(run => run());
  assert.strictEqual(active, opener, 'modal workflows must restore focus');
}

console.log('governance interface UI contract tests passed');
