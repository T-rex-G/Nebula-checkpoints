'use strict';

const assert = require('assert');
const { loadsInShell } = require('./helpers/web-shell');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'apps', 'web', 'index.html'), 'utf8');
const registry = JSON.parse(fs.readFileSync(path.join(root, 'config', 'public-alpha-capabilities.json'), 'utf8'));
const knownFeatures = new Set(Object.keys(registry.providers.github['hosted-alpha']));

function uniqueMatch(matches, label) {
  assert.strictEqual(matches.length, 1, `${label} must match exactly once; observed ${matches.length}`);
  return matches[0];
}

function htmlTagsWith(...attributes) {
  return [...html.matchAll(/<[^>]+>/g)].map(match => match[0])
    .filter(tag => attributes.every(attribute => tag.includes(attribute)));
}

function htmlTagWith(...attributes) {
  return uniqueMatch(htmlTagsWith(...attributes), `HTML tag with ${attributes.join(', ')}`);
}

/*
 * The palette's own commands (features/workbench/palette-commands.ts), built
 * over actions that record what each one does. A command is found by its
 * label and run, so what is checked is the capability it names and where it
 * goes, not the words around it.
 */
const { paletteCommands } = require('../apps/web/src/features/workbench/palette-commands.ts');
const done = [];
const commands = paletteCommands(new Proxy({}, { get: (_, name) => (...args) => { done.push([name, ...args]); } }));
function commandObject(label) {
  return uniqueMatch(commands.filter(command => command.label === label), `palette command ${label}`);
}
function goesTo(command) {
  done.length = 0;
  command.run();
  return done.splice(0);
}

assert.throws(() => uniqueMatch(['first', 'second'], 'synthetic duplicate'), /match exactly once/);
/*
 * The commands, and each command, are frozen: a command's capability is its
 * gate, so nothing that holds the list can ungate one, add one or take one
 * away.
 */
assert(Object.isFrozen(commands) && commands.every(command => Object.isFrozen(command)),
  'the palette\'s commands, and each command, must be frozen: a command\'s capability is its gate');

/*
 * What the capability interface does with the projection -- asks for it, offers
 * only what is Supported once the server has answered, refuses the rest out
 * loud, keeps no experimental opt-in, freezes what it answers -- is asked of
 * the module itself: test/capability-ui-behavior.test.js.
 */
/* The page's own modules hold no such opt-in either: test/page-names.test.js reads them over their syntax tree. */
assert(!/allowExperimental|allow-experimental/.test(html), 'index.html must not carry an experimental opt-in');
/*
 * That the workbench loads the projection and applies it -- every control of a
 * capability held back absent from the repositories screen, the workbench and
 * the palette, and every Supported one still there -- is the browser's:
 * test/e2e/supported-only.spec.js.
 */
/*
 * Running what was asked for only when it is Supported, and saying why not
 * otherwise, is the capability interface's attempt, asked of the module in
 * test/capability-ui-behavior.test.js; the palette, the phone's sheet and the
 * sections all ask it, and the browser refuses them out loud
 * (test/e2e/command-palette.spec.js, test/e2e/supported-only.spec.js).
 */
/*
 * A section is shown only when its own capability lets it be, and a name no
 * section has leaves the workbench alone: selection is a toggle over every
 * tab and pane, so an unknown name would deselect all of them. Asked of the
 * sections themselves (features/workbench/sections.ts); that the page hands
 * each tab's capability to them, and refuses out loud, is the browser's
 * (test/e2e/workbench-sections.spec.js, test/e2e/supported-only.spec.js).
 */
{
  const { createSections } = require('../apps/web/src/features/workbench/sections.ts');
  const asked = [];
  const shown = [];
  const sections = createSections({
    sections: () => [{ name: 'editor' }, { name: 'issues', feature: 'issues.read' }],
    marked: () => shown.at(-1) || 'editor', visiting: () => false, visitorOnly: new Set(),
    allowed: feature => { asked.push(feature); return false; },
    place: () => '', scroller: () => null,
    ui: { show: name => shown.push(name), settle: () => {} }, effects: [], saveRoute: () => {}
  });
  sections.choose('issues');
  assert.deepStrictEqual([asked, shown], [['issues.read'], []], 'a section is gated on its own capability');
  sections.choose('nowhere');
  assert.deepStrictEqual(shown, [], 'an unknown name leaves the workbench alone');
}
assert(loadsInShell('apps/web/src/features/capabilities/capability-ui.ts'), 'the capability interface is part of the page');
/* The shell's list is the build's, written into the worker as it is built: test/service-worker.test.js installs the worker as served and reads what it keeps. */
assert(!html.includes('data-cap='), 'legacy capability markers must be replaced, not hidden');

const features = [...html.matchAll(/data-feature="([^"]+)"/g)].map(match => match[1]);
assert(features.length >= 20, 'all primary and mobile alpha actions need capability markers');
for (const feature of features) {
  assert(knownFeatures.has(feature), `unknown capability marker: ${feature}`);
}
for (const [id, feature] of Object.entries({
  newRepoBtnRepos: 'repository.create',
  notifBtn: 'notifications',
  codeSearch: 'search',
  newFileBtn: 'file.write',
  newBranchBtn: 'branches.write',
  tmOpenBtn: 'recovery',
  neuralLiveBtn: 'live-events',
  govTabLabel: 'governance'
})) {
  const tag = htmlTagWith(`id="${id}"`, `data-feature="${feature}"`);
  assert(tag, `#${id} must map to ${feature}`);
}
for (const [id, feature] of Object.entries({
  renameFileBtn: 'file.rename',
  uploadMode: 'file.batch',
  newPrBtn: 'pulls.write',
  newIssueBtn: 'issues.write',
  newReleaseBtn: 'releases.write'
})) {
  assert(htmlTagWith(`id="${id}"`, `data-feature="${feature}"`), `#${id} must map to ${feature}`);
}
for (const feature of ['pulls.read', 'issues.read', 'releases.read', 'workflows.read']) {
  assert(htmlTagWith('<button', `data-feature="${feature}"`, 'data-tab='), `${feature} desktop navigation must name its capability`);
  assert(htmlTagWith('<button', `data-feature="${feature}"`, 'data-act='), `${feature} mobile navigation must name its capability`);
}
for (const [label, feature] of [
  ['Push files (upload)', 'native-push'],
  ['New branch', 'branches.write'],
  ['Emergency recovery snapshot', 'recovery'],
  ['Security scan \u2014 vulnerable dependencies', 'dependency-audit'],
  ['Delete this repository\u2026', 'repository.delete']
]) {
  assert.strictEqual(commandObject(label).feature, feature, `${label} must map to ${feature}`);
}
/*
 * Every placement, not just the palette's: an action gated in the palette and
 * ungated in the phone's sheet is an action with no gate. Each item of the
 * sheet is matched to the command that goes where it goes, and the two must
 * name the same capability.
 */
for (const [act, destination] of Object.entries({
  pulls: ['switchTab', 'pulls'], issues: ['switchTab', 'issues'], releases: ['switchTab', 'releases'],
  actions: ['switchTab', 'actions'], compare: ['switchTab', 'compare'], neural: ['switchTab', 'neural'],
  governance: ['switchTab', 'governance'], exposure: ['switchTab', 'exposure'], audit: ['switchTab', 'audit'],
  safeguards: ['openSafeguards'], branches: ['openBranchManager'], zip: ['downloadZip'], delrepo: ['deleteRepoFlow'],
  theme: ['toggleTheme'], settings: ['openSettings']
})) {
  const item = htmlTagWith('class="sheet-item', `data-act="${act}"`);
  const command = uniqueMatch(commands.filter(entry => JSON.stringify(goesTo(entry)) === JSON.stringify([destination])),
    `the palette command that goes where the sheet's ${act} goes`);
  assert.strictEqual((item.match(/data-feature="([^"]+)"/) || [])[1], command.feature,
    `the sheet's ${act} and the palette's ${command.label} must name the same capability`);
}
/*
 * Every destination in the workbench is reachable by name. Governance had no
 * entry at all while every other one did, which is how the surface that is
 * hardest to see in the tab strip came to be the one that could not be
 * jumped to either.
 */
for (const [label, tab] of [['Neural', 'neural'], ['Governance', 'governance'], ['Pull requests', 'pulls'], ['Issues', 'issues'],
  ['Releases', 'releases'], ['Compare branches', 'compare'], ['Commits', 'commits'], ['Actions (CI)', 'actions'], ['Exposure', 'exposure']]) {
  assert.deepStrictEqual(goesTo(commandObject(label)), [['switchTab', tab]], `${label} must open its section`);
}
for (const [label, feature] of [
  ['Pull requests', 'pulls.read'],
  ['Issues', 'issues.read'],
  ['Releases', 'releases.read'],
  ['Staged changes', 'file.batch'],
  ['Actions (CI)', 'workflows.read'],
  ['Star / unstar this repo', 'stars.write']
]) {
  assert.strictEqual(commandObject(label).feature, feature, `command ${label} must name ${feature}`);
}

/* Each Safeguards tile names the capability that gates it (features/safeguards/safeguards-view.ts). */
{
  const { TILES } = require('../apps/web/src/features/safeguards/safeguards-view.ts');
  const named = Object.fromEntries(TILES.map(tile => [tile.id, tile.feature]));
  for (const [id, feature] of Object.entries({
    sgSnap: 'recovery',
    sgRecover: 'recovery',
    sgActivity: 'governance',
    sgScan: 'dependency-audit',
    sgEvidence: 'governance'
  })) assert.strictEqual(named[id], feature, `dynamic safeguard #${id} must map to ${feature}`);
}
/*
 * A run's Re-run declares its capability as it is drawn: test/page-action-runs.test.js
 * checks it names workflows.rerun and that the run's actions are handed to the
 * capabilities, and test/e2e/action-runs.spec.js offers no Re-run where the
 * capability is demoted.
 */
/*
 * The Safeguards screen gates its controls by capability as it draws them:
 * test/page-safeguards.test.js checks the gate runs in the same turn as the
 * markup, and test/e2e/safeguards.spec.js that a tile held back is not drawn.
 */
/* A run's actions receive the capability state as they are drawn: see the note on its Re-run above. */

console.log('capability UI contract tests passed');
