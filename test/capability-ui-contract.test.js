'use strict';

const assert = require('assert');
const { loadsInShell } = require('./helpers/web-shell');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const app = fs.readFileSync(path.join(root, 'apps', 'web', 'src', 'legacy', 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'apps', 'web', 'index.html'), 'utf8');
const sw = fs.readFileSync(path.join(root, 'apps', 'web', 'src', 'offline', 'sw.js'), 'utf8');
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

function commandObjectAt(start) {
  let depth = 0;
  let quote = '';
  let escapedCharacter = false;
  for (let index = start; index < app.length; index += 1) {
    const character = app[index];
    if (quote) {
      if (escapedCharacter) escapedCharacter = false;
      else if (character === '\\') escapedCharacter = true;
      else if (character === quote) quote = '';
      continue;
    }
    if (["'", '"', '`'].includes(character)) quote = character;
    else if (character === '{') depth += 1;
    else if (character === '}' && --depth === 0) return app.slice(start, index + 1);
  }
  return null;
}

function commandObjects(label) {
  const escaped = label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return [...app.matchAll(new RegExp(`\\{\\s*label:\\s*'${escaped}'`, 'g'))]
    .map(marker => commandObjectAt(marker.index))
    .filter(Boolean);
}

/*
 * The palette's own entries, told apart from anywhere else in the interface
 * that offers the same action. Every palette command declares a kind; the
 * floating action's entries do not. Without that distinction the arrival of a
 * second placement for "New branch" read as a duplicate palette command, when
 * what had actually happened is that the action is now reachable from two
 * places -- which is fine, and is exactly what the check below insists on:
 * wherever an action is offered, it is gated on the same capability.
 */
function commandObject(label) {
  const palette = commandObjects(label).filter(entry => /\bkind:\s*'/.test(entry));
  return uniqueMatch(palette, `palette command ${label}`);
}

function everyPlacement(label) {
  const placements = commandObjects(label);
  assert(placements.length >= 1, `${label} is offered nowhere`);
  return placements;
}

assert.deepStrictEqual(commandObjects('Synthetic command that is absent'), []);
assert.throws(() => uniqueMatch(['first', 'second'], 'synthetic duplicate'), /match exactly once/);

/*
 * What the capability interface does with the projection -- asks for it, offers
 * only what is Supported once the server has answered, refuses the rest out
 * loud, keeps no experimental opt-in, freezes what it answers -- is asked of
 * the module itself: test/capability-ui-behavior.test.js.
 */
for (const [name, source] of [['app.js', app], ['index.html', html]]) {
  assert(!/allowExperimental|allow-experimental/.test(source), `${name} must not carry an experimental opt-in`);
}
/*
 * That the workbench loads the projection and applies it -- every control of a
 * capability held back absent from the repositories screen, the workbench and
 * the palette, and every Supported one still there -- is the browser's:
 * test/e2e/supported-only.spec.js.
 */
assert(app.includes('function runCapabilityAction'));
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
assert(!/capability-ui/.test(sw), 'the shell list is generated by the build, not kept by hand');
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
  const command = commandObject(label);
  assert(command, `command ${label} is missing`);
  /*
   * Every placement, not just the palette's. An action that is gated in the
   * palette and ungated in the floating menu is an action with no gate.
   */
  for (const placement of everyPlacement(label)) {
    assert(placement.includes(`feature: '${feature}'`),
      `${label} must map to ${feature} wherever it is offered`);
  }
}
for (const [label, feature] of [
  ['Pull requests', 'pulls.read'],
  ['Issues', 'issues.read'],
  ['Releases', 'releases.read'],
  ['Staged changes', 'file.batch'],
  ['Actions (CI)', 'workflows.read'],
  ['Star / unstar this repo', 'stars.write']
]) {
  const command = commandObject(label);
  assert(command, `command ${label} is missing`);
  assert(command.includes(`feature: '${feature}'`), `command ${label} must name ${feature}`);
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
