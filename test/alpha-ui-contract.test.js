'use strict';

const assert = require('assert');
const { loadsInShell } = require('./helpers/web-shell');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'apps', 'web', 'index.html'), 'utf8');

for (const id of [
  'page-alpha-access', 'alphaInviteInput', 'alphaTermsAccept',
  'alphaRedeemBtn', 'alphaAccessError', 'alphaWakeState'
]) assert(html.includes(`id="${id}"`), `missing #${id}`);
assert(html.includes('sandbox/test repository'));
assert(loadsInShell('apps/web/src/features/access/alpha-ui.ts'), 'the alpha interface is part of the page');
assert(/id="page-alpha-access"[^>]*class="[^"]*active/.test(html)
  || /class="[^"]*active[^"]*"[^>]*id="page-alpha-access"/.test(html),
'the access gate must be the only initial page');
assert(!/class="[^"]*active[^"]*"[^>]*id="page-login"/.test(html));

/*
 * What the gate asks the server, what it sends with an invitation, how it
 * waits for a waking service and what it announces once access is granted are
 * driven against the module itself by test/alpha-ui.test.js.
 */
/* The shell's list is the build's, written into the worker as it is built: test/service-worker.test.js installs the worker as served and reads what it keeps. */

/*
 * A session that ends while the workbench is open -- expired or revoked --
 * returns the reader to the gate saying which, purges what the session kept
 * in the browser first, and lets a new invitation start the application
 * again: test/e2e/alpha-session-end.spec.js drives both, as the server
 * answers them.
 */

/* The dialog hands its body to onOpen as it opens, before anything else can run (components/modal.ts). */
{
  const { createModal } = require('../apps/web/src/components/modal.ts');
  const part = () => ({ textContent: '', hidden: false, scrollTop: 0, classList: { toggle() {} }, addEventListener() {}, contains: () => false });
  const parts = { scrim: part(), modal: part(), title: part(), body: { innerHTML: '', querySelector: () => null }, ok: part(), cancel: part(), close: null };
  let handed = null;
  const dialog = createModal({ elements: () => parts, overlay: { openOverlay() {}, closeOverlay() {}, overlayOpen: () => true }, anchor() {}, epoch: () => 0, identity: () => null, activeElement: () => null, setTimeout() {}, requestAnimationFrame() {} });
  dialog.open({ title: 'Safeguards', bodyHTML: '<p>controls</p>', onOpen: body => { handed = body; } });
  assert(handed === parts.body && handed.innerHTML === '<p>controls</p>', 'modal controls must support synchronous open-time binding');
}
/*
 * Safeguards is a section now: its controls are bound in the same turn the
 * markup is written, and gated by capability before anything else can run --
 * test/page-safeguards.test.js checks every control from a microtask queued
 * as the markup is written.
 */


/*
 * Every typeface the interface names must be one this origin actually serves.
 *
 * The stylesheet asked for DM Sans and DM Mono for two releases and nothing
 * ever loaded them: there was no @font-face rule and font-src is 'self', so a
 * hosted stylesheet would have been refused by the policy anyway. Every user
 * silently got the system fallback, and nothing failed, because no check tied
 * the names in the font stacks to the files on disk. This is that check.
 */
{
  /* The stylesheet's syntax tree (test/helpers/stylesheet.js): each @font-face and what it declares. */
  const { atRules, declarations } = require('./helpers/stylesheet');
  const unquote = value => String(value || '').trim().replace(/^(['"])(.*)\1$/, '$2');
  const faces = atRules('font-face').map(({ node }) => Object.fromEntries(node.nodes.filter(child => child.type === 'decl').map(child => [child.prop, child.value])));
  const declared = new Set(faces.map(face => unquote(face['font-family'])));
  assert(declared.size >= 3, 'the interface must declare its own faces rather than assume the system has them');

  for (const face of faces) {
    const family = unquote(face['font-family']);
    const source = /url\('([^']+)'\)/.exec(face.src || '');
    assert(source, `${family} must name a file`);
    /* A file of a pinned font package, which the build ships from this origin. */
    const fontPackage = source[1].split('/').slice(0, 2).join('/');
    assert(require('../package.json').dependencies[fontPackage],
      `${family} names ${source[1]}, which is not in a pinned font package`);
    assert(fs.existsSync(require.resolve(source[1])), `${family} names ${source[1]}, which is not installed`);
    const builtName = path.basename(source[1], '.woff2');
    assert(fs.readdirSync(path.join(root, 'dist', 'web', 'build')).some(file => file.startsWith(`${builtName}-`)),
      `${family} names ${source[1]}, which this origin does not serve`);
    assert.strictEqual(face['font-display'], 'swap', `${family} must render in a fallback while it loads`);
  }

  /*
   * Every quoted family named by a stack must resolve to a declared face.
   *
   * The stacks live in custom properties, not only in font-family, which an
   * earlier version of this check did not read -- so it still accepted the very
   * bug it was written for. Both declaration forms are scanned now.
   */
  const stackDeclarations = declarations()
    .filter(declaration => !declaration.within.some(at => at.startsWith('font-face')) && /^(?:font-family|--font-[a-z-]+|--ed-family)$/.test(declaration.prop))
    .map(declaration => [declaration.prop, declaration.value]);
  assert(
    stackDeclarations.length >= 4,
    'the font stacks must be readable as declarations for this check to mean anything'
  );
  for (const [, value] of stackDeclarations) {
    for (const [, family] of value.matchAll(/'([^']+)'/g)) {
      assert(declared.has(family), `a font stack asks for ${family}, which this origin never loads`);
    }
  }

  /*
   * Canvas text names its own face and is reached by no stylesheet rule, which
   * is how the neural map once kept asking for a typeface nobody shipped. So
   * the map's text, all of it drawn with the graph (features/neural/graph-renderer.ts),
   * is drawn on a recording canvas over a laid-out graph -- the hub, a panel of rows, a folded group
   * with its footer -- and every font it sets is held to the faces declared.
   */
  {
    const { recordingCanvas } = require('./helpers/recording-canvas');
    const { addNode } = require('../apps/web/src/features/neural/graph-model.ts');
    const { placeGraph } = require('../apps/web/src/features/neural/graph-layout.ts');
    const { paletteFor } = require('../apps/web/src/features/neural/graph-paint.ts');
    const { drawStatic } = require('../apps/web/src/features/neural/graph-renderer.ts');
    const map = new Map();
    addNode(map, 'repo:o/r', 'repo', 'o/r');
    addNode(map, 'branch:main', 'branch', 'main');
    for (let i = 0; i < 14; i += 1) addNode(map, `commit:${i}`, 'commit', `Commit ${i}`);
    const nodes = [...map.values()].map(node => ({ ...node, visible: true }));
    const layout = placeGraph({ nodes, expanded: new Set(), pages: new Map(), totals: {}, aspect: 1.6, placed: {} });
    for (const [node, target] of layout.targets) Object.assign(node, { x: target.x, y: target.y, tx: target.x, ty: target.y, folded: target.folded, appear: 1 });
    const scene = {
      width: 1200, height: 800, dpr: 1, zoom: 1, panX: 600, panY: 400, nodes, edges: [], panels: layout.panels, panelByType: layout.byType,
      layoutMode: 'split', selected: null, hover: null, focusGroup: null, highlightNodes: new Set(), highlightEdges: new Set(), interacting: false
    };
    const hub = nodes.find(node => node.type === 'repo');
    const view = { minX: -5000, minY: -5000, maxX: 5000, maxY: 5000 };
    const fonts = new Set();
    for (const colors of [paletteFor('nebula', 'dark'), paletteFor('obsidian', 'light')]) {
      const canvas = recordingCanvas();
      drawStatic(canvas.ctx, scene, colors, null, hub, view, true);
      for (const font of canvas.written('font')) fonts.add(font);
    }
    const families = [...fonts].flatMap(font => [...font.matchAll(/'([^']+)'/g)].map(match => match[1]));
    assert(families.length > 0, 'the map draws its text in a named face');
    for (const family of families) assert(declared.has(family), `canvas text asks for ${family}, which this origin never loads`);
  }

  /*
   * Only the faces every visit loads are warmed.
   *
   * The core stacks apply on first paint, so a first offline visit needs them
   * already in the cache. The editor picker faces do not: a declared face is
   * not downloaded until a rule applies it, and the worker's static branch
   * caches any same-origin asset it fetches, so a chosen face is kept from
   * first use. Warming all nine would download every picker face on install to
   * serve the one a reader actually picked.
   */
  const worker = require('./helpers/web-shell').builtShell().worker;
  const coreStacks = declarations().filter(declaration => /^--font-(?:display|body|mono)$/.test(declaration.prop)).map(declaration => [declaration.prop, declaration.value]);
  assert.strictEqual(coreStacks.length, 3, 'the three core stacks must be declared');
  for (const [, value] of coreStacks) {
    for (const [, family] of value.matchAll(/'([^']+)'/g)) {
      const face = faces.find(candidate => unquote(candidate['font-family']) === family);
      const file = /url\('([^']+)'\)/.exec(face.src)[1];
      assert(worker.includes(`/build/${path.basename(file, '.woff2')}-`), `a first offline visit needs ${family}: ${file} is not warmed`);
    }
  }
}


/*
 * A visible label must actually name its control.
 *
 * Fifty-seven field labels sat beside inputs they were not associated with:
 * no for attribute, not wrapping the control. Every one looked correct on
 * screen and named nothing to a screen reader, including both fields of the
 * step-up dialog that re-authenticates a sensitive mutation, and the confirm
 * fields of delete-repository, delete-folder and hard-reset. An automated
 * accessibility rule does report this, but only on a screen it visits, and
 * most of these live in dialogs the staged pass never opens.
 */
/*
 * The markup the page's modules build: every string and template of every
 * module, as the TypeScript compiler parses it (test/helpers/page-syntax.js).
 * A template is read as it is written, its substitutions with it, so a label
 * holding a control built inline still holds it; a comment builds nothing.
 * The sweep read app.js alone, and stopped covering the page as its parts
 * moved into typed modules.
 */
const pageSyntax = require('./helpers/page-syntax');
function markupOf(source) {
  const { ts } = pageSyntax;
  const built = [];
  pageSyntax.walk(source, node => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) built.push([pageSyntax.where(source, node), node.text]);
    else if (ts.isTemplateExpression(node)) built.push([pageSyntax.where(source, node), node.getText()]);
  });
  return built;
}
function pageMarkup() {
  return pageSyntax.pageFiles().flatMap(file => markupOf(pageSyntax.parse(file)));
}
/* The labels in a set of sources, and those of them that name nothing: no for, and no control inside. */
function labelSweep(sources) {
  const LABEL = /<label\b([^>]*)>((?:(?!<\/label>).){0,400})<\/label>/gs;
  const swept = { checked: 0, nothing: [] };
  for (const [name, source] of sources) {
    for (const [, attributes, body] of source.matchAll(LABEL)) {
      swept.checked += 1;
      if (/\bfor=/.test(attributes)) continue;
      if (/<(?:input|select|textarea)\b/.test(body)) continue;
      swept.nothing.push(`${name} has a label naming nothing: ${body.replace(/<[^>]+>/g, '').trim().slice(0, 48)}`);
    }
  }
  return swept;
}
/* Every dialog governance opens, as features/governance/governance-dialogs.ts writes it. */
function governanceDialogs() {
  const d = require('../apps/web/src/features/governance/governance-dialogs.ts');
  return [
    d.CREATE_POLICY_BODY, d.draftBody({}, {}), d.editDraftBody({}, {}), d.templatesBody([{ templateId: 't' }]), d.baselineBody({}, {}),
    d.SUBMIT_BODY, d.simulationBody({}), d.reviewBody(true), d.activationBody(null), d.exceptionBody('main', ''), d.EXCEPTION_DECISION_BODY,
    d.REVOKE_BODY, d.preferencesBody(true, ''), d.EXPORT_BODY, d.WEBHOOK_BODY, d.deactivateBody(1), d.archiveBody(true), d.RESTORE_BODY,
    d.WITHDRAW_BODY, d.resetBody('a/b', 2, 1)
  ].join('\n');
}
{
  const sources = [
    ['index.html', fs.readFileSync(path.join(root, 'apps', 'web', 'index.html'), 'utf8')],
    ...pageMarkup(),
    ['the governance screen', require('./helpers/governance-view').markup(require('./helpers/governance-view').sample())],
    ['the governance dialogs', governanceDialogs()]
  ];
  const { checked, nothing } = labelSweep(sources);
  assert.deepStrictEqual(nothing, [], 'every label names the control it is for');
  assert(checked >= 50, 'the label sweep must actually be reading the interface');
  /* A label is found in a string and in a template alike, a control built inline is seen, and a comment holds none. */
  const planted = labelSweep(markupOf(pageSyntax.parse(path.join(pageSyntax.PAGE, 'planted.ts'), [
    "const a = '<label class=\"field-label\">Name</label><input id=\"n\">';",
    'const b = `<label>${word}</label>`;',
    'const c = `<label>${word} ${on ? \'<input type="checkbox">\' : \'\'}</label>`;',
    'const d = `<label for="x">${word}</label>`;',
    '// <label>gone</label>'
  ].join('\n'))));
  assert.deepStrictEqual(planted.nothing.map(line => line.replace(/ has .*$/, '')), ['planted.ts:1', 'planted.ts:2']);
  assert.strictEqual(planted.checked, 4);
  /* And reading the modules the page was moved into, not one file of them: eighteen held labels it never read. */
  const labelled = new Set(sources.filter(([name, source]) => /\.(?:[cm]?js|tsx?):\d+$/.test(name) && /<label\b/.test(source)).map(([name]) => name.replace(/:\d+$/, '')));
  assert(labelled.size >= 15, `the label sweep read labels in ${labelled.size} of the page's modules`);

  /*
   * A segmented control is a set of choices. Which one is chosen was a class,
   * so the selection was visible and unannounced -- the same defect as the
   * palette, in four more places.
   *
   * Attributes are read into a map rather than matched in the tag text, so
   * what is asserted is the value the browser resolves. A second role= later
   * in the same tag is dead text the parser discards -- and a guard that
   * greps for it passes on markup that does nothing, which is how a
   * radiogroup shipped that was never a radiogroup.
   */
  const attributesOf = (tag, subject) => {
    const found = new Map();
    for (const [, name, value] of tag.matchAll(/\s([a-zA-Z-]+)="([^"]*)"/g)) {
      assert(!found.has(name), `${subject} declares ${name} twice; only the first one applies`);
      found.set(name, value);
    }
    return found;
  };
  const markup = sources[0][1];
  const groups = [...markup.matchAll(/<div class="seg"[^>]*id="([^"]+)"[^>]*>/g)];
  assert(groups.length >= 4, 'the segmented controls must be discoverable');
  for (const [tag, id] of groups) {
    const attributes = attributesOf(tag, id);
    assert.strictEqual(attributes.get('role'), 'radiogroup', `${id} must present itself as a set of choices`);
    assert(
      attributes.has('aria-label') || attributes.has('aria-labelledby'),
      `${id} must be named`
    );
  }
  const segButtons = [...markup.matchAll(/<button class="seg-btn[^"]*"[^>]*>/g)];
  assert(segButtons.length >= 10, 'the segmented buttons must be discoverable');
  for (const [tag] of segButtons) {
    const subject = tag.slice(0, 60);
    const attributes = attributesOf(tag, subject);
    assert.strictEqual(attributes.get('role'), 'radio', `a segmented button must present itself as a choice: ${subject}`);
    assert(
      ['true', 'false'].includes(attributes.get('aria-checked')),
      `a segmented button must say whether it is chosen: ${subject}`
    );
  }
  /*
   * Which choice is made moves through one helper, so the class and the
   * announcement cannot drift (components/segments.ts's selectSegment, held in
   * test/page-upload-choices.test.js); in the page, every segmented control
   * shows the choice it announces however it is made
   * (test/e2e/segmented-controls.spec.js).
   */
}

console.log('alpha UI contract tests passed');
