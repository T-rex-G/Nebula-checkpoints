'use strict';
/*
 * Overlays used to close with a cut: `hidden = true`, no exit. They now defer
 * the hide until an exit animation has run, and everything dangerous about
 * this change lives in that deferral.
 *
 * A deferred hide that never completes leaves a full-screen scrim over the
 * page with nothing left to dismiss it -- the app reads as frozen, and no
 * amount of pressing helps. The animation is exactly the thing that can fail
 * to finish: it does not run at all inside a `display:none` ancestor, so the
 * `animationend` this would otherwise wait on is not merely late, it is never
 * coming. That case cannot be reached from the page, which is why the logic
 * lives in a module a test can drive directly and hold a clock over.
 *
 * The second half of the guard is the cascade. The script decides how long to
 * wait by measuring the stylesheet, so a motion-off rule that fails to outweigh
 * an exit rule is not a cosmetic miss -- it leaves an animation running that
 * the settings say is off. Specificity is checked here as arithmetic rather
 * than trusted by eye, because the one time it was trusted by eye it was
 * wrong: `[data-motion="off"] .modal` loses to `[data-closing] .modal`, and
 * loses silently.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = path.join(__dirname, '..');
const motion = require('../apps/web/src/components/overlay-motion.ts');
/* The page's stylesheet as its syntax tree (test/helpers/stylesheet.js): the cascade's checks below ask it what each rule declares. */
const sheet = require('./helpers/stylesheet');
/* The markup as the build renders it, the product's name filled in where the source names it by placeholder. */
const htmlSource = fs.readFileSync(path.join(root, 'apps/web/index.html'), 'utf8')
  .replaceAll('__NV_PRODUCT_NAME__', require('../packages/contracts/src/product.ts').PRODUCT_NAME);
const { shellImports, builtShell } = require('./helpers/web-shell');
const { loadPageModule } = require('./helpers/page-module');
/* OAuth sign-in is identity and access's. */

let failures = 0;
/* A check that drives a module returns its promise, and is counted once that settles. */
const settling = [];
function check(label, fn) {
  const failed = error => { failures++; console.log(`  FAIL ${label}\n       ${error.message}`); };
  try {
    const result = fn();
    if (result && typeof result.then === 'function') settling.push(result.then(() => console.log(`  ok  ${label}`), failed));
    else console.log(`  ok  ${label}`);
  } catch (error) { failed(error); }
}

/* ---------------- a layer, and a clock ---------------- */

/*
 * The element reports a different animation depending on whether it is marked
 * closing, so a measurement taken before the mark reads the *entry* animation
 * and lands on a visibly different number. That is how the tests below can
 * tell the two orderings apart at all.
 */
const ENTRY_MS = 5000;
const EXIT_MS = 280;

function makeLayer(options) {
  const listeners = [];
  const layer = {
    hidden: false,
    attrs: new Map(),
    setAttribute(name, value) { this.attrs.set(name, value); },
    removeAttribute(name) { this.attrs.delete(name); },
    hasAttribute(name) { return this.attrs.has(name); },
    addEventListener(type, fn) { listeners.push({ type, fn }); },
    removeEventListener(type, fn) {
      const at = listeners.findIndex(l => l.type === type && l.fn === fn);
      if (at >= 0) listeners.splice(at, 1);
    },
    listeners,
    fire(type, event) { listeners.slice().forEach(l => { if (l.type === type) l.fn(event); }); }
  };
  /* Browsers that support `inert` expose it as a property; one that does not
     has no way to take a dismissed layer out of the accessibility tree while
     it is still painted, and the close has to be immediate there. */
  if (!options || options.inert !== false) layer.inert = false;
  return layer;
}

function makeClock() {
  const scheduled = [];
  return {
    scheduled,
    setTimeout(fn, ms) { scheduled.push({ fn, ms, live: true }); return scheduled.length - 1; },
    clearTimeout(id) { if (scheduled[id]) scheduled[id].live = false; },
    runAll() { scheduled.forEach(entry => { if (entry.live) { entry.live = false; entry.fn(); } }); }
  };
}

function styleFor(el) {
  const closing = el.hasAttribute('data-closing');
  return {
    animationName: closing ? 'scrimOut' : 'fadeIn',
    animationDuration: closing ? `${EXIT_MS / 1000}s` : `${ENTRY_MS / 1000}s`,
    animationDelay: '0s'
  };
}

function harness(style, layerOptions) {
  const clock = makeClock();
  const api = motion.createOverlayMotion({
    getComputedStyle: style || styleFor,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout
  });
  return { clock, api, layer: makeLayer(layerOptions) };
}

console.log('overlay motion');

/* ---------------- the deferral, and its floor ---------------- */

check('a close with an exit animation does not hide the layer on the spot', () => {
  const { api, layer } = harness();
  api.closeOverlay(layer);
  assert.strictEqual(layer.hidden, false, 'the layer was cut away instead of animated out');
  assert.ok(layer.hasAttribute('data-closing'), 'nothing told the stylesheet to run an exit');
});

check('the exit ends the moment the layer says its own animation finished', () => {
  const { api, layer } = harness();
  api.closeOverlay(layer);
  layer.fire('animationend', { target: layer });
  assert.strictEqual(layer.hidden, true, 'the layer stayed on screen after its exit ended');
  assert.ok(!layer.hasAttribute('data-closing'), 'the closing mark outlived the close');
});

check('a child finishing its own animation does not cut the exit short', () => {
  const { api, layer } = harness();
  api.closeOverlay(layer);
  /* The panel inside the scrim animates too, and it is the scrim whose
     duration was measured. Ending on the panel hides the layer early. */
  layer.fire('animationend', { target: { notTheLayer: true } });
  assert.strictEqual(layer.hidden, false, 'a descendant animation ended the layer exit');
  layer.fire('animationend', { target: layer });
  assert.strictEqual(layer.hidden, true);
});

check('the layer still hides when the animation never ends at all', () => {
  const { api, layer, clock } = harness();
  api.closeOverlay(layer);
  /* No animationend: the case a display:none ancestor produces, which cannot
     be reached from the page and is the one that strands a scrim. */
  clock.runAll();
  assert.strictEqual(layer.hidden, true, 'an animation that never ended left the layer over the page');
  assert.ok(!layer.hasAttribute('data-closing'), 'the closing mark was left behind');
});

check('the fallback waits out the exit it measured, not the entry', () => {
  const { api, layer, clock } = harness();
  api.closeOverlay(layer);
  const wait = clock.scheduled.filter(entry => entry.live).map(entry => entry.ms);
  assert.strictEqual(wait.length, 1, `expected one pending fallback, saw ${wait.length}`);
  assert.ok(wait[0] >= EXIT_MS,
    `the fallback fires after ${wait[0]}ms, inside the ${EXIT_MS}ms exit -- it would hide the layer mid-animation`);
  assert.ok(wait[0] < ENTRY_MS,
    `the fallback waits ${wait[0]}ms, which is the entry animation: the duration was read before the layer was marked closing`);
  /* The frame an exit is judged to end on comes before the frame its event is delivered on: the fallback waits past it. */
  assert.strictEqual(wait[0], EXIT_MS + motion.SETTLE_MARGIN_MS,
    `the fallback fires at ${wait[0]}ms, on the exit's last frame, ahead of the event that would have ended it`);
});

check('the duration comes from the stylesheet, not from a number in the script', () => {
  const doubled = el => {
    const base = styleFor(el);
    return el.hasAttribute('data-closing')
      ? { animationName: base.animationName, animationDuration: '1.2s', animationDelay: '0.3s' }
      : base;
  };
  const { api, layer, clock } = harness(doubled);
  api.closeOverlay(layer);
  const wait = clock.scheduled.filter(entry => entry.live).map(entry => entry.ms)[0];
  assert.ok(wait >= 1500,
    `a 1.2s exit delayed 0.3s needs at least 1500ms; the fallback waits ${wait}ms, so the wait is fixed in the script`);
});

check('the longest of several animations is what gets waited out', () => {
  assert.strictEqual(motion.longestTimeMs('0.2s, 400ms, 0.1s'), 400);
  assert.strictEqual(motion.longestTimeMs('0.28s'), 280);
  assert.strictEqual(motion.longestTimeMs(''), 0);
  assert.strictEqual(motion.longestTimeMs(null), 0);
});

check('with no exit animation the close is immediate', () => {
  const none = () => ({ animationName: 'none', animationDuration: '0s', animationDelay: '0s' });
  /* A rule that names no animation leaves any duration an earlier rule set in place: no animation runs for it all the same. */
  const unnamed = () => ({ animationName: 'none', animationDuration: '0.28s', animationDelay: '0s' });
  for (const style of [none, unnamed]) {
    const { api, layer, clock } = harness(style);
    api.closeOverlay(layer);
    assert.strictEqual(layer.hidden, true, 'motion is off and the layer still lingered');
    assert.strictEqual(clock.scheduled.filter(entry => entry.live).length, 0,
      'nothing was animating and a timer was armed anyway');
  }
});

/* ---------------- reopening mid-exit ---------------- */

check('a still-painted reopen flushes a hidden layout before replaying its entrance', () => {
  const { api, layer, clock } = harness();
  const hiddenAtLayout = [];
  layer.getBoundingClientRect = () => { hiddenAtLayout.push(layer.hidden); return {}; };
  api.closeOverlay(layer);
  api.openOverlay(layer);
  assert.deepStrictEqual(hiddenAtLayout, [true]);
  assert.strictEqual(layer.hidden, false);
  assert.strictEqual(layer.inert, false);
  clock.runAll();
  assert.strictEqual(layer.hidden, false);
});

check('reopening during an exit leaves the layer up, and keeps it up', () => {
  const { api, layer, clock } = harness();
  api.closeOverlay(layer);
  api.openOverlay(layer);
  assert.strictEqual(layer.hidden, false);
  assert.ok(!layer.hasAttribute('data-closing'), 'the reopened layer is still marked as closing');
  clock.runAll();
  assert.strictEqual(layer.hidden, false,
    'the abandoned close came back and hid a layer the reader had just reopened');
});

check('an exit leaves no listener and no live timer behind it', () => {
  const { api, layer, clock } = harness();
  api.closeOverlay(layer);
  layer.fire('animationend', { target: layer });
  assert.strictEqual(layer.listeners.length, 0, 'the animationend listener was left attached');
  assert.strictEqual(clock.scheduled.filter(entry => entry.live).length, 0, 'the fallback timer was left armed');
});

check('closing twice settles once, not twice', () => {
  const { api, layer, clock } = harness();
  let settled = 0;
  api.closeOverlay(layer, () => { settled++; });
  api.closeOverlay(layer, () => { settled++; });
  clock.runAll();
  layer.fire('animationend', { target: layer });
  assert.strictEqual(settled, 1, `the settled callback ran ${settled} times`);
});

check('closing an already hidden layer settles at once', () => {
  const { api, layer } = harness();
  layer.hidden = true;
  let settled = 0;
  api.closeOverlay(layer, () => { settled++; });
  assert.strictEqual(settled, 1, 'a layer that was already gone never reported itself settled');
});

/* ---------------- out of reach the moment it is dismissed ---------------- */

check('a dismissed layer leaves the accessibility tree at once, not when the fade ends', () => {
  const { api, layer } = harness();
  api.closeOverlay(layer);
  assert.strictEqual(layer.inert, true,
    'the layer animates out while still reachable: a screen reader is offered controls inside a dialog the reader has already dismissed');
  layer.fire('animationend', { target: layer });
  assert.strictEqual(layer.inert, false, 'the layer was left inert after it was hidden');
});

check('a reopened layer is reachable again', () => {
  const { api, layer } = harness();
  api.closeOverlay(layer);
  api.openOverlay(layer);
  assert.strictEqual(layer.inert, false,
    'the layer is back on screen but unreachable -- nothing in it can be focused or announced');
});

check('without inert the close is immediate rather than quietly unreachable', () => {
  const { api, layer, clock } = harness(null, { inert: false });
  api.closeOverlay(layer);
  assert.strictEqual(layer.hidden, true,
    'this browser cannot take the layer out of the accessibility tree, so animating it out leaves a dismissed dialog audible');
  assert.strictEqual(clock.scheduled.filter(entry => entry.live).length, 0);
});

/* ---------------- not while a layer is leaving ---------------- */

/*
 * A View Transition snapshots the whole document. Every rail destination and
 * every sheet entry dismisses its overlay and changes the page in the same
 * tick, so a transition started there captures a drawer frozen mid-slide and
 * cross-fades it over the drawer's own still-running animation. That is the
 * glitch picking a destination from the open rail produced, and it is only
 * visible in a real browser -- which is why the condition is asserted here,
 * where it can be driven.
 */
check('an exit in flight is reported, so the page transition can stand down', () => {
  const { api, layer } = harness();
  assert.strictEqual(api.anyOverlayClosing(), false, 'nothing is closing yet');
  api.closeOverlay(layer);
  assert.strictEqual(api.anyOverlayClosing(), true,
    'a layer is animating out and nothing says so, so a whole-document transition will be laid over it');
  layer.fire('animationend', { target: layer });
  assert.strictEqual(api.anyOverlayClosing(), false, 'the exit finished and the flag is stuck on');
});

check('the timer path clears the in-flight flag too', () => {
  const { api, layer, clock } = harness();
  api.closeOverlay(layer);
  clock.runAll();
  assert.strictEqual(api.anyOverlayClosing(), false,
    'an exit that ended on the timer leaves the flag set, so page transitions stay disabled for the rest of the session');
});

check('reopening clears the in-flight flag', () => {
  const { api, layer } = harness();
  api.closeOverlay(layer);
  api.openOverlay(layer);
  assert.strictEqual(api.anyOverlayClosing(), false, 'a cancelled exit still counts as in flight');
});

check('two layers closing are both tracked', () => {
  const { api, layer } = harness();
  const second = makeLayer();
  api.closeOverlay(layer);
  api.closeOverlay(second);
  layer.fire('animationend', { target: layer });
  assert.strictEqual(api.anyOverlayClosing(), true,
    'one of two exits finished and the flag already cleared, so the other is still moving when a transition starts');
  second.fire('animationend', { target: second });
  assert.strictEqual(api.anyOverlayClosing(), false);
});

check('the page transition actually consults it', () => {
  /* Asked of features/shell/pages-controller.ts: a screen change starts a transition, and never while a layer is leaving. */
  const { createPages } = require('../apps/web/src/features/shell/pages-controller.ts');
  const started = [];
  let leaving = false;
  const screen = { classList: { add() {}, remove() {} }, querySelector: () => null };
  const pages = createPages({
    screens: () => [screen], screen: () => screen, activeTopbar: () => null, setRootProperty() {},
    startViewTransition: change => { started.push('transition'); change(); return { ready: Promise.resolve(), updateCallbackDone: Promise.resolve() }; },
    motion: () => true, layerLeaving: () => leaving, reducedMotion: () => false, scrollToTop() {}, setTimeout() {}, requestAnimationFrame() {},
    paintRail() {}, mountVisual() {}, clearAddress() {}, paintDock() {}
  });
  pages.show('repos');
  assert.deepStrictEqual(started, ['transition'], 'a screen change no longer starts a transition at all');
  leaving = true;
  pages.show('work');
  assert.deepStrictEqual(started, ['transition'], 'a screen change does not ask whether a layer is leaving, so it will cross-fade a snapshot over one that is');
});

/* ---------------- what counts as open ---------------- */

check('a layer part-way through its exit does not count as open', () => {
  const { api, layer } = harness();
  assert.strictEqual(api.overlayOpen(layer), true);
  api.closeOverlay(layer);
  assert.strictEqual(api.overlayOpen(layer), false,
    'a dismissed dialog still reports itself open, so it will steal focus and swallow Escape on its way out');
  layer.fire('animationend', { target: layer });
  assert.strictEqual(api.overlayOpen(layer), false);
});

/* ---------------- every layer routed through the helpers ---------------- */

/*
 * Derived from the page rather than listed here: a seventh overlay added later
 * is covered the day its markup lands, and a scrim renamed does not quietly
 * fall out of the set.
 */
const scrimIds = [...htmlSource.matchAll(/<div[^>]*class="[^"]*\b(?:scrim|side-scrim|sheet-scrim|stage-scrim|palette-scrim)\b[^"]*"[^>]*id="([^"]+)"/g)]
  .map(match => match[1]);

check('the page still has the overlays this guard is about', () => {
  assert.ok(scrimIds.length >= 6,
    `found ${scrimIds.length} scrims in index.html (${scrimIds.join(', ')}); the selector no longer finds them, so everything below is vacuous`);
});

/*
 * A scrim is never shown or hidden by hand, in any module of the page. The
 * mechanism, not the name: a write to its `hidden` -- the property, or the
 * attribute set, toggled or removed -- skips the exit. A scrim is reached by
 * a lookup of its id, by anything named for one (`scrim`, `paletteScrim`, a
 * dependency's `scrim()`), or by a name bound to either. The overlay module
 * (components/overlay-motion.ts) is the one place a layer's `hidden` is
 * written, at the end of its exit. Read over each module's syntax tree
 * (test/helpers/page-syntax.js), so a comment that says so writes nothing.
 */
const pageSyntax = require('./helpers/page-syntax');
function scrimWrites(source) {
  const { ts } = pageSyntax;
  const named = name => /scrim$/i.test(name);
  const looksUp = node => ts.isCallExpression(node) && node.arguments.length > 0 && ts.isStringLiteralLike(node.arguments[0])
    && scrimIds.some(id => node.arguments[0].text === `#${id}` || (node.arguments[0].text === id && /getElementById$/.test(node.expression.getText())));
  const bound = new Set();
  const isScrim = node => {
    if (ts.isParenthesizedExpression(node) || ts.isNonNullExpression(node) || ts.isAsExpression(node)) return isScrim(node.expression);
    if (looksUp(node)) return true;
    if (ts.isCallExpression(node)) return isScrim(node.expression);
    if (ts.isIdentifier(node)) return named(node.text) || bound.has(node.text);
    if (ts.isPropertyAccessExpression(node)) return named(node.name.text);
    return false;
  };
  pageSyntax.walk(source, node => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && isScrim(node.initializer)) bound.add(node.name.text);
  });
  const hits = [];
  pageSyntax.walk(source, node => {
    const assigned = ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
      && ts.isPropertyAccessExpression(node.left) && node.left.name.text === 'hidden' && isScrim(node.left.expression);
    const attribute = ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
      && ['setAttribute', 'removeAttribute', 'toggleAttribute'].includes(node.expression.name.text)
      && node.arguments.length > 0 && ts.isStringLiteralLike(node.arguments[0]) && node.arguments[0].text === 'hidden'
      && isScrim(node.expression.expression);
    if (assigned || attribute) hits.push(pageSyntax.where(source, node));
  });
  return hits;
}

check('no module of the page shows or hides a scrim by hand', () => {
  const exit = path.join(pageSyntax.PAGE, 'components', 'overlay-motion.ts');
  const files = pageSyntax.pageFiles().filter(file => file !== exit);
  assert.ok(files.length > 100, `the page's sources were not found (${files.length})`);
  assert.deepStrictEqual(files.flatMap(file => scrimWrites(pageSyntax.parse(file))), []);
});

check('a scrim is found however it is reached, and a read, another layer or a comment is no write', () => {
  const planted = text => scrimWrites(pageSyntax.parse(path.join(pageSyntax.PAGE, 'planted.ts'), text)).length;
  assert.strictEqual(planted("$('#paletteScrim').hidden = true;"), 1);
  assert.strictEqual(planted("document.getElementById('sheetScrim').hidden = false;"), 1);
  assert.strictEqual(planted("const layer = document.querySelector('#stageScrim'); layer.hidden = true;"), 1);
  assert.strictEqual(planted('deps.elements().scrim.hidden = false;'), 1);
  assert.strictEqual(planted("deps.scrim().toggleAttribute('hidden', true);"), 1);
  assert.strictEqual(planted("navScrim.removeAttribute('hidden');"), 1);
  assert.strictEqual(planted("(document.getElementById('scrim') as HTMLElement).setAttribute('hidden', '');"), 1);
  assert.strictEqual(planted("if ($('#paletteScrim').hidden) close();\n// $('#scrim').hidden = true\nconst modal = $('#modal'); modal.hidden = true;\n$('#sideScrim').classList.add('open');"), 0);
});

/*
 * That the dialogs run these rules -- an exit marked, measured and waited
 * for, and none with motion off -- is the browser's to show
 * (test/e2e/ui-lifecycle.spec.js). This is the module being on the page.
 */
check('the page carries the overlay rules, and keeps them offline', () => {
  const order = shellImports();
  const motionAt = order.indexOf('apps/web/src/components/overlay-motion.ts');
  assert.ok(motionAt !== -1 && motionAt < order.indexOf('apps/web/src/main.tsx'),
    'overlay-motion.ts is not among the modules the page is composed after');
  const shell = builtShell();
  assert.ok(shell.precaches(shell.entry),
    'the entry that carries overlay-motion.ts is not precached; offline, the whole app would be dead');
});

/* ---------------- the stylesheet has to resolve ---------------- */

/*
 * An undefined custom property with no fallback does not fail loudly: the whole
 * declaration becomes invalid at computed-value time, so a border quietly falls
 * back to currentColor and paints in the text colour, and a colour falls back
 * to whatever it inherits. Six declarations were shipping that way -- a warning
 * with no warning colour, governance borders drawn in the text colour, a panel
 * with no background -- and nothing anywhere reported it.
 *
 * A property that is written from JavaScript is legitimately absent from the
 * stylesheet, which is exactly what the fallback in var(--x, y) is for. So the
 * rule is not "every property must be defined": it is "every reference must
 * either resolve or carry a fallback".
 */
check('every custom property either resolves or carries a fallback', () => {
  const all = sheet.declarations();
  const defined = new Set(all.filter(declaration => declaration.prop.startsWith('--')).map(declaration => declaration.prop));
  const orphans = new Map();
  for (const declaration of all) {
    for (const call of sheet.varCalls(declaration.value)) {
      if (call.fallback || defined.has(call.name)) continue;
      if (!orphans.has(call.name)) orphans.set(call.name, declaration.decl.source.start.line);
    }
  }
  assert.strictEqual(orphans.size, 0,
    `these are referenced with no definition and no fallback, so their declarations are dropped: ${
      [...orphans].map(([name, line]) => `${name} (line ${line})`).join(', ')}`);
});

/* ---------------- the cascade ---------------- */

/* Every style rule in source order, keyframe steps among them, with what it declares and the queries around it. */
const rules = sheet.rules();
/* Whether a rule declares a property, and, given a pattern, with a value that matches it. */
const declares = (rule, property, pattern) => Object.prototype.hasOwnProperty.call(rule.decl, property) && (!pattern || pattern.test(rule.decl[property]));
/* The rules for one selector, exactly as written, wherever they stand; and whether any selector of the sheet matches a pattern. */
const rulesFor = selector => rules.filter(rule => rule.selectors.includes(selector));
const styles = pattern => rules.some(rule => rule.selectors.some(selector => pattern.test(selector)));

function specificity(selector) {
  const ids = (selector.match(/#[\w-]+/g) || []).length;
  const classes = (selector.match(/\.[\w-]+/g) || []).length +
    (selector.match(/\[[^\]]*\]/g) || []).length +
    (selector.match(/(?<!:):(?!:)[\w-]+/g) || []).length;
  const bare = selector.replace(/\[[^\]]*\]/g, '').replace(/::?[\w-]+/g, '').replace(/[.#][\w-]+/g, '');
  const elements = (bare.match(/(?:^|[\s>+~])[a-zA-Z][\w-]*/g) || []).length;
  return [ids, classes, elements];
}

function heavier(a, b) {
  for (let i = 0; i < 3; i++) { if (a[i] !== b[i]) return a[i] > b[i]; }
  return null; /* a tie: source order decides */
}

function subject(selector) {
  const compound = selector.trim().split(/[\s>+~]+/).pop();
  return compound.replace(/\[[^\]]*\]/g, '') || compound;
}

/*
 * The steps of one @keyframes, from the tree. Its body was once matched by a
 * lazy regex that stopped at the first line-leading brace and swallowed the
 * three blocks that followed, which is how a backdrop that only fades was
 * read as a panel that moves.
 */
function keyframeSteps(name) {
  return sheet.keyframes(name) || [];
}

/* Split selector lists so each selector is judged on its own weight. */
function eachSelector(rule) {
  return rule.selectors.map(one => ({ selector: one, decl: rule.decl, at: rule.at, within: rule.within }));
}

/* A rule that switches an animation off is not an exit; without this the
   motion-off and reduced-motion rules are read as exits and then checked
   for being outweighed by themselves. */
const exits = rules.filter(rule => rule.selector.includes('[data-closing]') && declares(rule, 'animation') && !declares(rule, 'animation', /^none\b/))
  .flatMap(eachSelector);
const stills = rules.filter(rule => declares(rule, 'animation', /^none\b/)).flatMap(eachSelector);

/* ---------------- the create mark, the way out, and depth ---------------- */

/*
 * The ring has to be closed.
 *
 * It was an open arc, which left a stroke running off the planet with nothing
 * terminating it -- at 17px that reads as a letter Q or a magnifier, and the
 * plus floated unattached in the corner. A closed ellipse is the shape a
 * reader already knows. This checks the element type rather than the path
 * data, because "closed" is a property of the geometry, not of a `d` string.
 */
check('the create mark draws a closed ring, not an open arc', () => {
  const button = htmlSource.match(/<button[^>]*data-feature="repository\.create"[\s\S]*?<\/button>/);
  assert.ok(button, 'the create control is gone');
  const ring = button[0].match(/<(\w+)[^>]*class="nv-planet-ring"[^>]*\/?>/);
  assert.ok(ring, 'the ring is gone from the mark');
  assert.ok(['ellipse', 'circle'].includes(ring[1]),
    `the ring is a <${ring[1]}>, which can be an open stroke; a closed ellipse or circle cannot be`);
  assert.ok(!/<path[^>]*class="nv-planet-ring"/.test(button[0]),
    'the ring is drawn as a path again, which is how the trailing arc got in');
  /*
   * The tilt has to live in the cascade. As a transform attribute it loses to
   * the hover rule's own transform, and the ring snaps flat the moment a
   * pointer touches the button.
   */
  assert.ok(!/class="nv-planet-ring"[^>]*transform=/.test(button[0]),
    'the ring carries a transform attribute, which the hover rule overrides rather than composes with');
  const rest = rules.filter(rule => eachSelector(rule).some(one => one.selector.trim() === '.nv-planet-ring'));
  assert.ok(rest.some(rule => declares(rule, 'transform', /^rotate/)),
    'nothing in the cascade tilts the ring, so the planet reads flat');
});

/*
 * A dialog needs a visible way out. Escape and a backdrop press both work and
 * neither is discoverable; on a phone the backdrop is a guess and Escape needs
 * a keyboard. Settings is the case that made this obvious -- a panel of
 * switches whose only labelled exit said "Done" at the bottom of a scroll.
 */
check('every dialog offers a close control where a reader looks for one', () => {
  const close = htmlSource.match(/<button[^>]*id="modalClose"[^>]*>/);
  assert.ok(close, 'the dialog has no close control');
  /*
   * "Close dialog", not "Close". An informational dialog's footer button is
   * already named Close, and two controls sharing one accessible name in one
   * dialog is ambiguous to a screen reader, not merely to a test locator.
   */
  assert.ok(/aria-label="Close dialog"/.test(close[0]),
    'the close control has no accessible name, or one that collides with a footer button named Close');
  assert.ok(/title="Close dialog"/.test(close[0]), 'the close control has no tooltip, so a pointer gets no name');
  /* That it answers as Cancel does -- a dialog dismissed from the corner has not
     been confirmed -- is asked of components/modal.ts in test/page-dialogs.test.js,
     and of the page in test/e2e/page-dialogs.spec.js. */
  /* And it has to sit beside the title rather than below it. */
  assert.ok(/<div class="modal-head">[\s\S]{0,400}id="modalClose"/.test(htmlSource),
    'the close control is outside the dialog header, so it stacks under the title');
  const head = rules.find(rule => eachSelector(rule).some(one => one.selector.trim() === '.modal-head'));
  assert.ok(head && declares(head, 'display', /^flex\b/),
    'the dialog header does not lay out as a row, so the control falls below the name');
  /* 44px of reachable target, however the visible mark is sized. */
  const reach = rules.filter(rule => /\.modal-close/.test(rule.selector))
    .flatMap(rule => Object.entries(rule.decl).filter(([property]) => /(?:width|height)$/.test(property)).map(([, value]) => /^(\d+)px/.exec(value)))
    .filter(Boolean).map(match => Number(match[1]));
  assert.ok(reach.some(value => value >= 44),
    `the close control's largest box is ${Math.max(0, ...reach)}px; a touch target needs 44`);
});

/*
 * Depth, as material rather than as z-index.
 *
 * What rests on the page is solid: a card is a slab and blurs nothing. What
 * floats over still content -- the section sheet, the palette, the floating
 * action's menu -- is glass, made of the glass tokens, so where glass cannot
 * be drawn the tokens turn it solid in one place. A dialog is solid as well,
 * and it is the page behind it that steps back, dimmed and blurred by the
 * scrim. So a blur is only ever a layer's, and the layers that blur are named
 * here: a surface that blurs what moves beneath it is sampled again on every
 * frame, and a surface a reader reads from is not one to see through.
 */
check('what rests is solid, what floats is glass, and a dialog is solid over a page that steps back', () => {
  const blurring = rules.filter(rule => !rule.within.some(at => at.startsWith('keyframes'))
    && rule.declarations.some(d => /^(-webkit-)?backdrop-filter$/i.test(d.prop) && !/^none\b/.test(d.value)));
  const named = [...new Set(blurring.flatMap(rule => rule.selectors))].sort();
  assert.deepStrictEqual(named, ['.nv-fab-menu', '.palette', '.palette-scrim', '.scrim', '.sheet', '.sheet-scrim', '.side-scrim', '.stage-scrim', '.trust-error-backdrop', 'body::after'].sort(),
    'something blurs the page that is not a floating layer or the veil behind one');
  /* Each blur is said twice, for the engine that still wants its prefix. */
  for (const rule of blurring) {
    assert.strictEqual(rule.decl['-webkit-backdrop-filter'], rule.decl['backdrop-filter'], `${rule.selector} blurs in one engine and not in another`);
  }
  /* No blur is left to cancel: a rule that turns one off is answering a rule that should not turn it on. */
  const cancelled = rules.filter(rule => rule.declarations.some(d => /^(-webkit-)?backdrop-filter$/i.test(d.prop) && /^none\b/.test(d.value))).map(rule => rule.selector);
  assert.deepStrictEqual(cancelled, [], 'a blur is switched off somewhere, so something still switches it on');

  /* Resting. */
  const resting = rules.filter(rule => rule.selectors.includes('.card') && rule.selectors.includes('.glass') && !rule.within.length);
  assert.ok(resting.some(rule => declares(rule, 'background', /^var\(--surface-raised\)$/) && declares(rule, 'box-shadow', /^var\(--shadow-raised\)$/)),
    'a resting card is not the solid raised surface');

  /* Floating: glass, by the tokens, so the fallback in tokens.css reaches every one of them. */
  const floating = rules.filter(rule => ['.sheet', '.palette', '.nv-fab-menu'].every(one => rule.selectors.includes(one)) && declares(rule, 'backdrop-filter'));
  assert.strictEqual(floating.length, 1, 'the floating layers are not one material');
  assert.deepStrictEqual([floating[0].decl['backdrop-filter'], floating[0].decl.background], ['var(--glass-filter)', 'var(--glass-fill)']);
  assert.ok(/var\(--glass-edge\)/.test(floating[0].decl.border) && /var\(--glass-sheen\)/.test(floating[0].decl['box-shadow']) && /var\(--shadow-overlay\)/.test(floating[0].decl['box-shadow']),
    'glass has lost its edge, its sheen or its shadow');
  const glass = Object.fromEntries(sheet.declarations().filter(d => /^--glass-(fill|filter)$/.test(d.prop) && !d.within.length && /^:root,\s*\.lens$/.test(d.selector.trim())).map(d => [d.prop, d.value]));
  const alpha = /^rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*([\d.]+)\s*\)$/.exec(glass['--glass-fill']);
  assert.ok(alpha && Number(alpha[1]) >= 0.5 && Number(alpha[1]) < 1, `glass is filled ${glass['--glass-fill']}: either nothing shows through it or what is on it cannot be read`);
  assert.ok(/^blur\(\s*(\d+)px\)/.test(glass['--glass-filter']) && Number(/^blur\(\s*(\d+)px\)/.exec(glass['--glass-filter'])[1]) >= 16, `glass blurs ${glass['--glass-filter']}`);

  /* Dialog: solid, over a scrim that dims and blurs the page. */
  assert.ok(rulesFor('.modal').some(rule => declares(rule, 'background', /^var\(--surface-overlay\)$/)), 'a dialog is not the solid overlay surface');
  for (const selector of ['.scrim', '.trust-error-backdrop']) {
    const scrim = rulesFor(selector).find(rule => declares(rule, 'backdrop-filter'));
    assert.ok(scrim && declares(scrim, 'background', /^var\(--surface-scrim\)$/), `${selector} does not dim the page`);
    assert.ok(Number(/^blur\(\s*(\d+)px\)/.exec(scrim.decl['backdrop-filter'])[1]) >= 12, `${selector} leaves the page behind a dialog in focus`);
  }
  /* The veil behind a floating layer is lighter than the scrim behind a dialog: the page stays a place. */
  const veils = rules.filter(rule => rule.selectors.includes('.sheet-scrim') && declares(rule, 'backdrop-filter'));
  assert.ok(veils.length === 1 && Number(/^blur\(\s*(\d+)px\)/.exec(veils[0].decl['backdrop-filter'])[1]) < 18, 'the veil behind a floating layer blurs the page as hard as a dialog does');
  assert.ok(rules.some(rule => rule.selectors.includes('.sheet-scrim') && declares(rule, 'background', /^var\(--surface-veil\)$/)), 'the veil is not the veil token');
});

/* ---------------- travelling down the page on a phone ---------------- */

/*
 * The reveals are driven by the scroll position itself. Three things have to
 * hold or the feature is worse than not having it: it must be gated on support
 * so an unsupporting browser is not left running the animation on the clock
 * (which would land every section at its `from` keyframe and hide the page);
 * it must be gated on reduced motion; and the progress bar must name the
 * scroller that actually scrolls.
 */
check('the phone reveals are driven by scroll, and degrade to nothing', () => {
  const timelines = sheet.declarations().filter(declaration => declaration.prop === 'animation-timeline');
  assert.ok(timelines.some(declaration => /^view\(\)/.test(declaration.value)),
    'nothing is driven by a view timeline, so the reveals are not tied to the scroll');
  /* Every scroll-driven declaration sits inside an @supports for the feature. */
  const gates = sheet.atRules('supports').filter(gate => /^\(animation-timeline:\s*(?:view|scroll)\(\)\)$/.test(gate.params.trim()));
  assert.ok(gates.length >= 2,
    'the scroll-driven rules are not gated on @supports, so an unsupporting browser runs them on the clock');
  /*
   * A declaration, not text. Counting text once read the gates' own
   * `(animation-timeline: view())` as declarations and reported two ungated
   * uses that did not exist; the tree tells a declaration from a condition.
   */
  const scrollDriven = timelines.filter(declaration => /^(?:view|scroll)\(/.test(declaration.value));
  const gated = declaration => declaration.within.some(query => /^supports\s*\(animation-timeline:/.test(query));
  assert.ok(scrollDriven.length >= 3,
    `only ${scrollDriven.length} scroll-driven declaration(s) found; this check has nothing to prove`);
  assert.strictEqual(scrollDriven.filter(gated).length, scrollDriven.length,
    `${scrollDriven.length - scrollDriven.filter(gated).length} animation-timeline declaration(s) sit outside an @supports gate`);
  /*
   * Checked per declaration, not across the file. The first version asked
   * whether a reduced-motion gate existed anywhere after the first @supports
   * -- so stripping the gate off one of the two blocks left the other one to
   * satisfy it, and the perturbation walked through. Every scroll-driven
   * declaration has to sit inside a reduced-motion gate of its own block.
   */
  const unmoved = scrollDriven.filter(declaration => !declaration.within.some(query => /^media\s*\(prefers-reduced-motion:\s*no-preference\)/.test(query)));
  assert.deepStrictEqual(unmoved.map(declaration => `${declaration.selector} { animation-timeline: ${declaration.value} }`), [],
    'a scroll-driven animation carries no reduced-motion gate');
  /*
   * scroll(root), measured rather than assumed: at phone width the document is
   * the scroller and the overview container is not, so scroll(nearest) bound
   * to no timeline at all and the bar sat at zero from top to bottom.
   */
  assert.ok(timelines.some(declaration => /^scroll\(root\b/.test(declaration.value)),
    'the page progress reads a scroller other than the root, which is not what scrolls on a phone');
  assert.ok(!timelines.some(declaration => /^scroll\(nearest\b/.test(declaration.value)),
    'a scroll timeline still says nearest, which resolves to no scroller here');
  /* Hidden until the feature is confirmed, so it never shows as a dead line. */
  const bar = rules.find(rule => eachSelector(rule).some(one => one.selector.trim() === '.ov-scroll-progress'));
  assert.ok(bar && declares(bar, 'display', /^none\b/),
    'the progress bar is visible by default, so a browser without scroll timelines shows an empty rule');
});

/* ---------------- the landing stage ---------------- */

/*
 * The scene is allowed to fail, and it fails to a picture rather than to a
 * hole. The 1.5MB of video this replaced was a landing page nobody waited for
 * on a slow connection, and a flat rectangle on any build without the codec.
 * The portal draws itself, so the still and the motion are the same picture:
 * a reader who asked for less motion gets one frame of it rather than a
 * substitute image that has to be shipped, kept in step, and proven to paint.
 *
 * What that costs instead is WebGL, which can be absent for reasons that are
 * none of the reader's business. So the markup guard is not that the canvas
 * works -- it is that nothing on this page depends on it working.
 */
check('the landing scene draws itself rather than shipping a picture', () => {
  const tag = htmlSource.match(/<canvas[^>]*id="lpPortal"[^>]*>/);
  assert.ok(tag, 'the landing canvas is gone');
  assert.ok(/class="[^"]*\blp-portal\b/.test(tag[0]),
    'the canvas does not carry .lp-portal, so none of the stage styling reaches it');

  /*
   * The scene ships no media at all now. Asserting the files are absent is
   * the guard that catches the video being restored beside the canvas and
   * quietly downloaded again by a browser that still has the old markup
   * cached -- and it is what keeps the weight claim honest.
   */
  ['assets/orbit-hero.mp4', 'assets/orbit-hero.webm', 'assets/orbit-hero.jpg'].forEach(file => {
    assert.ok(!fs.existsSync(path.join(root, 'public', file)),
      `${file} is still in the build; the scene is meant to cost no download`);
  });
  assert.ok(!/<video[^>]*id="lpVideo"/.test(htmlSource),
    'the landing video is back, so the scene has two subjects and one of them is 1.5MB');

  /*
   * The canvas is transparent until the first frame lands, so it is held at
   * zero opacity and revealed by a class the script only adds once something
   * has been drawn. That gate is allowed to reach the canvas and nothing
   * else: a rule that holds the stage or the ground at zero takes the whole
   * picture away on any build where the reveal never runs.
   */
  const portalRules = rules.filter(rule => eachSelector(rule).some(one => /\.lp-portal\b/.test(one.selector)));
  assert.ok(portalRules.length, 'the canvas has no styling of its own, so it has no size');
  const gated = rules.filter(rule => declares(rule, 'opacity', /^0(\D|$)/))
    .flatMap(eachSelector).map(one => one.selector)
    .filter(selector => /\.lp-(portal|stage|ground|glow)\b/.test(selector));
  assert.ok(gated.length, 'nothing holds the canvas back until it has drawn a frame');
  assert.ok(gated.every(selector => /\.lp-portal\b/.test(selector)),
    `the reveal gate reaches past the canvas itself: ${gated.join(' | ')}`);
  assert.ok(rules.some(rule => eachSelector(rule).some(one => /\.lp-portal\.is-live\b/.test(one.selector))
      && declares(rule, 'opacity', /^1\b/)),
    'nothing brings the canvas back, so the scene is held at zero opacity forever');

  /*
   * The vortex script has to be in the document before the script that
   * drives it, or the driver finds no factory and hides the canvas on every
   * load.
   *
   * Matched as an import of the entry, not as a filename. Reading the first
   * mention of the file anywhere finds a comment instead, which reports the
   * right order whatever the imports actually do -- this guard was written
   * that way once, against the page's script tags, and swapping the two
   * walked straight through it.
   */
  const imports = shellImports();
  const tagAt = name => imports.findIndex(entry => entry.endsWith(`/${name}`));
  const sceneAt = tagAt('vortex.ts');
  const stageAt = tagAt('landing-stage.ts');
  assert.ok(sceneAt !== -1, 'the vortex script is not in the document');
  assert.ok(stageAt !== -1, 'the landing-stage script is not in the document');
  assert.ok(sceneAt < stageAt,
    'landing-stage.ts is evaluated before vortex.ts, so the factory is never there when it looks');
  assert.ok(!fs.existsSync(path.join(root, 'apps/web/src/visualizations/plasma-ring.js')) && tagAt('plasma-ring.js') === -1,
    'the plasma ring is back beside the vortex, so the landing ships two scenes and draws one');
  const shape = (tag[0].match(/data-vortex="([^"]*)"/) || [])[1];
  assert.ok(shape && Object.prototype.hasOwnProperty.call(loadVortex().PRESETS, shape),
    `the canvas names a vortex shape the module does not have: ${shape}`);
});

/*
 * The module, asked rather than read. It touches no DOM until create() is
 * called, so importing it is enough to reach its tables and the arithmetic
 * that sizes the mesh.
 */
function loadVortex() {
  return require('../apps/web/src/visualizations/vortex.ts').default;
}

/*
 * The scene, drawn on a stand-in for WebGL that keeps every call made of it.
 * What the scene asks of the context -- the options it asks for one with,
 * the buffers it fills and the calls that draw them -- is what these checks
 * read, not the text that would make those calls. `renderer` is the name the
 * device gives its renderer; `refusesCaveat`, whether it refuses a context
 * that would be drawn in software.
 */
const GL = Object.freeze({
  ARRAY_BUFFER: 34962, ELEMENT_ARRAY_BUFFER: 34963, STATIC_DRAW: 35044, FLOAT: 5126, UNSIGNED_SHORT: 5123,
  UNSIGNED_INT: 5125, LINES: 1, POINTS: 0, COLOR_BUFFER_BIT: 16384, BLEND: 3042, DEPTH_TEST: 2929, ONE: 1,
  ONE_MINUS_SRC_ALPHA: 771, VERTEX_SHADER: 35633, FRAGMENT_SHADER: 35632, COMPILE_STATUS: 35713, LINK_STATUS: 35714,
  RENDERER: 7937
});
function drawVortex({ renderer = 'ANGLE (a discrete GPU)', refusesCaveat = false, options = {} } = {}) {
  const calls = [];
  const asked = [];
  const context = () => new Proxy({}, {
    get(target, name) {
      if (Object.prototype.hasOwnProperty.call(GL, name)) return GL[name];
      if (name === 'getShaderParameter' || name === 'getProgramParameter') return () => true;
      if (name === 'getExtension') return () => null;
      if (name === 'getParameter') return () => renderer;
      if (name === 'getAttribLocation') return () => 0;
      return (...args) => { calls.push([name, args]); return {}; };
    }
  });
  const contextFor = request => (request && request.failIfMajorPerformanceCaveat && refusesCaveat ? null : context());
  const canvas = {
    width: 0, height: 0, clientWidth: 800, clientHeight: 600,
    ownerDocument: { createElement: () => ({ getContext: (kind, request) => contextFor(request) }) },
    getContext(kind, request) { asked.push({ kind, ...request }); return contextFor(request); },
    addEventListener() {}, removeEventListener() {},
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 800, height: 600 })
  };
  const scene = loadVortex().create(canvas, { preset: 'column', ...options });
  if (scene) scene.renderStill();
  return {
    scene, asked,
    called: name => calls.filter(([called]) => called === name).map(([, args]) => args)
  };
}

/*
 * The vertex count is a cliff, not a slope.
 *
 * Indices are UNSIGNED_SHORT, so the strand mesh may hold 65536 vertices and
 * not one more. Past that the indices wrap to the start of the buffer and the
 * lattice draws a garbled subset of itself -- it does not throw, warn, or fail
 * to compile. Every tier must stay under the cliff on its own; the refusal in
 * build() is the belt behind it.
 */
check('the vortex cannot ask for more vertices than its index type can address', () => {
  /* The lattice is drawn by 16-bit indices, from a buffer of them: the limit below is that index type's. */
  const drawn = drawVortex();
  const indices = drawn.called('bufferData').filter(([target]) => target === GL.ELEMENT_ARRAY_BUFFER).map(([, data]) => data);
  assert.strictEqual(indices.length, 1, 'the lattice is not drawn from one buffer of indices');
  assert.ok(indices[0] instanceof Uint16Array, 'the index type changed; this guard is measuring a limit that no longer applies');
  const lines = drawn.called('drawElements');
  assert.ok(lines.length > 0 && lines.every(([mode, , type]) => mode === GL.LINES && type === GL.UNSIGNED_SHORT),
    'the lattice is not drawn by its 16-bit indices');
  assert.ok(Math.max(...indices[0]) < 65536, 'an index wrapped past what its type can address');
  const vortex = loadVortex();
  assert.strictEqual(vortex.VERTEX_LIMIT, 65536);
  assert.ok(vortex.TIERS.length >= 2, 'the budget no longer steps down for a small screen');
  vortex.TIERS.forEach(tier => {
    const vertices = vortex.strandVertices(tier);
    assert.strictEqual(vertices, tier.strands * (tier.segments + 1),
      'strandVertices() no longer counts what build() lays out');
    assert.ok(vertices <= vortex.VERTEX_LIMIT,
      `a tier of ${tier.strands} strands x ${tier.segments} segments asks for ${vertices} vertices, past the index limit`);
  });
  /* Smaller boxes get smaller meshes, never larger ones. */
  const counts = vortex.TIERS.map(tier => tier.strands * (tier.segments + 1) + tier.motes + tier.field);
  counts.slice(1).forEach((count, i) => assert.ok(count > counts[i], 'a smaller screen is given a heavier scene'));
  /* A budget past the limit is refused outright: no lattice is drawn, rather than one stitched to itself. */
  const past = { upTo: Infinity, strands: 1000, segments: 72, motes: 10, field: 10, comets: 1 };
  assert.ok(vortex.strandVertices(past) > vortex.VERTEX_LIMIT);
  const refused = drawVortex({ options: { tiers: [past] } });
  assert.ok(refused.scene, 'a scene with a budget past the limit was not made at all');
  assert.deepStrictEqual(refused.called('drawElements'), [], 'a mesh past the limit was drawn');
  assert.ok(!refused.called('bufferData').some(([target]) => target === GL.ELEMENT_ARRAY_BUFFER),
    'a mesh past the limit was handed to the GPU');
});

/*
 * The pacer, run against a clock rather than read.
 *
 * Each case is a device: the intervals between its frames, in milliseconds.
 * The old budget counted frames -- 45 to warm up, 30 slow ones per tier -- so
 * a renderer at a second a frame held the full scene for more than a minute
 * and never rested at all. These are the answers that budget could not give.
 */
check('the vortex budget answers to the clock, and rests a device that cannot keep up', () => {
  const vortex = loadVortex();
  assert.strictEqual(typeof vortex.pacer, 'function', 'the pacer is not reachable, so none of this is proven');
  /* Feed one interval at a time until a verdict; report when (simulated ms) and what. */
  const drive = (start, interval, limit) => {
    const pace = vortex.pacer(start);
    const log = [];
    let clock = 0;
    for (let i = 0; clock < (limit || 60000); i += 1) {
      const dt = typeof interval === 'function' ? interval(i) : interval;
      clock += dt;
      const verdict = pace.step(dt);
      if (verdict !== 'steady') log.push({ at: clock, verdict, cap: pace.cap() });
      if (verdict === 'rest') break;
    }
    return { log, cap: pace.cap(), rest: log.find(entry => entry.verdict === 'rest') };
  };

  /* A device that keeps up is never touched. */
  assert.deepStrictEqual(drive(2, 16).log, [], 'a 60fps device lost detail');
  assert.deepStrictEqual(drive(0, 33).log, [], 'the lite scene at its own thirty frames a second was rested');

  /* Mildly behind: one tier at a time, each within about two seconds, and never rested at the lightest. */
  const mild = drive(2, 50);
  assert.deepStrictEqual(mild.log.map(entry => entry.cap), [1, 0], 'a 20fps device was not stepped down one tier at a time');
  assert.ok(mild.log[0].at < 2500, `the first step down took ${mild.log[0].at}ms`);
  assert.ok(!mild.rest, 'a device that can hold twenty frames a second at the lightest tier was rested');

  /* Grossly behind: straight to the lightest, then rested within seconds. */
  const gross = drive(2, 600);
  assert.deepStrictEqual(gross.log[0], { at: gross.log[0].at, verdict: 'lower', cap: 0 }, 'a device at 600ms a frame was lowered one tier at a time');
  assert.ok(gross.rest && gross.rest.at <= 6000, `a device at 600ms a frame was still drawing at ${gross.rest && gross.rest.at}ms`);
  const lite = drive(0, 300);
  assert.ok(lite.rest && lite.rest.at <= 4000, `the lite scene at 300ms a frame was still drawing at ${lite.rest && lite.rest.at}ms`);

  /* A renderer that needs whole seconds a frame rests on its second one. */
  const stalled = drive(2, 5000);
  assert.ok(stalled.rest && stalled.rest.at <= 10000, `a five-second frame was answered at ${stalled.rest && stalled.rest.at}ms`);

  /* One long frame among good ones is forgiven, whenever it lands. */
  [3, 40, 400].forEach(at => {
    const hiccup = drive(0, i => (i === at ? 3000 : 33), 30000);
    assert.ok(!hiccup.rest, `one three-second frame at frame ${at} rested a healthy scene`);
    const twice = drive(2, i => (i === at || i === at + 1 ? 3000 : 16), 30000);
    assert.ok(twice.rest, `two three-second frames in a row at frame ${at} were not taken as a stall`);
  });

  /* Nonsense from a clock is ignored rather than trusted. */
  const odd = vortex.pacer(2);
  [NaN, -5, 0, Infinity, undefined].forEach(value => assert.strictEqual(odd.step(value), 'steady'));
  assert.strictEqual(odd.cap(), 2);
  assert.strictEqual(vortex.pacer(-3).cap(), 0);
});

/*
 * Every shape a page can name is one the module can draw, and anything else a
 * caller passes is held to the ranges the shader was written for. The themes
 * are the four the driver asks for by name; a missing one falls back to dark
 * rather than to nothing, but the fall-back is a defect, not a feature.
 */
check('every vortex preset and theme is complete, and a shape is clamped rather than trusted', () => {
  const vortex = loadVortex();
  const keys = Object.keys(vortex.RANGES).concat('direction');
  ['column', 'hourglass', 'spire', 'funnel', 'chalice'].forEach(name => {
    const preset = vortex.PRESETS[name];
    assert.ok(preset, `the ${name} preset is gone`);
    assert.deepStrictEqual(Object.keys(preset).sort(), keys.slice().sort(), `${name} does not carry every shape field`);
    assert.deepStrictEqual({ ...vortex.resolveShape(name) }, { ...preset },
      `${name} is not drawn as written: a field lies outside the range the shader accepts`);
  });
  assert.deepStrictEqual(Object.keys(vortex.THEMES), ['dark', 'light'], 'one palette for each theme, and none for a preset');
  ['dark', 'light'].forEach(name => {
    const theme = vortex.THEMES[name];
    assert.ok(theme, `the ${name} palette is gone`);
    ['top', 'waist', 'bottom', 'hot', 'accent', 'dust'].forEach(key =>
      assert.ok(/^#[0-9a-f]{6}$/i.test(theme[key]), `${name}.${key} is not a colour the module can parse`));
    assert.strictEqual(typeof theme.additive, 'boolean');
    /* Light grounds composite normally: adding light to white only washes out. */
    assert.strictEqual(theme.additive, !/light/.test(name), `${name} blends the wrong way for its ground`);
    /* The form is black and white: every colour of it is a grey, and its comets are the one pure tone. */
    ['top', 'waist', 'bottom', 'hot', 'accent', 'dust'].forEach(key =>
      assert.ok(/^#([0-9a-f]{2})\1\1$/i.test(theme[key]), `${name}.${key} is ${theme[key]}, which carries a hue`));
    assert.strictEqual(theme.accent.toUpperCase(), name === 'light' ? '#000000' : '#FFFFFF', `the ${name} comets are not the palette's one pure tone`);
  });
  const wild = vortex.resolveShape('hourglass', { top: 99, waist: -4, waistAt: 7, twist: 'x', direction: 'sideways', flow: Infinity });
  assert.strictEqual(wild.top, vortex.RANGES.top[1]);
  assert.strictEqual(wild.waist, 0);
  assert.strictEqual(wild.waistAt, 0.98);
  assert.strictEqual(wild.twist, vortex.PRESETS.hourglass.twist, 'a non-number replaced the preset value');
  assert.strictEqual(wild.direction, vortex.PRESETS.hourglass.direction);
  assert.strictEqual(wild.flow, vortex.PRESETS.hourglass.flow, 'an infinite rate was accepted');
  assert.deepStrictEqual({ ...vortex.resolveShape('no-such-shape') }, { ...vortex.PRESETS.column },
    'an unknown shape does not fall back to the landing default');
  assert.strictEqual(vortex.resolveShape({ waistAt: 0.3 }).waistAt, 0.3, 'a shape object is not honoured on its own');
  /* A name is looked up among the shapes and palettes themselves, never among what every object inherits. */
  for (const inherited of ['constructor', 'toString', '__proto__']) {
    assert.deepStrictEqual({ ...vortex.resolveShape(inherited) }, { ...vortex.PRESETS.column },
      `a shape named ${inherited} is not the landing default`);
  }
  const themed = drawVortex();
  const blendOf = () => themed.called('blendFunc').slice(-1)[0];
  themed.scene.setTheme('light');
  assert.deepStrictEqual(blendOf(), [GL.ONE, GL.ONE_MINUS_SRC_ALPHA], 'a light palette is not composited normally');
  themed.scene.setTheme('constructor');
  assert.deepStrictEqual(blendOf(), [GL.ONE, GL.ONE], 'a palette named like an inherited property is not the dark default');
  /* The canvas fades in the scene; every side fades, and none past its middle. */
  ['left', 'right', 'top', 'bottom'].forEach(side => {
    const f = vortex.FEATHER[side];
    assert.ok(f > 0 && f < 0.45, `the ${side} edge of the scene does not fade, or fades past its middle`);
  });
});

/*
 * Whether the scene would be drawn in software decides how it is drawn: a
 * renderer without a GPU pays for multisampling four times over, so there the
 * scene runs lite. A browser that refuses a context it would draw in software
 * says so; headless Chromium hands one over regardless, and names its
 * renderer.
 */
check('the scene asks whether it would be drawn in software, and draws lite when it would', () => {
  const gpu = drawVortex();
  assert.ok(gpu.asked[0] && gpu.asked[0].failIfMajorPerformanceCaveat === true && gpu.asked[0].antialias === true,
    'the scene no longer asks for a context the browser would refuse to draw in software');
  assert.strictEqual(gpu.scene.budget().lite, false, 'a device with a GPU was given the lite scene');
  for (const [device, setting] of [
    ['a renderer named as software', { renderer: 'Google SwiftShader' }],
    ['a browser that refuses a context it would draw in software', { refusesCaveat: true }]
  ]) {
    const software = drawVortex(setting);
    assert.ok(software.scene, `${device}: the scene was not drawn at all`);
    assert.strictEqual(software.scene.budget().lite, true, `${device}: the scene still pays for multisampling`);
    assert.ok(software.asked.every(request => request.antialias === false), `${device}: a multisampled context was asked for`);
  }
});

/*
 * Driven, not read.
 *
 * The first version of the video guard this replaces asked whether the source
 * mentioned canPlayType and IntersectionObserver. Both perturbations walked
 * through it: `true || ...` leaves the call in the text while neutering it,
 * and deleting a pause from the observer still left a pause elsewhere in the
 * file for the regex to find. So the module is compiled against a stub
 * document and actually run.
 *
 * The actor changed from a <video> to a WebGL scene, and nothing else did: the
 * eligibility rules are the same rules, so these are the same checks with
 * start() and stop() where play() and pause() used to be.
 */
function runLandingStage(options) {
  const settings = options || {};
  const calls = { start: 0, stop: 0, still: 0, theme: [], reaching: [], created: [] };
  /* Every part of the page the module asks for, and every style it writes on one. */
  const queried = [];
  const styleWrites = [];
  const styleOf = owner => new Proxy({}, {
    get(target, name) {
      if (name === 'setProperty') return (property, value) => styleWrites.push([owner, property, value]);
      if (name === 'removeProperty') return property => styleWrites.push([owner, property, null]);
      return target[name];
    },
    set(target, name, value) { styleWrites.push([owner, name, value]); target[name] = value; return true; }
  });
  let running = false;
  let resting = false;
  const ring = {
    renderStill() { calls.still += 1; },
    start() { if (running || resting) return; running = true; calls.start += 1; },
    stop() { running = false; calls.stop += 1; },
    isRunning: () => running,
    budget: () => ({ lite: false, tier: 2, resting }),
    /* What the real scene does when its pacer gives up: stop itself, then tell the host. */
    rest() { resting = true; running = false; calls.created[0].options.onRest(); },
    setTheme(name) { calls.theme.push(name); },
    setReaching(on) { calls.reaching.push(!!on); },
    interactive: () => settings.interactive !== false,
    destroy() {}
  };
  /*
   * The canvas records what had been drawn at the moment it was revealed.
   * "Revealed after a frame" is an ordering claim, and a stub that only
   * remembers the final state cannot tell a reveal that waited from one that
   * happened to be followed by a draw.
   */
  const canvas = {
    hidden: false,
    style: styleOf('the canvas'),
    dataset: settings.vortex ? { vortex: settings.vortex } : {},
    drawnAtReveal: null,
    classList: {
      names: new Set(),
      add(n) {
        if (n === 'is-live' && canvas.drawnAtReveal === null) {
          canvas.drawnAtReveal = calls.start + calls.still;
        }
        this.names.add(n);
      },
      contains(n) { return this.names.has(n); }
    }
  };
  let observerCallback = null;
  /* The scene leans in while focus is inside the access card. Stubs enough of
     the card to run that, rather than to read the source for a class name. */
  const cardListeners = {};
  const docListeners = {};
  const hostListeners = {};
  const mutations = new Map();
  const media = { matches: !!settings.reducedMotion, addEventListener(name, fn) { this.changed = fn; } };
  const connection = { saveData: !!settings.saveData, addEventListener(name, fn) { this.changed = fn; } };
  const gate = { active: true, hidden: false, classList: { contains: () => gate.active } };
  const inside = { name: 'a field in the card' };
  const outside = { name: 'something else on the page' };
  const card = {
    style: styleOf('the card'),
    addEventListener(name, fn) { (cardListeners[name] = cardListeners[name] || []).push(fn); },
    contains: node => node === inside
  };
  const lp = {
    style: styleOf('the stage'),
    classList: {
      names: new Set(),
      add(n) { this.names.add(n); },
      remove(n) { this.names.delete(n); },
      contains(n) { return this.names.has(n); }
    }
  };
  const hero = {
    style: styleOf('the hero'),
    addEventListener(name, fn) { (hostListeners[name] = hostListeners[name] || []).push(fn); },
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 1000, height: 500 })
  };
  const documentStub = {
    getElementById: id => {
      queried.push(`#${id}`);
      if (id === 'page-alpha-access') return gate;
      if (id === 'lpPortal') return settings.noCanvas ? null : canvas;
      return null;
    },
    querySelector: selector => {
      queried.push(selector);
      if (selector === '.lp') return settings.noStage ? null : lp;
      if (selector === '.lp-card') return settings.noStage ? null : card;
      if (selector === '.lp-hero') return hero;
      return null;
    },
    activeElement: outside,
    hidden: false,
    documentElement: {
      dataset: {
        motion: settings.motion === false ? 'off' : 'on',
        theme: settings.theme || 'dark'
      }
    },
    addEventListener(name, fn) { (docListeners[name] = docListeners[name] || []).push(fn); },
    removeEventListener(name, fn) { docListeners[name] = (docListeners[name] || []).filter(item => item !== fn); }
  };
  /*
   * A VM context, not an injected parameter. The module closes over
   * `globalThis`, so passing a stub named `global` to new Function() is
   * shadowed by the real one and every matchMedia read silently reaches Node's
   * globalThis instead -- which is how a reduced-motion check that works in a
   * browser looked broken from here.
   */
  const frames = [];
  /*
   * A clock the pump advances, not a constant. Held at zero, every eased step
   * computes dt = 0 and the bloom never moves -- which reads as the easing
   * being broken rather than as the stub standing still.
   */
  const clock = { now: 0 };
  const sandbox = {
    document: documentStub,
    matchMedia: () => media,
    navigator: { connection },
    performance: { now: () => clock.now },
    requestAnimationFrame: fn => { frames.push(fn); return frames.length; },
    cancelAnimationFrame: () => {},
    IntersectionObserver: function (cb) { observerCallback = cb; this.observe = () => {}; },
    /*
     * The filter is modelled, not ignored.
     *
     * A stub that fires every observer callback whatever changed reports a
     * module as watching an attribute it never asked for -- narrowing the
     * real attributeFilter to ['data-motion'] walked straight through the
     * theme guard, because the stub called the callback anyway.
     */
    MutationObserver: function (cb) {
      this.observe = (target, options) =>
        mutations.set(target, { cb, filter: (options && options.attributeFilter) || null });
    }
  };
  sandbox.globalThis = sandbox;
  /* The scene the stage drives: one that is drawn, or one this device refuses. */
  const vortex = settings.noWebgl ? { create: () => null } : {
    create: (el, options) => { calls.created.push({ el, options }); return ring; }
  };
  loadPageModule('apps/web/src/visualizations/landing-stage.ts', sandbox, { imports: { './vortex.ts': vortex } });
  /* An attribute changes; only the observers that asked for it hear about it. */
  const mutate = (target, attribute) => {
    const watch = mutations.get(target);
    if (!watch) return;
    if (watch.filter && watch.filter.indexOf(attribute) === -1) return;
    watch.cb();
  };
  return {
    calls, ring, canvas, queried, styleWrites,
    motion: value => {
      documentStub.documentElement.dataset.motion = value ? 'on' : 'off';
      mutate(documentStub.documentElement, 'data-motion');
    },
    theme: value => {
      documentStub.documentElement.dataset.theme = value;
      mutate(documentStub.documentElement, 'data-theme');
    },
    gate: value => { gate.active = value; mutate(gate, 'class'); },
    visibility: value => { documentStub.hidden = !value; (docListeners.visibilitychange || []).slice().forEach(fn => fn()); },
    reduced: value => { media.matches = value; if (media.changed) media.changed(); },
    saveData: value => { connection.saveData = value; if (connection.changed) connection.changed(); },
    enter: () => observerCallback && observerCallback([{ isIntersecting: true }]),
    leave: () => observerCallback && observerCallback([{ isIntersecting: false }]),
    sawObserver: () => observerCallback !== null,
    reaching: () => lp.classList.contains('is-reaching'),
    /* A real gesture: the scene does not answer a cursor the browser parked. */
    gesture: () => (docListeners.pointerdown || []).forEach(fn => fn({})),
    focusIn: () => (cardListeners.focusin || []).forEach(fn => fn({})),
    focusOut: stillInside => {
      documentStub.activeElement = stillInside ? inside : outside;
      (cardListeners.focusout || []).forEach(fn => fn({}));
    },
    point: (x, y) => (hostListeners.pointermove || []).forEach(fn => fn({ clientX: x, clientY: y })),
    depart: () => (hostListeners.pointerleave || []).forEach(fn => fn({})),
    pump: n => {
      for (let i = 0; i < (n || 1); i += 1) {
        clock.now += 16;
        const queued = frames.splice(0, frames.length);
        queued.forEach(fn => fn(clock.now));
      }
    },
    pending: () => frames.length
  };
}

check('the scene is revealed only once something has actually been drawn', () => {
  /*
   * The canvas is transparent until a frame lands in it, so fading in an
   * empty one is the flash the poster used to exist to prevent. The module
   * settles the scene once on load rather than waiting for the observer, and
   * that is deliberate -- it is what makes the still immediate -- so the
   * claim being tested is the ordering, not the timing.
   */
  const run = runLandingStage({});
  assert.ok(run.canvas.classList.contains('is-live'),
    'the canvas is never revealed on load, so the stage is empty until the observer reports');
  assert.ok(run.canvas.drawnAtReveal > 0,
    'the canvas was revealed before anything had been drawn into it, which fades in an empty rectangle');

  /* And the running case reveals too, rather than only the held one. */
  const live = runLandingStage({});
  live.enter();
  assert.ok(live.calls.start > 0, 'an eligible scene never started');
  assert.ok(live.canvas.classList.contains('is-live'), 'a running scene is left invisible');
});

/*
 * The shape is chosen in the markup, where a designer can change it without
 * touching the module, and an unmarked canvas still gets the default.
 */
check('the vortex is created on the landing canvas with the shape the markup names', () => {
  const named = runLandingStage({ vortex: 'funnel' });
  assert.strictEqual(named.calls.created.length, 1, 'the factory was not asked for exactly one scene');
  assert.strictEqual(named.calls.created[0].el, named.canvas, 'the scene was created on something other than the landing canvas');
  assert.strictEqual(named.calls.created[0].options.preset, 'funnel', 'data-vortex never reaches the factory');
  const plain = runLandingStage({});
  assert.strictEqual(plain.calls.created[0].options.preset, 'column', 'an unmarked canvas is given no shape');
});

check('a build without WebGL loses the subject and keeps the page', () => {
  const run = runLandingStage({ noWebgl: true });
  assert.strictEqual(run.canvas.hidden, true,
    'a canvas that can never draw is left in the layout as a transparent hole');
  assert.strictEqual(run.calls.start, 0, 'something drove a scene that was never created');
});

check('the scene stops when the reader is no longer looking at it', () => {
  const run = runLandingStage({});
  assert.ok(run.sawObserver(),
    'nothing watches whether the scene is on screen, so it renders for the whole session');
  run.enter();
  assert.strictEqual(run.ring.isRunning(), true, 'the visible scene never started');
  run.leave();
  assert.strictEqual(run.ring.isRunning(), false,
    'leaving the screen does not stop the scene; a GPU loop keeps running behind the application');
  assert.ok(run.calls.still > 0, 'the scene went away entirely rather than being held as a frame');
});

check('the scene honours a reader who asked for less motion', () => {
  const off = runLandingStage({ motion: false });
  off.enter();
  assert.strictEqual(off.calls.start, 0, 'the scene animates with the motion setting off');
  assert.ok(off.calls.still > 0, 'the motion setting took the picture away instead of holding it still');
  const reduced = runLandingStage({ reducedMotion: true });
  reduced.enter();
  assert.strictEqual(reduced.calls.start, 0, 'the scene animates despite prefers-reduced-motion');
  assert.ok(reduced.calls.still > 0, 'prefers-reduced-motion took the picture away');
});

/*
 * A scene that rested is held for the visit. The stage stops asking it to
 * move -- not when the reader returns to the screen, not when motion is
 * switched back on -- and does not draw its frame a second time: that frame
 * is already on screen, and drawing is the cost the device could not pay.
 */
check('a scene that could not keep moving is held still for the visit', () => {
  const run = runLandingStage({});
  run.enter();
  assert.strictEqual(run.ring.isRunning(), true);
  assert.strictEqual(run.canvas.dataset.sceneState, 'running', 'the running scene does not say so');
  assert.strictEqual(typeof run.calls.created[0].options.onRest, 'function', 'the stage never hears that the scene rested');
  const stills = run.calls.still;
  run.ring.rest();
  assert.strictEqual(run.canvas.dataset.sceneState, 'resting', 'a rested scene is reported as running or merely still');
  assert.strictEqual(run.calls.still, stills, 'the held frame was drawn again on a device that could not afford it');
  run.leave(); run.enter();
  run.motion(false); run.motion(true);
  run.visibility(false); run.visibility(true);
  run.gate(false); run.gate(true);
  assert.strictEqual(run.calls.start, 1, 'the stage asked a rested scene to move again');
  assert.strictEqual(run.ring.isRunning(), false);
  assert.strictEqual(run.canvas.dataset.sceneState, 'resting');
  assert.ok(run.canvas.classList.contains('is-live'), 'the rested picture was taken away');
});

check('a gesture cannot bypass a later stop-animation preference', () => {
  const run = runLandingStage({});
  run.enter();
  run.motion(false);
  run.gesture();
  assert.strictEqual(run.ring.isRunning(), false, 'a gesture restarted the scene after motion was disabled');
  assert.strictEqual(run.calls.start, 1, 'the scene was started again after motion was disabled');
});

check('enabling motion while the scene is offscreen does not restart it', () => {
  const run = runLandingStage({});
  run.enter(); run.leave(); run.motion(false); run.motion(true);
  assert.strictEqual(run.ring.isRunning(), false, 'an offscreen scene restarted');
  assert.strictEqual(run.calls.start, 1, 'an offscreen scene restarted');
  run.enter();
  assert.strictEqual(run.calls.start, 2, 'the visible scene did not resume');
});

check('a hidden gate stands the scene down', () => {
  const run = runLandingStage({});
  run.enter(); run.gate(false); run.motion(false); run.motion(true);
  assert.strictEqual(run.ring.isRunning(), false, 'the inactive landing screen kept rendering');
  assert.strictEqual(run.calls.start, 1);
});

check('Save-Data, OS motion and tab visibility all control the scene live', () => {
  const saved = runLandingStage({ saveData: true });
  saved.enter();
  assert.strictEqual(saved.calls.start, 0, 'Save-Data was ignored');
  saved.saveData(false);
  assert.strictEqual(saved.calls.start, 1);
  for (const boundary of ['saveData', 'reduced', 'visibility']) {
    const run = runLandingStage({});
    run.enter(); run[boundary](boundary !== 'visibility');
    assert.strictEqual(run.ring.isRunning(), false, boundary + ' did not stop the scene');
    run[boundary](boundary === 'visibility');
    assert.strictEqual(run.calls.start, 2, boundary + ' did not resume an eligible scene');
  }
});

/*
 * The signature moment has to reach the geometry.
 *
 * It began as a transform on the stage, which meant the scene did not answer
 * the reader so much as get scaled while it carried on doing what it was
 * doing. The class is still carried for CSS; this is the half that makes the
 * ring itself lean in, and it is the half a refactor drops silently because
 * the visible transform keeps working without it.
 */
check('the moment reaches the ring and not only the stylesheet', () => {
  const run = runLandingStage({});
  run.gesture();
  assert.deepStrictEqual(run.calls.reaching, [], 'the scene leaned in before anyone had focused the card');
  run.focusIn();
  assert.ok(run.reaching(), 'the stage never takes the class the stylesheet keys on');
  assert.deepStrictEqual(run.calls.reaching, [true], 'the ring was never told the reader had reached for the card');
  run.focusOut(true);
  assert.deepStrictEqual(run.calls.reaching, [true], 'moving between controls in the card made the ring flinch');
  run.focusOut(false);
  assert.ok(!run.reaching(), 'the stage keeps the class after focus has left the card');
  assert.deepStrictEqual(run.calls.reaching, [true, false], 'the ring was never told the reader had left');
});

check('the scene follows the theme rather than reading it once at load', () => {
  const run = runLandingStage({ theme: 'light' });
  assert.deepStrictEqual(run.calls.theme, ['light'],
    'the ring is built in the dark palette whatever theme the page loaded in');
  run.theme('dark');
  assert.deepStrictEqual(run.calls.theme, ['light', 'dark'],
    'switching the theme leaves the scene in the palette it started in');
});

/*
 * Gradient stop positions cannot be transitioned, so the easing has to happen
 * in JS -- and a loop that never stops is a phone that never sleeps. It runs
 * while the light is still travelling and gives the frame back once it has
 * arrived.
 */
/*
 * The landing's light is the scene's own. A pointer-following disc of cyan
 * and violet sat behind the old sphere, and it outlived the sphere: behind
 * the vortex it read as a green bubble around the waist -- a stain of the
 * previous design, not part of this one. The layer, its script and its
 * rules are gone, and so is the ellipse the landing painted behind the art
 * column. What remains is one soft light falling from above the crown.
 */
check('no light box sits behind the vortex, and nothing moves one', () => {
  assert.ok(!/lp-glow/.test(htmlSource), 'the landing markup still carries the old bloom layer');
  assert.ok(!styles(/\.lp-glow\b/), 'the stylesheet still styles the old bloom layer');
  const lpRules = rules.filter(rule => eachSelector(rule).some(one => /(^|\s)\.lp$/.test(one.selector.trim())));
  /* The paint only: the same rule also carries colour tokens for the copy. */
  const painted = lpRules.flatMap(rule => ['background', 'background-image'].filter(property => declares(rule, property)).map(property => rule.decl[property])).join(' ');
  assert.ok(/radial-gradient/.test(painted), 'the landing lost its light from above as well as the disc');
  assert.ok(!/34\s*,\s*211\s*,\s*238/.test(painted),
    'the landing still paints a cyan disc behind the art column');
  assert.ok(!/at\s+83%\s+350px/.test(painted),
    'the landing still paints a light centred on the old sphere');

  /* And no pointer anywhere schedules a frame of its own on this page. */
  const run = runLandingStage({});
  run.enter();
  const queued = run.pending();
  run.point(900, 400);
  run.depart();
  assert.strictEqual(run.pending(), queued, 'a pointer over the hero schedules work outside the scene');
  /* Nor does the script look for the old layer, or move a light by the pointer's position, through a whole visit. */
  run.gesture();
  run.focusIn();
  run.focusOut(false);
  run.pump(4);
  assert.ok(!run.queried.some(asked => /lp-glow/.test(asked)), 'the landing script still looks for the old bloom layer');
  assert.ok(!run.styleWrites.some(([, property]) => /^--g[xy]$/.test(property)),
    'the landing script still drives a pointer-following light');
});

/*
 * The gate kept every control it had. This page is a landing page wrapped
 * around the access flow, not a replacement for it, and the flow's contract is
 * the ids and labels the browser suite reaches for.
 */
check('the access flow survived being given a stage', () => {
  const gate = htmlSource.slice(htmlSource.indexOf('id="page-alpha-access"'));
  ['alphaWakeState', 'alphaInviteInput', 'alphaTermsAccept', 'alphaTermsVersion',
   'alphaRedeemBtn', 'alphaAccessError', 'alphaAccessTitle'].forEach(id => {
    assert.ok(new RegExp(`id="${id}"`).test(gate), `the access flow lost #${id}`);
  });
  assert.ok(/class="page active" id="page-alpha-access"/.test(htmlSource),
    'the gate is no longer the initially painted screen');
  /*
   * The heading is this landmark's accessible name, and the browser suite
   * finds the screen by it. Line breaks inside it are fine -- the name
   * computation folds them to spaces -- but the words cannot change.
   */
  const heading = gate.match(/id="alphaAccessTitle"[^>]*>([\s\S]*?)<\/h1>/);
  assert.ok(heading, 'the gate heading is gone');
  const flattened = heading[1].replace(/<br\s*\/?>/gi, ' ').replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
  assert.strictEqual(flattened, 'Enter the NebulaVisory test orbit',
    `the screen's accessible name changed to "${flattened}"; the browser suite finds this landmark by it`);
});

/*
 * Focusing an input scrolls it into view. On a bare gate that was helpful; on
 * a landing page it threw the reader past the headline before they had read a
 * word of it -- measured at 323px on a phone. Every focus the gate gives the
 * invitation is checked for preventScroll by test/alpha-ui.test.js, on the
 * module as it runs.
 */

check('the stylesheet actually carries overlay exits', () => {
  assert.ok(exits.length >= 8,
    `only ${exits.length} exit rules found; the overlays are not being animated out and every cascade check below is vacuous`);
});

['[data-motion="off"]', ':root'].forEach(prefix => {
  const label = prefix === ':root' ? 'the reduced-motion block' : 'motion turned off';
  exits.forEach(exit => {
    check(`${label} outweighs the exit on ${exit.selector}`, () => {
      const target = subject(exit.selector);
      const exitWeight = specificity(exit.selector);
      const covering = stills.filter(still =>
        still.selector.startsWith(prefix) && subject(still.selector) === target);
      assert.ok(covering.length > 0,
        `nothing under ${prefix} stops the exit on ${target}, so the animation keeps running with motion off`);
      const wins = covering.some(still => {
        const verdict = heavier(specificity(still.selector), exitWeight);
        return verdict === true || (verdict === null && still.at > exit.at);
      });
      assert.ok(wins,
        `${covering.map(c => c.selector).join(' / ')} does not beat "${exit.selector}" ` +
        `(${specificity(covering[0].selector)} vs ${exitWeight}); the exit still runs, ` +
        'and the script measures it and waits for it');
    });
  });
});

/* ---------------- every layer, none forgotten ---------------- */

/*
 * Six scrims plus the floating action menu. The menu is the one that was
 * missed: it is not a scrim, so a check that enumerates scrims does not see
 * it, and it opened on an animation and closed with `hidden = true` -- exactly
 * the cut the other six were fixed for. Named here so the set is seven.
 */
check('the floating action menu leaves the way it arrived', () => {
  /* Asked of features/shell/floating-actions-controller.ts: the menu goes through the layer's own entrance and exit, never a bare `hidden`. */
  const { createFloatingActions } = require('../apps/web/src/features/shell/floating-actions-controller.ts');
  const calls = [];
  let shown = false;
  const first = { focus: options => calls.push(['focus', JSON.stringify(options)]) };
  const menu = {
    get hidden() { return !shown; }, set hidden(value) { calls.push(['hidden set directly', value]); },
    innerHTML: '', setAttribute() {}, contains: () => false, appendChild() {}, querySelector: () => first
  };
  const dock = { hidden: false, title: '', offsetParent: {}, dataset: {}, setAttribute() {}, getAttribute: () => null, contains: () => false, focus: () => calls.push(['dock focus']) };
  const floating = createFloatingActions({
    dock: () => dock, menu: () => menu, stand: () => ({ dataset: {} }), screen: () => null, create: () => ({}),
    openOverlay: element => { shown = true; calls.push(['openOverlay', element === menu]); },
    closeOverlay: element => { shown = false; calls.push(['closeOverlay', element === menu]); },
    overlayOpen: () => shown, anchor: () => {}, applyCapabilities: () => {}, activeElement: () => null, scrollY: () => 0
  });
  floating.open();
  floating.close();
  assert.deepStrictEqual(calls, [['openOverlay', true], ['focus', '{"preventScroll":true}'], ['closeOverlay', true], ['dock focus']],
    'the floating action menu is shown without its entrance, cut away instead of animated out, or its first entry scrolled into view mid-animation');
  /*
   * An unanchored search finds the motion-off rule, whose body is
   * `animation:none` -- which would report an exit while there is none. The
   * rule that matters is one that actually names an animation to run.
   */
  const fabExit = rules.some(rule => rule.selector.includes('.nv-fab-menu[data-closing]') && declares(rule, 'animation') && !declares(rule, 'animation', /^none\b/));
  assert.ok(fabExit,
    'there is no exit animation for the floating action menu, so its close is instant');
});

check('every focus taken on an opening layer declines the scroll', () => {
  /*
   * Focusing an element inside a layer that is still moving makes the browser
   * scroll it into view, and the jump lands on top of the animation. Four
   * layers take focus as they open: the floating menu (above), the dialog
   * (test/page-dialogs.test.js), and the rail's drawer and the palette, asked
   * here.
   */
  const { createRail } = require('../apps/web/src/features/shell/rail-controller.ts');
  const focused = [];
  const body = { dataset: {}, classList: { toggle() { return true; }, remove() {}, contains: () => false } };
  const rail = createRail({
    body, collapseToggle: () => null, entries: () => [{ dataset: {}, hidden: false, title: '', setAttribute() {}, removeAttribute() {}, querySelector: () => null, closest: () => null, focus: options => focused.push(options) }],
    securityEntries: () => [], fold: () => null, foldHead: () => null, rail: () => null, scrim: () => ({}), menuButtons: () => [], user: () => null, userText: () => null,
    storage: () => null, viewportWidth: () => 800, openOverlay: () => {}, closeOverlay: () => {}, activeTab: () => '', me: () => null, now: () => 0,
    attached: () => true, setTimeout: () => 0, clearTimeout: () => {}
  });
  rail.setMenu(true, null);
  assert.deepStrictEqual(focused, [{ preventScroll: true }], 'the drawer focuses its first entry while still sliding in, and scrolls it into view');
  const { createCommandPalette } = require('../apps/web/src/features/workbench/command-palette.ts');
  const later = [];
  const box = { value: '', setAttribute() {}, removeAttribute() {}, focus: options => focused.push(options) };
  const palette = createCommandPalette({
    commands: () => [], withheld: () => false, files: () => [], loadFiles: async () => false, recents: () => [], openFile: () => {},
    runCapability: () => {}, onWorkbench: () => true, later: run => later.push(run),
    ui: { isOpen: () => false, open() {}, close() {}, anchor() {}, input: () => box, list: () => ({ innerHTML: '', appendChild() {} }),
      row: () => ({ dataset: {}, setAttribute() {}, querySelector: () => null, addEventListener() {} }), selected: () => [], applyCapabilities() {},
      active: () => null, strayed: () => true, returnable: () => false }
  });
  focused.length = 0;
  palette.open();
  later.forEach(run => run());
  assert.deepStrictEqual(focused, [{ preventScroll: true }], 'the palette focuses its field while still rising, and scrolls it into view');
});

/* ---------------- a sign-in that did not finish ---------------- */

/*
 * A failed OAuth sign-in returns to the application with its reason, the
 * state cookie cleared so a retry starts a fresh exchange; a token answer that
 * is not JSON is reported as unreadable rather than thrown at the reader; and
 * the provider's own refusal, such as an expired code, is the reason given.
 * The route is asked all of it over HTTP by test/identity-security-routes.test.js;
 * which failure the reader is told, and the address cleaned, by
 * test/alpha-ui.test.js; and both kinds of reader told, in a browser, by
 * test/e2e/landing-open-access.spec.js.
 */

/* ---------------- two grounds on one screen ---------------- */

check('the moving ground yields where the galaxy is drawn', () => {
  const yields = screen => rules.filter(rule => rule.selectors.some(selector => selector.endsWith(`body:has(#page-${screen}.active) #lightWaves`)));
  assert.ok(yields('repos').some(rule => declares(rule, 'display', /^none\b/)),
    'the waves still run underneath the galaxy on the repositories screen, where two full-bleed animations compete');
  /*
   * display:none, not opacity: light-waves.ts holds when it has no box to
   * measure, so removing it from the layout also ends its render loop.
   */
  assert.ok(yields('repos').length && yields('repos').every(rule => declares(rule, 'display', /^none\b/)),
    'the waves are hidden by painting rather than by layout, so the loop keeps running behind the galaxy');
});

/*
 * The landing owes the same yield, for the same reason and with the same
 * mechanism: it mounts the vortex, so the waves there were a second
 * full-bleed animation -- running as a column of violet verticals straight
 * through the copy on the one screen whose whole job is to be read once.
 *
 * Asserted as its own rule rather than folded into the selector above, because
 * each screen states its own reason for standing the ground down and a shared
 * selector would make one of them disappear into the other's.
 */
/*
 * The overview's cards arrive on a scroll-driven timeline, and the range has
 * to be one the last card can reach.
 *
 * `cover` runs from the card meeting the viewport to it leaving on the far
 * side. The bottom card has nowhere to leave to -- the document ends under it
 * -- so the scroll runs out and the reveal stops wherever it had got to.
 * Measured at 0.86 opacity with its 22px offset still applied while the card
 * was fully on screen: faded, and pushed down under a gap where it should
 * have been. `entry` ends when the card has finished arriving, which every
 * card reaches.
 *
 * Asserted against the stylesheet rather than in a browser. The difference
 * between the two ranges is only visible at a scroll position where the last
 * card has finished entering and the page has not yet bottomed out; at the
 * bottom both have completed. Several browser assertions written for that
 * window passed against the broken range as well, and a guard that cannot
 * fail is worse than no guard, so this pins the rule instead of the symptom.
 */
check('the overview reveal uses a range its last card can finish', () => {
  const block = rulesFor('#page-overview .wp-card').find(rule => declares(rule, 'animation-timeline'));
  assert.ok(block, 'the overview card arrival rule is gone');
  const range = block.decl['animation-range'];
  assert.ok(range, 'the arrival has no range, so it runs on the default cover');
  assert.ok(!/\bcover\b/.test(range),
    `the reveal is measured in cover (${range.trim()}), which the last card on the page cannot finish`);
  assert.ok(/\bentry\b/.test(range),
    'the reveal is not measured in entry, so nothing guarantees the last card completes');
});

check('the moving ground yields where the landing draws its portal', () => {
  const rule = rules.filter(candidate => candidate.selectors.some(selector => selector.endsWith('body:has(#page-alpha-access.active) #lightWaves')));
  assert.ok(rule.length,
    'the waves still run underneath the invitation hero, where the portal is already drawing');
  assert.ok(rule.every(candidate => declares(candidate, 'display', /^none\b/)),
    'the waves are hidden by painting rather than by layout, so the loop keeps running behind the portal');
});

/* ---------------- typed on a phone ---------------- */

check('every exact-match confirmation declines the phone keyboard', () => {
  /*
   * The server compares these character for character. iOS turns autocorrect
   * and smart punctuation on by default and neither is disabled by
   * spellcheck="false" -- a login with hyphens comes back with en-dashes in
   * their place, indistinguishable at a glance and guaranteed to fail. Any
   * input the user must retype exactly has to decline those features.
   */
  /* The step-up login is features/security/step-up.ts's, asked in test/page-dialogs.test.js. */
  const { createAlphaPrivacy } = require('../apps/web/src/features/access/alpha-privacy.ts');
  let deletion = '';
  createAlphaPrivacy({
    api: async () => ({ ok: true }), modal: async request => { deletion = request.bodyHTML; return false; }, closeModal: () => {}, toast: () => {},
    presentError: () => {}, purgeLocalData: async () => {}, broadcastIdentityBoundary: () => {}, restoreLoginChrome: () => {}, showSignIn: () => {},
    typedConfirmation: () => '', attached: () => true
  }).deleteData();
  const declines = (id, tag) => {
    assert.ok(tag, `${id} is gone`);
    for (const attribute of ['autocorrect="off"', 'autocapitalize="off"', 'spellcheck="false"']) {
      assert.ok(tag[0].includes(attribute),
        `${id} does not set ${attribute}, so a phone keyboard can silently rewrite what is typed into it`);
    }
  };
  declines('alphaDeleteConfirm', deletion.match(/<input id="alphaDeleteConfirm"[^>]*>/));
  /* The recovery confirmation, folder and repository deletion, a folder's new path and a lock's pattern, as their modules draw them. */
  const drawn = [];
  const dialogs = { modal: async request => { drawn.push(request.bodyHTML); return true; }, value: () => null, toast: () => {} };
  const snap = { kind: 'nebulaverse-snapshot', capturedAt: '2026-11-23T00:00:00Z', refs: [] };
  const work = { owner: 'octo', repo: 'demo', branch: 'main', branches: [] };
  return (async () => {
    await require('../apps/web/src/features/safeguards/snapshot-recovery.ts').createSnapshotRecovery({
      ...dialogs, work: () => work, stored: () => JSON.stringify(snap), store: () => {}, download: () => {}, snapshotTaken: () => {}, restored: () => {},
      api: async path => (path.endsWith('/restore-preview') ? { canRestore: true, actions: [{ name: 'main', to: 'a'.repeat(40) }] } : {})
    }).recover();
    const folders = require('../apps/web/src/features/workbench/folder-flows.ts').createFolderFlows({
      ...dialogs, work: () => work, remember: () => {}, reloadTree: () => {}, productName: 'NebulaVisory', api: async () => ({ files: ['docs/a.md'] })
    });
    await folders.move('docs');
    await folders.remove('docs');
    await require('../apps/web/src/features/repositories/repository-deletion.ts').createRepositoryDeletion({
      ...dialogs, work: () => work, me: () => ({ offlineCacheScope: 's' }), stepUp: async () => null, present: () => {}, forget: () => {}, showRepositories: () => {}, loadRepositories: () => {}
    }).remove();
    drawn.push(require('../apps/web/src/features/safeguards/safeguards-view.ts').screenHTML({ key: 'octo/demo', branch: 'main', readOnly: false, freeze: false, global: true, locks: [], snapshotAt: null, ago: () => '' }));
    const all = drawn.join('\n');
    for (const id of ['recConfirm', 'mvDirTo', 'delFolderName', 'drName', 'sgProtectPattern']) declines(id, all.match(new RegExp(`<input id="${id}"[^>]*>`)));
    /* Governance's keys, rule names and reset confirmation, as its dialogs draw them. */
    const governance = require('../apps/web/src/features/governance/governance-dialogs.ts');
    const asked = [governance.CREATE_POLICY_BODY, governance.baselineBody({ templateId: 'audit-gate' }, {}), governance.exceptionBody('main', '2026-11-30T12:00'), governance.resetBody('acme/demo', 2, 1)].join('\n');
    for (const id of ['govPolicyKey', 'govBaselineKey', 'govExceptionAction', 'govExceptionRules', 'govResetConfirm']) declines(id, asked.match(new RegExp(`<input id="${id}"[^>]*>`)));
  })();
});

/* A mismatch named before a request is spent on it: features/security/step-up.ts, asked in test/page-dialogs.test.js. */

/* ---------------- a way out of the sheet ---------------- */

check('the bottom sheet offers a control that closes it', () => {
  /*
   * Dismissal was a swipe, the scrim, or Escape, and the sheet showed none of
   * them. A tall menu on a phone leaves the scrim a thin strip, so a reader
   * who does not know the gesture has nothing to press.
   */
  assert.ok(/id="sheetClose"/.test(htmlSource), 'the sheet has no close control');
  const tag = htmlSource.match(/<button[^>]*id="sheetClose"[^>]*>/)[0];
  assert.ok(/aria-label="[^"]+"/.test(tag), 'the sheet close control has no accessible name');
  /* Pressed, it closes the sheet and gives focus back to what opened it: test/e2e/workbench-layers.spec.js, on a phone. */
  assert.ok(rulesFor('.sheet-head').some(head => declares(head, 'position', /^sticky\b/)),
    'the sheet header is not sticky, so the way out scrolls off the top of a long menu');
});

/* ---------------- state chips on a narrow bar ---------------- */

check('the state chips keep their names after losing their words', () => {
  ['roChip', 'freezeChip'].forEach(id => {
    const tag = htmlSource.match(new RegExp(`<span[^>]*id="${id}"[^>]*>`));
    assert.ok(tag, `${id} is gone`);
    assert.ok(/title="[^"]+"/.test(tag[0]), `${id} has no tooltip, so a pointer gets no name`);
  });
  /*
   * Visually hidden, not display:none. The word is what a screen reader reads;
   * removing it from the box would take the meaning with the width.
   */
  const rule = rulesFor('.ro-chip .ro-word');
  assert.ok(rule.length, 'nothing hides the chip words on a narrow bar');
  assert.ok(!rule.some(one => declares(one, 'display', /^none\b/)),
    'the chip word is display:none, which takes it out of the accessibility tree along with the layout');
  assert.ok(rule.some(one => declares(one, 'clip') || declares(one, 'clip-path')), 'the chip word is not visually hidden in a way that keeps it readable');
});

/* ---------------- chrome that had to be seen to be wrong ---------------- */

check('a destructive confirm is filled, and its lettering is read against the fill', () => {
  const ok = htmlSource.match(/<button[^>]*id="modalOk"[^>]*>/);
  assert.ok(ok, '#modalOk is gone');
  assert.ok(/btn-primary/.test(ok[0]),
    'the confirm is no longer the primary button; this check is about that pairing');
  /*
   * `.danger` sets only a colour, which is right on a ghost button and wrong
   * on a filled one. Without a rule for the pair, every dangerous dialog drew
   * red lettering on the primary button's own fill.
   */
  const fill = rulesFor('.btn-primary.danger').filter(rule => declares(rule, 'background'));
  assert.ok(fill.length,
    'nothing gives the primary button a danger fill, so a destructive confirm is red text on the ink fill');
  assert.ok(fill.some(rule => declares(rule, 'background', /^var\(--danger\)$/) && declares(rule, 'color', /^var\(--danger-contrast\)$/)),
    'the danger fill does not set its own text colour, so it inherits the red and disappears into the fill');
  /* The pair is legible in each theme, at rest and under the pointer: 4.5 to 1 or better, measured. */
  const channel = value => { const c = value / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
  const luminance = hex => { const v = parseInt(hex.slice(1), 16); return 0.2126 * channel(v >> 16) + 0.7152 * channel((v >> 8) & 255) + 0.0722 * channel(v & 255); };
  const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
  assert.ok(Math.abs(contrast('#FFFFFF', '#000000') - 21) < 1e-9 && contrast('#777777', '#FFFFFF') < 4.5, 'the measure itself is wrong');
  const themes = sheet.rules().filter(rule => rule.decl['--danger'] && rule.decl['--danger-contrast']);
  assert.deepStrictEqual(themes.map(rule => rule.selector.replace(/\s+/g, '')), [':root,.lens', ':root[data-theme="light"]'], 'the danger pair is not declared for each theme');
  for (const theme of themes) {
    for (const ground of ['--danger', '--danger-hover']) {
      const ratio = contrast(theme.decl[ground], theme.decl['--danger-contrast']);
      assert.ok(ratio >= 4.5, `${theme.selector} sets ${theme.decl['--danger-contrast']} on ${ground} ${theme.decl[ground]}: ${ratio.toFixed(2)} to 1`);
    }
  }
  assert.ok(rulesFor('.btn-primary.danger:hover').some(rule => declares(rule, 'background', /^var\(--danger-hover\)$/)), 'under the pointer the fill is not the measured hover ground');
});

check('sign out keeps its name after losing its label', () => {
  /*
   * Two of the three lost their visible text to give a phone's top bar its
   * width back. A control identified only by a mark still has to be reachable
   * by name, and the browser suite finds this one by its accessible name.
   */
  const marks = [...htmlSource.matchAll(/<button[^>]*class="[^"]*btn-signout[^"]*"[^>]*>/g)];
  assert.ok(marks.length >= 2, `expected at least two icon sign-out controls, found ${marks.length}`);
  marks.forEach(match => {
    assert.ok(/aria-label="Sign out"/.test(match[0]),
      `a sign-out mark has no accessible name: ${match[0].slice(0, 90)}`);
    assert.ok(/title="Sign out"/.test(match[0]),
      'a sign-out mark has no tooltip, so a pointer gets no name at all');
  });
  const worded = htmlSource.match(/<button[^>]*id="logoutBtnM"[^>]*>([^<]*)</);
  assert.ok(worded && /Sign out/.test(worded[1]),
    'the menu entry lost its visible text too; a list of worded entries should not make a reader decode an arrow');
});

check('a layer on its way out stops taking presses', () => {
  const inert = rules.some(rule => rule.selector.includes('[data-closing]') && declares(rule, 'pointer-events', /^none\b/));
  assert.ok(inert,
    'a dismissing overlay is still clickable, so a second press restarts a dismissal already under way');
});

/* ---------------- a stand-in element: hidden, text, attributes and a box ---------------- */

function fakeElement(rect) {
  const style = {};
  return {
    isConnected: true,
    hidden: false,
    textContent: '',
    style: {
      setProperty: (k, v) => { style[k] = v; },
      removeProperty: k => { delete style[k]; },
      read: k => style[k]
    },
    attributes: {},
    setAttribute(k, v) { this.attributes[k] = v; },
    getBoundingClientRect: () => rect
  };
}

/* ---------------- the control that was removed, not renamed ---------------- */

/*
 * Derived from the feature markers rather than from the words on the buttons.
 * A control renamed to "Create repository" while still wired to the search
 * capability would read correctly and behave as the old one; this fails it.
 */
check('the repositories screen offers no cross-repository search, under any name', () => {
  const screen = htmlSource.match(/<main[^>]*id="page-repos"[\s\S]*?<\/main>/);
  assert.ok(screen, 'the repositories screen is gone');
  const markers = [...screen[0].matchAll(/data-feature="([^"]+)"/g)].map(m => m[1]);
  assert.ok(!markers.includes('global-search'),
    'a control on the repositories screen still declares the global-search capability');
  assert.ok(!/search code/i.test(screen[0]),
    'the words "search code" are still on the repositories screen');
  /*
   * The handler is the other half. A hidden binding that still reaches the
   * endpoint is the control surviving without its label, which is exactly what
   * "removed, not renamed" is supposed to rule out: no module of the page
   * names it (test/page-names.test.js).
   */
});

check('creating a repository is offered on the screen that lists them, once', () => {
  const creators = [...htmlSource.matchAll(/<button[^>]*data-feature="repository\.create"[^>]*>/g)];
  assert.strictEqual(creators.length, 1,
    `repository.create is declared on ${creators.length} controls; two copies of one action is what the top bar had`);
  const screen = htmlSource.match(/<main[^>]*id="page-repos"[\s\S]*?<\/main>/)[0];
  assert.ok(screen.includes(creators[0][0]),
    'the create control is not on the repositories screen');
  const id = creators[0][0].match(/id="([^"]+)"/);
  assert.ok(id, 'the create control has no id, so nothing can bind to it');
  /*
   * Mechanism, not markup: the button has to run the create flow. Pressed, it
   * opens the new repository's dialog, and the repository is created and
   * opened (test/e2e/github-account-operations.spec.js).
   */
  assert.ok(/aria-label="[^"]+"/.test(creators[0][0]) || />\s*<svg/.test(creators[0][0]),
    'the create control carries a mark with no accessible name');
});

check('the create mark is drawn, not a letter standing in for one', () => {
  const button = htmlSource.match(/<button[^>]*data-feature="repository\.create"[\s\S]*?<\/button>/);
  assert.ok(button, 'the create control is gone');
  assert.ok(/<svg[\s\S]*?<\/svg>/.test(button[0]),
    'the create control has no inline mark');
  /* A plus alone is any create button anywhere. The planet is what makes it
     this product's create button, so both strokes have to be present. */
  assert.ok(/nv-planet-body/.test(button[0]) && /nv-planet-plus/.test(button[0]),
    'the mark is missing either its body or its plus, so it is not the planet+ mark');
  assert.ok(/aria-hidden="true"/.test(button[0].match(/<svg[^>]*>/)[0]),
    'the decorative mark is exposed to a screen reader beside the name it duplicates');
});

/* ---------------- an unread count with a source ---------------- */

/*
 * What the marker counts, that it is asked for from the notifications the
 * server holds and only through a capability the deployment allows, and that
 * it follows the session both ways are asked of the module itself:
 * test/page-notifications.test.js (and in a browser, test/e2e/page-session.spec.js).
 */

check('a marker with no number is a dot, not an empty box', () => {
  const empty = rulesFor('.nv-unread:empty');
  assert.ok(empty.length, 'nothing shrinks the marker when it carries no count');
  const sized = side => empty.some(rule => Object.keys(rule.decl).some(property => property.endsWith(side)));
  assert.ok(sized('width') && sized('height'),
    'the countless marker keeps the width of a counted one, so an empty badge sits on the bell');
});

/* ---------------- menus that grow from where they were opened ---------------- */

check('a panel grows from the control that opened it', () => {
  const { anchorOverlayOrigin: anchor } = require('../apps/web/src/components/overlay-origin.ts');
  const panel = fakeElement({ width: 400, height: 300, left: 100, top: 100 });

  /* Opened from the top-left corner of the panel. */
  anchor(panel, fakeElement({ width: 20, height: 20, left: 100, top: 100 }));
  const near = panel.style.read('--nv-origin');
  assert.ok(near, 'no origin was written at all');

  /* Opened from the far corner. Same panel, different opener: if the origin is
     a constant dressed up as a computation, these two agree. */
  anchor(panel, fakeElement({ width: 20, height: 20, left: 480, top: 380 }));
  const far = panel.style.read('--nv-origin');
  assert.notStrictEqual(near, far,
    'two openers at opposite corners produce the same origin, so the panel is not anchored to anything');

  /* Off-screen openers must not swing the panel in from outside itself. */
  anchor(panel, fakeElement({ width: 20, height: 20, left: -4000, top: -4000 }));
  const [ox, oy] = panel.style.read('--nv-origin').split(/\s+/).map(parseFloat);
  assert.ok(ox >= -35 && ox <= 135 && oy >= -35 && oy <= 135,
    `a distant opener put the origin at ${ox}% ${oy}%, which throws the panel in from off-screen`);

  /* No opener, no claim: the panel falls back to its own default rather than
     keeping the origin of whatever opened it last. */
  anchor(panel, null);
  assert.strictEqual(panel.style.read('--nv-origin'), undefined,
    'an unanchored panel keeps the previous origin, so it grows from the last control instead of itself');
});

check('the cascade actually reads the origin the shell writes', () => {
  const consumers = rules.filter(rule => declares(rule, 'transform-origin', /^var\(--nv-origin\b/));
  assert.ok(consumers.length >= 3,
    `only ${consumers.length} rules read --nv-origin; the modal, the palette and the action menu all animate`);
  /*
   * A fallback is not optional. The property is only set when there is an
   * opener to anchor to, so a rule without one animates from the box corner
   * the first time a layer opens by keyboard.
   */
  consumers.forEach(rule => {
    assert.ok(sheet.varCalls(rule.decl['transform-origin']).some(call => call.name === '--nv-origin' && call.fallback),
      `${rule.selector} reads --nv-origin with no fallback, so an unanchored open grows from the corner`);
  });
  /*
   * transform-origin is what scale and rotation turn about; a translation
   * renders identically whatever the origin is. So the exits this applies to
   * are the ones that scale, read out of the keyframes each exit actually
   * runs rather than from a list of selectors kept in step by hand. A backdrop
   * that only fades and a sheet that only slides up from the bottom edge both
   * fall out on their own, which is right: neither has a point to grow from.
   */
  const transforming = exits.filter(rule => {
    const named = /^([\w-]+)/.exec(rule.decl.animation || '');
    return !!named && keyframeSteps(named[1]).some(step => Object.values(step.decl).some(value => /\bscale\(|\brotate\(/.test(value)));
  });
  assert.ok(transforming.length >= 3,
    `only ${transforming.length} overlay exits scale their panel; this check has nothing left to prove`);
  const anchored = new Set(consumers.flatMap(eachSelector).map(one => subject(one.selector)));
  /* An exit that names an origin of its own overrides the one its panel grew from, so it has to name the same one. */
  transforming.forEach(rule => {
    const own = rule.decl['transform-origin'];
    assert.ok(own === undefined ? anchored.has(subject(rule.selector)) : /^var\(--nv-origin\b/.test(own),
      `${rule.selector} scales on the way out from a different origin than it grew from`);
  });
});

/* ---------------- the overview surface ---------------- */

/*
 * Derived from app.js, not restated here. The visuals registry names the
 * element each artwork mounts into; if the hero is rebuilt and a mount point
 * is dropped, the registry silently points at nothing and the panel is an
 * empty frame on every device that can draw.
 */
check('every artwork the shell mounts still has somewhere to mount', () => {
  /* The registry as the screens hold it (features/shell/pages.ts). */
  const { NEBULA_VISUALS } = require('../apps/web/src/features/shell/pages.ts');
  const mounts = Object.values(NEBULA_VISUALS).map(([, selector]) => selector.replace(/^#/, ''));
  assert.ok(mounts.length >= 1, `the registry names ${mounts.length} mount points`);
  /* The Trust core is the SVG instrument in both presets: nothing is mounted
     over it, so no preset can end up drawing the other's centre. */
  assert.ok(!mounts.includes('ovCoreArt'), 'the Trust core mounts WebGL artwork over its instrument again');
  mounts.forEach(id => {
    assert.ok(new RegExp(`id="${id}"`).test(htmlSource),
      `#${id} is named as an artwork mount but is not in the document`);
  });
});

check('the overview keeps a ground under the artwork it may not be able to draw', () => {
  const art = htmlSource.match(/<div[^>]*id="ovCoreArt"[\s\S]*?<\/div>/);
  assert.ok(art, 'the overview artwork mount is gone');
  assert.ok(/ov-core-glow/.test(art[0]),
    'the mount has no still ground inside it, so a device that refuses WebGL gets an empty frame');
  assert.ok(/aria-hidden="true"/.test(art[0]),
    'decorative artwork is exposed to a screen reader');
  /* The primary action and the identity are what the surface is for. Both
     survived the rebuild or the rebuild took the page's purpose with it. */
  ['ovOpenBrowser', 'ovWho'].forEach(id => {
    assert.ok(new RegExp(`id="${id}"`).test(htmlSource), `#${id} was lost in the rebuild`);
  });
  const panel = htmlSource.match(/<aside[^>]*class="ov-core(?: [^"]*)?"[^>]*>/);
  assert.ok(panel, 'the trust core panel is gone');
  /* The instrument stands on the lens: a black plate in either theme, so it is drawn once, in light on black. */
  assert.ok(/class="ov-core lens"/.test(panel[0]), 'the trust core is off the lens, so its instrument is drawn on whatever the theme\'s ground is');
  assert.ok(sheet.rules().some(rule => rule.selectors.includes('.lens') && rule.selectors.includes(':root') && rule.decl['--surface-canvas']),
    'the lens does not re-declare the dark theme\'s values, so what stands on it wears the page\'s theme');
  assert.ok(/aria-labelledby="([^"]+)"/.test(panel[0]),
    'the core panel is a landmark with no name');
  const labelled = panel[0].match(/aria-labelledby="([^"]+)"/)[1];
  assert.ok(new RegExp(`id="${labelled}"`).test(htmlSource),
    `the core panel points at #${labelled} for its name, and nothing carries that id`);
  /*
   * The headline is the screen's own voice and the reason the copy needs room
   * beside the stage. Folding it down to a label is how the last revision lost
   * the page: a display title that no longer scales is a card, not a hero.
   */
  assert.ok(rulesFor('.gx-title').some(rule => !rule.within.length && declares(rule, 'font-size', /^clamp\(/)),
    'the hero headline no longer scales with the viewport, so it reads as a label');
});

/*
 * The mark had two crops in two revisions: a hard one from the panel's own
 * overflow, then a soft one from a mask drawn to hide it. Both showed the
 * reader part of a logo. This reads the geometry rather than the technique, so
 * a third way of cutting it fails here too.
 */
check('the overview artwork is shown whole, not cropped by its panel', () => {
  const art = rules.filter(rule => rule.selector.split(',')
    .some(one => one.trim().endsWith('.ov-core-art')));
  assert.ok(art.length, '.ov-core-art has no rule at all');
  const said = art.flatMap(rule => rule.declarations);
  assert.ok(!said.some(d => /^(-webkit-)?mask(-image)?$/i.test(d.prop)),
    'the mark is masked, which fades a crop rather than removing one');
  /*
   * A negative inset is the mark hanging off its ground, and the ground clips.
   * Two revisions cut the mark this way -- once with the panel's own overflow
   * and once with a mask drawn to hide that -- so the check is on the geometry
   * rather than on either technique.
   */
  const bleeding = said.filter(d => /^(inset|top|right|bottom|left)$/i.test(d.prop) && /(^|[\s(,])-\d/.test(d.value))
    .map(d => `${d.prop}:${d.value}`);
  assert.ok(!bleeding.length,
    `the mark is positioned outside its stage and will be clipped: ${bleeding.join(' | ')}`);
  /*
   * The stage has to be a stage: a box with height of its own, so the mark has
   * somewhere to be drawn at full size rather than being squeezed behind copy.
   */
  assert.ok(said.some(d => d.prop === 'height'),
    'the artwork ground has no height, so the mark has no room to be drawn in');
  assert.ok(said.some(d => d.prop === 'overflow' && d.value === 'hidden'),
    'the stage no longer clips, so this check has nothing to protect against');
  /* The aura and the SVG emblem each fill that stage exactly -- not a corner
     of it. */
  const fills = selector => rules.some(rule => eachSelector(rule).some(one => subject(one.selector) === selector)
    && declares(rule, 'inset', /^0(px)?$/));
  assert.ok(!styles(/nebula-mark-3d/), 'styles for the retired WebGL mark are still shipped');
  assert.ok(fills('.ov-core-glow'), 'the aura does not fill its stage');
  assert.ok(fills('.ov-core-emblem'), 'the emblem does not fill its stage');
  assert.ok(/class="ov-core-emblem"/.test(htmlSource), 'the overview emblem is gone');
  /* It is alive -- the Trust core was reported as dead while it held still --
     and it stops for a reader who has asked for stillness. */
  assert.ok(rulesFor('.ov-core-emblem .oc-orbit').some(rule => !rule.within.length && declares(rule, 'animation', /^(?!none\b)\S/)),
    'the emblem\'s scanning orbit does not move');
  /* The instrument moves; the ground under it is still and one hue. A turning
     wheel of cyan, magenta and violet was reported twice as unprofessional. */
  const aura = rulesFor('.ov-core-glow::before').flatMap(rule => rule.declarations);
  assert.ok(aura.length, 'the Trust core has no ground under its mark');
  assert.ok(!aura.some(d => /^animation(-name)?$/.test(d.prop)), 'the Trust core\'s ground animates');
  assert.ok(!aura.some(d => /conic-gradient|34,\s*211,\s*238|217,\s*70,\s*239/.test(d.value)), 'the Trust core\'s ground mixes colours');
  assert.ok(rulesFor('[data-motion="off"] .ov-core-emblem *').some(rule => !rule.within.length && declares(rule, 'animation', /^none$/)),
    'the emblem keeps moving with the product\'s motion switched off');
  assert.ok(rulesFor('.ov-core-emblem *').some(rule => rule.within.some(at => /^media \(prefers-reduced-motion:\s*reduce\)$/.test(at))
    && declares(rule, 'animation', /^none$/)),
    'the emblem keeps moving for a reader who asked the system for reduced motion');
});

/*
 * Every reading on the overview is an arc. An arc is stroked; a filled circle
 * is a disc. The state classes the legend swatches share also set `fill`, and a
 * class rule outranks a presentation attribute -- which is exactly how the
 * capability ring shipped as a solid yellow blob with fill="none" in its
 * markup. So the rule that matters is: nothing that draws an arc may take its
 * colour from a selector that sets fill.
 */
check('a reading is drawn as an arc, not filled in by a legend colour', () => {
  const filling = new Set();
  rules.forEach(rule => {
    if (!rule.declarations.some(d => d.prop === 'fill' && !/^none\b/.test(d.value))) return;
    eachSelector(rule).forEach(one => filling.add(subject(one.selector)));
  });
  ['.wp-gauge-arc', '.wp-gauge-track', '.wp-donut-arc', '.wp-donut-track'].forEach(name => {
    const own = rules.filter(rule => eachSelector(rule).some(one => subject(one.selector) === name));
    assert.ok(own.length, `${name} has no rule, so nothing draws it`);
    assert.ok(own.some(rule => declares(rule, 'fill', /^none$/)),
      `${name} never sets fill:none, so a class that sets fill will paint it as a disc`);
    assert.ok(own.some(rule => declares(rule, 'stroke') || declares(rule, 'stroke-width')), `${name} is not stroked, so there is no arc to see`);
  });
});

check('the live rail reports a session rather than asserting one', () => {
  const { paintCoreState } = require('../apps/web/src/features/overview/overview-core.ts');
  const scope = fakeElement({ width: 10, height: 10, left: 0, top: 0 });
  const live = fakeElement({ width: 10, height: 10, left: 0, top: 0 });
  live.classList = { toggle(name, on) { live.idle = on; } };

  paintCoreState(scope, live, { provider: 'github', host: 'github.com' });
  const connected = scope.textContent;
  assert.ok(/github\.com/.test(connected), `a connected session does not name its host: ${connected}`);
  assert.strictEqual(live.idle, false, 'a connected session is not shown as live');

  paintCoreState(scope, live, null);
  assert.notStrictEqual(scope.textContent, connected,
    'the rail says the same thing signed in and signed out, so it is a label rather than a reading');
  assert.ok(!/github\.com/.test(scope.textContent),
    `a session with no identity still names a provider: ${scope.textContent}`);
  assert.strictEqual(live.idle, true,
    'a session with no identity is still shown as live, which is the one claim this rail must not fake');

  /* Retired identities must never appear as an active repository connection. */
  paintCoreState(scope, live, { provider: 'gitea', authority: 'git.example.org' });
  assert.strictEqual(scope.textContent, 'Not connected');
  assert.strictEqual(live.idle, true, 'a retired identity must not appear connected');
});

check('the pointer light costs nothing on a device that has no pointer', () => {
  const { wireCorePointer } = require('../apps/web/src/features/overview/overview-core.ts');
  const asked = [];
  const listeners = [];
  const moved = [];
  const panel = {
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 100, height: 100 }),
    style: { setProperty: (name, value) => moved.push(name), transform: '' },
    classList: { add: () => moved.push('class'), remove: () => moved.push('class') },
    addEventListener: (type, run, options) => listeners.push({ type, run, options })
  };
  wireCorePointer(panel, query => { asked.push(query); return { matches: false }; }, () => true);
  assert.ok(asked.some(query => /\(hover:hover\)/.test(query) && /\(pointer:fine\)/.test(query)),
    'the pointer light is wired up without asking whether the device has a pointer');
  assert.strictEqual(listeners.length, 0, 'a device that cannot hover is listened to');
  let motion = true;
  wireCorePointer(panel, () => ({ matches: true }), () => motion);
  assert.ok(listeners.length === 1 && listeners[0].options && listeners[0].options.passive === true,
    'the pointer listener is not passive, so it can hold up a scroll');
  motion = false;
  listeners[0].run({ clientX: 5, clientY: 5, pointerType: 'mouse' });
  assert.deepStrictEqual(moved, [], 'the pointer light ignores the motion setting');
  motion = true;
  listeners[0].run({ clientX: 5, clientY: 5, pointerType: 'mouse' });
  /*
   * Two custom properties and a gradient. If it ever moves a layer instead,
   * every frame of a pointer move becomes a composite on a full-width panel.
   */
  assert.deepStrictEqual(moved, ['--nv-px', '--nv-py'], 'the pointer light moves an element rather than a background position');
  assert.strictEqual(panel.style.transform, '', 'the pointer light moves an element rather than a background position');
  assert.ok(rulesFor('.ov-core::after').some(rule => rule.declarations.some(d => sheet.varCalls(d.value).some(call => call.name === '--nv-px'))),
    'nothing in the cascade reads the pointer position the shell writes');
});


/* ---------------- the portal answers the gate ---------------- */

check('the scene leans in while the reader is in the card, and settles when they leave', () => {
  const run = runLandingStage({ decodable: true });
  assert.ok(!run.reaching(), 'the scene starts leaned in, so the moment has nothing to answer');
  run.gesture();
  run.focusIn();
  assert.ok(run.reaching(), 'reaching for the invitation does not move the scene at all');
  run.focusOut(false);
  assert.ok(!run.reaching(), 'the scene stays leaned in after focus has left the card');
});

check('the scene does not answer a cursor the browser parked in the field', () => {
  /*
   * alpha-ui focuses the invitation the moment the gate is raised. Bound to
   * focus alone the lean-in was applied on the first frame and never came
   * back, so the moment was the resting state. Found by a browser check
   * asserting the scene rests at scale 1 before anyone has touched anything.
   */
  const run = runLandingStage({ decodable: true });
  run.focusIn();
  assert.ok(!run.reaching(),
    'the gate autofocus leans the scene in before the reader has touched the page');

  /* And the first real gesture, with focus already there, is what it answers. */
  const arriving = runLandingStage({ decodable: true });
  arriving.focusIn();
  arriving.focusOut(true);
  arriving.gesture();
  assert.ok(arriving.reaching(),
    'a reader who arrives and starts typing in the autofocused field never gets the moment');
});

check('moving between the card own controls does not make the scene flinch', () => {
  const run = runLandingStage({ decodable: true });
  run.gesture();
  run.focusIn();
  /* focusout fires on every tab stop inside the card; only leaving it counts. */
  run.focusOut(true);
  assert.ok(run.reaching(),
    'tabbing from the invitation to the terms drops the scene back, once per control');
});

check('the moment is wired before the scene is looked for', () => {
  /*
   * The scene leans in whether or not the subject is ever drawn. A build
   * without WebGL still gets the ground, the veil and the card, and they
   * still answer the reader.
   */
  const refused = runLandingStage({ noWebgl: true });
  refused.gesture();
  refused.focusIn();
  assert.ok(refused.reaching(),
    'a build without WebGL loses the moment as well as the subject');
  assert.strictEqual(refused.calls.start, 0, 'a ring that was never created was started anyway');

  /*
   * And with no canvas at all. The module returns early when it cannot find
   * one, so anything wired after that line is wired only for pages that
   * happen to carry a scene.
   */
  const bare = runLandingStage({ noCanvas: true });
  bare.gesture();
  bare.focusIn();
  assert.ok(bare.reaching(),
    'the moment sits behind the early return, so a page without a scene loses it');
});

check('the motion itself is in the cascade, gated both ways', () => {
  /*
   * The module carries a class and nothing else. If it ever moves the element
   * directly the reduced-motion and data-motion gates below stop applying to
   * it, because they are cascade rules.
   */
  const run = runLandingStage({});
  run.gesture();
  run.focusIn();
  assert.ok(run.reaching(), 'the moment never carried its class');
  run.focusOut(false);
  assert.ok(!run.reaching(), 'the moment kept its class after the reader left the card');
  const written = run.styleWrites.filter(([owner]) => owner === 'the stage' || owner === 'the card');
  assert.deepStrictEqual(written, [], 'the moment writes a style directly, which no motion setting can then turn off');

  const moved = rules.filter(rule => /\.is-reaching\b/.test(rule.selector) && !/\[data-motion="off"\]/.test(rule.selector)
    && (declares(rule, 'transform', /^(?!none$)/) || declares(rule, 'opacity')));
  assert.ok(moved.length, 'nothing in the cascade answers the class the module sets');

  /* Every movement sits under a no-preference query. */
  const unguarded = moved.filter(rule => !rule.within.some(at => /^media \(prefers-reduced-motion:\s*no-preference\)$/.test(at)));
  assert.deepStrictEqual(unguarded.map(rule => rule.selector), [],
    'the push-in is not inside a prefers-reduced-motion: no-preference block');
  assert.ok(moved.some(rule => declares(rule, 'transform', /^scale\(/)), 'the scene no longer leans in');
  const off = rules.filter(rule => /\[data-motion="off"\][\s\S]*\.is-reaching/.test(rule.selector)
    && declares(rule, 'transform', /^none$/));
  assert.ok(off.length, 'the interface own motion switch does not stand the scene back down');
});

check('the landing page wears the product mark rather than one drawn in place', () => {
  /*
   * Twice now a screen has ended up with artwork invented for it instead of
   * the product's own: a cropped hero, and then a ringed planet ellipse drawn
   * straight into the landing nav and footer. The first screen a visitor sees
   * is the last place to introduce a second brand.
   *
   * So this reads the mechanism: the mark is referenced from the shared
   * symbol, and the elements that carry it draw no shapes of their own. A
   * replacement glyph under any class name fails here.
   */
  const symbol = htmlSource.match(/<symbol id="nvMark"[\s\S]*?<\/symbol>/);
  assert.ok(symbol, 'the shared mark symbol is gone');

  /*
   * The brand elements themselves, not the chrome around them: the theme
   * control in the same header draws a sun and a moon, and those are icons
   * doing a job rather than a second logo.
   */
  const nav = htmlSource.match(/<span class="lp-brand">[\s\S]*?<\/span>\s*<\/span>/);
  const foot = htmlSource.match(/<span class="lp-foot-brand">[\s\S]*?<\/span>/);
  assert.ok(nav && foot, 'the landing brand is gone');

  [['nav', nav[0]], ['footer', foot[0]]].forEach(([where, block]) => {
    assert.ok(/<use href="#nvMark"\s*\/?>/.test(block),
      `the landing ${where} does not use the product mark`);
    /* And nothing in it paints a mark of its own. */
    const drawn = block.match(/<(path|circle|ellipse|rect|polygon|polyline)\b/g) || [];
    assert.deepStrictEqual(drawn, [],
      `the landing ${where} draws its own artwork (${drawn.join(', ')}) beside the product mark`);
  });
});

/* ---------------- the theme, before the gate ---------------- */

/*
 * Restoring the theme used to live in app.js loadSettings(), which runs from
 * boot(), which runs only once the access gate has granted. Every visitor met
 * the landing page in dark whatever they had chosen, and toggling it there was
 * written and never read back. Run the module rather than read it: the whole
 * point of the file is a side effect on a document that does not exist yet.
 */
function runThemeBoot(options) {
  const settings = options || {};
  const source = fs.readFileSync(path.join(root, 'apps/web/public/theme-boot.js'), 'utf8');
  const documentElement = { dataset: { theme: 'dark' } };
  const meta = { content: '' };
  const toggles = Array.from({ length: settings.toggles || 0 }, () => ({
    attributes: {},
    setAttribute(name, value) { this.attributes[name] = value; }
  }));
  const listeners = {};
  const documentStub = {
    documentElement,
    querySelector: selector => (selector === 'meta[name=theme-color]' ? meta : null),
    querySelectorAll: selector => (selector === '.theme-toggle' ? toggles : []),
    addEventListener(name, fn) { (listeners[name] = listeners[name] || []).push(fn); }
  };
  const sandbox = {
    document: documentStub,
    localStorage: settings.blocked
      ? { getItem() { throw new Error('storage is blocked in this context'); } }
      : { getItem: key => key === 'nv_settings' ? (settings.motionSettings || null) : (key === 'nv_theme' ? (settings.stored || null) : null) }
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(source, sandbox, { filename: 'apps/web/public/theme-boot.js' });
  return {
    theme: () => documentElement.dataset.theme,
    motion: () => documentElement.dataset.motion,
    meta, toggles,
    parsed: () => (listeners.DOMContentLoaded || []).forEach(fn => fn())
  };
}

check('a stored theme is restored without waiting for the gate to grant', () => {
  assert.strictEqual(runThemeBoot({ stored: 'light' }).theme(), 'light',
    'the visitor stored light and the document is still dark');
  assert.strictEqual(runThemeBoot({ stored: 'dark' }).theme(), 'dark');
});

check('stored motion is restored before the gate, independently of theme', () => {
  assert.strictEqual(runThemeBoot({ stored: 'light', motionSettings: '{"motion":false}' }).motion(), 'off');
  assert.strictEqual(runThemeBoot({ motionSettings: '{"motion":true}' }).motion(), 'on');
  for (const value of [null, '{broken', 'null', '{"motion":"false"}']) {
    assert.notStrictEqual(runThemeBoot({ stored: 'light', motionSettings: value }).motion(), 'off');
    assert.strictEqual(runThemeBoot({ stored: 'light', motionSettings: value }).theme(), 'light');
  }
});

check('a first visit and a blocked store both leave the document alone', () => {
  assert.strictEqual(runThemeBoot({ stored: null }).theme(), 'dark',
    'an empty store moved the theme to something nobody chose');
  assert.strictEqual(runThemeBoot({ stored: 'chartreuse' }).theme(), 'dark',
    'a value that is not a theme was written onto the document');
  /* Private mode throws on the first read rather than returning null. */
  assert.strictEqual(runThemeBoot({ blocked: true }).theme(), 'dark',
    'a browser that refuses storage takes the page down with it');
});

check('the switches report the theme they are actually in', () => {
  const run = runThemeBoot({ stored: 'light', toggles: 3 });
  run.parsed();
  run.toggles.forEach(toggle => assert.strictEqual(toggle.attributes['aria-checked'], 'false',
    'a reader who chose light met a switch telling a screen reader it was dark'));
  const dark = runThemeBoot({ stored: 'dark', toggles: 2 });
  dark.parsed();
  dark.toggles.forEach(toggle => assert.strictEqual(toggle.attributes['aria-checked'], 'true'));
});

check('the restore runs from the head, before anything is painted', () => {
  const head = htmlSource.slice(0, htmlSource.indexOf('</head>'));
  assert.ok(/<script[^>]+src="\/theme-boot\.js/.test(head),
    'theme-boot is not in the head, so the shell paints in one theme and corrects to the other');
  /* An inline block here would be refused: script-src is 'self' with no 'unsafe-inline'. */
  const { contentSecurityPolicy } = require('../apps/api/src/http/pipeline/index.ts');
  assert.ok([true, false].every(production => contentSecurityPolicy(production).split('; ').includes("script-src 'self'")),
    'the policy this file is a file rather than an inline block for has changed');
  /*
   * In the landing nav specifically. Counting toggles across the document
   * passed with the landing one deleted, because the shell carries two of its
   * own -- behind the gate, where a visitor cannot reach them.
   */
  const nav = htmlSource.match(/<header class="lp-nav">[\s\S]*?<\/header>/);
  assert.ok(nav, 'the landing nav is gone');
  assert.ok(/class="theme-toggle"/.test(nav[0]),
    'the landing page has no theme control, so a visitor cannot reach the one inside the shell');
});

/*
 * The sticky bar has to clear the status bar, not stop at it.
 *
 * env(safe-area-inset-top) is the height of the region the status bar covers.
 * max(28px, inset) spends the entire padding arriving at the bottom of that
 * region, so the brand and the theme control end up flush against it -- and
 * with viewport-fit=cover and a black-translucent status bar, flush against it
 * is underneath it, which is how a bar that is sticking can still look gone.
 * The two have to add.
 */
check('the landing bar reserves the safe area on top of its own padding', () => {
  const rule = rulesFor('.lp-nav').find(one => !one.within.length && declares(one, 'position'));
  assert.ok(rule, 'the landing nav rule is gone');
  /* Fixed rather than sticky: a sticky bar is re-resolved against its
     scrollport on every frame and was reported glitching and freezing under
     a phone's scroll. The page reserves the bar's height, so nothing jumps. */
  assert.ok(declares(rule, 'position', /^fixed$/),
    'the landing bar no longer stays with the reader, so the theme control leaves with the hero');
  assert.ok(declares(rule, 'height', /^var\(--lp-nav-h\)$/), 'the bar has no fixed height for the page to reserve');
  assert.ok(rulesFor('.lp').some(one => !one.within.length && declares(one, '--lp-nav-h') && declares(one, 'padding-top', /^var\(--lp-nav-h\)$/)),
    'the page does not reserve the fixed bar, so the hero starts underneath it');
  assert.ok(declares(rule, 'padding-top', /^calc\(env\(safe-area-inset-top\b/),
    'the safe area is not added to the padding, so the bar sits under the status bar');
  assert.ok(declares(rule, 'padding-top', /env\(safe-area-inset-top,\s*0px\)/),
    'env() carries no fallback, so the declaration is dropped wherever the variable is unsupported');
});

/*
 * And the half the guard above could not see, which is the half that broke.
 *
 * That check reads the .lp-nav rule and stops there, so it went on passing
 * while a `padding-block:20px` in the max-width:480px block -- later in the
 * file, same weight, therefore the winner -- wrote both edges and put the top
 * one back to a flat 20px. Every phone is narrower than 480px, so the
 * clearance was intact on every viewport except the ones it exists for, and a
 * reader photographed the theme control peeking out from under the clock
 * twice before the shorthand was found.
 *
 * A declaration is only as good as the last rule that touches it. This reads
 * every .lp-nav rule after the clearance and fails on any that writes the top
 * edge, whether by naming padding-top or by reaching it through a shorthand.
 */
check('no later rule writes the landing bar top padding back down', () => {
  const clearance = rulesFor('.lp-nav').find(one => declares(one, 'padding-top', /^calc\(env\(safe-area-inset-top\b/));
  assert.ok(clearance, 'the clearance declaration is gone');
  /* Every rule whose subject is the bar itself -- in any state, under any query, beside any other selector. */
  const bar = one => /^\.lp-nav(?![\w-])(?!::)/.test(one.trim().split(/[\s>+~]+/).pop());
  const offenders = rules.filter(one => one.at > clearance.at && one.selectors.some(bar))
    /* padding and padding-block both write the top edge; padding-top and padding-block-start say so. */
    .flatMap(one => one.declarations.filter(d => /^padding(-top|-block|-block-start)?$/i.test(d.prop))
      .map(d => `${one.selector}{${d.prop}:${d.value}}`));
  assert.deepStrictEqual(offenders, [],
    `these rules reset the landing bar top edge after the clearance set it: ${offenders.join(' | ')}`);
});

/*
 * The same fallback the landing bar's rule is held to, held across the file.
 *
 * env() with no fallback is not a zero -- where the variable is unsupported
 * the whole declaration is invalid, which for `.topbar{top:calc(6px + env(...))}`
 * means a fixed bar with no top at all, dropped to its static position. One
 * rule carried the fallback and thirty-seven did not.
 */
check('every safe-area inset carries a fallback', () => {
  const bare = sheet.declarations().flatMap(d => d.value.match(/env\(\s*safe-area-inset-[a-z]+\s*\)/g) || []);
  assert.deepStrictEqual([...new Set(bare)], [],
    `these env() uses are dropped wherever the variable is unsupported: ${[...new Set(bare)].join(', ')}`);
});

/*
 * backdrop-filter inside a position:sticky box is a WebKit soft spot, and this
 * bar is the one element on the landing that has to survive being scrolled. A
 * scrim is not worth the bar's stickiness, so the scrim behind it paints and
 * does nothing else.
 */
check('the sticky bar carries no filter that could cost it its stickiness', () => {
  /* Every rule for the scrim, whatever it is said under: the bar's own, and the themes'. */
  const said = sheet.rules().filter(rule => rule.selectors.some(one => /(^|\s)\.lp-nav::after$/.test(one))).flatMap(one => one.declarations);
  assert.ok(said.length, 'the landing bar has no scrim, so content passes under it unreadably');
  assert.ok(!said.some(d => /backdrop-filter$/i.test(d.prop)),
    'the scrim promotes a layer inside the sticky bar, which is what takes the sticking with it');
  /* Opaque: a scrim that lets the copy it passes over show through reads as
     the bar glitching over the page, which is how it was reported. */
  const grounds = said.filter(d => d.prop === 'background').map(d => d.value);
  assert.deepStrictEqual(grounds, ['var(--surface-canvas)'], 'the scrim is not the page\'s own ground, so the bar reads as a strip laid over the page');
  const values = sheet.rules().filter(rule => rule.decl['--surface-canvas'] && !rule.selector.includes('.lens ') && rule.selector.trim() !== '.lens').map(rule => rule.decl['--surface-canvas']);
  assert.ok(values.length === 2 && values.every(value => /^#[0-9a-f]{6}$/i.test(value)),
    `the page's ground is ${values.join(' and ')}; a scrim that is not a solid colour lets the copy under the bar show through it`);
});

/*
 * Two of these shipped twice. Nothing breaks, and that is the point: a head
 * nobody reads is a head where the next duplicate is invisible too.
 */
check('no meta name is declared twice in the head', () => {
  const head = htmlSource.slice(0, htmlSource.indexOf('</head>'));
  const seen = new Map();
  for (const tag of head.match(/<meta\s+name="[^"]+"[^>]*>/g) || []) {
    const name = tag.match(/name="([^"]+)"/)[1];
    /* theme-color is legitimately repeated: one per media query. */
    if (name === 'theme-color') continue;
    seen.set(name, (seen.get(name) || 0) + 1);
  }
  const repeated = [...seen].filter(([, n]) => n > 1).map(([name]) => name);
  assert.deepStrictEqual(repeated, [],
    `these meta names are declared more than once: ${repeated.join(', ')}`);
});

/*
 * The release version was published on the root element, where no code read
 * it. The footer still prints it, deliberately -- an alpha tester reporting a
 * fault needs to be able to say which build they are on -- but that is a
 * sentence the product chose to say, not a build number leaking through an
 * attribute nobody asked for.
 */
check('the root element publishes no release version', () => {
  const root = htmlSource.match(/<html[^>]*>/);
  assert.ok(root, 'the root element is gone');
  assert.ok(!/data-nv-version/.test(root[0]),
    'the release version is back on the root element, where nothing reads it');
  assert.ok(!/data-nv-asset-version/.test(root[0]),
    'an asset stamp is back on the root element; the build names every file by its content instead');
  /* Nor does any module of the page stamp or read one (test/page-names.test.js). */
});

/*
 * The overview's instruments are drawn in one ink.
 *
 * The gauges were painted by state -- green, amber, red -- and the ring by
 * state too, which put three unrelated hues on one card and was reported as
 * the colours looking bad. Every mark there measures how much, so each takes
 * the chart ink, a grey stepped in lightness where it shows an order; state
 * stays on the glyph and the word beside each reading.
 */
check('the overview charts draw in the chart ink, a grey ramp, never in status colours', () => {
  const marks = rules.filter(rule => /\.wp-(gauge|donut|meter)/.test(rule.selector) && rule.declarations.some(d => /^(stroke|background|fill)$/.test(d.prop)));
  assert.ok(marks.length, 'no chart mark rules found');
  const painted = marks.filter(rule => rule.declarations.some(d => /^(stroke|background|fill)$/.test(d.prop) && sheet.varCalls(d.value).some(call => /^--status-/.test(call.name))));
  assert.deepStrictEqual(painted.map(rule => rule.selector), [],
    'a chart mark is painted in a status colour again');
  assert.ok(marks.some(rule => rule.declarations.some(d => sheet.varCalls(d.value).some(call => /^--chart-(series|step-\d)$/.test(call.name)))), 'no chart mark reads the chart ink');
  /* The ink is the design tokens', declared for each theme, and every step of it is a grey. */
  const INKS = ['--chart-series', '--chart-series-lo', '--chart-series-hi', '--chart-step-1', '--chart-step-2', '--chart-step-3',
    '--chart-bar-1', '--chart-bar-2', '--chart-bar-3', '--chart-bar-4', '--chart-bar-5', '--chart-opened', '--chart-fixed'];
  const themes = sheet.rules().filter(rule => rule.decl['--chart-series']);
  assert.deepStrictEqual(themes.map(rule => rule.selector.replace(/\s+/g, '')), [':root,.lens', ':root[data-theme="light"]'], 'the chart ink is not declared once for each theme');
  const channel = value => { const c = value / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; };
  const luminance = hex => channel(parseInt(hex.slice(1, 3), 16));
  const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
  for (const theme of themes) {
    for (const name of INKS) assert.ok(/^#([0-9a-f]{2})\1\1$/i.test(theme.decl[name] || ''), `${theme.selector} sets ${name} to ${theme.decl[name]}, which is not a grey`);
    /* The ordered ramp: strongest first against the card, a visible gap between steps, the faintest still clear of the card. */
    const card = theme.decl['--surface-raised'];
    assert.ok(/^#[0-9a-f]{6}$/i.test(card || ''), `${theme.selector} does not say what a card is made of`);
    const steps = [1, 2, 3].map(step => contrast(theme.decl[`--chart-step-${step}`], card));
    assert.ok(steps[0] > steps[1] && steps[1] > steps[2], `${theme.selector}: the ramp is not strongest first (${steps.map(n => n.toFixed(2)).join(', ')})`);
    assert.ok(steps[2] >= 1.8, `${theme.selector}: the faintest step is ${steps[2].toFixed(2)} to 1 against the card, and is lost in it`);
    for (const [from, to] of [[1, 2], [2, 3]]) {
      const gap = contrast(theme.decl[`--chart-step-${from}`], theme.decl[`--chart-step-${to}`]);
      assert.ok(gap >= 2, `${theme.selector}: steps ${from} and ${to} are ${gap.toFixed(2)} to 1 apart, too close to tell`);
    }
    assert.ok(contrast(theme.decl['--chart-series'], card) >= 7, `${theme.selector}: the series is not read against the card`);
    /* The age bars run light to dark in either theme, each a step from the last. */
    const bars = [1, 2, 3, 4, 5].map(step => luminance(theme.decl[`--chart-bar-${step}`]));
    assert.ok(bars.every((value, index) => index === 0 || value < bars[index - 1]), `${theme.selector}: the bars do not run light to dark`);
  }
});

/*
 * Nothing on the landing re-samples what is behind it while the page scrolls:
 * no frosted surfaces over the WebGL ring, and no blur filter inside the map.
 */
check('the landing scrolls without frosted surfaces or filtered strokes', () => {
  const landing = rules.filter(rule => rule.declarations.some(d => /^(-webkit-)?backdrop-filter$/i.test(d.prop) && !/^none\b/.test(d.value))
    && eachSelector(rule).some(one => /(^|[\s>+~(,])\.(lp|alpha)[\w-]*/.test(one.selector)));
  assert.deepStrictEqual(landing.map(rule => rule.selector), [], 'a landing surface is frosted again');
  const halo = rulesFor('.lp-map-halo');
  assert.ok(halo.length && !halo.some(rule => rule.declarations.some(d => /filter$/i.test(d.prop))), 'the map halo is a blur filter again');
  assert.ok(['.lp-map-flow', '.lp-map-arcs'].every(one => rulesFor(one).some(rule => rule.within.length === 1
    && /^media \(hover:\s*none\),\s*\(max-width:\s*720px\)$/.test(rule.within[0]) && declares(rule, 'animation', /^none$/))),
    'the map keeps repainting its strokes under a finger that is scrolling the page');
  /* The glass that sits over a moving scene is opaque enough not to need a blur of what moves under it. */
  const frosted = rules.filter(rule => rule.declarations.some(d => /^(-webkit-)?backdrop-filter$/i.test(d.prop) && !/^none\b/.test(d.value))
    && eachSelector(rule).some(one => /\.lp-(chip|system|entry-row|play-card|step)\b/.test(one.selector)));
  assert.deepStrictEqual(frosted.map(rule => rule.selector), [],
    'a landing surface over the galaxy, the singularity or the drifting light blurs it again on every frame');
  /*
   * The hero's ambient motion never stops while the page is open, so it runs
   * only where the visuals loader has measured the device keeping up
   * (data-ambient="on"); drawn on a CPU it froze a WebKit build outright.
   */
  const ambient = rules.filter(rule => rule.declarations.some(d => /\binfinite\b/.test(d.value))
    && eachSelector(rule).some(one => /\.lp-(eyebrow-dot|title em|entry-row|chip)\b/.test(one.selector)));
  assert.ok(ambient.length >= 4, 'the hero lost its ambient motion, or this check no longer finds it');
  assert.deepStrictEqual(ambient.filter(rule => !/\[data-ambient="on"\]/.test(rule.selector)).map(rule => rule.selector), [],
    'a never-ending hero animation runs on a device that has not shown it can keep up');
  /* The hero's light is the galaxy: no soft blobs of colour drift behind the copy, in either preset. */
  assert.ok(!/class="lp-aurora"/.test(htmlSource) && !styles(/\.lp-aurora\b/),
    'the drifting light fields are back behind the hero');
});

Promise.all(settling).then(() => {
  console.log(failures ? `\n${failures} failed` : '\nall passed');
  process.exit(failures ? 1 : 0);
});
