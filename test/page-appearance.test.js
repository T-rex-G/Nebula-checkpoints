'use strict';

/*
 * The page's look, asked directly: what a kept choice may be and how it is
 * read back (features/shell/appearance.ts), and the document dressed in it,
 * the system followed where the reader chose to, a change revealed from its
 * control, the choices kept and the appearance radio's arrows
 * (features/shell/appearance-controller.ts); and the cursor's light on a
 * card (components/spotlight.ts).
 */

const assert = require('assert');
const appearance = require('../apps/web/src/features/shell/appearance.ts');
const { createAppearance } = require('../apps/web/src/features/shell/appearance-controller.ts');
const { spotlightAt, SPOTLIGHT_REST } = require('../apps/web/src/components/spotlight.ts');

const { APPEARANCES, APPEARANCE_LABELS, THEME_COLOR, EDITOR_THEMES, EDITOR_FONTS, FONT_SIZES, themeColor, nextTheme, settingsFrom, revealCircle, radioStep, isAppearance, appearanceFrom, resolveTheme } = appearance;
const checks = [];
const check = (name, run) => checks.push([name, run]);

/* ---- What a choice may be ------------------------------------------------------------ */

check('three appearances, one design, and a chrome colour for each of its two themes', () => {
  assert.deepStrictEqual([...APPEARANCES], ['system', 'light', 'dark']);
  assert.deepStrictEqual(APPEARANCES.map(name => APPEARANCE_LABELS[name]), ['System', 'Light', 'Dark']);
  assert.deepStrictEqual({ ...THEME_COLOR }, { dark: '#0A0A0A', light: '#F3F3F3' });
  assert.deepStrictEqual([themeColor('dark'), themeColor('light'), themeColor('system'), themeColor(undefined)], ['#0A0A0A', '#F3F3F3', '#0A0A0A', '#0A0A0A'], 'what is not light is dark');
  assert(!('DESIGNS' in appearance) && !('isDesign' in appearance), 'there is no preset to choose');
  assert(isAppearance('system') && isAppearance('light') && isAppearance('dark') && !isAppearance('Dark') && !isAppearance('constructor') && !isAppearance(undefined));
  assert.deepStrictEqual([nextTheme('dark'), nextTheme('light'), nextTheme(undefined)], ['light', 'dark', 'dark']);
});

check('a kept appearance is light or dark where one was chosen, and the system\'s otherwise', () => {
  assert.deepStrictEqual(['light', 'dark', 'system', null, undefined, '', 'blue', 'Light', 42, {}].map(appearanceFrom),
    ['light', 'dark', 'system', 'system', 'system', 'system', 'system', 'system', 'system', 'system']);
  assert.deepStrictEqual([resolveTheme('system', true), resolveTheme('system', false)], ['light', 'dark'], 'the system\'s is whatever the device asks for');
  assert.deepStrictEqual([resolveTheme('light', false), resolveTheme('dark', true)], ['light', 'dark'], 'a chosen theme holds whatever the device asks for');
});

check('what is kept is read back only as what it may be', () => {
  assert.deepStrictEqual(settingsFrom({ fontSize: 16, wrap: false, motion: false, editorTheme: 'nord', editorFont: 'Fira Code' }, false),
    { fontSize: 16, wrap: false, motion: false, editorTheme: 'nord', editorFont: 'Fira Code' });
  assert.deepStrictEqual(settingsFrom({ fontSize: 16, design: 'obsidian' }, false), { fontSize: 16 }, 'a preset an older page kept is read past');
  assert.deepStrictEqual(settingsFrom({ fontSize: '16', wrap: 'yes', motion: 1, editorTheme: 'neon', editorFont: "x'; color: red", design: 'nebula' }, false), {},
    'a string size, a word for a flag, a theme or font the editor does not offer, a preset');
  assert.deepStrictEqual(settingsFrom({ fontSize: FONT_SIZES.min - 1 }, false), {});
  assert.deepStrictEqual(settingsFrom({ fontSize: FONT_SIZES.max + 1 }, false), {});
  assert.deepStrictEqual(settingsFrom({ fontSize: NaN }, false), {});
  assert.deepStrictEqual(settingsFrom({ fontSize: FONT_SIZES.min }, false), { fontSize: FONT_SIZES.min });
  assert.deepStrictEqual(settingsFrom({ fontSize: FONT_SIZES.max }, false), { fontSize: FONT_SIZES.max });
  assert.deepStrictEqual(settingsFrom(JSON.parse('{"__proto__":{"motion":false},"constructor":1}'), false), {}, 'inherited names are not settings');
  for (const garbage of [42, 'dark', true, [], [1]]) assert.deepStrictEqual(settingsFrom(garbage, true), {}, `${JSON.stringify(garbage)} is not kept settings`);
  assert.deepStrictEqual(settingsFrom(null, true), { motion: false }, 'nothing kept, and the system asks for less motion: it starts off');
  assert.deepStrictEqual(settingsFrom(null, false), {});
  assert.deepStrictEqual(settingsFrom({}, true), {}, 'kept settings are the reader\'s choice over the system\'s');
  assert(EDITOR_THEMES.every(([id, name]) => typeof id === 'string' && typeof name === 'string'));
  assert.deepStrictEqual([...EDITOR_FONTS], ['DM Mono', 'JetBrains Mono', 'Fira Code'], 'the editor fonts offered are the ones still served');
  for (const gone of ['Source Code Pro', 'IBM Plex Mono']) {
    assert.deepStrictEqual(settingsFrom({ fontSize: 15, editorFont: gone }, false), { fontSize: 15 },
      `a kept choice of ${gone}, no longer offered, is read past, and the page takes its default font`);
  }
});

check('a reveal grows from the control\'s centre far enough to cover the screen', () => {
  assert.deepStrictEqual(revealCircle({ left: 0, top: 0, width: 20, height: 20 }, 1000, 600), { x: 10, y: 10, radius: Math.hypot(990, 590) });
  assert.deepStrictEqual(revealCircle(null, 1000, 600), { x: 500, y: 300, radius: Math.hypot(500, 300) }, 'from the middle when nothing asked');
  assert.deepStrictEqual(revealCircle({ left: 980, top: 580, width: 20, height: 20 }, 1000, 600), { x: 990, y: 590, radius: Math.hypot(990, 590) });
});

check('the arrows move a radio choice, and no other key does', () => {
  assert.deepStrictEqual(['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp', 'Enter', ' ', 'Tab', 'Home'].map(radioStep), [1, 1, -1, -1, 0, 0, 0, 0]);
});

/* ---- The document dressed ------------------------------------------------------------ */

function page({ stored = {}, reduced = false, transitions = true, closing = false, systemLight = false, deferred = false } = {}) {
  const log = [];
  const storage = new Map(Object.entries(stored));
  const settings = { fontSize: 14, wrap: true, motion: true, editorTheme: 'material-ocean', editorFont: 'DM Mono' };
  const root = { dataset: {}, props: {}, classes: new Set(),
    style: { setProperty: (name, value) => { root.props[name] = value; } },
    classList: { add: name => root.classes.add(name), remove: name => root.classes.delete(name) },
    animate: (frames, options) => log.push(['animate', frames.clipPath[1], options.duration]) };
  const meta = { content: '' };
  const choices = APPEARANCES.map(name => ({ dataset: { appearanceChoice: name }, attrs: {}, tabIndex: 5, setAttribute(k, v) { this.attrs[k] = v; }, focus() { log.push(['focus', name]); }, getBoundingClientRect: () => ({ left: 0, top: 0, width: 10, height: 10 }) }));
  const switches = [{ attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } }];
  const logo = { paused: false, pauseAnimations() { this.paused = true; }, unpauseAnimations() { this.paused = false; } };
  const editor = { options: {}, refreshed: 0, setOption(k, v) { this.options[k] = v; }, refresh() { this.refreshed += 1; } };
  const device = { light: systemLight, listeners: [] };
  const frames = [];
  let pending = [];
  const deps = {
    root, themeMeta: () => meta, appearanceChoices: () => choices, themeSwitches: () => switches, logos: () => [logo],
    systemPrefersLight: () => device.light, onSystemThemeChange: listener => device.listeners.push(listener),
    storage: () => ({ getItem: key => (storage.has(key) ? storage.get(key) : null), setItem: (key, value) => storage.set(key, value) }),
    settings: () => settings, mutateSettings: change => change(settings),
    prefersReducedMotion: () => reduced, anyOverlayClosing: () => closing, viewport: () => ({ width: 1000, height: 600 }),
    /* A browser makes a revealed change a frame after it is asked for: `deferred` holds each until `frame()` is called. */
    startViewTransition: transitions ? change => { log.push(['transition']); if (deferred) frames.push(change); else change(); const ready = Promise.resolve(); pending.push(ready); return { ready, finished: Promise.resolve() }; } : null,
    repaintVisuals: () => log.push(['repaint']), editor: () => editor
  };
  /* The device turns light or dark, and says so to whoever listens. */
  const turn = light => { device.light = light; for (const listener of device.listeners) listener(); };
  /* The frame comes: every change held for it is made, in the order it was asked for. */
  const frame = () => { for (const change of frames.splice(0)) change(); };
  return { look: createAppearance(deps), deps, root, meta, choices, switches, logo, editor, settings, storage, log, device, turn, frame, flush: async () => { await Promise.all(pending); await null; pending = []; } };
}
const checked = p => p.choices.map(choice => [choice.attrs['aria-checked'], choice.tabIndex]);

check('stored choices are read back and the document dressed in them', () => {
  const p = page({ stored: { nv_theme: 'light', nv_settings: JSON.stringify({ design: 'nebula', fontSize: 18, editorFont: 'Fira Code', motion: false, wrap: false, editorTheme: 'nord' }) } });
  p.look.load();
  assert.deepStrictEqual([p.root.dataset.theme, p.root.dataset.appearance, p.root.dataset.motion], ['light', 'light', 'off']);
  assert(!('design' in p.root.dataset), 'no preset is written on the document');
  assert.strictEqual(p.look.choice(), 'light');
  assert.strictEqual(p.meta.content, '#F3F3F3');
  assert.deepStrictEqual(p.root.props, { '--ed-font': '1.125rem', '--ed-family': "'Fira Code', ui-monospace, monospace" });
  assert.deepStrictEqual(checked(p), [['false', -1], ['true', 0], ['false', -1]], 'one tab stop, on the chosen appearance');
  assert.strictEqual(p.switches[0].attrs['aria-checked'], 'false', 'the theme switch says dark or not');
  assert.strictEqual(p.logo.paused, true, 'motion off pauses the logo');
  assert.deepStrictEqual(p.editor.options, { lineWrapping: false, theme: 'nord' });
  assert.deepStrictEqual(p.log, [], 'the page is dressed before anything is drawn: there is nothing to repaint');
  assert.deepStrictEqual(JSON.parse(p.storage.get('nv_settings')), p.settings, 'what is applied is kept');
  assert(!('design' in p.settings), 'and the preset an older page kept is not');
});

check('with nothing chosen the theme is the device\'s, and follows the device when it changes', () => {
  const p = page({ systemLight: true });
  p.look.load();
  assert.deepStrictEqual([p.look.choice(), p.root.dataset.appearance, p.root.dataset.theme, p.meta.content], ['system', 'system', 'light', '#F3F3F3']);
  assert.deepStrictEqual(checked(p), [['true', 0], ['false', -1], ['false', -1]]);
  assert.strictEqual(p.storage.has('nv_theme'), false, 'following the system keeps nothing');
  assert.strictEqual(p.device.listeners.length, 1, 'the device is listened to once');
  p.turn(false);
  assert.deepStrictEqual([p.root.dataset.theme, p.root.dataset.appearance, p.meta.content, p.switches[0].attrs['aria-checked']], ['dark', 'system', '#0A0A0A', 'true']);
  assert.deepStrictEqual(p.log, [['repaint']], 'what draws itself is told once');
  p.turn(false);
  assert.deepStrictEqual(p.log, [['repaint']], 'a device that says the same again changes nothing');
  assert.strictEqual(p.storage.has('nv_theme'), false);
});

check('a chosen theme holds whatever the device does, and choosing the system hands it back', () => {
  const p = page({ stored: { nv_theme: 'dark' }, systemLight: true });
  p.look.load();
  assert.deepStrictEqual([p.root.dataset.theme, p.root.dataset.appearance], ['dark', 'dark']);
  p.turn(false); p.turn(true);
  assert.deepStrictEqual([p.root.dataset.theme, p.log.length], ['dark', 0], 'the device is not followed');
  p.look.setAppearance('system');
  assert.deepStrictEqual([p.look.choice(), p.root.dataset.theme, p.root.dataset.appearance, p.storage.get('nv_theme')], ['system', 'light', 'system', 'system']);
  p.turn(false);
  assert.strictEqual(p.root.dataset.theme, 'dark', 'and now it is');
});

check('choices made faster than a reveal end on the last one made', () => {
  /* Light, then the system's (which is light here) before the reveal's frame: the first is not made over the second. */
  const p = page({ deferred: true, systemLight: true, stored: { nv_theme: 'dark' } });
  p.look.load();
  p.look.setAppearance('light');
  assert.deepStrictEqual([p.look.choice(), p.root.dataset.theme, p.storage.get('nv_theme')], ['light', 'dark', 'light'], 'asked for and kept at once; worn at the frame');
  p.look.setAppearance('system');
  assert.deepStrictEqual([p.look.choice(), p.storage.get('nv_theme')], ['system', 'system']);
  p.frame();
  assert.deepStrictEqual([p.look.choice(), p.root.dataset.theme, p.root.dataset.appearance, p.storage.get('nv_theme')], ['system', 'light', 'system', 'system'], 'the last choice is the one worn');
  assert.deepStrictEqual(p.choices.map(choice => choice.attrs['aria-checked']), ['true', 'false', 'false']);
  /* A choice and its undoing before the frame: the document is as it was, and so is what is kept. */
  const q = page({ deferred: true, stored: { nv_theme: 'dark' } });
  q.look.load();
  q.look.setAppearance('light');
  q.look.setAppearance('dark');
  q.frame();
  assert.deepStrictEqual([q.look.choice(), q.root.dataset.theme, q.root.dataset.appearance, q.storage.get('nv_theme')], ['dark', 'dark', 'dark', 'dark']);
  /* The toggle pressed twice before the frame turns there and back. */
  const r = page({ deferred: true });
  r.look.load();
  r.look.toggleTheme();
  r.look.toggleTheme();
  r.frame();
  assert.deepStrictEqual([r.look.choice(), r.root.dataset.theme, r.storage.get('nv_theme')], ['dark', 'dark', 'dark'], 'twice is back where it began');
  r.look.toggleTheme();
  r.frame();
  assert.deepStrictEqual([r.look.choice(), r.root.dataset.theme], ['light', 'light']);
});

check('one reveal runs at a time: a change asked for while it runs is made at once, under it', async () => {
  const p = page();
  p.look.load();
  let finish;
  const transitions = [];
  p.deps.startViewTransition = change => {
    transitions.push('transition');
    change();
    return { ready: Promise.resolve(), finished: new Promise(resolve => { finish = resolve; }) };
  };
  p.look.toggleTheme();
  assert.deepStrictEqual([p.root.dataset.theme, transitions.length], ['light', 1]);
  /* The first reveal still runs: the press turns the theme back without a second one over it. */
  p.look.toggleTheme();
  assert.deepStrictEqual([p.root.dataset.theme, p.look.choice(), transitions.length], ['dark', 'dark', 1]);
  p.look.setAppearance('light');
  assert.deepStrictEqual([p.root.dataset.theme, transitions.length], ['light', 1]);
  /* Once it has finished, the next change is revealed again. */
  finish();
  await null; await null;
  p.look.toggleTheme();
  assert.deepStrictEqual([p.root.dataset.theme, transitions.length], ['dark', 2]);
});

check('kept settings that are not settings leave the defaults, and blocked storage changes nothing', () => {
  const p = page({ stored: { nv_settings: '{"fontSize":"huge","design":"neon"' } });
  p.look.load();
  assert.deepStrictEqual([p.settings.fontSize, p.root.props['--ed-font']], [14, '0.875rem']);
  const odd = page({ stored: { nv_theme: 'blue' } });
  odd.look.load();
  assert.deepStrictEqual([odd.root.dataset.theme, odd.root.dataset.appearance], ['dark', 'system'], 'a kept theme that is not one is the system\'s, as theme-boot.js reads it');
  const unreadable = page({ stored: { nv_settings: '{' }, reduced: true });
  unreadable.look.load();
  assert.strictEqual(unreadable.root.dataset.motion, 'on', 'kept settings that cannot be read are still the reader\'s, not the system\'s');
  const reduced = page({ reduced: true });
  reduced.look.load();
  assert.strictEqual(reduced.root.dataset.motion, 'off', 'nothing kept and less motion asked for: motion off');
  const blocked = page();
  const look = createAppearance({ ...blocked.deps, themeMeta: () => null, appearanceChoices: () => [], themeSwitches: () => [], logos: () => [],
    storage: () => { throw new Error('blocked'); }, startViewTransition: null, repaintVisuals: () => {}, editor: () => null });
  look.load();
  look.toggleTheme();
  assert.deepStrictEqual([blocked.root.dataset.theme, look.choice()], ['light', 'light'], 'the look still changes when it cannot be kept');
  const quiet = page({ reduced: true });
  const still = createAppearance({ ...quiet.deps, themeMeta: () => null, appearanceChoices: () => [], themeSwitches: () => [], logos: () => [],
    storage: () => { throw new Error('blocked'); }, startViewTransition: null, repaintVisuals: () => {}, editor: () => null });
  still.load();
  assert.strictEqual(quiet.root.dataset.motion, 'off', 'with storage blocked, a system that asks for less motion is heard');
});

check('the theme toggles with a reveal from its control, kept and said by every switch', async () => {
  const p = page();
  p.look.load();
  p.look.toggleTheme({ getBoundingClientRect: () => ({ left: 980, top: 580, width: 20, height: 20 }) });
  assert.deepStrictEqual([p.root.dataset.theme, p.root.dataset.appearance, p.meta.content, p.storage.get('nv_theme'), p.switches[0].attrs['aria-checked']], ['light', 'light', '#F3F3F3', 'light', 'false']);
  assert(p.root.classes.has('vt-reveal'));
  await p.flush();
  assert.deepStrictEqual(p.log.find(entry => entry[0] === 'animate'), ['animate', `circle(${Math.hypot(990, 590)}px at 990px 590px)`, 560]);
  await null; await null;
  assert(!p.root.classes.has('vt-reveal'), 'the reveal class leaves when it is done');
  p.look.toggleTheme();
  assert.deepStrictEqual([p.root.dataset.theme, p.storage.get('nv_theme')], ['dark', 'dark'], 'the toggle chooses the other theme outright');
});

check('with motion off, no transition API, less motion asked for or a layer still leaving, the change is simply made', () => {
  for (const options of [{ transitions: false }, { reduced: true }, { closing: true }]) {
    const p = page(options);
    p.look.load();
    p.look.toggleTheme();
    assert.strictEqual(p.root.dataset.theme, 'light');
    assert(!p.log.some(entry => entry[0] === 'transition'), JSON.stringify(options));
  }
  const p = page();
  p.look.load();
  p.settings.motion = false;
  p.look.toggleTheme();
  assert(!p.log.some(entry => entry[0] === 'transition'));
  const q = page();
  q.look.load();
  q.root.dataset.motion = 'off';
  q.look.toggleTheme();
  assert(!q.log.some(entry => entry[0] === 'transition'));
});

check('an appearance is chosen by press or arrow, once, and only an appearance', () => {
  const p = page();
  p.look.load();
  p.look.setAppearance('light');
  assert.deepStrictEqual([p.look.choice(), p.root.dataset.theme, p.storage.get('nv_theme')], ['light', 'light', 'light'], 'the choice is kept');
  assert.deepStrictEqual(checked(p), [['false', -1], ['true', 0], ['false', -1]]);
  const transitions = () => p.log.filter(entry => entry[0] === 'transition').length;
  const repaints = () => p.log.filter(entry => entry[0] === 'repaint').length;
  assert.deepStrictEqual([transitions(), repaints()], [1, 1], 'a change of theme is revealed, and what draws itself repaints');
  p.look.setAppearance('light');
  p.look.setAppearance('neon');
  p.look.setAppearance(undefined);
  assert.deepStrictEqual([transitions(), repaints(), p.look.choice()], [1, 1, 'light'], 'the appearance already chosen, or none, changes nothing');
  p.device.light = true;
  p.look.setAppearance('system');
  assert.deepStrictEqual([transitions(), p.look.choice(), p.root.dataset.theme, p.root.dataset.appearance], [1, 'system', 'light', 'system'], 'a choice that leaves the theme as it is has nothing to reveal');
  assert.deepStrictEqual(checked(p), [['true', 0], ['false', -1], ['false', -1]]);
  const on = index => ({ closest: selector => (selector === '[data-appearance-choice]' ? p.choices[index] : null) });
  assert.strictEqual(p.look.onKey(on(0), 'ArrowLeft'), true);
  assert.strictEqual(p.look.choice(), 'dark', 'left from the first wraps to the last');
  assert.strictEqual(p.look.onKey(on(2), 'ArrowRight'), true);
  assert.strictEqual(p.look.choice(), 'system', 'right from the last wraps to the first');
  assert.deepStrictEqual(p.log.filter(entry => entry[0] === 'focus'), [['focus', 'dark'], ['focus', 'system']], 'focus goes with the choice');
  assert.strictEqual(p.look.onKey(on(0), 'Enter'), false);
  assert.strictEqual(p.look.onKey({ closest: () => null }, 'ArrowRight'), false);
  assert.strictEqual(p.look.onKey(null, 'ArrowRight'), false);
  assert.strictEqual(p.look.choice(), 'system');
  p.look.onClick(on(1));
  assert.strictEqual(p.look.choice(), 'light');
  const theme = p.root.dataset.theme;
  p.look.onClick({ closest: selector => (selector === '.theme-toggle' ? {} : null) });
  assert.notStrictEqual(p.root.dataset.theme, theme);
  p.look.onClick(null);
});

/* ---- The cursor's light --------------------------------------------------------------- */

check('the light on a card follows the pointer in the card\'s own box', () => {
  assert.deepStrictEqual(spotlightAt({ left: 100, top: 50, width: 200, height: 100 }, 150, 75), ['25.0%', '25.0%']);
  assert.deepStrictEqual(spotlightAt({ left: 0, top: 0, width: 3, height: 7 }, 1, 2), ['33.3%', '28.6%']);
  assert.deepStrictEqual(spotlightAt({ left: 0, top: 0, width: 0, height: 0 }, 1, 2), [...SPOTLIGHT_REST], 'a card with no size rests');
  assert.deepStrictEqual([...SPOTLIGHT_REST], ['50%', '0%']);
});

process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    try { await run(); } catch (error) { console.error(`FAIL ${name}`); throw error; }
  }
  console.log(`page appearance tests passed (${checks.length} checks)`);
  process.exitCode = 0;
})().catch(error => { console.error(error && error.stack || error); process.exitCode = 1; });
