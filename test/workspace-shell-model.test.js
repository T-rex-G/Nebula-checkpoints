'use strict';

/*
 * The workspace shell's pure parts (apps/web/src/features/shell):
 *
 *   - the command palette ranks by name before group, offers only what it is given, is bounded, and opens on Ctrl+K or
 *     Command+K alone (palette-model.ts);
 *   - the preferences are kept under the keys theme-boot.js reads, read back only as what they may be, the motion switch
 *     written into nv_settings without touching what an older page kept there, a store that refuses reported, and
 *     forgotten on request; the document is dressed as theme-boot.js dresses it (workspace-preferences.ts);
 *   - the appearance is the system's, light or dark, and the arrow keys move a choice (appearance.ts);
 *   - a rail narrowed to marks says what each is, and a drag closes the drawer only when it is meant to (rail.ts);
 *   - the light on a card follows the pointer in the card's own box, and rests when it leaves (components/spotlight.ts).
 */
const assert = require('node:assert/strict');
const { rankEntries, entryScore, opensPalette, PALETTE_LIMIT } = require('../apps/web/src/features/shell/palette-model.ts');
const prefs = require('../apps/web/src/features/shell/workspace-preferences.ts');
const { APPEARANCES, APPEARANCE_LABELS, appearanceFrom, radioStep, resolveTheme, themeColor } = require('../apps/web/src/features/shell/appearance.ts');
const { dragAxis, dragCloses, dragOffset, entryTitle } = require('../apps/web/src/features/shell/rail.ts');
const { attachSpotlight, spotlightAt } = require('../apps/web/src/components/spotlight.ts');

/* ---- The palette ------------------------------------------------------------------- */
const entries = [
  { id: '/workspace', label: 'Overview', hint: 'Workspace' },
  { id: '/workspace/findings', label: 'Findings', hint: 'Workspace' },
  { id: '/workspace/security/code', label: 'Code review', hint: 'Code Security' },
  { id: '/workspace/security/code/exposure', label: 'Secrets & Exposure', hint: 'Code Security' },
  { id: '/workspace/security/code/scans', label: 'Scan history', hint: 'Code Security' },
  { id: 'signout', label: 'Sign out', hint: 'Action' }
];
assert.deepEqual(rankEntries('', entries).map(one => one.id), entries.map(one => one.id), 'nothing typed: everything, in the order given');
assert.equal(rankEntries('find', entries)[0].id, '/workspace/findings');
assert.equal(rankEntries('secret', entries)[0].id, '/workspace/security/code/exposure');
assert.equal(rankEntries('scan', entries)[0].id, '/workspace/security/code/scans', 'the name ranks before the group');
const byGroup = rankEntries('code security', entries).map(one => one.id);
assert.ok(byGroup.length >= 3 && byGroup.every(id => id.startsWith('/workspace/security/code')), 'a group\'s name finds its pages');
assert.deepEqual(rankEntries('zzzz', entries), [], 'what matches nothing is not offered');
assert.deepEqual(rankEntries('agent', [...entries, { id: '/workspace/management/integrations', label: 'Integrations', hint: 'Management' }]), [],
  'letters scattered through a group\'s name ("mAnaGEmeNT") do not pull in its pages');
assert.ok(entryScore('fi', entries[1]) > entryScore('fi', entries[3]));
const many = Array.from({ length: 40 }, (_, at) => ({ id: String(at), label: `Page ${at}`, hint: 'Workspace' }));
assert.equal(rankEntries('', many).length, PALETTE_LIMIT);
assert.equal(rankEntries('page', many).length, PALETTE_LIMIT, 'bounded either way');
const key = (over = {}) => ({ key: 'k', ctrlKey: false, metaKey: false, shiftKey: false, altKey: false, ...over });
assert.ok(opensPalette(key({ ctrlKey: true })) && opensPalette(key({ metaKey: true })) && opensPalette(key({ key: 'K', ctrlKey: true })));
assert.ok(!opensPalette(key()) && !opensPalette(key({ ctrlKey: true, shiftKey: true })) && !opensPalette(key({ metaKey: true, altKey: true })) && !opensPalette(key({ key: 'j', ctrlKey: true })));

/* ---- The preferences --------------------------------------------------------------------- */
const memory = (seed = {}) => {
  const kept = new Map(Object.entries(seed));
  return { kept, getItem: name => (kept.has(name) ? kept.get(name) : null), setItem: (name, value) => { kept.set(name, String(value)); }, removeItem: name => { kept.delete(name); } };
};
/* That theme-boot.js reads these keys, and dresses the document the same way, is test/theme-boot.test.js's; that a choice survives a reload, the browser's (test/e2e/account-workspace.spec.js). */
assert.deepEqual([prefs.THEME_KEY, prefs.SETTINGS_KEY, prefs.RAIL_KEY], ['nv_theme', 'nv_settings', 'nv_rail_collapsed']);
assert.deepEqual(prefs.readPreferences(null), { appearance: 'system', motion: null, railCollapsed: false }, 'nothing kept, the device decides');
assert.deepEqual(prefs.readPreferences(memory({ nv_theme: 'light', nv_settings: '{"motion":false,"fontSize":14}', nv_rail_collapsed: '1' })),
  { appearance: 'light', motion: false, railCollapsed: true });
assert.deepEqual(prefs.readPreferences(memory({ nv_theme: 'obsidian', nv_settings: '{not json', nv_rail_collapsed: 'yes' })),
  { appearance: 'system', motion: null, railCollapsed: false }, 'what is kept is read only as what it may be: a design preset is read past');
const throwing = { getItem: () => { throw new Error('SecurityError'); }, setItem: () => { throw new Error('QuotaExceededError'); }, removeItem: () => { throw new Error('SecurityError'); } };
assert.deepEqual(prefs.readPreferences(throwing), { appearance: 'system', motion: null, railCollapsed: false }, 'a store that cannot be read keeps nothing');
assert.equal(prefs.keepAppearance(throwing, 'dark'), false, 'and one that refuses is reported');

const store = memory({ nv_settings: '{"fontSize":15,"wrap":true,"editorTheme":"nord"}' });
assert.ok(prefs.keepAppearance(store, 'dark') && store.kept.get('nv_theme') === 'dark');
assert.ok(prefs.keepAppearance(store, 'system') && !store.kept.has('nv_theme'), 'the system\'s appearance is the absence of a choice, as theme-boot.js reads it');
assert.ok(prefs.keepMotion(store, false));
assert.deepEqual(JSON.parse(store.kept.get('nv_settings')), { fontSize: 15, wrap: true, editorTheme: 'nord', motion: false }, 'what an older page kept there is left beside it');
assert.ok(prefs.keepMotion(store, null));
assert.deepEqual(JSON.parse(store.kept.get('nv_settings')), { fontSize: 15, wrap: true, editorTheme: 'nord' }, 'given back to the device, the field alone goes');
assert.ok(prefs.keepRail(store, true) && store.kept.get('nv_rail_collapsed') === '1');
assert.ok(prefs.keepRail(store, false) && store.kept.get('nv_rail_collapsed') === '0');
assert.ok(prefs.forgetPreferences(store) && prefs.PREFERENCE_KEYS.every(name => !store.kept.has(name)), 'forgotten on request');
assert.equal(prefs.keepMotion(null, true), false);

/* Dressed as theme-boot.js dresses the document. */
assert.deepEqual(prefs.dressing({ appearance: 'system', motion: null, railCollapsed: false }, true), { theme: 'light', appearance: 'system', motion: null, color: '#F3F3F3' });
assert.deepEqual(prefs.dressing({ appearance: 'system', motion: true, railCollapsed: false }, false), { theme: 'dark', appearance: 'system', motion: 'on', color: '#0A0A0A' });
assert.deepEqual(prefs.dressing({ appearance: 'dark', motion: false, railCollapsed: true }, true), { theme: 'dark', appearance: 'dark', motion: 'off', color: '#0A0A0A' });

/* ---- The appearance ------------------------------------------------------------------------ */
assert.deepEqual(APPEARANCES.map(name => [name, APPEARANCE_LABELS[name]]), [['system', 'System'], ['light', 'Light'], ['dark', 'Dark']]);
assert.deepEqual(['light', 'dark', 'system', null, undefined, '', 'Light', 42, {}].map(appearanceFrom), ['light', 'dark', ...Array(7).fill('system')], 'what is kept is read only as what it may be');
assert.deepEqual([resolveTheme('system', true), resolveTheme('system', false), resolveTheme('light', false), resolveTheme('dark', true)], ['light', 'dark', 'light', 'dark'],
  'the system\'s is what the device asks for, and a chosen one holds whatever it asks for');
assert.deepEqual(['light', 'dark', undefined].map(themeColor), ['#F3F3F3', '#0A0A0A', '#0A0A0A'], 'what is not light is dark');
assert.deepEqual(['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp', 'Enter', ' ', 'Tab', 'Home'].map(radioStep), [1, 1, -1, -1, 0, 0, 0, 0], 'the arrows move a choice, and no other key does');

/* ---- The rail -------------------------------------------------------------------------------- */
assert.equal(entryTitle('Findings', 'Code Security', true), 'Findings — Code Security');
assert.equal(entryTitle('Overview', '', true), 'Overview');
assert.equal(entryTitle('Findings', 'Code Security', false), null, 'a name that is shown is not said twice');
assert.deepEqual([dragAxis(5, 3, null), dragAxis(-9, 3, null), dragAxis(3, 12, null), dragAxis(-40, 1, false)], [null, true, false, false],
  'a drag is decided past eight pixels, and stays as it was decided');
assert.deepEqual([dragOffset(30), dragOffset(-30)], [0, -30], 'the drawer follows the finger only to the left');
assert.deepEqual([dragCloses(-101, 2000, 300), dragCloses(-99, 2000, 300)], [true, false], 'past a third of its width it closes');
assert.deepEqual([dragCloses(-30, 40, 300), dragCloses(-20, 10, 300), dragCloses(-30, 0, 300)], [true, false, true], 'or with a flick, which is more than a twitch');

/* ---- The light on a card ------------------------------------------------------------------------- */
const box = { left: 100, top: 50, width: 200, height: 100 };
assert.deepEqual(spotlightAt(box, 150, 75), ['25.0%', '25.0%']);
assert.deepEqual(spotlightAt({ left: 0, top: 0, width: 0, height: 0 }, 1, 2), ['50%', '0%'], 'a card with no size rests');
const heard = [];
const drawn = {};
const card = { dataset: {}, style: { setProperty: (name, value) => { drawn[name] = value; } }, getBoundingClientRect: () => box, addEventListener: (type, listener) => heard.push([type, listener]) };
attachSpotlight(card);
attachSpotlight(card);
assert.deepEqual(heard.map(([type]) => type), ['mousemove', 'mouseleave'], 'a card already lit is left as it is');
const [[, move], [, leave]] = heard;
move({ clientX: 300, clientY: 100 });
assert.deepEqual(drawn, { '--mx': '100.0%', '--my': '50.0%' });
leave();
assert.deepEqual(drawn, { '--mx': '50%', '--my': '0%' }, 'left, it rests at the top');

/* That Privacy names the sign-in exchange's record (nv-account-last-mint) is held in the browser: test/e2e/account-workspace.spec.js. */
console.log('workspace shell model tests passed');
