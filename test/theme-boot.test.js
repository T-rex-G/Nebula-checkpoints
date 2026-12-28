'use strict';

/*
 * The theme before the first paint (apps/web/public/theme-boot.js), run as the page runs it, from its source and as the
 * build serves it. Its whole effect is on a document that has no body yet, so it is run rather than read:
 *
 *   - a kept choice of light or dark is put on the document, and without one the device's own;
 *   - it dresses the document as the workspace does once it is there (workspace-preferences.ts), whatever was kept, so
 *     that nothing changes colour when the page comes up;
 *   - a store that is empty, spoiled or refused leaves a page that works;
 *   - the page asks for it from its head, before anything else that runs.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { dressing, readPreferences } = require('../apps/web/src/features/shell/workspace-preferences.ts');

const root = path.resolve(__dirname, '..');
const FILES = ['apps/web/public/theme-boot.js', 'dist/web/theme-boot.js'];

/* The file run over a document of its own; `kept` is what the browser holds, null for a store that refuses to be read. */
function boot(file, kept, { light = false, media = true, meta = { content: '' } } = {}) {
  const document = { documentElement: { dataset: {} }, querySelector: selector => (selector === 'meta[name=theme-color]' ? meta : null) };
  const localStorage = { getItem(key) { if (!kept) throw new Error('storage is refused'); return Object.hasOwn(kept, key) ? kept[key] : null; } };
  const window = media ? { matchMedia: query => ({ matches: query === '(prefers-color-scheme: light)' && light }) } : {};
  vm.runInNewContext(fs.readFileSync(path.join(root, file), 'utf8'), { document, window, localStorage }, { filename: file });
  return { ...document.documentElement.dataset, color: meta && meta.content };
}

for (const file of FILES) {
  assert.deepEqual(boot(file, { nv_theme: 'light' }), { appearance: 'light', theme: 'light', color: '#F3F3F3' }, `${file}: a kept choice, on a dark device`);
  assert.deepEqual(boot(file, { nv_theme: 'dark' }, { light: true }), { appearance: 'dark', theme: 'dark', color: '#0A0A0A' }, `${file}: and on a light one`);
  assert.deepEqual([boot(file, {}, { light: true }).theme, boot(file, {}).theme], ['light', 'dark'], `${file}: nothing kept, the device decides`);
  assert.equal(boot(file, {}, { media: false }).theme, 'dark', `${file}: a browser that cannot say what the device asks for`);
  assert.equal(boot(file, null).theme, 'dark', `${file}: a store that refuses does not take the page down`);
  assert.equal(boot(file, {}, { meta: null }).theme, 'dark', `${file}: nor does a page without the colour of its frame`);

  for (const nv_theme of [undefined, 'light', 'dark', 'system', 'obsidian', '']) {
    for (const nv_settings of [undefined, '{"motion":false}', '{"motion":true}', '{"motion":"false"}', '{"fontSize":14}', '{spoiled', 'null', '[]']) {
      for (const light of [true, false]) {
        const kept = Object.fromEntries(Object.entries({ nv_theme, nv_settings }).filter(([, value]) => value !== undefined));
        const { theme, appearance, motion, color } = dressing(readPreferences({ getItem: key => kept[key] ?? null }), light);
        assert.deepEqual(boot(file, kept, { light }), { appearance, theme, color, ...(motion ? { motion } : {}) },
          `${file}: ${JSON.stringify(kept)} on a ${light ? 'light' : 'dark'} device is dressed as the workspace dresses it`);
      }
    }
  }
}

const head = fs.readFileSync(path.join(root, 'dist', 'web', 'account.html'), 'utf8').split('</head>')[0];
const [first] = [...head.matchAll(/<script\b[^>]*>/g)].map(match => match[0]);
assert.match(first, /src="\/theme-boot\.js"/, 'the first thing the page runs');
assert.doesNotMatch(first, /\b(?:async|defer|type="module")/, 'and it holds the first paint until it has');

console.log('theme boot tests passed');
