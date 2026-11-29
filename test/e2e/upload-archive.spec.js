'use strict';

/*
 * A zip pushed to the repository is checked before anything in it is
 * extracted. Its central directory is read and every entry's path is
 * validated first (apps/web/src/features/workbench/archive-safety.js,
 * test/archive-safety.test.js); an entry that would climb out of the
 * folder it is extracted into refuses the whole archive, and nothing from
 * it is queued or sent. A well-formed archive is extracted and queued, so
 * the refusal is the validator at work rather than extraction that never
 * runs. Each entry is inflated within the size it declares and no further,
 * and bytes that cannot be inflated are said to be so, by name. A zip can
 * be pushed whole instead, and extracting one chooses a batch and says so.
 * Folders dropped on the page are queued by their paths inside the drop, and
 * a zip dropped alone is asked about as one chosen is.
 */

const zlib = require('node:zlib');
const { test, expect } = require('@playwright/test');
const { mockPublicAlphaApi } = require('./public-alpha-fixtures');
const ui = require('./semantic');

test.use({ serviceWorkers: 'block' });

/*
 * A zip of [name, text] entries, names in UTF-8: stored, or given as
 * { deflated } bytes that declare { size } uncompressed.
 */
function zipOf(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const [name, text, given] of entries) {
    const data = Buffer.from(text);
    const stored = given ? given.deflated : data;
    const method = given ? 8 : 0;
    const size = given ? given.size : data.length;
    const path = Buffer.from(name);
    const crc = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x800, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(stored.length, 18);
    local.writeUInt32LE(size, 22);
    local.writeUInt16LE(path.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(stored.length, 20);
    central.writeUInt32LE(size, 24);
    central.writeUInt16LE(path.length, 28);
    central.writeUInt32LE(offset, 42);
    locals.push(local, path, stored);
    centrals.push(central, path);
    offset += local.length + path.length + stored.length;
  }
  const directory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}

/* How many bytes the page's decompressors have handed on, counted as they pass. */
async function countInflation(page) {
  await page.addInitScript(() => {
    const Native = window.DecompressionStream;
    window.__inflatedBytes = 0;
    window.DecompressionStream = function DecompressionStream(format) {
      const inner = new Native(format);
      const counter = new TransformStream({ transform(chunk, controller) { window.__inflatedBytes += chunk.byteLength; controller.enqueue(chunk); } });
      inner.readable.pipeTo(counter.writable).catch(() => {});
      return { writable: inner.writable, readable: counter.readable };
    };
  });
}

async function pushArchive(page, buffer, { extract = true, name = 'release.zip', batch = false, answer = true } = {}) {
  const writes = [];
  page.on('request', request => {
    const url = new URL(request.url());
    if (request.method() !== 'GET' && url.pathname.startsWith('/api/repo/sandbox/demo/')) writes.push(`${request.method()} ${url.pathname}`);
  });
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/editor');
  await expect(page.locator('#page-work')).toHaveClass(/active/);
  await ui.openTab(page, 'upload');
  if (batch) await page.locator('#uploadMode .seg-btn[data-v="batch"]').click();
  const chooser = page.waitForEvent('filechooser');
  await page.locator('#zipUploadBtn').click();
  await (await chooser).setFiles({ name, mimeType: 'application/zip', buffer });
  await expect(ui.dialog(page, 'Zip archive')).toBeVisible();
  await expect(page.locator('#zipExtract')).toBeChecked();
  if (!answer) return writes;
  if (!extract) await page.locator('#zipExtract').uncheck();
  await page.locator('#modalOk').click();
  return writes;
}

/*
 * A drop on the page's drop target, as the browser hands it over: entries
 * that read their files, and folders that read their children a page at a
 * time; a file's own entry is listed with the files dropped.
 */
async function drop(page, tree, zip = null) {
  await page.evaluate(({ tree, zip }) => {
    const entryOf = (name, node) => (typeof node === 'string'
      ? { name, isFile: true, isDirectory: false, file: done => done(new File([node], name, { type: 'text/plain' })) }
      : { name, isFile: false, isDirectory: true, createReader: () => {
        const pages = [...Object.entries(node).map(([child, inner]) => [entryOf(child, inner)]), []];
        return { readEntries: done => setTimeout(() => done(pages.shift() || []), 0) };
      } });
    const roots = Object.entries(tree).map(([name, node]) => entryOf(name, node));
    const files = roots.filter(root => root.isFile).map(root => new File([tree[root.name]], root.name));
    if (zip) {
      const file = new File([new Uint8Array(zip.bytes)], zip.name, { type: 'application/zip' });
      roots.push({ name: zip.name, isFile: true, isDirectory: false, file: done => done(file) });
      files.push(file);
    }
    const event = new Event('drop', { bubbles: true, cancelable: true });
    Object.defineProperty(event, 'dataTransfer', { value: { items: roots.map(root => ({ webkitGetAsEntry: () => root })), files } });
    document.querySelector('#dropzone').dispatchEvent(event);
  }, { tree, zip });
}

/* Every toast the page shows, kept as it is added: a toast fades in seconds, and one that came and went still came. */
async function recordToasts(page) {
  await page.addInitScript(() => {
    window.__toasts = [];
    new MutationObserver(records => {
      for (const record of records) {
        for (const node of record.addedNodes) if (node.classList && node.classList.contains('toast')) window.__toasts.push(node.textContent);
      }
    }).observe(document, { childList: true, subtree: true });
  });
}

async function openUpload(page) {
  await mockPublicAlphaApi(page, { access: 'active', repositoryState: 'current' });
  await page.goto('/#/sandbox/demo@main/editor');
  await expect(page.locator('#page-work')).toHaveClass(/active/);
  await ui.openTab(page, 'upload');
}

test('an archive with an entry that climbs out of its folder is refused whole, and nothing is queued', async ({ page }) => {
  const writes = await pushArchive(page, zipOf([['notes.txt', 'kept\n'], ['../escape.txt', 'outside\n']]));
  await expect(page.locator('.toast').last()).toContainText('Extraction failed: Unsafe archive file path traversal');
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  expect(writes).toEqual([]);
});

/*
 * Two entries whose names differ only in case are one file on a checkout that
 * ignores case, and which of them lands would be decided by the order they
 * unpack in. The central directory's validation refuses the archive whole,
 * before anything is extracted; the local headers alone would not.
 */
test('an archive with two entries that differ only in case is refused whole, and nothing is queued', async ({ page }) => {
  const writes = await pushArchive(page, zipOf([['README.md', 'one\n'], ['readme.md', 'two\n']]));
  await expect(page.locator('.toast').last()).toContainText('Extraction failed: Duplicate archive path: readme.md');
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  expect(writes).toEqual([]);
});

test('a well-formed archive is extracted and its files queued', async ({ page }) => {
  await pushArchive(page, zipOf([['notes.txt', 'kept\n'], ['readme.txt', 'also kept\n']]));
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(2);
  await expect(page.locator('#uploadQueue .uq-name')).toHaveText(['readme.txt', 'notes.txt']);
});

/*
 * The guard's limits are on the sizes an archive declares. An entry that
 * declares a few kilobytes and inflates to many megabytes was inflated whole
 * in the tab before the sizes were compared: the 24 KB archive below had
 * 24 MB inflated before it was refused. It is read within the size it
 * declares, and refused at the first byte past it.
 */
test('an entry that inflates past the size it declares is refused there, the rest never inflated', async ({ page }) => {
  await countInflation(page);
  const deflated = zlib.deflateRawSync(Buffer.alloc(24 * 1048576), { level: 9 });
  const writes = await pushArchive(page, zipOf([['notes.txt', 'kept\n'], ['bomb.bin', '', { deflated, size: deflated.length * 2 }]]));
  await expect(page.locator('.toast.err').last()).toContainText('Extraction failed: Zip entry size mismatch: bomb.bin');
  expect(await page.evaluate(() => window.__inflatedBytes)).toBeLessThan(1048576);
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  expect(writes).toEqual([]);
});

test('an entry whose bytes cannot be inflated is said to be so, by name, and nothing is queued', async ({ page }) => {
  const writes = await pushArchive(page, zipOf([['notes.txt', 'kept\n'], ['bad.txt', 'never', { deflated: Buffer.from([0xff, 0xfe, 0, 0x13]), size: 5 }]]));
  await expect(page.locator('.toast.err').last()).toContainText('Extraction failed: Zip entry could not be decompressed: bad.txt');
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  expect(writes).toEqual([]);
});

test('a zip can be pushed whole instead of extracted', async ({ page }) => {
  await pushArchive(page, zipOf([['notes.txt', 'kept\n']]), { extract: false });
  await expect(page.locator('#uploadQueue .uq-name')).toHaveText(['release.zip']);
});

test('extracting a zip chooses one commit for its files, and says so', async ({ page }) => {
  await pushArchive(page, zipOf([['notes.txt', 'kept\n'], ['deflated.txt', 'squeezed', { deflated: zlib.deflateRawSync(Buffer.from('squeezed')), size: 8 }]]));
  await expect(page.locator('.toast').filter({ hasText: 'Batch mode selected' })).toHaveCount(1);
  await expect(page.locator('#uploadMode .seg-btn[data-v="batch"]')).toHaveAttribute('aria-checked', 'true');
  await expect(page.locator('#uploadQueue .uq-name')).toHaveText(['deflated.txt', 'notes.txt']);
  await expect(page.locator('#uploadQueue .uq-size')).toHaveText(['8 B', '5 B']);
  await expect(page.locator('#batchBar')).toBeVisible();
});

test('a zip extracted while a batch is already chosen keeps it, and says nothing of choosing it', async ({ page }) => {
  await recordToasts(page);
  await pushArchive(page, zipOf([['notes.txt', 'kept\n'], ['deflated.txt', 'squeezed', { deflated: zlib.deflateRawSync(Buffer.from('squeezed')), size: 8 }]]), { batch: true });
  await expect(page.locator('#uploadQueue .uq-name')).toHaveText(['deflated.txt', 'notes.txt']);
  await expect(page.locator('#uploadMode .seg-btn[data-v="batch"]')).toHaveAttribute('aria-checked', 'true');
  await expect(page.locator('.toast').filter({ hasText: '2 files queued' })).toHaveCount(1);
  expect(await page.evaluate(() => window.__toasts)).toEqual(['Extracting archive\u2026', '2 files queued \u2014 commit pending']);
});

test('a zip whose name carries markup is named as text, with its size', async ({ page }) => {
  const buffer = zipOf([['notes.txt', 'kept\n']]);
  const writes = await pushArchive(page, buffer, { name: 'notes<i>v2</i>.zip', answer: false });
  await expect(page.locator('#modalBody b.mono')).toHaveText('notes<i>v2</i>.zip');
  await expect(page.locator('#modalBody i')).toHaveCount(0);
  await expect(page.locator('#modalBody')).toContainText(`(${buffer.length} B)`);
  await page.locator('#modalCancel').click();
  await expect(page.locator('#modal')).toBeHidden();
  await expect(page.locator('#uploadQueue .uq-item')).toHaveCount(0);
  expect(writes).toEqual([]);
});

test('folders dropped on the page are queued by their paths inside the drop', async ({ page }) => {
  await openUpload(page);
  await drop(page, { site: { 'index.html': '<h1>hi</h1>', css: { 'a.css': 'b{}' } }, 'README.md': '# r' });
  await expect(page.locator('#uploadQueue .uq-name')).toHaveText(['README.md', 'site/css/a.css', 'site/index.html']);
});

test('a zip dropped alone is asked about, as one chosen is', async ({ page }) => {
  await openUpload(page);
  await drop(page, {}, { name: 'dropped.zip', bytes: [...zipOf([['notes.txt', 'kept\n']])] });
  await expect(ui.dialog(page, 'Zip archive')).toBeVisible();
  await expect(page.locator('#modalBody b.mono')).toHaveText('dropped.zip');
  await page.locator('#modalOk').click();
  await expect(page.locator('#uploadQueue .uq-name')).toHaveText(['notes.txt']);
});
