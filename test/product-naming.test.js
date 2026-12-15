'use strict';

/*
 * The product's name, Nebulavisory, and the identifiers that keep the earlier
 * one (ADR-098, cased by ADR-109).
 *
 *  - The name is written once, in packages/contracts/src/product.ts. The
 *    server's release identity and the page read it from there; the web
 *    manifest, the package and the records that state the project's name are
 *    held to it here.
 *  - Every mention of the earlier name in the release tree is accounted for by
 *    config/legacy-names.json: a record of what was done under it, one of the
 *    naming decision's own files, or an identifier that outlived the name,
 *    with its consumer and its reason, in a file that keeps it, tests it or is
 *    recorded as quoting it. A new mention fails until it is classified, a
 *    kept identifier fails in a file not recorded for it, and one the
 *    inventory keeps fails if it moves.
 *  - The site check obeys a robots.txt group written for either its new or
 *    its earlier product token.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const product = require('../packages/contracts/src/product.ts');
const release = require('../apps/api/src/platform/release/version.ts');
const page = require('../apps/web/src/app/product.ts');
const { discoverReleaseFiles } = require('../apps/api/src/platform/release/release-fingerprint.ts');
const inventory = JSON.parse(read('config/legacy-names.json'));

/* ---- One name, wherever the product says it ------------------------------------------------- */
{
  assert.equal(product.PRODUCT_NAME, 'Nebulavisory');
  assert.equal(product.PRODUCT_SLUG, product.PRODUCT_NAME.toLowerCase());
  assert.equal(inventory.product, product.PRODUCT_NAME);
  assert.equal(release.PRODUCT_NAME, product.PRODUCT_NAME, 'the release identity names the product from the contract');
  assert.equal(page.PRODUCT_NAME, product.PRODUCT_NAME, 'the page names the product from the contract');
  const manifest = JSON.parse(read('apps/web/public/manifest.webmanifest'));
  assert.equal(manifest.name, product.PRODUCT_NAME);
  assert.equal(manifest.short_name, product.PRODUCT_NAME);
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.name, product.PRODUCT_SLUG);
  assert(pkg.description.startsWith(`${product.PRODUCT_NAME} — `), 'the package describes the product by its name');
  const lock = JSON.parse(read('package-lock.json'));
  assert.equal(lock.name, pkg.name);
  assert.equal(lock.packages[''].name, pkg.name);
  assert.equal(JSON.parse(read('WORK_CONTINUITY.json')).project, product.PRODUCT_NAME);
  assert.equal(JSON.parse(read('docs/DOCUMENTATION_MANIFEST.json')).project, product.PRODUCT_NAME);
  const html = read('apps/web/index.html');
  assert(html.includes('__NV_PRODUCT_NAME__'));
  assert(!html.includes(product.PRODUCT_NAME), 'the markup names the product through __NV_PRODUCT_NAME__, which the build fills from the contract');
  console.log(`  ok  ${product.PRODUCT_NAME}: one name, read by the server, the page, the build and the records`);
}

/* ---- Every mention of the earlier name accounted for ------------------------------------------ */
{
  const LEGACY = /nebulaverse/i;
  /*
   * The release's own files, as the packager and the release fingerprint
   * find them: the same set in a checkout and in an extracted candidate,
   * where there is no Git to ask.
   */
  const files = discoverReleaseFiles(root).map(file => file.relative);
  const exempt = [...inventory.historicalPaths.paths, ...inventory.namingRecords.paths];
  const covered = file => exempt.some(prefix => file === prefix || (prefix.endsWith('/') && file.startsWith(prefix)));
  /* A kept identifier is removed from a line before the line is judged, in the files that keep, test or quote it. */
  const recordedIn = entry => [...entry.files, ...entry.tests, ...(entry.alsoIn || [])];
  const valuesFor = file => inventory.identifiers.filter(entry => recordedIn(entry).includes(file))
    .map(entry => entry.value).sort((a, b) => b.length - a.length);
  const unclassified = [];
  let mentions = 0;
  for (const file of files) {
    if (covered(file)) continue;
    const bytes = fs.readFileSync(path.join(root, file));
    if (bytes.includes(0)) continue;
    const text = bytes.toString('utf8');
    if (!LEGACY.test(text)) continue;
    text.split('\n').forEach((line, index) => {
      if (!LEGACY.test(line)) return;
      mentions += 1;
      let rest = line;
      for (const value of valuesFor(file)) rest = rest.split(value).join('');
      if (LEGACY.test(rest)) unclassified.push(`${file}:${index + 1}: ${line.trim().slice(0, 140)}`);
    });
  }
  assert.deepEqual(unclassified, [], `the earlier name is used where config/legacy-names.json does not account for it:\n- ${unclassified.join('\n- ')}`);
  for (const prefix of exempt) assert(fs.existsSync(path.join(root, prefix)), `${prefix} is in the tree`);
  console.log(`  ok  ${mentions} lines still name the earlier product, each through a kept identifier`);
}

/*
 * ---- The former casing only where something was done under it ----------------------------------
 * ADR-109 cases the name Nebulavisory. The casing it replaces, NebulaVisory, stays only in records of
 * what was done under it: the historical paths and naming records, and the dated records listed under
 * formerCasing. Nothing depends on the casing, so no identifier keeps it.
 */
{
  const former = inventory.formerCasing;
  assert.equal(former.value, 'NebulaVisory');
  assert.equal(former.value.toLowerCase(), product.PRODUCT_SLUG, 'only the casing changed');
  assert(inventory.identifiers.every(entry => !entry.value.includes(former.value)), 'no kept identifier depends on the former casing');
  const kept = [...inventory.historicalPaths.paths, ...inventory.namingRecords.paths, ...former.paths];
  const covered = file => kept.some(prefix => file === prefix || (prefix.endsWith('/') && file.startsWith(prefix)));
  for (const file of former.paths) assert(read(file).includes(former.value), `${file} still records the former casing: drop it from formerCasing`);
  const present = discoverReleaseFiles(root).map(file => file.relative).filter(file => !covered(file)).filter(file => {
    const bytes = fs.readFileSync(path.join(root, file));
    return !bytes.includes(0) && bytes.toString('utf8').includes(former.value);
  });
  assert.deepEqual(present, [], `present files still write ${former.value}; the product is ${product.PRODUCT_NAME}`);
  console.log(`  ok  ${former.value} is written only where it records what was done under it`);
}

/* ---- Each kept identifier still where the inventory says, with its reason ---------------------- */
{
  const moved = [];
  const seen = new Set();
  for (const entry of inventory.identifiers) {
    assert(!seen.has(entry.value), `${entry.value} is listed once`);
    seen.add(entry.value);
    assert(['compatibility-required', 'historical'].includes(entry.class), `${entry.value} has a class`);
    assert(entry.consumer && entry.reason, `${entry.value} names its consumer and its reason`);
    assert(Array.isArray(entry.files) && entry.files.length, `${entry.value} names where it is kept`);
    for (const file of entry.files) if (!read(file).includes(entry.value)) moved.push(`${entry.value} is no longer in ${file}`);
    for (const test of entry.tests) assert(fs.existsSync(path.join(root, test)), `${test} exists`);
    for (const file of entry.alsoIn || []) {
      if (!fs.existsSync(path.join(root, file)) || !read(file).includes(entry.value)) moved.push(`${file} no longer quotes ${entry.value}: drop it from alsoIn`);
      assert(!entry.files.includes(file) && !entry.tests.includes(file), `${file} is recorded once for ${entry.value}`);
    }
  }
  assert.deepEqual(moved, [], 'the inventory no longer matches the tree: restore a moved identifier or retire it with its migration, and drop a quotation that is gone');
  const doc = read('docs/reference/NAMING_INVENTORY.md');
  const undocumented = inventory.identifiers.filter(entry => !doc.includes(entry.value.replace(/\|/g, '\\|'))).map(entry => entry.value);
  assert.deepEqual(undocumented, [], 'every kept identifier is in the naming inventory');
  console.log(`  ok  ${inventory.identifiers.length} kept identifiers, each where it is kept, with its consumer and reason`);
}

/* ---- The site check answers to both product tokens --------------------------------------------- */
{
  const { robotsDisallowed, SITE_CHECK_TOKENS } = require('../apps/api/src/modules/parallax/domain/site-markup.ts');
  assert.deepEqual([...SITE_CHECK_TOKENS], [`${product.PRODUCT_SLUG}-sitecheck`, 'nebulaverse-x-sitecheck']);
  const robots = agent => `User-agent: ${agent}\nDisallow: /own\n\nUser-agent: *\nDisallow: /everyone\n`;
  assert.deepEqual(robotsDisallowed(robots('Nebulavisory-SiteCheck')), ['/own'], 'a group for the new token is obeyed');
  assert.deepEqual(robotsDisallowed(robots('NebulaVisory-SiteCheck')), ['/own'], 'and one written in the former casing (ADR-109)');
  assert.deepEqual(robotsDisallowed(robots('Nebulaverse-X-SiteCheck')), ['/own'], 'a group for the earlier token is still obeyed');
  assert.deepEqual(robotsDisallowed(robots('otherbot')), ['/everyone'], 'another crawler\'s group is not');
  console.log('  ok  robots.txt groups for the site check\'s new and earlier tokens are both obeyed');
}

/* ---- The build writes the name into the page ------------------------------------------------- */
process.exitCode = 1;
(async () => {
  const { default: config } = await import('../apps/web/vite.config.js');
  const plugin = config.plugins.flat().find(entry => entry && entry.name === 'nebulavisory-page');
  assert(plugin, 'the build has the plugin that fills in the page');
  const built = await plugin.transformIndexHtml.handler(read('apps/web/index.html'));
  assert(!built.includes('__NV_PRODUCT_NAME__'), 'no placeholder reaches the built page');
  assert.match(built, new RegExp(`<title>${product.PRODUCT_NAME} — `), 'the built page is titled with the product');
  assert.equal(built.split(product.PRODUCT_NAME).length - 1, read('apps/web/index.html').split('__NV_PRODUCT_NAME__').length - 1,
    'every placeholder becomes the name, and the name appears nowhere else');
  console.log('  ok  the build writes the name into every place the markup holds for it');
  console.log('product naming tests passed');
  process.exitCode = 0;
})().catch(error => { console.error(error); process.exitCode = 1; });
