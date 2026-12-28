'use strict';

/*
 * What the page ships of others' work, and what it says of it (licenses.txt,
 * written by apps/web/vite.config.js):
 *
 *   - No font file the stylesheets serve names a Reserved Font Name, in its
 *     own name table or in its package's licence: a served file is a
 *     Fontsource subset under the font's name, which the OFL does not allow
 *     for a reserved name without the holder's permission (OFL FAQ 2.6), so
 *     such a font is not served. Source Code Pro was removed for this.
 *   - licenses.txt names each package the page is built from, with the licence
 *     as the package carries it, and no package that is not shipped.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const root = path.join(__dirname, '..');

function base128(buffer, at) {
  let value = 0;
  for (let n = 0; n < 5; n += 1) {
    const byte = buffer[at.i++];
    value = value * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) return value;
  }
  throw new Error('a malformed UIntBase128');
}

/* A WOFF2 file's copyright string (name id 0, Windows platform), from its decompressed name table. */
function woff2Copyright(file) {
  const buffer = fs.readFileSync(file);
  assert.equal(buffer.toString('latin1', 0, 4), 'wOF2', `${file} is a WOFF2 file`);
  const at = { i: 48 };
  const tables = [];
  for (let n = 0; n < buffer.readUInt16BE(12); n += 1) {
    const flags = buffer[at.i++];
    const tag = flags & 0x3f;
    const version = flags >> 6;
    if (tag === 63) at.i += 4;
    const original = base128(buffer, at);
    const transformed = tag === 10 || tag === 11 ? version !== 3 : version !== 0;
    tables.push({ tag, length: transformed ? base128(buffer, at) : original });
  }
  const stream = zlib.brotliDecompressSync(buffer.subarray(at.i, at.i + buffer.readUInt32BE(20)));
  let offset = 0;
  let name = null;
  for (const table of tables) { if (table.tag === 5) name = stream.subarray(offset, offset + table.length); offset += table.length; }
  assert(name, `${file} has a name table`);
  const storage = name.readUInt16BE(4);
  for (let record = 0; record < name.readUInt16BE(2); record += 1) {
    const base = 6 + record * 12;
    if (name.readUInt16BE(base) !== 3 || name.readUInt16BE(base + 6) !== 0) continue;
    const start = storage + name.readUInt16BE(base + 10);
    return Buffer.from(name.subarray(start, start + name.readUInt16BE(base + 8))).swap16().toString('utf16le');
  }
  throw new Error(`${file} names no copyright`);
}

/* 1. Served fonts: no file a stylesheet serves names a Reserved Font Name, in itself or in its package's licence. */
{
  const { atRules, sheet } = require('./helpers/stylesheet');
  const sheets = fs.readdirSync(path.join(root, 'apps/web/src/styles')).filter(name => name.endsWith('.css'));
  const served = new Set();
  for (const name of sheets) {
    for (const { node } of atRules('font-face', sheet(name))) {
      const src = node.nodes.find(child => child.type === 'decl' && child.prop === 'src');
      const file = src && /url\('([^']+)'\)/.exec(src.value);
      assert(file, `${name}: every face names its file`);
      served.add(file[1]);
    }
  }
  assert.deepEqual([...served].map(file => path.basename(file)).sort(), ['geist-latin-wght-normal.woff2', 'geist-mono-latin-wght-normal.woff2'], 'the page has its two faces');
  const packages = new Set();
  for (const file of served) {
    const copyright = woff2Copyright(require.resolve(file));
    assert.doesNotMatch(copyright, /Reserved Font Name/i, `${file} names a Reserved Font Name: ${copyright}`);
    packages.add(file.split('/').slice(0, 2).join('/'));
  }
  for (const name of packages) {
    const licence = fs.readdirSync(path.join(root, 'node_modules', name)).find(entry => /^licen[cs]e/i.test(entry));
    assert(licence, `${name} ships its licence`);
    assert.doesNotMatch(fs.readFileSync(path.join(root, 'node_modules', name, licence), 'utf8'), /Reserved Font Name ['"‘“]/i,
      `${name}'s licence reserves a font name`);
  }
  const manifest = require('../package.json');
  const lock = require('../package-lock.json');
  for (const [name, face, file] of [
    ['@fontsource-variable/source-code-pro', 'Source Code Pro', 'source-code-pro'],
    ['@fontsource/ibm-plex-mono', 'IBM Plex Mono', 'ibm-plex-mono']
  ]) {
    assert(!manifest.dependencies[name] && !(manifest.devDependencies || {})[name], `${face} is no longer a dependency`);
    assert(!lock.packages[`node_modules/${name}`], `nor is it locked`);
    assert(![...served].some(entry => entry.includes(file)), `and no stylesheet serves ${face}`);
  }
}

/* 2. licenses.txt names what is shipped, each with its version and the licence its package carries, and nothing else. */
const SHIPPED = ['@fontsource-variable/geist', '@fontsource-variable/geist-mono', 'react', 'react-dom', 'scheduler'];
{
  const notices = fs.readFileSync(path.join(root, 'dist', 'web', 'licenses.txt'), 'utf8');
  const expected = SHIPPED.map(name => {
    const directory = path.join(root, 'node_modules', name);
    const { version, license } = JSON.parse(fs.readFileSync(path.join(directory, 'package.json'), 'utf8'));
    return `${name} ${version} (${license})\n\n${fs.readFileSync(path.join(directory, 'LICENSE'), 'utf8').trim()}`;
  });
  assert.equal(notices, `Nebulavisory bundles the following packages.\n\n${expected.join(`\n\n${'-'.repeat(72)}\n\n`)}\n`);
}

console.log(`licence notice tests passed (${SHIPPED.length} packages shipped)`);
