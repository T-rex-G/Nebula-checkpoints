'use strict';

/*
 * The notices licenses.txt adds to what the bundled packages say of
 * themselves (apps/web/licence-notices.mjs), held to their sources:
 *
 *   - No font file the stylesheets serve names a Reserved Font Name, in its
 *     own name table or in its package's licence: a served file is a
 *     Fontsource subset under the font's name, which the OFL does not allow
 *     for a reserved name without the holder's permission (OFL FAQ 2.6), so
 *     such a font is not served. Source Code Pro was removed for this.
 *   - DOMPurify's note names one of the licences its package offers.
 *   - Every adapted file keeps its author's notice in a leading legal
 *     comment, and the notice copied is that comment, as written.
 */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { ADAPTED_CODE, PACKAGE_NOTES, legalNotice } = require('../apps/web/licence-notices.mjs');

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
  assert(served.size >= 5, `the stylesheets serve their faces (${served.size})`);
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
    assert(!PACKAGE_NOTES[name], `nor does licenses.txt carry a note for ${face}`);
  }
}

/* 2. DOMPurify: the note names a licence its package offers. */
{
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'node_modules/dompurify/package.json'), 'utf8'));
  assert.equal(manifest.license, '(MPL-2.0 OR Apache-2.0)');
  assert.match(PACKAGE_NOTES.dompurify, /Apache License, Version 2\.0/);
  assert.match(PACKAGE_NOTES.dompurify, /\(MPL-2\.0 OR Apache-2\.0\)/);
}

/* 3. Every note names a package the lock file installs. */
{
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  for (const name of Object.keys(PACKAGE_NOTES)) assert(lock.packages[`node_modules/${name}`], `${name} is a locked package`);
}

/* 4. Adapted code: the notice copied is the file's own leading legal comment, its author's licence included. */
for (const entry of ADAPTED_CODE) {
  const source = fs.readFileSync(path.join(root, 'apps/web', entry.file), 'utf8');
  const notice = legalNotice(source);
  assert.match(notice, /The MIT License \(MIT\)/, `${entry.file} keeps its licence`);
  assert.match(notice, /Copyright \(c\) \d{4} Sabo Sugi/, `${entry.file} keeps its author's copyright`);
  assert(source.includes(notice.split('\n')[0]), 'the notice is the comment as written');
}
assert.throws(() => legalNotice('export const x = 1;'), /no leading legal comment/, 'a file without its notice is refused');

console.log(`licence notice tests passed (${Object.keys(PACKAGE_NOTES).length} package notes, ${ADAPTED_CODE.length} adapted file)`);
