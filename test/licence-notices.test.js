'use strict';

/*
 * The notices licenses.txt adds to what the bundled packages say of
 * themselves (apps/web/licence-notices.mjs), held to their sources:
 *
 *   - Source Code Pro's note quotes the copyright the font files themselves
 *     carry, read here from the name table of each served file.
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

/* 1. Source Code Pro: the note quotes what every served font file says of itself. */
{
  const directory = path.join(root, 'node_modules/@fontsource-variable/source-code-pro/files');
  const files = fs.readdirSync(directory).filter(file => file.endsWith('.woff2'));
  assert(files.length > 0, 'the font files are installed');
  const copyrights = new Set(files.map(file => woff2Copyright(path.join(directory, file))));
  assert.equal(copyrights.size, 1, `every file says the same: ${[...copyrights].join(' | ')}`);
  const [copyright] = copyrights;
  assert.match(copyright, /Adobe/, 'the font is Adobe\'s');
  assert(PACKAGE_NOTES['@fontsource-variable/source-code-pro'].includes(`"${copyright}"`), `the note quotes the files: ${copyright}`);
  const packaged = fs.readFileSync(path.join(root, 'node_modules/@fontsource-variable/source-code-pro/LICENSE'), 'utf8');
  assert.doesNotMatch(packaged, /Adobe/, 'and says what the packager\'s licence file leaves out');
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
