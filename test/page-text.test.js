'use strict';

/*
 * The values the page says in words, asked directly (platform/text.ts): how
 * long ago a moment was, at each of its thresholds; how large a file is, in
 * each unit; and a file's text from the base64 its answer carries, wrapped
 * lines and characters beyond ASCII included.
 */

const assert = require('assert');
const { timeAgo, formatSize, textFromBase64 } = require('../apps/web/src/platform/text.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);

check('a moment is said as how long ago it was, each unit from its threshold, and the date once a month has passed', () => {
  const now = Date.parse('2026-12-05T12:00:00.000Z');
  const before = seconds => new Date(now - seconds * 1000).toISOString();
  assert.strictEqual(timeAgo(null, now), '');
  assert.strictEqual(timeAgo(undefined, now), '');
  assert.strictEqual(timeAgo('', now), '');
  assert.strictEqual(timeAgo(before(0), now), 'just now');
  assert.strictEqual(timeAgo(before(59), now), 'just now');
  assert.strictEqual(timeAgo(before(60), now), '1m ago');
  assert.strictEqual(timeAgo(before(3599), now), '59m ago');
  assert.strictEqual(timeAgo(before(3600), now), '1h ago');
  assert.strictEqual(timeAgo(before(86399), now), '23h ago');
  assert.strictEqual(timeAgo(before(86400), now), '1d ago');
  assert.strictEqual(timeAgo(before(2591999), now), '29d ago');
  const month = before(2592000);
  assert.strictEqual(timeAgo(month, now), new Date(month).toLocaleDateString());
  assert.strictEqual(timeAgo(before(-30), now), 'just now', 'a moment a little ahead of this clock is now, not the future');
});

check('a size is said in the unit that reads best, and nothing is said for no size', () => {
  assert.strictEqual(formatSize(null), '');
  assert.strictEqual(formatSize(undefined), '');
  assert.strictEqual(formatSize(0), '0 B');
  assert.strictEqual(formatSize(1023), '1023 B');
  assert.strictEqual(formatSize(1024), '1.0 KB');
  assert.strictEqual(formatSize(1536), '1.5 KB');
  assert.strictEqual(formatSize(1048575), '1024.0 KB');
  assert.strictEqual(formatSize(1048576), '1.0 MB');
  assert.strictEqual(formatSize(1073741823), '1024.0 MB');
  assert.strictEqual(formatSize(1073741824), '1.00 GB');
  assert.strictEqual(formatSize(5 * 1073741824 + 1073741824 / 4), '5.25 GB');
});

check('a file\'s text is read from its base64 as UTF-8, across the lines the encoding wraps at', () => {
  const text = 'const greeting = "h\u00e9llo \u2726 \u4e16\u754c";\n';
  const encoded = Buffer.from(text, 'utf8').toString('base64');
  assert.strictEqual(textFromBase64(encoded), text);
  const wrapped = encoded.replace(/(.{8})/g, '$1\n');
  assert.notStrictEqual(wrapped, encoded);
  assert.strictEqual(textFromBase64(wrapped), text, 'the encoding\'s line breaks are not the file\'s');
  assert.strictEqual(textFromBase64(''), '');
  assert.strictEqual(textFromBase64(null), '');
  assert.strictEqual(textFromBase64(undefined), '');
});

process.exitCode = 1;
(async () => {
  for (const [name, run] of checks) {
    try { await run(); } catch (error) { console.error(`FAIL ${name}`); throw error; }
  }
  console.log(`page text tests passed (${checks.length} checks)`);
  process.exitCode = 0;
})().catch(error => { console.error(error && error.stack || error); process.exitCode = 1; });
