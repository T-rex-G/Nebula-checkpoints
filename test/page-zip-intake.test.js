'use strict';

/*
 * A zip given to the upload, and the folders dropped on it, asked directly
 * (features/workbench/zip-intake.ts): an archive read whole and in its order;
 * every refusal before anything is queued; an entry inflated within the size
 * it declares and no further; bytes that cannot be inflated said so by name;
 * the question a zip asks, and what each answer queues; a dropped folder
 * walked page by page.
 */

const assert = require('assert');
const zlib = require('zlib');
const { readZip, walkDropped, createZipIntake, ZIP_MAX_BYTES } = require('../apps/web/src/features/workbench/zip-intake.ts');

const checks = [];
const check = (name, run) => checks.push([name, run]);

/* An archive of entries: stored or deflated, with sizes, checksums and headers that may lie. */
function zipOf(entries, tweak = {}) {
  const locals = []; const centrals = []; let offset = 0;
  for (const entry of entries) {
    const data = Buffer.from(entry.text || '');
    const method = entry.method || 0;
    const stored = entry.raw || (method === 8 ? zlib.deflateRawSync(data) : data);
    const name = Buffer.from(entry.name);
    const localName = Buffer.from(entry.localName || entry.name);
    const crc = entry.crc === undefined ? zlib.crc32(data) : entry.crc;
    const size = entry.declared === undefined ? data.length : entry.declared;
    const flags = entry.flags === undefined ? 0x800 : entry.flags;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(entry.localSig || 0x04034b50, 0); local.writeUInt16LE(20, 4);
    local.writeUInt16LE(entry.localFlags === undefined ? flags : entry.localFlags, 6);
    local.writeUInt16LE(entry.localMethod === undefined ? method : entry.localMethod, 8);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(stored.length, 18); local.writeUInt32LE(size, 22); local.writeUInt16LE(localName.length, 26);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10); central.writeUInt32LE(crc, 16); central.writeUInt32LE(entry.compressed === undefined ? stored.length : entry.compressed, 20);
    central.writeUInt32LE(size, 24); central.writeUInt16LE(name.length, 28); central.writeUInt16LE(entry.extra || 0, 30); central.writeUInt32LE(offset, 42);
    locals.push(local, localName, stored); centrals.push(central, name);
    offset += local.length + localName.length + stored.length;
  }
  const directory = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(tweak.disk || 0, 4); end.writeUInt16LE(tweak.centralDisk || 0, 6);
  end.writeUInt16LE(tweak.onDisk === undefined ? entries.length : tweak.onDisk, 8); end.writeUInt16LE(tweak.count === undefined ? entries.length : tweak.count, 10);
  end.writeUInt32LE(tweak.size === undefined ? directory.length : tweak.size, 12); end.writeUInt32LE(tweak.offset === undefined ? offset : tweak.offset, 16);
  if (tweak.comment) end.writeUInt16LE(Buffer.byteLength(tweak.comment), 20);
  const out = Buffer.concat([...locals, directory, end, Buffer.from(tweak.comment || '')]);
  if (tweak.centralSig) out.writeUInt32LE(0x11111111, offset);
  return out;
}
const ab = buffer => buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength);
const inflate = bytes => new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
const text = data => Buffer.from(data).toString();
const refusal = async (archive, run = inflate) => { try { await readZip(ab(archive), run); return null; } catch (error) { return error.message; } };

check('a well-formed archive is read whole, stored and deflated, in the order it lists its files, folders left out', async () => {
  const files = await readZip(ab(zipOf([
    { name: 'docs/', text: '' }, { name: '10', text: 'ten' }, { name: 'src/app.js', text: 'x'.repeat(300), method: 8 },
    { name: '2', text: 'two', method: 8 }, { name: 'caf\u00e9.txt', text: '\u00e9' }, { name: 'empty.txt', text: '' }
  ])), inflate);
  assert.deepStrictEqual([...files.keys()], ['10', 'src/app.js', '2', 'caf\u00e9.txt', 'empty.txt'], 'the archive\u2019s order, numbers or not');
  assert.deepStrictEqual([...files.values()].map(text), ['ten', 'x'.repeat(300), 'two', '\u00e9', '']);
  assert.ok([...files.values()].every(data => data instanceof Uint8Array));
});

check('names that are an object\u2019s own words are files like any other, and the reader\u2019s objects are left as they were', async () => {
  const files = await readZip(ab(zipOf([{ name: '__proto__', text: 'p' }, { name: 'constructor', text: 'c' }, { name: 'toString', text: 't' }])), inflate);
  assert.deepStrictEqual([...files.keys()], ['__proto__', 'constructor', 'toString']);
  assert.deepStrictEqual([...files.values()].map(text), ['p', 'c', 't']);
  assert.ok(files instanceof Map && Object.getPrototypeOf({}) === Object.prototype && !Object.prototype.hasOwnProperty.call(Object.prototype, 'p'));
  assert.strictEqual(typeof {}.toString, 'function');
});

check('an archive with a comment after its end is read, as git archive writes one', async () => {
  const files = await readZip(ab(zipOf([{ name: 'a.txt', text: 'a' }], { comment: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4' })), inflate);
  assert.deepStrictEqual([...files.keys()], ['a.txt']);
  const longest = await readZip(ab(zipOf([{ name: 'b.txt', text: 'b' }], { comment: 'c'.repeat(65535) })), inflate);
  assert.deepStrictEqual([...longest.keys()], ['b.txt'], 'the longest comment an archive can carry');
});

check('an archive that cannot be read is refused, in the words that say why', async () => {
  const one = [{ name: 'a.txt', text: 'a' }];
  const cases = [
    [Buffer.alloc(21), 'Not a valid zip file'],
    [Buffer.alloc(40), 'Not a valid zip file'],
    [zipOf(one, { disk: 1 }), 'Split zip archives are not supported'],
    [zipOf(one, { centralDisk: 1 }), 'Split zip archives are not supported'],
    [zipOf(one, { onDisk: 2 }), 'Split zip archives are not supported'],
    [zipOf(one, { count: 0xffff, onDisk: 0xffff }), 'ZIP64 extraction is not supported in the browser'],
    [zipOf(one, { size: 0xffffffff }), 'ZIP64 extraction is not supported in the browser'],
    [zipOf(one, { offset: 0xffffffff }), 'ZIP64 extraction is not supported in the browser'],
    [zipOf(one, { count: 2001, onDisk: 2001 }), 'Archive contains too many directory records'],
    [zipOf(one, { size: 500 }), 'Corrupt zip central directory bounds'],
    [zipOf(one, { centralSig: true }), 'Corrupt zip central directory'],
    [zipOf(one, { count: 2, onDisk: 2 }), 'Corrupt zip central directory'],
    [zipOf([{ name: 'a.txt', text: 'a', extra: 400 }]), 'Corrupt zip central directory entry bounds'],
    [zipOf([{ name: 'a.txt', text: 'a', extra: 10 }]), 'Corrupt zip central directory entry bounds'],
    [zipOf([{ name: 'a.txt', text: 'a', localFlags: 0x1 }]), 'Corrupt zip entry metadata: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'abcdef', compressed: 400 }]), 'Corrupt zip entry metadata: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'a', flags: 0x1 }]), 'Password-protected zips are not supported'],
    [zipOf([{ name: 'a.txt', text: 'a', flags: 0x40 }]), 'Password-protected zips are not supported'],
    [zipOf([{ name: 'caf\u00e9.txt', text: 'a', flags: 0 }]), 'Legacy non-UTF-8 zip filenames are not supported'],
    [zipOf([{ name: '../up.txt', text: 'a' }]), 'Unsafe archive file path traversal'],
    [zipOf([{ name: 'R.md', text: 'a' }, { name: 'r.md', text: 'b' }]), 'Duplicate archive path: r.md'],
    [zipOf([{ name: 'a.txt', text: 'a', method: 5 }]), 'Unsupported archive compression method (5)'],
    [zipOf([{ name: 'a.txt', text: 'a', localSig: 0x01020304 }]), 'Corrupt zip local header'],
    [zipOf([{ name: 'a.txt', text: 'a', localFlags: 0x801 }]), 'Corrupt zip entry metadata: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'a', localFlags: 0x840 }]), 'Corrupt zip entry metadata: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'a', localMethod: 8 }]), 'Corrupt zip entry metadata: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'a', compressed: 9000 }]), 'Corrupt zip entry metadata: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'a', localName: 'b.txt' }]), 'Zip entry name mismatch: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'abc', declared: 2 }]), 'Zip entry size mismatch: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'abc', declared: 4, method: 8 }]), 'Zip entry size mismatch: a.txt'],
    [zipOf([{ name: 'a.txt', text: 'abc', crc: 7 }]), 'Zip entry integrity check failed: a.txt']
  ];
  for (const [archive, said] of cases) {
    const got = await refusal(archive);
    assert.ok(got && got.startsWith(said), `${said} -- got ${got}`);
  }
  assert.strictEqual(await refusal(zipOf(one), null), 'This browser lacks built-in decompression (needs iOS 16.4+/modern Chrome)');
  assert.strictEqual(await refusal(Buffer.alloc(3), null), 'This browser lacks built-in decompression (needs iOS 16.4+/modern Chrome)', 'asked first');
});

check('an entry is inflated within the size it declares: refused at the first byte past it, the rest never inflated', async () => {
  const declared = 500;
  let pulled = 0;
  let cancelled = false;
  const endless = () => new ReadableStream({
    pull(controller) { pulled += 1; controller.enqueue(new Uint8Array(300)); },
    cancel() { cancelled = true; }
  });
  const bomb = zipOf([{ name: 'bomb.bin', method: 8, raw: Buffer.from([1, 2, 3]), declared, compressed: 3 }]);
  assert.strictEqual(await refusal(bomb, endless), 'Zip entry size mismatch: bomb.bin');
  assert.ok(pulled <= 5, `inflation stopped once past the declared size (pulled ${pulled})`);
  assert.ok(cancelled, 'and the inflater was told to stop');
  const real = zlib.deflateRawSync(Buffer.alloc(8 * 1048576, 65));
  let seen = 0;
  const counted = bytes => inflate(bytes).pipeThrough(new TransformStream({ transform(chunk, c) { seen += chunk.byteLength; c.enqueue(chunk); } }));
  assert.strictEqual(await refusal(zipOf([{ name: 'big.bin', method: 8, raw: real, declared: real.length }]), counted), 'Zip entry size mismatch: big.bin');
  assert.ok(seen < 1048576, `a real bomb is stopped early (${seen} bytes inflated of 8 MB)`);
  const varied = require('crypto').randomBytes(60000).toString('base64').slice(0, 70000);
  const exact = await readZip(ab(zipOf([{ name: 'ok.bin', method: 8, text: varied }])), counted);
  assert.strictEqual(exact.get('ok.bin').byteLength, 70000, 'an entry that comes to exactly its size is whole');
});

check('an archive declaring more in all than the guard allows is refused before anything in it is inflated', async () => {
  let asked = 0;
  const counting = bytes => { asked += 1; return inflate(bytes); };
  const part = require('crypto').randomBytes(700000);
  const declared = 128 * 1048576;
  const archive = zipOf([
    { name: 'a.bin', method: 8, raw: part, declared }, { name: 'b.bin', method: 8, raw: part, declared }, { name: 'c.txt', text: 'c' }
  ]);
  assert.strictEqual(await refusal(archive, counting), 'Archive exceeds the 268435456 byte total extracted limit');
  assert.strictEqual(asked, 0, 'nothing inflated');
  /* Held to their sizes, the entries extracted can come to no more than the archive declares, which the guard has held to its ceiling. */
});

check('bytes that cannot be inflated are said to be so, by name', async () => {
  assert.strictEqual(await refusal(zipOf([{ name: 'bad.txt', method: 8, raw: Buffer.from([0xff, 0xfe, 0, 0x13]), declared: 5 }])), 'Zip entry could not be decompressed: bad.txt');
  const broken = () => new ReadableStream({ pull(controller) { controller.error(new TypeError('Failed to fetch')); } });
  assert.strictEqual(await refusal(zipOf([{ name: 'x/y.txt', method: 8, text: 'abc' }]), broken), 'Zip entry could not be decompressed: x/y.txt');
});

check('a dropped folder is walked page by page, each file named by its path inside the drop', async () => {
  const file = name => ({ name, isFile: true, isDirectory: false, file(done) { done({ name }); } });
  const folder = (name, pages) => ({
    name, isFile: false, isDirectory: true,
    createReader() { let at = 0; return { readEntries(done) { done(at < pages.length ? pages[at++] : []); } }; }
  });
  const roots = [folder('src', [[file('a.js'), folder('lib', [[file('b.js')], [file('c.js')]])], [file('d.js')]]), file('top.txt'), folder('empty', [])];
  const out = await walkDropped(roots);
  assert.deepStrictEqual(out.map(e => e.rel), ['src/a.js', 'src/lib/b.js', 'src/lib/c.js', 'src/d.js', 'top.txt']);
  assert.deepStrictEqual(out.map(e => e.file.name), ['a.js', 'b.js', 'c.js', 'd.js', 'top.txt']);
  const failing = { name: 'x', isFile: true, isDirectory: false, file(done, failed) { failed(new Error('unreadable')); } };
  await assert.rejects(walkDropped([failing]), /unreadable/);
  assert.deepStrictEqual(await walkDropped([{ name: 'odd', isFile: false, isDirectory: false }]), [], 'neither a file nor a folder, nothing');
});

function intakeSetup({ answer = true, extract = true, batch = false } = {}) {
  const log = [];
  let mode = batch;
  const run = createZipIntake({
    ask: async request => { log.push(['ask', request.title, request.okText, request.bodyHTML]); return answer; },
    extract: () => extract,
    inflate,
    fileOf: (data, name) => ({ name, size: data.byteLength }),
    queue: entries => { log.push(['queue', entries.map(e => `${e.rel}:${e.file.name}:${e.file.size}`)]); },
    batch: { chosen: () => mode, choose: () => { mode = true; log.push(['batch']); } },
    toast: (message, kind) => { log.push(['toast', message, kind]); },
    size: bytes => `${bytes} B`,
    escape: value => String(value).replace(/</g, '&lt;')
  });
  const zip = (buffer, name = 'r<1>.zip', size) => ({ name, size: size === undefined ? buffer.length : size, arrayBuffer: async () => ab(buffer) });
  return { run, log, zip };
}

check('a zip asks first, named as text with its size, and each answer is kept', async () => {
  const archive = zipOf([{ name: 'a/b.txt', text: 'bb' }, { name: 'c.txt', text: 'c' }]);
  const declined = intakeSetup({ answer: false });
  await declined.run.take(declined.zip(archive));
  assert.deepStrictEqual(declined.log.map(e => e[0]), ['ask']);
  assert.deepStrictEqual(declined.log[0].slice(1, 3), ['Zip archive', 'Continue']);
  assert.ok(declined.log[0][3].includes('<b class="mono">r&lt;1>.zip</b> (' + archive.length + ' B)'));
  assert.ok(declined.log[0][3].includes('id="zipExtract" checked'));
  const whole = intakeSetup({ extract: false });
  const z = whole.zip(archive);
  await whole.run.take(z);
  assert.deepStrictEqual(whole.log.slice(1), [['queue', [`r<1>.zip:r<1>.zip:${archive.length}`]]], 'the zip itself, pushed as one file');
  const extracted = intakeSetup();
  await extracted.run.take(extracted.zip(archive));
  assert.deepStrictEqual(extracted.log.slice(1), [
    ['toast', 'Extracting archive\u2026', undefined],
    ['batch'],
    ['toast', 'Batch mode selected \u2014 preparing the upload plan\u2026', undefined],
    ['queue', ['a/b.txt:b.txt:2', 'c.txt:c.txt:1']]
  ]);
  const already = intakeSetup({ batch: true });
  await already.run.take(already.zip(archive));
  assert.deepStrictEqual(already.log.slice(1).map(e => e[0]), ['toast', 'queue'], 'batch already chosen, nothing said of it');
});

check('a zip too large to read, an empty one, and one refused are said, and nothing is queued', async () => {
  const big = intakeSetup();
  await big.run.take(big.zip(Buffer.alloc(0), 'big.zip', ZIP_MAX_BYTES + 1));
  assert.deepStrictEqual(big.log, [['toast', 'Zip over 120 MB \u2014 push it as a plain file instead (mobile memory limits)', 'err']]);
  const edge = intakeSetup({ answer: false });
  await edge.run.take(edge.zip(Buffer.alloc(0), 'edge.zip', ZIP_MAX_BYTES));
  assert.deepStrictEqual(edge.log.map(e => e[0]), ['ask'], 'exactly 120 MB is read');
  const empty = intakeSetup();
  await empty.run.take(empty.zip(zipOf([{ name: 'only/', text: '' }])));
  assert.deepStrictEqual(empty.log.slice(1), [['toast', 'Extracting archive\u2026', undefined], ['toast', 'The zip appears to be empty', 'err']]);
  const refused = intakeSetup();
  await refused.run.take(refused.zip(zipOf([{ name: '../x', text: 'x' }])));
  assert.deepStrictEqual(refused.log.slice(1), [['toast', 'Extracting archive\u2026', undefined], ['toast', 'Extraction failed: Unsafe archive file path traversal', 'err']]);
  const odd = intakeSetup();
  const thrower = { name: 'z.zip', size: 10, arrayBuffer: async () => { throw 'gone'; } };
  await odd.run.take(thrower);
  assert.deepStrictEqual(odd.log.at(-1), ['toast', 'Extraction failed: gone', 'err'], 'a failure that is not an Error is said too');
});

check('files picked: a zip alone is taken as one; any other choice is queued as it is', async () => {
  const archive = zipOf([{ name: 'a.txt', text: 'a' }]);
  const alone = intakeSetup({ extract: false });
  await alone.run.pick([alone.zip(archive, 'X.ZIP')]);
  assert.deepStrictEqual(alone.log.map(e => e[0]), ['ask', 'queue']);
  const many = intakeSetup();
  many.run.pick([{ name: 'a.zip', size: 1 }, { name: 'b.txt', size: 2 }]);
  assert.deepStrictEqual(many.log, [['queue', ['a.zip:a.zip:1', 'b.txt:b.txt:2']]], 'two files, a zip among them, queued as they are');
  const one = intakeSetup();
  one.run.pick([{ name: 'notes.zipx', size: 3 }]);
  assert.deepStrictEqual(one.log, [['queue', ['notes.zipx:notes.zipx:3']]]);
  const none = intakeSetup();
  none.run.pick([]);
  assert.deepStrictEqual(none.log, [['queue', []]]);
});

/* A check left waiting forever ends the process with nothing failed: it fails unless every check has finished. */
process.exitCode = 1;
(async () => {
  let failed = 0;
  for (const [name, run] of checks) {
    try {
      await run();
      console.log(`ok - ${name}`);
    } catch (error) {
      failed += 1;
      console.error(`not ok - ${name}`);
      console.error(error);
    }
  }
  if (failed) process.exit(1);
  console.log(`page zip intake: ${checks.length} checks passed`);
  process.exitCode = 0;
})();
