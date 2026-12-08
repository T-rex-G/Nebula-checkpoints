/*
 * A zip given to the upload, and the folders dropped on it.
 *
 * The archive is read in the browser and checked before anything in it is
 * queued: its central directory first, every entry's path, size and ratio
 * validated by the guard (archive-safety.ts), then each entry read against
 * its local header, inflated, measured and checksummed. An archive that fails
 * any of it is refused whole, and nothing from it is queued.
 *
 * An entry is inflated within the size it declares, never past it: the
 * guard's limits are on declared sizes, and an entry that declares a few
 * bytes and inflates to gigabytes was decompressed whole in the tab before
 * the sizes were compared. Inflation stops at the first byte past the
 * declared size, and the entry is refused. An entry whose compressed bytes
 * cannot be inflated is said to be so, by name -- it was reported as a
 * failed fetch, as if the network had failed.
 *
 * A zip chosen on its own asks first: its files extracted and queued, as a
 * batch, or the zip itself pushed as one file. A folder dropped is walked for
 * its files, each named by its path inside the drop.
 */
import ArchiveSafety from './archive-safety.ts';

/* A decompressor: raw deflate in, a stream of bytes out. */
export type Inflater = (compressed: Uint8Array<ArrayBuffer>) => ReadableStream<Uint8Array>;

/* A file to queue: its bytes and its path in the repository, relative to the folder chosen. */
export interface QueuedEntry<F> {
  readonly file: F;
  readonly rel: string;
}

const EOCD = 0x06054b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;
/* Encrypted (0x01) or strong-encrypted (0x40). */
const ENCRYPTED = 0x41;
const UTF8_NAMES = 0x800;

/* The bytes an inflated entry comes to, refused at the first byte past what it declared. */
async function inflateWithin(stream: ReadableStream<Uint8Array>, declared: number, name: string): Promise<Uint8Array<ArrayBuffer>> {
  const reader = stream.getReader();
  const out = new Uint8Array(declared);
  let filled = 0;
  for (;;) {
    let chunk: ReadableStreamReadResult<Uint8Array>;
    try {
      chunk = await reader.read();
    } catch {
      throw new Error(`Zip entry could not be decompressed: ${name}`);
    }
    if (chunk.done) break;
    if (filled + chunk.value.byteLength > declared) {
      void reader.cancel().catch(() => undefined);
      throw new Error(`Zip entry size mismatch: ${name}`);
    }
    out.set(chunk.value, filled);
    filled += chunk.value.byteLength;
  }
  return filled === declared ? out : out.slice(0, filled);
}

/* The archive's files, by path, in the order the archive lists them. */
export async function readZip(buffer: ArrayBuffer, inflate: Inflater | null): Promise<Map<string, Uint8Array<ArrayBuffer>>> {
  if (!inflate) throw new Error('This browser lacks built-in decompression (needs iOS 16.4+/modern Chrome)');
  const guard = ArchiveSafety;
  const dv = new DataView(buffer);
  const u8 = new Uint8Array(buffer);
  /*
   * The End Of Central Directory, searched from the end past any comment; an
   * archive too short to hold one has none. ZIP64 and split archives are
   * refused, to keep extraction in the browser bounded.
   */
  let eocd = -1;
  const stop = Math.max(0, buffer.byteLength - 22 - 65535);
  for (let i = buffer.byteLength - 22; i >= stop; i -= 1) {
    if (dv.getUint32(i, true) === EOCD) { eocd = i; break; }
  }
  if (eocd < 0 || eocd + 22 > buffer.byteLength) throw new Error('Not a valid zip file');
  const diskNumber = dv.getUint16(eocd + 4, true);
  const centralDisk = dv.getUint16(eocd + 6, true);
  const entriesOnDisk = dv.getUint16(eocd + 8, true);
  const count = dv.getUint16(eocd + 10, true);
  const centralSize = dv.getUint32(eocd + 12, true);
  let off = dv.getUint32(eocd + 16, true);
  if (diskNumber || centralDisk || entriesOnDisk !== count) throw new Error('Split zip archives are not supported');
  if (count === 0xffff || centralSize === 0xffffffff || off === 0xffffffff) throw new Error('ZIP64 extraction is not supported in the browser');
  if (count > 2000) throw new Error('Archive contains too many directory records');
  if (off + centralSize > eocd) throw new Error('Corrupt zip central directory bounds');
  const listed: { name: string; method: number; compressedSize: number; uncompressedSize: number; localOff: number; crc: number }[] = [];
  const names = new TextDecoder('utf-8', { fatal: false });
  for (let n = 0; n < count; n += 1) {
    if (off + 46 > eocd || dv.getUint32(off, true) !== CENTRAL) throw new Error('Corrupt zip central directory');
    const flags = dv.getUint16(off + 8, true);
    if (flags & ENCRYPTED) throw new Error('Password-protected zips are not supported');
    const nameLen = dv.getUint16(off + 28, true);
    const end = off + 46 + nameLen + dv.getUint16(off + 30, true) + dv.getUint16(off + 32, true);
    if (end > eocd) throw new Error('Corrupt zip central directory entry bounds');
    const nameBytes = u8.subarray(off + 46, off + 46 + nameLen);
    if (!(flags & UTF8_NAMES) && nameBytes.some(byte => byte > 0x7f)) throw new Error('Legacy non-UTF-8 zip filenames are not supported');
    const name = names.decode(nameBytes);
    /* A folder's own record carries nothing to queue. */
    if (!name.endsWith('/')) {
      listed.push({
        name,
        method: dv.getUint16(off + 10, true),
        crc: dv.getUint32(off + 16, true),
        compressedSize: dv.getUint32(off + 20, true),
        uncompressedSize: dv.getUint32(off + 24, true),
        localOff: dv.getUint32(off + 42, true)
      });
    }
    off = end;
  }
  const validated = guard.validateArchiveEntries(listed);
  /*
   * The guard holds the declared sizes to their limits, file by file and in
   * total, and each entry below is refused unless it comes to exactly what it
   * declared: what is extracted can be no larger than what was allowed.
   */
  const out = new Map<string, Uint8Array<ArrayBuffer>>();
  for (const entry of validated.entries) {
    const localOff = Number(entry.localOff);
    if (localOff + 30 > buffer.byteLength || dv.getUint32(localOff, true) !== LOCAL) throw new Error('Corrupt zip local header');
    const localFlags = dv.getUint16(localOff + 6, true);
    const localMethod = dv.getUint16(localOff + 8, true);
    const localNameLen = dv.getUint16(localOff + 26, true);
    const nameStart = localOff + 30;
    const dataStart = nameStart + localNameLen + dv.getUint16(localOff + 28, true);
    const dataEnd = dataStart + entry.compressedSize;
    if ((localFlags & ENCRYPTED) || localMethod !== entry.method || dataStart > buffer.byteLength || dataEnd > buffer.byteLength) {
      throw new Error(`Corrupt zip entry metadata: ${entry.name}`);
    }
    if (guard.normalizeZipPath(names.decode(u8.subarray(nameStart, nameStart + localNameLen))) !== entry.name) {
      throw new Error(`Zip entry name mismatch: ${entry.name}`);
    }
    const compressed = u8.subarray(dataStart, dataEnd);
    const data = entry.method === 0
      ? new Uint8Array(compressed)
      : await inflateWithin(inflate(compressed), entry.uncompressedSize, entry.name);
    if (data.byteLength !== entry.uncompressedSize) throw new Error(`Zip entry size mismatch: ${entry.name}`);
    if (guard.crc32(data) !== Number(entry.crc)) throw new Error(`Zip entry integrity check failed: ${entry.name}`);
    out.set(entry.name, data);
  }
  return out;
}

/* A dropped folder's entry, as the browser hands it over. */
export interface DroppedEntry<F> {
  readonly name: string;
  readonly isFile: boolean;
  readonly isDirectory: boolean;
  file?(done: (file: F) => void, failed: (error: unknown) => void): void;
  createReader?(): { readEntries(done: (entries: DroppedEntry<F>[]) => void, failed: (error: unknown) => void): void };
}

/* Every file under the entries dropped, each named by its path inside the drop. */
export async function walkDropped<F>(roots: readonly DroppedEntry<F>[]): Promise<QueuedEntry<F>[]> {
  const out: QueuedEntry<F>[] = [];
  async function walk(entry: DroppedEntry<F>, prefix: string): Promise<void> {
    if (entry.isFile && entry.file) {
      const read = entry.file.bind(entry);
      const file = await new Promise<F>((done, failed) => { read(done, failed); });
      out.push({ file, rel: prefix + entry.name });
    } else if (entry.isDirectory && entry.createReader) {
      const reader = entry.createReader();
      /* A folder is read in pages until a page comes back empty. */
      for (;;) {
        const page = await new Promise<DroppedEntry<F>[]>((done, failed) => { reader.readEntries(done, failed); });
        if (!page.length) break;
        for (const child of page) await walk(child, prefix + entry.name + '/');
      }
    }
  }
  for (const root of roots) await walk(root, '');
  return out;
}

export interface ZipFileLike {
  readonly name: string;
  readonly size: number;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface ZipIntakeDeps<F extends ZipFileLike> {
  readonly ask: (request: { title: string; bodyHTML: string; okText: string }) => Promise<unknown>;
  /* Whether the reader left "Extract" ticked in the question just answered. */
  readonly extract: () => boolean;
  readonly inflate: Inflater | null;
  /* A file made of extracted bytes, named for the last part of its path. */
  readonly fileOf: (data: Uint8Array<ArrayBuffer>, name: string) => F;
  readonly queue: (entries: QueuedEntry<F>[]) => unknown;
  readonly batch: { chosen(): boolean; choose(): void };
  readonly toast: (message: string, kind?: string) => void;
  readonly size: (bytes: number) => string;
  readonly escape: (text: string) => string;
}

/* The largest zip read in the browser: past it, a phone's memory is the limit. The guard caps an archive at 500 files. */
export const ZIP_MAX_BYTES = 120 * 1048576;

export interface ZipIntake<F extends ZipFileLike> {
  /* A zip chosen: extracted and queued as a batch, or pushed as one file, as the reader answers. */
  take(zip: F): Promise<void>;
  /* Files chosen: a zip alone is taken as one; anything else is queued as it is. */
  pick(files: Iterable<F>): unknown;
}

export function createZipIntake<F extends ZipFileLike>(deps: ZipIntakeDeps<F>): ZipIntake<F> {
  async function take(zip: F): Promise<void> {
    if (zip.size > ZIP_MAX_BYTES) { deps.toast('Zip over 120 MB \u2014 push it as a plain file instead (mobile memory limits)', 'err'); return; }
    const chosen = await deps.ask({
      title: 'Zip archive',
      bodyHTML: `<p style="font-size:.9rem;line-height:1.6"><b class="mono">${deps.escape(zip.name)}</b> (${deps.size(zip.size)})</p>
      <label class="check"><input type="checkbox" id="zipExtract" checked> <b>Extract</b> it and commit the files inside <span class="muted">(uncheck to push the .zip itself as a single file)</span></label>`,
      okText: 'Continue'
    });
    if (!chosen) return;
    if (!deps.extract()) { deps.queue([{ file: zip, rel: zip.name }]); return; }
    try {
      deps.toast('Extracting archive\u2026');
      const files = await readZip(await zip.arrayBuffer(), deps.inflate);
      const entries: QueuedEntry<F>[] = [];
      for (const [name, data] of files) entries.push({ file: deps.fileOf(data, name.split('/').pop() || 'file'), rel: name });
      if (!entries.length) { deps.toast('The zip appears to be empty', 'err'); return; }
      if (!deps.batch.chosen()) {
        deps.batch.choose();
        deps.toast('Batch mode selected \u2014 preparing the upload plan\u2026');
      }
      deps.queue(entries);
    } catch (error) {
      deps.toast('Extraction failed: ' + String(error instanceof Error ? error.message : error), 'err');
    }
  }

  function pick(files: Iterable<F>): unknown {
    const list = [...files];
    const only = list.length === 1 ? list[0] : null;
    if (only && /\.zip$/i.test(only.name)) return take(only);
    return deps.queue(list.map(file => ({ file, rel: file.name })));
  }

  return { take, pick };
}
