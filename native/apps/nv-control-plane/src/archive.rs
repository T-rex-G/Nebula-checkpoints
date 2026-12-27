//! A strict reader of the archives that a source of advisories publishes: ZIP,
//! with a file for each record.
//!
//! An archive is data from elsewhere. It is read by its directory, one entry
//! at a time and never the whole of it in memory. What an entry says of itself
//! has to be what the directory says of it, and its bytes have to unpack to the
//! size and the checksum that are stated there, and to no more. Where anything
//! does not hold together none of the archive is taken: what is missing from it
//! would be missing from every answer. A name in it is told and compared, and
//! never used as a path.
//!
//! Only what such an archive is made of is read: one file that ends with its
//! directory, entries that are stored or deflated, and ZIP64, which one of more
//! than 65,535 entries needs. What the directory does not list is no part of it.

use std::collections::HashSet;
use std::fmt::Write;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::Path;

use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress};
use nv_github::codec::sha256_hex;

/// The largest file that is read, unpacked: far more than a record that is kept may have.
const LARGEST_ENTRY: u64 = 8 << 20;
/// The most that an archive may unpack to.
const LARGEST_WHOLE: u64 = 8 << 30;
/// What begins each header, and how long it is without what varies.
const ENTRY: (u64, usize) = (0x0201_4b50, 46);
const LOCAL: (u64, usize) = (0x0403_4b50, 30);
const END: (u64, usize) = (0x0605_4b50, 22);
const WIDE_END: (u64, usize) = (0x0606_4b50, 56);
const WIDE_PLACE: (u64, usize) = (0x0706_4b50, 20);
/// The flags that change nothing here: how hard it was packed, that the sizes
/// stand after the entry as well, and that its name is UTF-8.
const HARMLESS: u64 = 0b1000_0000_1110;

/// How many records there were, and how many files that are none.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    pub records: u64,
    pub others: u64,
}

/// Takes a record by the name of its file, without the `.json`.
pub type Each<'a> = dyn FnMut(&str, &[u8]) -> Result<(), String> + 'a;

/// The numbers of a header, taken one after the other.
struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    /// The next one, of so many bytes with the least first.
    fn next(&mut self, width: usize) -> Option<u64> {
        let (part, rest) = self.0.split_at_checked(width)?;
        self.0 = rest;
        let mut whole = [0; 8];
        whole.get_mut(..width)?.copy_from_slice(part);
        Some(u64::from_le_bytes(whole))
    }
}

/// What the directory says of one entry.
struct Entry {
    name: Vec<u8>,
    flags: u64,
    method: u64,
    crc: u64,
    packed: u64,
    size: u64,
    at: u64,
}

/// The directory: where it begins, how long it is, and how many entries it has.
#[derive(Clone, Copy)]
struct Directory {
    at: u64,
    length: u64,
    entries: u64,
}

/// Gives each record of an archive to `each`. A file is one by its name's
/// `.json`, and whatever else it is called: one that was passed over unread
/// might be of any package.
///
/// # Errors
///
/// Why the archive is not read, or what `each` says of a record.
pub fn records(file: &File, each: &mut Each<'_>) -> Result<Counted, String> {
    let damaged = "its directory does not hold together";
    let directory = directory(file).ok_or("it is no ZIP archive, or not the whole of one")?;
    let mut from = BufReader::new(file);
    from.seek(SeekFrom::Start(directory.at))
        .map_err(|_| damaged)?;
    let mut from = from.take(directory.length);
    let (mut counted, mut names) = (Counted::default(), HashSet::new());
    // What the entries may take of the file, and what they may unpack to: two that share their bytes would take more.
    let (mut room, mut left) = (directory.at, LARGEST_WHOLE);
    let mut inflater = Box::<DecompressorOxide>::default();
    for _ in 0..directory.entries {
        let entry = entry(&mut from).ok_or(damaged)?;
        let Some(stem) = entry.name.strip_suffix(b".json") else {
            counted.others = counted.others.saturating_add(1);
            continue;
        };
        let stem = String::from_utf8_lossy(stem).into_owned();
        let bytes = unpacked(file, directory.at, &entry, &mut inflater, &mut room)
            .map_err(|why| format!("its entry {stem:?} {why}"))?;
        left = left
            .checked_sub(entry.size)
            .ok_or("it unpacks to more than is read here")?;
        if !names.insert(entry.name) {
            return Err(format!("it has the entry {stem:?} twice"));
        }
        each(&stem, &bytes).map_err(|why| format!("its entry {stem:?} {why}"))?;
        counted.records = counted.records.saturating_add(1);
    }
    if from.limit() == 0 {
        Ok(counted)
    } else {
        Err(damaged.to_owned())
    }
}

/// The same of a folder that holds the records as files, in the order of their
/// names; and its size and digest, which is that of a line for each of them as
/// `sha256sum` writes it.
///
/// # Errors
///
/// As [`records`]; and that a file of it is no plain one.
pub fn folder(path: &Path, each: &mut Each<'_>) -> Result<(Counted, u64, String), String> {
    let unreadable = |error: std::io::Error| format!("it cannot be read: {error}");
    let mut files = std::fs::read_dir(path)
        .and_then(|all| {
            all.map(|one| Ok(one?.file_name()))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(unreadable)?;
    files.sort_unstable();
    let (mut counted, mut size, mut lines) = (Counted::default(), 0_u64, String::new());
    for name in files {
        let shown = name.to_string_lossy().into_owned();
        let Some(stem) = shown.strip_suffix(".json") else {
            counted.others = counted.others.saturating_add(1);
            continue;
        };
        let told = |why: &str| format!("its file {stem:?} {why}");
        let at = path.join(&name);
        // Asked of the name itself: what a link leads to is elsewhere.
        let about = std::fs::symlink_metadata(&at).map_err(unreadable)?;
        if !about.is_file() || about.len() > LARGEST_ENTRY {
            return Err(told("is no plain file, or larger than any record"));
        }
        let bytes = std::fs::read(&at).map_err(unreadable)?;
        each(stem, &bytes).map_err(|why| told(&why))?;
        size = size.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        let _ = writeln!(lines, "{}  {shown}", sha256_hex(&bytes));
        counted.records = counted.records.saturating_add(1);
    }
    Ok((counted, size, sha256_hex(lines.as_bytes())))
}

/// A header of that kind at that place of the file, with its mark taken off.
fn header(file: &File, at: u64, (mark, length): (u64, usize)) -> Option<Vec<u8>> {
    let mut bytes = vec![0; length];
    file.read_exact_at(&mut bytes, at).ok()?;
    (Fields(&bytes).next(4)? == mark).then(|| bytes.split_off(4))
}

/// The directory of an archive that is one file: its end record is the last
/// thing in it, and the directory ends where that begins.
fn directory(file: &File) -> Option<Directory> {
    let end = file.metadata().ok()?.len();
    let end = end.checked_sub(u64::try_from(END.1).ok()?)?;
    let bytes = header(file, end, END)?;
    let mut fields = Fields(&bytes);
    // Of one part, with nothing said after it.
    let (part, here) = (fields.next(4)?, fields.next(2)?);
    let (entries, length, at) = (fields.next(2)?, fields.next(4)?, fields.next(4)?);
    let small = Directory {
        at,
        length,
        entries,
    };
    let whole = part == 0 && here == entries && fields.next(2)? == 0;
    let (directory, end) = wide(file, end, small).unwrap_or((small, end));
    let ends = directory.at.checked_add(directory.length)?;
    (whole && ends == end).then_some(directory)
}

/// The directory as ZIP64 has it, and where its end record begins, where one
/// stands before the other's.
fn wide(file: &File, end: u64, small: Directory) -> Option<(Directory, u64)> {
    let before = end.checked_sub(u64::try_from(WIDE_PLACE.1).ok()?)?;
    let place = header(file, before, WIDE_PLACE)?;
    let mut fields = Fields(&place);
    let (part, end, parts) = (fields.next(4)?, fields.next(8)?, fields.next(4)?);
    let bytes = header(file, end, WIDE_END)?;
    let mut fields = Fields(&bytes);
    // Of the least length, and next to what says where it is: anything more would be of a kind that is not known here.
    let least =
        fields.next(8)? == 44 && end.checked_add(u64::try_from(WIDE_END.1).ok()?) == Some(before);
    let (_versions, parts_too, here) = (fields.next(4)?, fields.next(8)?, fields.next(8)?);
    let (entries, length, at) = (fields.next(8)?, fields.next(8)?, fields.next(8)?);
    let directory = Directory {
        at,
        length,
        entries,
    };
    // What the small record has room for it says as well, and of the rest that it is here.
    let (two, four) = (u64::from(u16::MAX), u64::from(u32::MAX));
    let agrees = [
        (small.entries, entries, two),
        (small.length, length, four),
        (small.at, at, four),
    ]
    .iter()
    .all(|(small, wide, elsewhere)| small == wide || small == elsewhere);
    let whole = part == 0 && parts == 1 && parts_too == 0 && here == entries;
    (least && whole && agrees).then_some((directory, end))
}

/// The next entry of the directory.
fn entry(from: &mut impl Read) -> Option<Entry> {
    let mut fixed = vec![0; ENTRY.1];
    from.read_exact(&mut fixed).ok()?;
    let mut fields = Fields(&fixed);
    let (mark, _versions) = (fields.next(4)?, fields.next(4)?);
    let (flags, method, _when) = (fields.next(2)?, fields.next(2)?, fields.next(4)?);
    let (crc, packed, size) = (fields.next(4)?, fields.next(4)?, fields.next(4)?);
    let (name, extra, comment) = (fields.next(2)?, fields.next(2)?, fields.next(2)?);
    let (part, _inside, _outside) = (fields.next(2)?, fields.next(2)?, fields.next(4)?);
    let at = fields.next(4)?;
    let mut bytes = |length: u64| {
        let mut bytes = vec![0; usize::try_from(length).ok()?];
        from.read_exact(&mut bytes).ok().map(|()| bytes)
    };
    let (name, extra, _comment) = (bytes(name)?, bytes(extra)?, bytes(comment)?);
    let mut entry = Entry {
        name,
        flags,
        method,
        crc,
        packed,
        size,
        at,
    };
    // A number that its field has no room for stands in the ZIP64 one, in this order.
    let mut beyond = beyond(&extra);
    for number in [&mut entry.size, &mut entry.packed, &mut entry.at] {
        if *number == u64::from(u32::MAX) {
            *number = beyond.as_mut()?.next(8)?;
        }
    }
    (mark == ENTRY.0 && part == 0).then_some(entry)
}

/// The ZIP64 one of an entry's extra fields, each of which has a number, a
/// length, and so many bytes.
fn beyond(mut extra: &[u8]) -> Option<Fields<'_>> {
    loop {
        let (head, rest) = extra.split_at_checked(4)?;
        let mut head = Fields(head);
        let (kind, length) = (head.next(2)?, head.next(2)?);
        let (field, rest) = rest.split_at_checked(usize::try_from(length).ok()?)?;
        if kind == 1 {
            return Some(Fields(field));
        }
        extra = rest;
    }
}

/// What an entry holds, once it is what the directory says that it is. `room`
/// is what is left of the file for this and all that follow.
fn unpacked(
    file: &File,
    directory: u64,
    entry: &Entry,
    inflater: &mut DecompressorOxide,
    room: &mut u64,
) -> Result<Vec<u8>, &'static str> {
    if entry.flags & !HARMLESS != 0 || !matches!(entry.method, 0 | 8) {
        return Err("is packed in a way that is not read here");
    }
    if entry.size > LARGEST_ENTRY || entry.packed > LARGEST_ENTRY {
        return Err("is larger than any record");
    }
    let packed = packed(file, directory, entry, room).ok_or("is not where the directory has it")?;
    let size = usize::try_from(entry.size).map_err(|_| "is larger than any record")?;
    let bytes = if entry.method == 0 {
        packed
    } else {
        let mut bytes = vec![0; size];
        inflater.init();
        // It has room for the size that is stated, and stops where it would need more.
        let flags = TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
        let (status, read, written) = decompress(inflater, &packed, &mut bytes, 0, flags);
        if status != TINFLStatus::Done || read != packed.len() || written != size {
            return Err("does not unpack to the size that is stated");
        }
        bytes
    };
    if bytes.len() != size || u64::from(crc32(&bytes)) != entry.crc {
        return Err("does not have the size and the checksum that are stated");
    }
    Ok(bytes)
}

/// An entry's bytes as they are packed, where its own header says the same of it.
fn packed(file: &File, directory: u64, entry: &Entry, room: &mut u64) -> Option<Vec<u8>> {
    let bytes = header(file, entry.at, LOCAL)?;
    let mut fields = Fields(&bytes);
    let (_version, flags, method) = (fields.next(2)?, fields.next(2)?, fields.next(2)?);
    // Its own sizes and checksum may stand after it instead. The directory's are the ones that its bytes are held to.
    let (_when, _crc, _sizes) = (fields.next(4)?, fields.next(4)?, fields.next(8)?);
    let (name, extra) = (fields.next(2)?, fields.next(2)?);
    let after = entry.at.checked_add(u64::try_from(LOCAL.1).ok()?)?;
    let mut called = vec![0; usize::try_from(name).ok()?];
    file.read_exact_at(&mut called, after).ok()?;
    let from = after.checked_add(name)?.checked_add(extra)?;
    let to = from.checked_add(entry.packed)?;
    *room = room.checked_sub(to.checked_sub(entry.at)?)?;
    let same = flags == entry.flags && method == entry.method && called == entry.name;
    let mut packed = vec![0; usize::try_from(entry.packed).ok()?];
    file.read_exact_at(&mut packed, from).ok()?;
    (same && to <= directory).then_some(packed)
}

/// The checksum that ZIP has, by four bits at a time.
fn crc32(bytes: &[u8]) -> u32 {
    const STEPS: [u32; 16] = [
        0x0000_0000,
        0x1db7_1064,
        0x3b6e_20c8,
        0x26d9_30ac,
        0x76dc_4190,
        0x6b6b_51f4,
        0x4db2_6158,
        0x5005_713c,
        0xedb8_8320,
        0xf00f_9344,
        0xd6d6_a3e8,
        0xcb61_b38c,
        0x9b64_c2b0,
        0x86d3_d2d4,
        0xa00a_e278,
        0xbdbd_f21c,
    ];
    let step = |crc: u32, bits: u32| {
        let place = usize::try_from((crc ^ bits) & 15).unwrap_or_default();
        (crc >> 4) ^ STEPS.get(place).copied().unwrap_or_default()
    };
    let bytes = bytes.iter().map(|byte| u32::from(*byte));
    !bytes.fold(u32::MAX, |crc, byte| step(step(crc, byte), byte >> 4))
}
