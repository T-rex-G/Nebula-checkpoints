//! The command that makes a feed of advisories (ADR-125), on archives made
//! here: right ones, ones that are wrong in one way each, records that cannot
//! be read, and a server of this host that behaves as badly as each case asks.
//! It needs no database, and asks nothing beyond this host.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_control_plane::advisory_import::{Asked, Bounds, asked, import};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Failure = Box<dyn std::error::Error + Send + Sync>;
type Outcome = Result<(), Failure>;

const AS_OF: &str = "2026-12-20T00:00:00Z";
/// Enough for a server of this host, and soon over where one says nothing.
const SHORT: Bounds = Bounds {
    largest: 12 << 20,
    quiet: Duration::from_millis(400),
    whole: Duration::from_secs(20),
};

/// One file of an archive; and what is said of it, where that is not so.
#[derive(Default, Clone)]
struct Entry {
    name: String,
    data: Vec<u8>,
    /// Its bytes as they are packed, where they are not to be made of `data`.
    packed: Option<Vec<u8>>,
    stored: bool,
    crc: Option<u32>,
    size: Option<u32>,
    flags: u16,
    method: Option<u16>,
    /// Its name in its own header, where that is another; and where it is said to be, where it has none of its own.
    called: Option<String>,
    shared: bool,
    /// Whether its numbers stand in the field that ZIP64 has for them.
    wide: bool,
}

fn crc32(data: &[u8]) -> u32 {
    let step = |crc: u32| (crc >> 1) ^ if crc & 1 == 1 { 0xedb8_8320 } else { 0 };
    !data.iter().fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| step(crc))
    })
}

/// A deflated stream of blocks that are stored: right, and made without a packer.
fn deflated(data: &[u8]) -> Vec<u8> {
    let blocks: Vec<&[u8]> = data.chunks(60_000).collect();
    let mut out = Vec::new();
    let last = blocks.len().checked_sub(1);
    for (n, block) in blocks.iter().enumerate() {
        out.push(u8::from(Some(n) == last));
        let length = u16::try_from(block.len()).unwrap_or_default();
        out.extend(length.to_le_bytes());
        out.extend((!length).to_le_bytes());
        out.extend(*block);
    }
    out
}

/// An archive of these, by ZIP64 or not.
fn zip(entries: &[Entry], wide: bool) -> Result<Vec<u8>, Failure> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for one in entries {
        let made = if one.stored {
            one.data.clone()
        } else {
            deflated(&one.data)
        };
        let packed = one.packed.clone().unwrap_or(made);
        let method = one.method.unwrap_or(if one.stored { 0 } else { 8 });
        let at = if one.shared {
            0
        } else {
            u32::try_from(out.len())?
        };
        let crc = one.crc.unwrap_or_else(|| crc32(&one.data));
        let (small, large) = (
            u32::try_from(packed.len())?,
            one.size.map_or_else(|| u32::try_from(one.data.len()), Ok)?,
        );
        let numbers = |local: bool| -> Vec<u8> {
            let hidden = one.wide && !local;
            let [small, large] = [small, large].map(|n| if hidden { u32::MAX } else { n });
            [
                one.flags.to_le_bytes(),
                method.to_le_bytes(),
                [0; 2],
                [0; 2],
            ]
            .concat()
            .into_iter()
            .chain([crc, small, large].iter().flat_map(|n| n.to_le_bytes()))
            .collect()
        };
        if !one.shared {
            let name = one.called.as_ref().unwrap_or(&one.name);
            out.extend(0x0403_4b50_u32.to_le_bytes());
            out.extend(20_u16.to_le_bytes());
            out.extend(numbers(true));
            out.extend(u16::try_from(name.len())?.to_le_bytes());
            out.extend(0_u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(&packed);
        }
        let mut extra = Vec::new();
        if one.wide {
            extra.extend([1_u16, 24].iter().flat_map(|n| n.to_le_bytes()));
            extra.extend(
                [large, small, at]
                    .iter()
                    .flat_map(|n| u64::from(*n).to_le_bytes()),
            );
        }
        directory.extend(0x0201_4b50_u32.to_le_bytes());
        directory.extend([20_u16, 20].iter().flat_map(|n| n.to_le_bytes()));
        directory.extend(numbers(false));
        directory.extend(u16::try_from(one.name.len())?.to_le_bytes());
        directory.extend(u16::try_from(extra.len())?.to_le_bytes());
        directory.extend([0; 10]);
        directory.extend(if one.wide { u32::MAX } else { at }.to_le_bytes());
        directory.extend(one.name.as_bytes());
        directory.extend(extra);
    }
    let (at, length, count) = (out.len(), directory.len(), u16::try_from(entries.len())?);
    out.extend(directory);
    if wide {
        let end = u64::try_from(out.len())?;
        let (count, length, at) = (u64::from(count), u64::try_from(length)?, u64::try_from(at)?);
        out.extend(0x0606_4b50_u32.to_le_bytes());
        out.extend(44_u64.to_le_bytes());
        out.extend([0; 12]);
        out.extend(
            [count, count, length, at]
                .iter()
                .flat_map(|n| n.to_le_bytes()),
        );
        out.extend(0x0706_4b50_u32.to_le_bytes());
        out.extend(0_u32.to_le_bytes());
        out.extend(end.to_le_bytes());
        out.extend(1_u32.to_le_bytes());
    }
    out.extend(0x0605_4b50_u32.to_le_bytes());
    out.extend(0_u32.to_le_bytes());
    out.extend([count, count].iter().flat_map(|n| n.to_le_bytes()));
    let [length, at] = [length, at].map(|n| if wide { Ok(u32::MAX) } else { u32::try_from(n) });
    out.extend(length?.to_le_bytes());
    out.extend(at?.to_le_bytes());
    out.extend(0_u16.to_le_bytes());
    Ok(out)
}

/// A record of these packages, each an OSV ecosystem and a name, with the long texts that are left out.
fn record(id: &str, day: u32, packages: &[(&str, &str)]) -> Value {
    let affected: Vec<Value> = packages
        .iter()
        .map(|(ecosystem, name)| {
            json!({ "package": { "ecosystem": ecosystem, "name": name },
                    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "9.0.0" }] }] })
        })
        .collect();
    json!({
        "id": id, "modified": format!("2026-12-{day:02}T00:00:00Z"), "summary": format!("Synthetic {id}"), "affected": affected,
        "details": "Synthetic text for people.", "credits": [{ "name": "Nobody" }],
        "references": [{ "type": "WEB", "url": "http://127.0.0.1:1/is-never-asked" }],
    })
}

/// The same with another word in one of its fields.
fn with(mut record: Value, field: &str, value: impl Into<Value>) -> Value {
    if let Value::Object(fields) = &mut record {
        fields.insert(field.to_owned(), value.into());
    }
    record
}

fn entry(record: &Value) -> Entry {
    let id = record.get("id").and_then(Value::as_str).unwrap_or_default();
    Entry {
        name: format!("{id}.json"),
        data: record.to_string().into_bytes(),
        ..Entry::default()
    }
}

/// A folder of this test's own, with the archives in it and the feed beside them.
struct Lab(PathBuf);

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Lab {
    fn new(name: &str) -> Result<Self, Failure> {
        let folder = std::env::temp_dir().join(format!("nv-import-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder)?;
        Ok(Self(folder))
    }

    fn out(&self) -> PathBuf {
        self.0.join("feed.json")
    }

    fn put(&self, ecosystem: &str, bytes: &[u8]) -> Outcome {
        std::fs::create_dir_all(self.0.join(ecosystem))?;
        Ok(std::fs::write(
            self.0.join(ecosystem).join("all.zip"),
            bytes,
        )?)
    }

    fn feed(&self) -> Result<Value, Failure> {
        Ok(serde_json::from_slice(&std::fs::read(self.out())?)?)
    }

    /// What a run left beside the feed.
    fn left(&self) -> Result<Vec<String>, Failure> {
        let names = std::fs::read_dir(&self.0)?
            .map(|one| Ok(one?.file_name().to_string_lossy().into_owned()));
        let names = names.collect::<Result<Vec<_>, std::io::Error>>()?;
        Ok(names
            .into_iter()
            .filter(|name| name.starts_with('.'))
            .collect())
    }

    /// Runs the command from this place, for these ecosystems and packages, and
    /// says that it is the first where nothing is there yet.
    async fn run(
        &self,
        from: &str,
        more: &[&str],
        ecosystems: &[&str],
        packages: &str,
    ) -> Result<String, String> {
        let first: &[&str] = if self.out().exists() {
            &[]
        } else {
            &["--first"]
        };
        let more = [more, first].concat();
        self.runs(from, &more, ecosystems, packages).await
    }

    /// The same with these words and no others.
    async fn runs(
        &self,
        from: &str,
        more: &[&str],
        ecosystems: &[&str],
        packages: &str,
    ) -> Result<String, String> {
        let mut words = vec![
            "advisories".to_owned(),
            "import".to_owned(),
            "--from".to_owned(),
            from.to_owned(),
        ];
        words.extend(["--out".to_owned(), self.out().display().to_string()]);
        words.extend(
            ecosystems
                .iter()
                .flat_map(|one| ["--ecosystem".to_owned(), (*one).to_owned()]),
        );
        words.extend(more.iter().map(|word| (*word).to_owned()));
        let Asked::Import(asked) = asked(&words)? else {
            return Err("it is no import".to_owned());
        };
        import(&asked, packages, &SHORT).await
    }

    async fn made(&self, ecosystems: &[&str], packages: &str) -> Result<String, String> {
        let from = self.0.display().to_string();
        self.run(&from, &["--as-of", AS_OF], ecosystems, packages)
            .await
    }
}

fn at<'a>(feed: &'a Value, place: &str) -> Option<&'a Value> {
    feed.pointer(place)
}

fn ids(feed: &Value) -> Vec<&str> {
    let records = feed
        .get("advisories")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    records.filter_map(|one| one.get("id")?.as_str()).collect()
}

/// A record packed by zlib itself, since every other here is packed by hand.
const BY_ZLIB: [u8; 187] = [
    0x85, 0x8f, 0xc1, 0x8a, 0xc2, 0x30, 0x14, 0x45, 0x7f, 0xa5, 0xdc, 0x75, 0x2a, 0x49, 0x11, 0x07,
    0xb2, 0x9b, 0x85, 0x8c, 0x1b, 0x37, 0x56, 0x5c, 0x38, 0xcc, 0x22, 0x26, 0xaf, 0x36, 0x68, 0xd2,
    0xd2, 0x44, 0x31, 0x96, 0xfe, 0xfb, 0x90, 0xcc, 0x07, 0x0c, 0xef, 0x6d, 0x0e, 0x87, 0xfb, 0x1e,
    0x77, 0x86, 0x35, 0x90, 0xf8, 0xda, 0xb5, 0x9f, 0xf5, 0xfb, 0x6e, 0x2f, 0x35, 0xe7, 0x5c, 0x80,
    0xc1, 0x0d, 0xc6, 0x76, 0x96, 0xb2, 0x6b, 0x78, 0xb3, 0xa9, 0x45, 0x53, 0x73, 0x71, 0xe4, 0x5c,
    0x96, 0x3d, 0x83, 0x21, 0x3c, 0x9c, 0x53, 0x53, 0x82, 0x44, 0x9b, 0x7c, 0xec, 0x29, 0x5a, 0x2d,
    0xab, 0x51, 0xe9, 0x1b, 0x99, 0xea, 0x92, 0xaa, 0x7c, 0x8c, 0xfd, 0xc3, 0x60, 0x50, 0x5d, 0x47,
    0x3a, 0xe6, 0x3f, 0xdf, 0x33, 0xb2, 0x55, 0x57, 0x82, 0x9c, 0x41, 0x7a, 0x08, 0x29, 0x44, 0x72,
    0x90, 0xf0, 0xa3, 0x03, 0x83, 0x57, 0x8e, 0x20, 0x71, 0x1f, 0x8c, 0x0a, 0x3d, 0x16, 0x86, 0x49,
    0xf9, 0x2b, 0x85, 0x12, 0x8c, 0x69, 0xcc, 0xae, 0xdd, 0xee, 0x4f, 0xdb, 0x03, 0x18, 0xe8, 0x49,
    0x3e, 0xfe, 0x29, 0xeb, 0xe3, 0x34, 0x98, 0x87, 0x2e, 0x55, 0x38, 0x16, 0x36, 0xa3, 0xb3, 0xaf,
    0x42, 0xeb, 0x95, 0xf8, 0x58, 0x35, 0x02, 0xcb, 0x4f, 0x99, 0x5f,
];

/// A feed holds each record that names a package that was asked for, by any
/// spelling and once, says what it was made from and what it covers, and has no
/// text in it that nothing reads. The same input makes the same bytes.
#[tokio::test]
async fn a_feed_is_made_of_what_names_the_packages_and_says_what_it_covers() -> Outcome {
    let lab = Lab::new("made")?;
    let both = [
        ("npm", "Lodash"),
        ("npm", "minimist"),
        ("PyPI", "Flask_Login"),
    ];
    let withdrawn = with(
        record("GHSA-gone-0001", 3, &[("npm", "minimist")]),
        "withdrawn",
        "2026-12-04T00:00:00Z",
    );
    let commits = json!({ "id": "GHSA-git0-0001", "modified": AS_OF, "affected": [{ "ranges": [{ "type": "GIT" }] }] });
    // Of the runtime the source has some advisories and not all.
    let node = record("GHSA-node-0001", 1, &[("npm", "node")]);
    let npm = [
        entry(&node),
        Entry {
            name: "GHSA-zlib-0001.json".into(),
            packed: Some(BY_ZLIB.into()),
            crc: Some(0x0adc_cd9e),
            size: Some(267),
            ..Entry::default()
        },
        Entry {
            stored: true,
            ..entry(&record("GHSA-both-0001", 1, &both))
        },
        Entry {
            flags: 8,
            ..entry(&record("GHSA-0ther-001", 1, &[("npm", "left-pad")]))
        },
        Entry {
            wide: true,
            ..entry(&withdrawn)
        },
        entry(&commits),
        Entry {
            name: "README.md".into(),
            ..Entry::default()
        },
    ];
    // The same record as another hour had it, in the archive of the other ecosystem.
    let later = with(
        record("GHSA-both-0001", 5, &both),
        "summary",
        "Synthetic: in other words",
    );
    lab.put("npm", &zip(&npm, false)?)?;
    lab.put("PyPI", &zip(&[entry(&later), entry(&commits)], true)?)?;
    let packages = "npm/lodash\nnpm/minimist\nnpm/node\npypi/flask-login\ncargo/serde\n";
    let told = lab.made(&["npm", "pypi", "go"], packages).await?;
    assert!(told.contains("go: no package of it is named"), "{told}");
    assert!(told.contains("cargo: 1 named and not asked for"), "{told}");
    assert!(
        told.contains("npm/node is not covered: OSV.dev has some of its advisories and not all"),
        "{told}"
    );
    assert_eq!(told.matches("there was none of it before").count(), 2);

    let feed = lab.feed()?;
    assert_eq!(
        ids(&feed),
        [
            "GHSA-both-0001",
            "GHSA-gone-0001",
            "GHSA-node-0001",
            "GHSA-zlib-0001"
        ],
        "what there is of the runtime is told"
    );
    assert_eq!(
        at(&feed, "/schema"),
        Some(&json!("nebulavisory.advisory-feed/2"))
    );
    assert_eq!(at(&feed, "/asOf"), Some(&json!(AS_OF)));
    assert_eq!(
        at(&feed, "/advisories/0/summary"),
        Some(&json!("Synthetic: in other words")),
        "of two states of a record the later"
    );
    assert_eq!(
        at(&feed, "/covers"),
        Some(
            &json!([{ "ecosystem": "npm", "packages": ["lodash", "minimist"] }, { "ecosystem": "pypi", "packages": ["flask-login"] }])
        )
    );
    let counts = |n: usize| {
        ["records", "leftOut"]
            .map(|key| at(&feed, &format!("/source/snapshots/{n}/{key}")).and_then(Value::as_u64))
    };
    assert_eq!(
        [counts(0), counts(1)],
        [[Some(6), Some(0)], [Some(2), Some(0)]]
    );
    let text = feed.to_string();
    for word in [
        "Synthetic text for people",
        "Nobody",
        "is-never-asked",
        "left-pad",
    ] {
        assert!(!text.contains(word), "{word}");
    }

    let same = |text: Vec<u8>| -> Result<Value, Failure> {
        Ok(with(serde_json::from_slice(&text)?, "madeAt", Value::Null))
    };
    let first = std::fs::read(lab.out())?;
    // The same packages in another order, spelt otherwise and named twice.
    let packages =
        "pypi/Flask.Login\r\n\nnpm/minimist\nnpm/node\nnpm/LODASH\nnpm/lodash\ncargo/serde\n";
    let told = lab.made(&["go", "pypi", "npm"], packages).await?;
    assert!(!told.contains("none of it before"), "{told}");
    let second = std::fs::read(lab.out())?;
    assert_eq!((first.len(), same(first)?), (second.len(), same(second)?));

    // All of an ecosystem, which cannot be said of npm: Node's own advisories are not all there.
    lab.made(&["pypi"], "pypi/*\n").await?;
    let whole = lab.feed()?;
    assert_eq!(
        at(&whole, "/covers"),
        Some(&json!([{ "ecosystem": "pypi", "all": true }]))
    );
    assert_eq!(
        ids(&whole),
        ["GHSA-both-0001"],
        "what names no package names none of it"
    );
    let said = lab.made(&["npm"], "npm/*\n").await.err();
    assert!(said.is_some_and(|said| said.contains("npm/* cannot be covered")));

    // A folder of records is no archive that is missing: it is read where it is said to be one.
    std::fs::remove_file(lab.0.join("npm/all.zip"))?;
    for one in npm.iter().filter(|one| one.packed.is_none()) {
        std::fs::write(lab.0.join("npm").join(&one.name), &one.data)?;
    }
    let before = std::fs::read(lab.out())?;
    let said = lab.made(&["npm"], "npm/lodash\n").await.err();
    assert!(said.is_some_and(|said| said.contains("its archive cannot be read")));
    assert_eq!(std::fs::read(lab.out())?, before);
    let from = lab.0.display().to_string();
    let told = lab
        .run(
            &from,
            &["--as-of", AS_OF, "--loose"],
            &["npm"],
            "npm/lodash\n",
        )
        .await?;
    assert!(told.contains("they are files of a folder"), "{told}");
    assert_eq!(ids(&lab.feed()?), ["GHSA-both-0001"]);
    assert_eq!(lab.left()?, Vec::<String>::new());
    Ok(())
}

/// Whatever is wrong with an archive, none of it is taken: the feed that was
/// there is as it was, and nothing is left beside it.
#[tokio::test]
async fn an_archive_that_does_not_hold_together_changes_nothing() -> Outcome {
    let lab = Lab::new("damaged")?;
    let good = entry(&record("GHSA-good-0001", 1, &[("npm", "lodash")]));
    lab.put("npm", &zip(std::slice::from_ref(&good), false)?)?;
    lab.made(&["npm"], "npm/lodash\n").await?;
    let before = std::fs::read(lab.out())?;

    let whole = zip(std::slice::from_ref(&good), false)?;
    let cut = |keep: usize| whole.get(..keep).map(<[u8]>::to_vec).ok_or("shorter");
    let one = |entry: Entry| zip(&[entry], false);
    let named = |n: u32| Entry {
        name: format!("GHSA-good-000{n}.json"),
        shared: true,
        ..good.clone()
    };
    let bomb = Entry {
        name: "GHSA-bomb-0001.json".into(),
        data: vec![b' '; (8 << 20) + 1],
        ..Entry::default()
    };
    let more = |bytes: &[u8]| whole.iter().chain(bytes).copied().collect::<Vec<u8>>();
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "cut at its end",
            cut(whole.len() - 1)?,
            "not the whole of one",
        ),
        (
            "cut in its middle",
            cut(whole.len() / 2)?,
            "not the whole of one",
        ),
        (
            "no archive",
            b"<html>not found</html>".to_vec(),
            "no ZIP archive",
        ),
        ("nothing at all", Vec::new(), "no ZIP archive"),
        ("something after it", more(b"x"), "no ZIP archive"),
        (
            "a wrong checksum",
            one(Entry {
                crc: Some(1),
                ..good.clone()
            })?,
            "the size and the checksum",
        ),
        (
            "a size that is less",
            one(Entry {
                size: Some(9),
                ..good.clone()
            })?,
            "does not unpack to the size",
        ),
        (
            "a size that is more",
            one(Entry {
                size: Some(9000),
                ..good.clone()
            })?,
            "does not unpack to the size",
        ),
        (
            "a stored one of another size",
            one(Entry {
                stored: true,
                size: Some(9),
                ..good.clone()
            })?,
            "the size and the checksum",
        ),
        (
            "a file past the limit",
            one(bomb.clone())?,
            "larger than any record",
        ),
        (
            "one that says it is small",
            one(Entry {
                size: Some(100),
                data: vec![b' '; 1 << 20],
                ..bomb
            })?,
            "does not unpack to the size",
        ),
        (
            "what is no packed stream",
            one(Entry {
                packed: Some(vec![0xff; 9]),
                ..good.clone()
            })?,
            "does not unpack",
        ),
        (
            "bytes after the stream",
            one(Entry {
                packed: Some([deflated(&good.data), vec![0; 4]].concat()),
                ..good.clone()
            })?,
            "does not unpack",
        ),
        (
            "another way of packing",
            one(Entry {
                method: Some(12),
                ..good.clone()
            })?,
            "packed in a way",
        ),
        (
            "an encrypted file",
            one(Entry {
                flags: 1,
                ..good.clone()
            })?,
            "packed in a way",
        ),
        (
            "another name in its own header",
            one(Entry {
                called: Some("GHSA-good-0009.json".into()),
                ..good.clone()
            })?,
            "not where the directory has it",
        ),
        (
            "one name twice",
            zip(&[good.clone(), good.clone()], false)?,
            "twice",
        ),
        (
            "files that share their bytes",
            zip(&[good.clone(), named(2), named(3)], false)?,
            "not where the directory has it",
        ),
        (
            "a record that is no JSON",
            one(Entry {
                data: b"{\"id\":".to_vec(),
                ..good.clone()
            })?,
            "is no JSON",
        ),
        (
            "a record that is a list",
            one(Entry {
                data: b"[]".to_vec(),
                ..good.clone()
            })?,
            "is no record",
        ),
        (
            "no record",
            one(Entry {
                name: "README.md".into(),
                ..Entry::default()
            })?,
            "holds no record",
        ),
    ];
    for (what, bytes, why) in cases {
        lab.put("npm", &bytes)?;
        let came = lab.made(&["npm"], "npm/lodash\n").await;
        let said = came.err().ok_or(what)?;
        assert!(said.contains(why), "{what}: {said}");
        assert_eq!(std::fs::read(lab.out())?, before, "{what}");
        assert_eq!(lab.left()?, Vec::<String>::new(), "{what}");
    }
    Ok(())
}

/// A record about a package that was asked for, and that cannot be read here,
/// leaves that package not covered and is told of; one that does not say which
/// packages it is about, or names all of them, leaves its whole ecosystem so.
#[tokio::test]
async fn what_cannot_be_read_leaves_its_package_not_covered() -> Outcome {
    let lab = Lab::new("unread")?;
    let versions: Vec<String> = (0..40_000).map(|n| format!("1.0.{n}")).collect();
    let long =
        json!([{ "package": { "ecosystem": "npm", "name": "lodash" }, "versions": versions }]);
    let long = with(record("GHSA-long-0001", 1, &[]), "affected", long);
    let undated = with(
        record("GHSA-date-0001", 1, &[("npm", "minimist")]),
        "modified",
        "yesterday",
    );
    let mut renamed = entry(&record("GHSA-name-0001", 1, &[("npm", "left-pad")]));
    renamed.name = "GHSA-name-0002.json".into();
    let fine = record("GHSA-fine-0001", 1, &[("npm", "chalk"), ("npm", "lodash")]);
    // Changed in a hundred years, it would keep every later word of it out for as long.
    let ahead = with(
        record("GHSA-ahea-0001", 1, &[("npm", "ahead")]),
        "modified",
        "2126-12-01T00:00:00Z",
    );
    // One that is written with a space is about the package that it means.
    let spaced = record("GHSA-spac-0001", 1, &[("NPM", " spaced\n")]);
    lab.put(
        "npm",
        &zip(
            &[
                entry(&long),
                entry(&undated),
                renamed,
                entry(&fine),
                entry(&ahead),
                entry(&spaced),
            ],
            false,
        )?,
    )?;
    // Among them, in the archive that is read last, one about a package of an ecosystem that was read before it.
    let late = with(
        record("GHSA-both-0009", 1, &[("npm", "late"), ("PyPI", "late")]),
        "modified",
        "soon",
    );
    let pypi = [
        record("GHSA-ever-0001", 1, &[("PyPI", "*")]),
        record("PYSEC-2026-1", 1, &[("PyPI", "idna")]),
        late,
    ];
    lab.put("PyPI", &zip(&pypi.each_ref().map(entry), false)?)?;
    let silent = json!([{ "package": { "ecosystem": "crates.io" } }]);
    let silent = with(record("GHSA-sile-0001", 1, &[]), "affected", silent);
    lab.put(
        "crates.io",
        &zip(
            &[
                entry(&silent),
                entry(&record("RUSTSEC-2026-0001", 1, &[("crates.io", "serde")])),
            ],
            false,
        )?,
    )?;
    let broken = with(
        record("GO-2026-0002", 1, &[("Go", "example.test/y")]),
        "withdrawn",
        "then",
    );
    lab.put(
        "Go",
        &zip(
            &[
                entry(&record("GO-2026-0001", 1, &[("Go", "example.test/x")])),
                entry(&broken),
            ],
            false,
        )?,
    )?;

    let packages = "npm/lodash\nnpm/minimist\nnpm/left-pad\nnpm/chalk\nnpm/late\nnpm/ahead\nnpm/spaced\npypi/idna\ncargo/serde\ngo/*\n";
    let told = lab.made(&["npm", "pypi", "cargo", "go"], packages).await?;
    let feed = lab.feed()?;
    assert_eq!(
        at(&feed, "/covers"),
        Some(&json!([{ "ecosystem": "npm", "packages": ["chalk", "spaced"] }]))
    );
    assert_eq!(
        ids(&feed),
        [
            "GHSA-fine-0001",
            "GHSA-spac-0001",
            "GO-2026-0001",
            "PYSEC-2026-1",
            "RUSTSEC-2026-0001"
        ],
        "and what could be read is there"
    );
    for said in [
        "npm/lodash is not covered: \"GHSA-long-0001\"",
        "npm/minimist is not covered: \"GHSA-date-0001\"",
        "npm/left-pad is not covered: \"GHSA-name-0002\"",
        "npm/late is not covered: \"GHSA-both-0009\"",
        "npm/ahead is not covered: \"GHSA-ahea-0001\"",
        "pypi/* is not covered: \"GHSA-ever-0001\"",
        "cargo/* is not covered: \"GHSA-sile-0001\"",
        // All of it was asked for, so all of it is not covered.
        "go/* is not covered: \"GO-2026-0002\"",
    ] {
        assert!(told.contains(said), "{said}: {told}");
    }
    let left_out =
        |n: usize| at(&feed, &format!("/source/snapshots/{n}/leftOut")).and_then(Value::as_u64);
    assert_eq!(
        [0, 1, 2, 3].map(left_out),
        [Some(1), Some(1), Some(4), Some(2)]
    );
    Ok(())
}

/// An archive of far fewer records than the one before is not taken for the
/// whole of its ecosystem: its silence would take every advisory away.
#[tokio::test]
async fn an_archive_that_shrank_is_not_taken_for_the_whole() -> Outcome {
    let lab = Lab::new("shrunk")?;
    let many: Vec<Entry> = (0..9)
        .map(|n| {
            entry(&record(
                &format!("GHSA-many-000{n}"),
                1,
                &[("npm", "lodash")],
            ))
        })
        .collect();
    lab.put("npm", &zip(&many, false)?)?;
    lab.made(&["npm"], "npm/lodash\n").await?;
    lab.put("npm", &zip(many.get(..4).ok_or("four")?, false)?)?;
    let said = lab
        .made(&["npm"], "npm/lodash\n")
        .await
        .err()
        .ok_or("refused")?;
    assert!(
        said.contains("holds 4 records")
            && said.contains("held 9")
            && said.contains("say --fewer npm"),
        "{said}"
    );
    lab.put("npm", &zip(many.get(..5).ok_or("five")?, false)?)?;
    lab.made(&["npm"], "npm/lodash\n").await?;
    // Whoever knows that it is right says so, and of which ecosystem.
    lab.put("npm", &zip(many.get(..1).ok_or("one")?, false)?)?;
    let from = lab.0.display().to_string();
    let fewer = ["--as-of", AS_OF, "--fewer", "npm"];
    lab.run(&from, &fewer, &["npm"], "npm/lodash\n").await?;
    assert_eq!(ids(&lab.feed()?), ["GHSA-many-0000"]);
    // One that holds nothing is never the whole of anything.
    lab.put("npm", &zip(&[], false)?)?;
    let said = lab.run(&from, &fewer, &["npm"], "npm/lodash\n").await;
    assert!(said.is_err_and(|said| said.contains("holds no record")));
    Ok(())
}

/// Each archive is compared with what the last feed was made from, so that one
/// has to be there. That there is none yet is said once, and does not go on
/// being said where the command is run again.
#[tokio::test]
async fn nothing_is_made_without_the_last_feed_unless_it_is_the_first() -> Outcome {
    let lab = Lab::new("first")?;
    let good = record("GHSA-good-0001", 1, &[("npm", "lodash")]);
    lab.put("npm", &zip(&[entry(&good)], false)?)?;
    let from = lab.0.display().to_string();
    let run = async |more: &[&str]| {
        let more = [&["--as-of", AS_OF], more].concat();
        lab.runs(&from, &more, &["npm"], "npm/lodash\n").await
    };
    let said = run(&[]).await.err().ok_or("refused")?;
    assert!(said.contains("there is no feed at"), "{said}");
    assert!(!lab.out().exists());
    let other = |as_of: &str| {
        json!({ "feed": "Of another hand", "asOf": as_of, "advisories": [] }).to_string()
    };
    for (there, why) in [
        (
            "{}".to_owned(),
            "cannot be read as a feed (feed_unreadable)",
        ),
        (other("2026-12-19T00:00:00Z"), "is no feed of OSV.dev"),
    ] {
        std::fs::write(lab.out(), &there)?;
        let said = run(&[]).await.err().ok_or("refused")?;
        assert!(said.contains(why), "{said}");
        assert_eq!(std::fs::read_to_string(lab.out())?, there);
    }
    // Whose it is or not, the plane takes no feed that is older than the one it has.
    std::fs::write(lab.out(), other("2026-12-21T00:00:00Z"))?;
    let said = run(&["--first"]).await.err().ok_or("refused")?;
    let later = "the archive of npm is as of 2026-12-20T00:00:00Z, and the feed that is there as of 2026-12-21T00:00:00Z";
    assert!(said.contains(later), "{said}");
    std::fs::write(lab.out(), other("2026-12-19T00:00:00Z"))?;
    let told = run(&["--first"]).await?;
    assert!(told.contains("there was none of it before"), "{told}");
    let said = run(&["--first"]).await.err().ok_or("refused")?;
    assert!(
        said.contains("--first is for where there is no feed"),
        "{said}"
    );

    // Of two of one date the one made later is taken: each is later than the one before, however soon it is made.
    let mut last = String::new();
    for _ in 0..3 {
        run(&[]).await?;
        let made = lab.feed()?;
        let made = made.get("madeAt").and_then(Value::as_str);
        let made = made.ok_or("when it was made")?.to_owned();
        assert!(made > last, "{made} after {last}");
        last = made;
    }
    let ahead = with(lab.feed()?, "madeAt", "2126-12-20T00:00:00Z");
    std::fs::write(lab.out(), ahead.to_string())?;
    let said = run(&[]).await.err().ok_or("refused")?;
    assert!(said.contains("ahead of this machine's clock"), "{said}");
    Ok(())
}

/// Nobody but its owner may change what the plane judges by, whatever the shell
/// of whoever runs the command allows: that of a container may allow all.
#[test]
fn the_feed_is_its_owners_alone_to_change() -> Outcome {
    let lab = Lab::new("mode")?;
    let good = record("GHSA-good-0001", 1, &[("npm", "lodash")]);
    lab.put("npm", &zip(&[entry(&good)], false)?)?;
    let packages = lab.0.join("packages.txt");
    std::fs::write(&packages, "npm/lodash\n")?;
    let mut shell = std::process::Command::new("sh");
    let program = env!("CARGO_BIN_EXE_nv-control-plane");
    shell.args(["-c", "umask 0; exec \"$0\" \"$@\"", program]);
    shell.args(["advisories", "import", "--first", "--ecosystem", "npm"]);
    shell.args(["--as-of", AS_OF, "--from"]).arg(&lab.0);
    shell.arg("--packages").arg(&packages);
    let ran = shell.arg("--out").arg(lab.out()).output()?;
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{said}");
    let mode = std::fs::metadata(lab.out())?.permissions().mode();
    assert_eq!(mode & 0o777, 0o644, "{mode:o}");
    Ok(())
}

/// A feed has room for so many advisories and no more. The packages have their
/// turns in the order they are given, and one that takes as much as many others
/// waits for as many. So whoever names a great number of them is left out at
/// the end, and one that thousands of advisories name keeps no other out.
#[tokio::test]
async fn what_a_feed_has_no_room_for_is_left_out_by_its_turn() -> Outcome {
    let lab = Lab::new("room")?;
    let about = |id: String, name: &str| {
        let affected = json!([{ "package": { "ecosystem": "npm", "name": name } }]);
        let record = json!({ "id": id, "modified": AS_OF, "affected": affected });
        Entry {
            stored: true,
            ..entry(&record)
        }
    };
    let covered = |feed: &Value| -> Vec<String> {
        let names = at(feed, "/covers/0/packages").and_then(Value::as_array);
        let names = names.into_iter().flatten().filter_map(Value::as_str);
        names.map(str::to_owned).collect()
    };
    let lines = |names: &[&str], many: usize| {
        let many = (0..many).map(|n| format!("npm/m{n}\n"));
        let names = names.iter().map(|name| format!("npm/{name}\n"));
        names.chain(many).collect::<String>()
    };
    let each = |many: usize| (0..many).map(|n| about(format!("GHSA-m-{n}"), &format!("m{n}")));
    let heavy = |many: usize| (0..many).map(|n| about(format!("GHSA-h-{n}"), "heavy"));
    let few = ["one", "two"].map(|name| about(format!("GHSA-{name}"), name));

    // 10,502 of them, and the heavy one has its turn after a thousand others: the last 502 are left out. One that
    // no advisory names needs no room, so it is covered wherever it stands.
    let all: Vec<Entry> = each(9_500).chain(heavy(1_000)).chain(few.clone()).collect();
    lab.put("npm", &zip(&all, false)?)?;
    let packages = lines(&["one", "heavy", "two"], 9_500) + "npm/quiet\n";
    let told = lab.made(&["npm"], &packages).await?;
    let feed = lab.feed()?;
    let names = covered(&feed);
    assert_eq!((ids(&feed).len(), names.len()), (10_000, 9_002));
    for (name, is) in [
        ("one", true),
        ("heavy", true),
        ("two", true),
        ("m0", true),
        ("m8997", true),
        ("m8998", false),
        ("m9499", false),
        ("quiet", true),
    ] {
        assert_eq!(names.iter().any(|one| one == name), is, "{name}");
    }
    let left = "502 of the packages are not covered, since a feed has no room for them: npm/m8998, npm/m8999,";
    assert!(told.contains(left), "{told}");
    assert!(told.contains("npm/m9017 and others"), "{told}");

    // The archives that follow are of other sizes, and each is right.
    let from = lab.0.display().to_string();
    let fewer = ["--as-of", AS_OF, "--fewer", "npm"];
    let again = async |packages: &str| lab.run(&from, &fewer, &["npm"], packages).await;

    // The second that is asked for alone has nearly as many as a feed holds. It is that one that is left out.
    let all: Vec<Entry> = each(100).chain(heavy(9_950)).chain(few.clone()).collect();
    lab.put("npm", &zip(&all, false)?)?;
    let packages = lines(&["one", "heavy", "two"], 100);
    let told = again(&packages).await?;
    assert_eq!(covered(&lab.feed()?).len(), 102);
    let left = "1 of the packages are not covered, since a feed has no room for them: npm/heavy\n";
    assert!(told.contains(left), "{told}");

    // So it is with one whose advisories are few and long: alone it would fit, and it waits for as long as they are.
    let long = |id: String, name: &str, many: usize| {
        let versions = (0..many).map(|n| format!("1.0.0-beta.{n:05}"));
        let affected = json!([{ "package": { "ecosystem": "npm", "name": name }, "versions": versions.collect::<Vec<_>>() }]);
        let record = json!({ "id": id, "modified": AS_OF, "affected": affected });
        Entry {
            stored: true,
            ..entry(&record)
        }
    };
    let others = (0..100).map(|n| long(format!("GHSA-m-{n}"), &format!("m{n}"), 900));
    let heavy = |many: usize| (0..many).map(|n| long(format!("GHSA-l-{n}"), "heavy", 12_000));
    let all: Vec<Entry> = others.chain(heavy(30)).chain(few).collect();
    lab.put("npm", &zip(&all, false)?)?;
    let told = again(&packages).await?;
    assert_eq!(covered(&lab.feed()?).len(), 102);
    assert!(told.contains(left), "{told}");

    // Where not one of them fits there is no feed, and the one that is there stays.
    lab.put("npm", &zip(&heavy(40).collect::<Vec<_>>(), false)?)?;
    let before = std::fs::read(lab.out())?;
    let said = again("npm/heavy\n").await.err();
    assert!(said.is_some_and(|said| said.contains("not one of these packages fits")));
    assert_eq!(std::fs::read(lab.out())?, before);

    // And a feed covers so many packages, whatever names them.
    lab.put("npm", &zip(&each(1).collect::<Vec<_>>(), false)?)?;
    let told = again(&lines(&[], 50_003)).await?;
    assert_eq!(covered(&lab.feed()?).len(), 50_000);
    assert!(
        told.contains("the last 3 of the packages are not covered: a feed may cover 50000"),
        "{told}"
    );
    Ok(())
}

/// Nothing passes by a feed that is too old, so one that is so from the start
/// is said to be.
#[tokio::test]
async fn a_feed_that_is_old_when_it_is_made_is_said_to_be() -> Outcome {
    let lab = Lab::new("old")?;
    let good = record("GHSA-good-0001", 1, &[("npm", "lodash")]);
    lab.put("npm", &zip(&[entry(&good)], false)?)?;
    let from = lab.0.display().to_string();
    let run = async |as_of: &str| {
        let more = ["--as-of", as_of];
        lab.run(&from, &more, &["npm"], "npm/lodash\n").await
    };
    let old = "more than 7 days ago: nothing passes by a feed that old";
    assert!(run("2026-01-01T00:00:00Z").await?.contains(old));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let now = nv_github::codec::rfc3339_text(i64::try_from(now.as_micros())?).ok_or("a date")?;
    assert!(!run(&now).await?.contains(old));
    Ok(())
}

/// How the server answers: what it sends, in parts, and whether it then goes on holding the line.
struct Answer {
    head: String,
    parts: Vec<Vec<u8>>,
    holds: bool,
}

/// A server of this host that answers each path as it is asked, and says what it was asked.
async fn serve(
    answers: Vec<(&'static str, Answer)>,
) -> Result<(String, Arc<Mutex<Vec<String>>>), Failure> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let (answers, told) = (Arc::new(answers), Arc::clone(&heard));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (answers, told) = (Arc::clone(&answers), Arc::clone(&told));
            tokio::spawn(async move {
                let (mut bytes, mut byte) = (Vec::new(), [0_u8; 1]);
                while !bytes.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).await.is_ok() {
                    bytes.extend(byte);
                }
                let request = String::from_utf8_lossy(&bytes).into_owned();
                let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
                if let Ok(mut told) = told.lock() {
                    told.push(request);
                }
                let Some((_, answer)) = answers.iter().find(|(one, _)| *one == path) else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n")
                        .await;
                    return;
                };
                let _ = stream.write_all(answer.head.as_bytes()).await;
                for part in &answer.parts {
                    let _ = stream.write_all(part).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if answer.holds {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
        }
    });
    Ok((base, heard))
}

/// Over the network one address is asked for each ecosystem and no other: what
/// leads elsewhere, is undated, breaks off, falls silent or does not end is
/// refused in its time, and nobody is told which packages are asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_address_is_asked_and_whatever_it_does_is_borne() -> Outcome {
    let lab = Lab::new("served")?;
    let bytes = zip(
        &[entry(&record("GHSA-good-0001", 1, &[("npm", "lodash")]))],
        false,
    )?;
    let dated = "last-modified: Fri, 18 Dec 2026 08:30:00 GMT\r\n";
    let long = format!("content-length: {}\r\n", bytes.len());
    let answer = |head: String, parts: Vec<Vec<u8>>, holds: bool| Answer {
        head: format!("HTTP/1.1 {head}\r\n"),
        parts,
        holds,
    };
    let ok = |more: &str, parts: Vec<Vec<u8>>, holds: bool| {
        answer(format!("200 OK\r\n{more}"), parts, holds)
    };
    let halves: Vec<Vec<u8>> = bytes.chunks(bytes.len() / 2).map(<[u8]>::to_vec).collect();
    let half = halves.first().cloned().unwrap_or_default();
    let endless = format!("content-length: {}\r\n", 13 << 20);
    let (base, heard) = serve(vec![
        (
            "/good/npm/all.zip",
            ok(&format!("{dated}{long}"), vec![bytes.clone()], false),
        ),
        (
            "/good/PyPI/all.zip",
            ok(
                &format!("last-modified: Thu, 17 Dec 2026 23:59:59 GMT\r\n{long}"),
                vec![bytes.clone()],
                false,
            ),
        ),
        (
            "/slow/npm/all.zip",
            ok(&format!("{dated}{long}"), halves, false),
        ),
        (
            "/moved/npm/all.zip",
            answer(
                "302 Found\r\nlocation: /good/npm/all.zip\r\ncontent-length: 0\r\n".into(),
                vec![],
                false,
            ),
        ),
        (
            "/undated/npm/all.zip",
            ok(&long, vec![bytes.clone()], false),
        ),
        (
            "/misdated/npm/all.zip",
            ok(
                &format!("last-modified: 2026-12-18\r\n{long}"),
                vec![bytes.clone()],
                false,
            ),
        ),
        (
            "/ahead/npm/all.zip",
            ok(
                &format!("last-modified: Wed, 18 Dec 2126 08:30:00 GMT\r\n{long}"),
                vec![bytes.clone()],
                false,
            ),
        ),
        (
            "/packed/npm/all.zip",
            ok(
                &format!("content-encoding: gzip\r\n{dated}{long}"),
                vec![bytes.clone()],
                false,
            ),
        ),
        (
            "/broken/npm/all.zip",
            ok(&format!("{dated}{long}"), vec![half.clone()], false),
        ),
        (
            "/unsized/npm/all.zip",
            ok(
                &format!("{dated}connection: close\r\n"),
                vec![half.clone()],
                false,
            ),
        ),
        (
            "/stalls/npm/all.zip",
            ok(&format!("{dated}{long}"), vec![half], true),
        ),
        (
            "/silent/npm/all.zip",
            Answer {
                head: String::new(),
                parts: vec![],
                holds: true,
            },
        ),
        (
            "/endless/npm/all.zip",
            ok(&format!("{dated}{endless}"), vec![], true),
        ),
        // Nor does this one say how much there is.
        (
            "/flood/npm/all.zip",
            ok(
                &format!("{dated}connection: close\r\n"),
                vec![vec![0; 1 << 20]; 13],
                true,
            ),
        ),
    ])
    .await?;
    let ask = async |how: &str, more: &[&str], ecosystems: &[&str]| {
        let more = [&["--allow-loopback-http"], more].concat();
        lab.run(
            &format!("{base}/{how}"),
            &more,
            ecosystems,
            "npm/lodash\npypi/idna\n",
        )
        .await
    };
    let http = lab
        .run(&format!("{base}/good"), &[], &["npm"], "npm/lodash\n")
        .await;
    assert!(
        http.is_err() && heard.lock().is_ok_and(|all| all.is_empty()),
        "http is refused before anything is asked"
    );

    ask("good", &[], &["npm", "pypi"]).await?;
    let feed = lab.feed()?;
    assert_eq!(
        at(&feed, "/asOf"),
        Some(&json!("2026-12-17T23:59:59Z")),
        "the oldest of them"
    );
    let asked = heard
        .lock()
        .map_or_else(|_| String::new(), |all| all.concat());
    assert_eq!(asked.matches("GET /good/").count(), 2);
    for word in ["lodash", "idna", "cookie", "authorization"] {
        assert!(!asked.to_lowercase().contains(word), "{asked}");
    }
    ask("slow", &[], &["npm"]).await?;
    ask("undated", &["--as-of", AS_OF], &["npm"]).await?;
    assert_eq!(
        at(&lab.feed()?, "/asOf"),
        Some(&json!(AS_OF)),
        "the date that is given stands in"
    );

    let before = std::fs::read(lab.out())?;
    for (how, why) in [
        (
            "good",
            "is as of 2026-12-18T08:30:00Z, and the feed that is there as of 2026-12-20T00:00:00Z",
        ),
        (
            "moved",
            "answered 302, and what leads elsewhere is not followed",
        ),
        ("nowhere", "answered 404"),
        ("undated", "--as-of is needed"),
        ("misdated", "--as-of is needed"),
        ("ahead", "ahead of this machine's clock"),
        ("packed", "packed once more"),
        ("broken", "broke off"),
        ("unsized", "not the whole of one"),
        ("stalls", "nothing arrived"),
        ("silent", "nothing arrived"),
        ("endless", "larger than 12582912 bytes"),
        ("flood", "larger than 12582912 bytes"),
    ] {
        let begun = Instant::now();
        if let Ok(mut all) = heard.lock() {
            all.clear();
        }
        let said = ask(how, &[], &["npm"]).await.err().ok_or(how)?;
        assert!(said.contains(why), "{how}: {said}");
        assert!(begun.elapsed() < Duration::from_secs(5), "{how}");
        assert!(
            heard.lock().is_ok_and(|all| all.len() == 1),
            "{how}: nothing else is asked"
        );
        assert_eq!(
            (std::fs::read(lab.out())?, lab.left()?),
            (before.clone(), vec![]),
            "{how}"
        );
    }
    Ok(())
}

/// The command does what its words say, or nothing: what is not known, is
/// there twice or has no value is refused before anything is read.
#[test]
fn what_is_asked_for_is_understood_or_refused() {
    let words =
        |text: &str| -> Vec<String> { text.split_whitespace().map(str::to_owned).collect() };
    let import =
        "advisories import --from https://example.test/osv --ecosystem npm --out /srv/feed.json";
    assert_eq!(asked(&words("advisories packages")), Ok(Asked::Packages));
    for fine in [
        import.to_owned(),
        format!("{import} --ecosystem pypi --packages names --as-of {AS_OF}"),
        format!("{import} --first"),
        format!("{import} --ecosystem pypi --fewer npm --fewer pypi"),
        format!("advisories import --from folder --loose --as-of {AS_OF} --ecosystem cargo --out /srv/feed.json"),
        format!("advisories import --from folder --as-of {AS_OF} --ecosystem cargo --out /srv/feed.json"),
        "advisories import --from http://127.0.0.1:8080/x --allow-loopback-http --ecosystem go --out /f".to_owned(),
    ] {
        assert!(matches!(asked(&words(&fine)), Ok(Asked::Import(_))), "{fine}");
    }
    for wrong in [
        String::new(),
        "serve".into(),
        "advisories".into(),
        "advisories packages now".into(),
        format!("{import} --force"),
        format!("{import} --packages"),
        format!("{import} --packages --as-of"),
        format!("{import} --out /srv/other.json"),
        // What is compared with nothing is not fewer, nor is what is not asked for; and an address is no folder.
        format!("{import} --first --fewer npm"),
        format!("{import} --fewer pypi"),
        format!("{import} --fewer debian"),
        format!("{import} --fewer"),
        format!("{import} --loose"),
        format!("{import} --as-of today"),
        format!("{import} --as-of 2026-02-30T00:00:00Z"),
        "advisories import --from https://example.test --out /f".into(),
        "advisories import --from https://example.test --ecosystem npm".into(),
        "advisories import --ecosystem npm --out /f".into(),
        "advisories import --from https://example.test --ecosystem debian --out /f".into(),
        "advisories import --from https://example.test --ecosystem npm --out feed.json".into(),
        "advisories import --from folder --ecosystem npm --out /f".into(),
        "advisories import --from http://127.0.0.1:8080 --ecosystem npm --out /f".into(),
        "advisories import --from http://example.test --allow-loopback-http --ecosystem npm --out /f".into(),
        "advisories import --from http://127.0.0.1.example.test --allow-loopback-http --ecosystem npm --out /f".into(),
        "advisories import --from https://who@example.test --ecosystem npm --out /f".into(),
        "advisories import --from https://example.test/?a=b --ecosystem npm --out /f".into(),
        "advisories import --from ftp://example.test --ecosystem npm --out /f".into(),
    ] {
        assert!(asked(&words(&wrong)).is_err(), "{wrong}");
    }
}
