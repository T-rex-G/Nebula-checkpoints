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
    held: Bounds::DEFAULT.held,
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

/// The source's own list of these: a line for each record, the latest first.
fn list_of(entries: &[Entry]) -> String {
    let line = |one: &Entry| {
        let id = one.name.strip_suffix(".json")?;
        let record = serde_json::from_slice::<Value>(&one.data).ok();
        let changed = record
            .as_ref()
            .and_then(|one| one.get("modified")?.as_str());
        // What the source does not say in a way that is read here it lists all the same.
        let changed = changed.filter(|at| at.starts_with('2')).unwrap_or(AS_OF);
        Some(format!("{changed},{id}\n"))
    };
    let mut lines: Vec<String> = entries.iter().filter_map(line).collect();
    lines.sort_by(|a, b| b.cmp(a));
    lines.concat()
}

const LIST: &str = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";

/// The packages in these lines as a deployment prints a list of them, each at
/// the next turn. All of an ecosystem has none.
fn listed(packages: &str) -> String {
    let lines = packages.lines().filter(|line| !line.is_empty());
    let lines = (1..).zip(lines).map(|(turn, line)| {
        if line.ends_with("/*") {
            format!("{line}\n")
        } else {
            format!("{turn} {line}\n")
        }
    });
    lines.fold(format!("# list {LIST}\n"), |all, line| all + &line)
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

    fn list(&self, ecosystem: &str, lines: &str) -> Outcome {
        let path = self.0.join(ecosystem).join("modified_id.csv");
        Ok(std::fs::write(path, lines)?)
    }

    /// An archive of these, and the list of them beside it.
    fn give(&self, ecosystem: &str, entries: &[Entry]) -> Outcome {
        self.put(ecosystem, &zip(entries, false)?)?;
        self.list(ecosystem, &list_of(entries))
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

    /// Runs the command from this place, for these ecosystems and a list of
    /// these packages, and says that it is the first where nothing is there yet.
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
        self.runs(from, &more, ecosystems, &listed(packages)).await
    }

    /// The same with these words and these lines, and no others.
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

/// The ids of the advisories that it has of OSV.dev, its first source.
fn ids(feed: &Value) -> Vec<&str> {
    ids_of(feed, 0)
}

fn ids_of(feed: &Value, source: usize) -> Vec<&str> {
    let records = at(feed, &format!("/sources/{source}/advisories")).and_then(Value::as_array);
    let records = records.into_iter().flatten();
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
            data: br#"{"modified":"2026-12-01T00:00:00Z"}"#.into(),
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
    let pypi = [entry(&later), entry(&commits)];
    lab.give("npm", &npm)?;
    lab.put("PyPI", &zip(&pypi, true)?)?;
    lab.list("PyPI", &list_of(&pypi))?;
    let packages = "npm/lodash\nnpm/minimist\nnpm/node\npypi/flask-login\ncargo/serde\n";
    // One that nobody here names a package of is read as the others are: that it was not would say so.
    let said = lab.made(&["npm", "pypi", "go"], packages).await.err();
    assert!(said.is_some_and(|said| said.contains("go: its archive is not there")));
    let go = record("GO-2026-0001", 1, &[("Go", "example.test/x")]);
    lab.give("Go", &[entry(&go)])?;
    let told = lab.made(&["npm", "pypi", "go"], packages).await?;
    assert!(told.contains("go: 1 records in"), "{told}");
    assert!(told.contains("0 asked for, 0 left out"), "{told}");
    assert!(told.contains("cargo: 1 named and not asked for"), "{told}");
    assert!(
        told.contains("npm/node is not covered: OSV.dev has some of its advisories and not all"),
        "{told}"
    );
    assert_eq!(told.matches("there was none of it before").count(), 3);
    assert_eq!(told.matches("it has all that its list has").count(), 3);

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
    for (place, value) in [
        ("/schema", json!("nebulavisory.advisory-feed/3")),
        ("/asOf", json!(AS_OF)),
        ("/list", json!(LIST)),
        ("/sources/0/id", json!("osv")),
    ] {
        assert_eq!(at(&feed, place), Some(&value), "{place}");
    }
    assert_eq!(at(&feed, "/cut"), None, "there was room for all");
    assert_eq!(
        at(&feed, "/sources/0/advisories/0/summary"),
        Some(&json!("Synthetic: in other words")),
        "of two states of a record the later"
    );
    // Each with how much of the feed it takes: as many advisories as are about it.
    let covers = json!([{ "ecosystem": "npm", "packages": { "lodash": 2, "minimist": 2 } }, { "ecosystem": "pypi", "packages": { "flask-login": 1 } }]);
    assert_eq!(at(&feed, "/sources/0/covers"), Some(&covers));
    let partly = json!([{ "ecosystem": "npm", "packages": { "node": 1 } }]);
    assert_eq!(at(&feed, "/sources/0/partly"), Some(&partly));
    let counts = |n: usize| {
        ["records", "leftOut"].map(|key| {
            at(&feed, &format!("/sources/0/snapshots/{n}/{key}")).and_then(Value::as_u64)
        })
    };
    assert_eq!(
        [counts(0), counts(1), counts(2)],
        [[Some(1), Some(0)], [Some(6), Some(0)], [Some(2), Some(0)]]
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
        at(&whole, "/sources/0/covers"),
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
    let files = npm.iter().filter(|one| one.packed.is_none()).cloned();
    let files: Vec<Entry> = files.collect();
    for one in &files {
        std::fs::write(lab.0.join("npm").join(&one.name), &one.data)?;
    }
    lab.list("npm", &list_of(&files))?;
    let before = std::fs::read(lab.out())?;
    let said = lab.made(&["npm"], "npm/lodash\n").await.err();
    assert!(said.is_some_and(|said| said.contains("its archive is not there")));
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
    lab.give("npm", std::slice::from_ref(&good))?;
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
            "it lacks 1 of the records that its list has, GHSA-good-0001 of 2026-12-01T00:00:00Z the oldest of them: so it is not known to be whole",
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

/// An archive is all that its source had where the source's own list of its
/// records says so, and up to the date that it says it for. A list that is
/// missing, or that is behind the archive, leaves everything told and nothing
/// covered. An archive that lost something of long ago, and a list that cannot
/// be read, change nothing: the last feed stands.
#[tokio::test]
async fn an_archive_is_whole_as_far_as_the_list_of_its_records_says() -> Outcome {
    let lab = Lab::new("whole")?;
    let one = |id: &str, modified: &str| {
        let of = record(id, 1, &[("npm", "lodash")]);
        entry(&with(of, "modified", modified))
    };
    let [early, late] = [
        ("GHSA-earl-0001", "2026-12-02T00:00:00Z"),
        ("GHSA-late-0001", "2026-12-19T22:00:00.5Z"),
    ]
    .map(|(id, at)| one(id, at));
    let both = [early.clone(), late.clone()];
    let all = list_of(&both);
    let first = "2026-12-19T22:00:00.5Z,GHSA-late-0001\n";
    let since = format!("2026-12-20T03:00:00Z,GHSA-newr-0001\n{all}");
    let covered = |feed: &Value| {
        let has = |of: &str| at(feed, &format!("/sources/0/{of}/0/packages/lodash")).is_some();
        let complete = at(feed, "/sources/0/snapshots/0/complete").and_then(Value::as_bool);
        let index = at(feed, "/sources/0/snapshots/0/index").is_some_and(Value::is_string);
        (has("covers"), has("partly"), complete, index)
    };
    let (whole, some) = (
        (true, false, Some(true), true),
        (false, true, Some(false), true),
    );
    let without = (false, true, Some(false), false);
    for (what, has, list, as_of, of, says) in [
        (
            "whole",
            &both[..],
            Some(all.as_str()),
            AS_OF,
            whole,
            "it has all that its list has",
        ),
        // The list is of a little later: the archive is whole up to what came in between.
        (
            "made before its list",
            &both[..],
            Some(&since),
            AS_OF,
            whole,
            "its list has 1 that changed after it was made",
        ),
        (
            "without what changed last",
            &both[..1],
            Some(&all),
            "2026-12-19T21:59:59Z",
            whole,
            "its list has 1 that changed after it was made",
        ),
        (
            "without a list",
            &both[..],
            None,
            AS_OF,
            without,
            "there is no list of its records, so it covers nothing",
        ),
        (
            "more than is listed",
            &both[..],
            Some(first),
            AS_OF,
            some,
            "1 of them are not in the list of its records, GHSA-earl-0001 the first, so it covers nothing",
        ),
    ] {
        // Each from the beginning: a feed that is older than the one before is another test's.
        let _ = std::fs::remove_file(lab.out());
        lab.put("npm", &zip(has, false)?)?;
        let _ = std::fs::remove_file(lab.0.join("npm/modified_id.csv"));
        if let Some(list) = list {
            lab.list("npm", list)?;
        }
        let told = lab.made(&["npm"], "npm/lodash\n").await?;
        let feed = lab.feed()?;
        assert!(told.contains(says), "{what}: {told}");
        assert_eq!(covered(&feed), of, "{what}");
        assert_eq!(at(&feed, "/asOf"), Some(&json!(as_of)), "{what}");
        assert_eq!(ids(&feed).len(), has.len(), "{what}: what there is is told");
    }

    lab.give("npm", &both)?;
    lab.made(&["npm"], "npm/lodash\n").await?;
    let before = std::fs::read(lab.out())?;
    // Of a state of it that is older than the one that is listed the later is lacking.
    let older = [one("GHSA-earl-0001", "2026-11-02T00:00:00Z"), late.clone()];
    for (what, has, list, why) in [
        (
            "what is long known is lost",
            &both[1..],
            all.clone(),
            "it lacks 1 of the records that its list has, GHSA-earl-0001 of 2026-12-02T00:00:00Z the oldest of them: so it is not known to be whole",
        ),
        (
            "in an earlier state",
            &older[..],
            all.clone(),
            "it lacks 1 of the records that its list has, GHSA-earl-0001",
        ),
        (
            "a list of long ago",
            &both[..1],
            "2026-12-02T00:00:00Z,GHSA-earl-0001\n".into(),
            "",
        ),
        (
            "a list that was cut in a line",
            &both[..],
            format!("{first}2026-12-0"),
            "the list of its records is not read: its line 2 is not a date and the id of a record",
        ),
        (
            "an answer that is no list",
            &both[..],
            "<html></html>\n".into(),
            "the list of its records is not read",
        ),
        (
            "an empty one",
            &both[..],
            String::new(),
            "the list of its records is not read: it lists nothing",
        ),
    ] {
        lab.put("npm", &zip(has, false)?)?;
        lab.list("npm", &list)?;
        let came = lab.made(&["npm"], "npm/lodash\n").await;
        if why.is_empty() {
            // What is dated by hand is of the date that is given, its list too: nothing says that it is older.
            assert!(
                came.is_err_and(|said| said.contains("--fewer npm")),
                "{what}"
            );
        } else {
            let said = came.err().ok_or(what)?;
            assert!(said.contains(why), "{what}: {said}");
        }
        assert_eq!(std::fs::read(lab.out())?, before, "{what}");
        assert_eq!(lab.left()?, Vec::<String>::new(), "{what}");
    }
    Ok(())
}

/// Node's own list of its releases is a source beside the first: what it marks
/// is told of the runtime, which stays not covered, since it does not mark all.
/// It is read only where the runtime is asked for.
#[tokio::test]
async fn what_node_says_of_its_releases_is_told_and_covers_nothing() -> Outcome {
    let lab = Lab::new("node")?;
    lab.give(
        "npm",
        &[entry(&record(
            "GHSA-good-0001",
            1,
            &[("npm", "lodash"), ("npm", "node")],
        ))],
    )?;
    let release = |version: &str, date: &str, security: bool| json!({ "version": version, "date": date, "files": [], "security": security });
    let releases = json!([
        release("v26.15.1", "2026-12-17", false),
        release("v26.15.0", "2026-12-07", true)
    ]);
    let (path, from) = (lab.0.join("index.json"), lab.0.display().to_string());
    std::fs::write(&path, releases.to_string())?;
    let path = path.display().to_string();
    let run = async |packages: &str| {
        let more = ["--as-of", AS_OF, "--node", &path];
        lab.run(&from, &more, &["npm"], packages).await
    };
    let told = run("npm/lodash\nnpm/node\n").await?;
    let says = "npm/node: 1 security releases among the 2 of Node's own list, as of 2026-12-20T00:00:00Z; it does not mark all that mended something, so it covers nothing";
    assert!(told.contains(says), "{told}");
    let feed = lab.feed()?;
    assert_eq!(
        (ids(&feed), ids_of(&feed, 1)),
        (vec!["GHSA-good-0001"], vec!["NODEJS-v26.15.0"])
    );
    for (place, value) in [
        ("/sources/1/id", json!("nodejs")),
        ("/sources/1/covers", json!([])),
        (
            "/sources/1/partly",
            json!([{ "ecosystem": "npm", "packages": { "node": 2 } }]),
        ),
        ("/sources/1/snapshots/0/complete", json!(false)),
        (
            "/sources/0/covers",
            json!([{ "ecosystem": "npm", "packages": { "lodash": 1 } }]),
        ),
        (
            "/sources/0/partly",
            json!([{ "ecosystem": "npm", "packages": { "node": 2 } }]),
        ),
    ] {
        assert_eq!(at(&feed, place), Some(&value), "{place}");
    }

    let told = run("npm/lodash\n").await?;
    assert!(
        told.contains("npm/node is not asked for, so Node's list of its releases was not read"),
        "{told}"
    );
    assert_eq!(at(&lab.feed()?, "/sources/1"), None);
    let before = std::fs::read(lab.out())?;
    std::fs::write(&path, "<html></html>")?;
    let said = run("npm/node\n").await.err().ok_or("refused")?;
    assert!(
        said.contains("index.json: it is no list of Node's releases"),
        "{said}"
    );
    assert_eq!(std::fs::read(lab.out())?, before);
    Ok(())
}

/// The packages are of a list that a deployment gave out, each with its turn. A
/// line that is of none changes nothing.
#[tokio::test]
async fn packages_are_of_one_list_or_are_not_taken() -> Outcome {
    let lab = Lab::new("lines")?;
    lab.give(
        "npm",
        &[entry(&record("GHSA-good-0001", 1, &[("npm", "lodash")]))],
    )?;
    let from = lab.0.display().to_string();
    let run = async |lines: &str| {
        let more = ["--as-of", AS_OF, "--first"];
        lab.runs(&from, &more, &["npm"], lines).await
    };
    let (head, line) = (
        format!("# list {LIST}\n"),
        "of the packages is not as a list has it",
    );
    for (what, lines, why) in [
        (
            "of no list",
            "1 npm/lodash\n".to_owned(),
            "these packages are of no list",
        ),
        ("a list with no id", "# list\n1 npm/lodash\n".into(), line),
        (
            "a list with another",
            "# list yesterday\n1 npm/lodash\n".into(),
            line,
        ),
        (
            "two lists",
            format!("{head}{head}1 npm/lodash\n"),
            "line 2 of the packages",
        ),
        (
            "without a turn",
            format!("{head}npm/lodash\n"),
            "line 2 of the packages",
        ),
        ("before the first", format!("{head}0 npm/lodash\n"), line),
        (
            "a turn that is no number",
            format!("{head}first npm/lodash\n"),
            line,
        ),
        ("all of one with a turn", format!("{head}1 pypi/*\n"), line),
        (
            "cut nowhere",
            format!("{head}# cut 0\n1 npm/lodash\n"),
            line,
        ),
        (
            "another word",
            format!("{head}# note\n1 npm/lodash\n"),
            line,
        ),
        (
            "another ecosystem",
            format!("{head}1 debian/lodash\n"),
            line,
        ),
    ] {
        let said = run(&lines).await.err().ok_or(what)?;
        assert!(said.contains(why), "{what}: {said}");
        assert!(!lab.out().exists(), "{what}");
    }
    run(&format!("{head}# cut 2\n1 npm/lodash\n")).await?;
    assert_eq!(at(&lab.feed()?, "/list"), Some(&json!(LIST)));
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
    let npm = [&long, &undated, &fine, &ahead, &spaced].map(entry);
    lab.give("npm", &[&npm[..], &[renamed]].concat())?;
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
    lab.give("PyPI", &pypi.each_ref().map(entry))?;
    let silent = json!([{ "package": { "ecosystem": "crates.io" } }]);
    let silent = with(record("GHSA-sile-0001", 1, &[]), "affected", silent);
    let serde = record("RUSTSEC-2026-0001", 1, &[("crates.io", "serde")]);
    lab.give("crates.io", &[entry(&silent), entry(&serde)])?;
    let broken = with(
        record("GO-2026-0002", 1, &[("Go", "example.test/y")]),
        "withdrawn",
        "then",
    );
    let fine = record("GO-2026-0001", 1, &[("Go", "example.test/x")]);
    lab.give("Go", &[entry(&fine), entry(&broken)])?;

    let packages = "npm/lodash\nnpm/minimist\nnpm/left-pad\nnpm/chalk\nnpm/late\nnpm/ahead\nnpm/spaced\npypi/idna\ncargo/serde\ngo/*\n";
    let told = lab.made(&["npm", "pypi", "cargo", "go"], packages).await?;
    let feed = lab.feed()?;
    let covers = json!([{ "ecosystem": "npm", "packages": { "chalk": 1, "spaced": 1 } }]);
    assert_eq!(at(&feed, "/sources/0/covers"), Some(&covers));
    // Of the others there is some, and that is no word of the rest.
    let npm = json!({ "ahead": 0, "late": 0, "left-pad": 0, "lodash": 1, "minimist": 0 });
    let partly = json!([
        { "ecosystem": "cargo", "packages": { "serde": 1 } }, { "ecosystem": "go", "all": true },
        { "ecosystem": "npm", "packages": npm }, { "ecosystem": "pypi", "packages": { "idna": 1 } },
    ]);
    assert_eq!(at(&feed, "/sources/0/partly"), Some(&partly));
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
        |n: usize| at(&feed, &format!("/sources/0/snapshots/{n}/leftOut")).and_then(Value::as_u64);
    assert_eq!(
        [0, 1, 2, 3].map(left_out),
        [Some(1), Some(1), Some(4), Some(2)]
    );
    Ok(())
}

/// What an archive and its list lost alike neither of them tells. So one with
/// fewer records than the one before, by more than one in a hundred, is not
/// taken for the whole of its ecosystem: its silence would take every advisory
/// away.
#[tokio::test]
async fn an_archive_that_shrank_is_not_taken_for_the_whole() -> Outcome {
    let lab = Lab::new("shrunk")?;
    let one = |n: u32| {
        let id = format!("GHSA-many-{n:04}");
        entry(&record(&id, 1, &[("npm", "lodash")]))
    };
    let many: Vec<Entry> = (0..200).map(one).collect();
    let first = |n: usize| many.get(..n).ok_or("so many");
    lab.give("npm", &many)?;
    lab.made(&["npm"], "npm/lodash\n").await?;
    lab.give("npm", first(197)?)?;
    let said = lab.made(&["npm"], "npm/lodash\n").await.err();
    let said = said.ok_or("refused")?;
    for part in ["holds 197 records", "held 200", "say --fewer npm"] {
        assert!(said.contains(part), "{said}");
    }
    lab.give("npm", first(198)?)?;
    lab.made(&["npm"], "npm/lodash\n").await?;
    // Whoever knows that it is right says so, and of which ecosystem.
    lab.give("npm", first(1)?)?;
    let from = lab.0.display().to_string();
    let fewer = ["--as-of", AS_OF, "--fewer", "npm"];
    lab.run(&from, &fewer, &["npm"], "npm/lodash\n").await?;
    assert_eq!(ids(&lab.feed()?), ["GHSA-many-0000"]);
    // One that holds nothing is never the whole of anything.
    lab.put("npm", &zip(&[], false)?)?;
    std::fs::remove_file(lab.0.join("npm/modified_id.csv"))?;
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
    lab.give("npm", &[entry(&good)])?;
    let (from, lines) = (lab.0.display().to_string(), listed("npm/lodash\n"));
    let run = async |more: &[&str]| {
        let more = [&["--as-of", AS_OF], more].concat();
        lab.runs(&from, &more, &["npm"], &lines).await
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
    let later = "what there is of npm is as of 2026-12-20T00:00:00Z, and the feed that is there as of 2026-12-21T00:00:00Z";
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
    lab.give("npm", &[entry(&good)])?;
    let packages = lab.0.join("packages.txt");
    std::fs::write(&packages, listed("npm/lodash\n"))?;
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

/// A feed has room for so many advisories and no more. The packages have the
/// turns that their list gives them, and one that takes as much as many others
/// waits for as many. So whoever names a great number of them is left out at
/// the end, and one that thousands of advisories name keeps no other out. From
/// where there was no room on nothing is in it, and it says from where.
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
        let names = at(feed, "/sources/0/covers/0/packages").and_then(Value::as_object);
        names
            .into_iter()
            .flatten()
            .map(|one| one.0.clone())
            .collect()
    };
    let cut = |feed: &Value| at(feed, "/cut").and_then(Value::as_i64);
    let lines = |names: &[&str], many: usize| {
        let many = (0..many).map(|n| format!("npm/m{n}\n"));
        let names = names.iter().map(|name| format!("npm/{name}\n"));
        names.chain(many).collect::<String>()
    };
    let each = |many: usize| (0..many).map(|n| about(format!("GHSA-m-{n}"), &format!("m{n}")));
    let heavy = |many: usize| (0..many).map(|n| about(format!("GHSA-h-{n}"), "heavy"));
    let few = ["one", "two"].map(|name| about(format!("GHSA-{name}"), name));

    // 10,502 of them, and the heavy one has its turn after a thousand others: the last 502 are left out. So is one that
    // no advisory names, which would need no room: that it is in the feed would tell that others are not.
    let all: Vec<Entry> = each(9_500).chain(heavy(1_000)).chain(few.clone()).collect();
    lab.give("npm", &all)?;
    let packages = lines(&["one", "heavy", "two"], 9_500) + "npm/quiet\n";
    let told = lab.made(&["npm"], &packages).await?;
    let feed = lab.feed()?;
    let names = covered(&feed);
    assert_eq!((ids(&feed).len(), names.len()), (10_000, 9_001));
    // m8997 has turn 9,001 and takes one share, so the place after it is the first of which nothing is.
    assert_eq!(cut(&feed), Some(9_003));
    for (name, is) in [
        ("one", true),
        ("heavy", true),
        ("two", true),
        ("m0", true),
        ("m8997", true),
        ("m8998", false),
        ("m9499", false),
        ("quiet", false),
    ] {
        assert_eq!(names.iter().any(|one| one == name), is, "{name}");
    }
    let left = "503 of the packages are not in the feed, since it has no room for them: npm/m8998, npm/m8999,";
    assert!(told.contains(left), "{told}");
    assert!(told.contains("npm/m9017 and others"), "{told}");

    // The archives that follow are of other sizes, and each is right.
    let from = lab.0.display().to_string();
    let fewer = ["--as-of", AS_OF, "--fewer", "npm"];
    let again = async |packages: &str| lab.run(&from, &fewer, &["npm"], packages).await;

    // The second that is asked for alone has nearly as many as a feed holds. It is that one that is left out.
    let all: Vec<Entry> = each(100).chain(heavy(9_950)).chain(few.clone()).collect();
    lab.give("npm", &all)?;
    let packages = lines(&["one", "heavy", "two"], 100);
    let told = again(&packages).await?;
    let feed = lab.feed()?;
    assert_eq!((covered(&feed).len(), cut(&feed)), (102, Some(9_952)));
    let left = "1 of the packages are not in the feed, since it has no room for them: npm/heavy\n";
    assert!(told.contains(left), "{told}");

    // Two that stand at one place, each of which would fit alone: which of them was left out would tell the workspace
    // that named one what another has there. So neither is in it.
    let of = |name: &'static str| (0..5_001).map(move |n| about(format!("GHSA-{name}-{n}"), name));
    let all: Vec<Entry> = of("left").chain(of("right")).chain(few.clone()).collect();
    lab.give("npm", &all)?;
    let at_once = format!("# list {LIST}\n1 npm/left\n1 npm/one\n1 npm/right\n2 npm/two\n");
    let told = lab.runs(&from, &fewer, &["npm"], &at_once).await?;
    let feed = lab.feed()?;
    assert_eq!(
        (covered(&feed), cut(&feed)),
        (vec!["one".to_owned(), "two".to_owned()], Some(5_002))
    );
    assert!(told.contains("2 of the packages are not in the feed, since it has no room for them: npm/left, npm/right\n"), "{told}");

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
    lab.give("npm", &all)?;
    let told = again(&packages).await?;
    assert_eq!(covered(&lab.feed()?).len(), 102);
    assert!(told.contains(left), "{told}");

    // Where the first of them does not fit there is no feed, and the one that is there stays.
    lab.give("npm", &heavy(40).collect::<Vec<_>>())?;
    let before = std::fs::read(lab.out())?;
    let said = again("npm/heavy\n").await.err();
    let why = "what stands first of these packages does not fit";
    assert!(said.is_some_and(|said| said.contains(why)));
    assert_eq!(std::fs::read(lab.out())?, before);

    // And a feed covers so many packages, whatever names them.
    lab.give("npm", &each(1).collect::<Vec<_>>())?;
    let told = again(&lines(&[], 50_003)).await?;
    let feed = lab.feed()?;
    assert_eq!((covered(&feed).len(), cut(&feed)), (50_000, Some(50_001)));
    let left = "3 of the packages are not in the feed, since it has no room for them: npm/m50000, npm/m50001, npm/m50002\n";
    assert!(told.contains(left), "{told}");
    Ok(())
}

/// Where there is no room for all, where a feed ends says how much is named, and
/// not that two name the same: a package that two workspaces have is counted for
/// each of them, so that it ends where it would if the other one had another
/// package that takes as much.
#[tokio::test]
async fn where_a_feed_ends_does_not_tell_that_two_name_the_same() -> Outcome {
    let lab = Lab::new("twice")?;
    let about = |id: String, name: &str| {
        let affected = json!([{ "package": { "ecosystem": "npm", "name": name } }]);
        let record = json!({ "id": id, "modified": AS_OF, "affected": affected });
        Entry {
            stored: true,
            ..entry(&record)
        }
    };
    let of = |name: &'static str| (0..3_000).map(move |n| about(format!("GHSA-{name}-{n}"), name));
    let each = (0..5_000).map(|n| about(format!("GHSA-m-{n}"), &format!("m{n}")));
    let all: Vec<Entry> = of("guess").chain(of("other")).chain(each).collect();
    lab.give("npm", &all)?;
    let ours = (0..5_000).fold("1 npm/guess\n".to_owned(), |all, n| {
        all + &format!("{} npm/m{n}\n", n + 2)
    });
    let from = lab.0.display().to_string();
    let mut ends = Vec::new();
    for theirs in ["guess", "other"] {
        let _ = std::fs::remove_file(lab.out());
        let lines = format!("# list {LIST}\n1 npm/{theirs}\n{ours}");
        let more = ["--as-of", AS_OF, "--first"];
        lab.runs(&from, &more, &["npm"], &lines).await?;
        ends.push(at(&lab.feed()?, "/cut").and_then(Value::as_i64));
    }
    // Both that take 3,000 stand at 3,001, and with those there is room for m0 to m3999.
    assert_eq!(ends, [Some(4_003), Some(4_003)]);
    Ok(())
}

/// A list says when a record was changed, and not whether it is new. So the feed
/// names each that its list has and the archive has not, whatever it is about:
/// one that the last feed had, and one that nobody here ever heard of. That goes
/// on until the archive has it again, or its source no more.
#[tokio::test]
async fn a_record_that_an_archive_lost_is_no_word_that_it_is_over() -> Outcome {
    let lab = Lab::new("lost")?;
    let weak = record("GHSA-weak-0001", 1, &[("npm", "lodash"), ("npm", "react")]);
    let others = (0..300).map(|n| {
        let name = format!("filler-{n}");
        entry(&record(&format!("GHSA-fill-{n:04}"), 1, &[("npm", &name)]))
    });
    let others: Vec<Entry> = others.collect();
    let give = |entries: &[Entry], also: &str| -> Outcome {
        lab.put("npm", &zip(entries, false)?)?;
        lab.list("npm", &format!("{also}{}", list_of(entries)))
    };
    let from = lab.0.display().to_string();
    let run = async |as_of: &str| {
        let more = ["--as-of", as_of];
        let packages = "npm/lodash\nnpm/minimist\n";
        lab.run(&from, &more, &["npm"], packages).await
    };
    // Which packages it has all of, each with how much of a feed it takes; the advisory's own summary; what the archive
    // lacks, and of when what it has instead is; and how much is listed and not there.
    let told_of = |feed: &Value| {
        let of = |place: &str| at(feed, &format!("/sources/0/{place}")).cloned();
        let summary = of("advisories/0/summary");
        let count = |key: &str| {
            let place = format!("/sources/0/snapshots/0/{key}");
            at(feed, &place).and_then(Value::as_u64)
        };
        (
            of("covers/0/packages"),
            summary,
            of("lacks"),
            [count("absent"), count("leftOut")],
        )
    };
    let covers = |takes: u32| Some(json!({ "lodash": takes, "minimist": 0 }));

    let mut all = others.clone();
    all.push(entry(&weak));
    give(&all, "")?;
    run(AS_OF).await?;
    let word = Some(json!("Synthetic GHSA-weak-0001"));
    assert_eq!(told_of(&lab.feed()?), (covers(1), word, None, [Some(0); 2]));

    // It was edited at six, and one that nobody knew came at seven. The archive of midnight has neither.
    let since = "2026-12-20T07:00:00Z,GHSA-newr-0001\n2026-12-20T06:00:00Z,GHSA-weak-0001\n";
    give(&others, since)?;
    let lacks = Some(json!({ "GHSA-newr-0001": null, "GHSA-weak-0001": null }));
    for round in 0..2 {
        let told = run("2026-12-21T00:00:00Z").await?;
        let feed = lab.feed()?;
        assert_eq!(at(&feed, "/asOf"), Some(&json!("2026-12-20T05:59:59Z")));
        let now = (covers(0), None, lacks.clone(), [Some(2), Some(0)]);
        assert_eq!(told_of(&feed), now, "{round}");
        assert_eq!(at(&feed, "/sources/0/partly"), Some(&json!([])));
        for said in [
            "2 records are in a list and in no archive as they are listed, GHSA-newr-0001 the first",
            "it has nothing at all of 2 of them: whether those are new or were lost it does not say",
        ] {
            assert!(told.contains(said), "{said}: {told}");
        }
    }

    // It is there again, in other words.
    let edited = with(weak, "summary", "Synthetic: as it was edited");
    let edited = with(edited, "modified", "2026-12-20T06:00:00Z");
    all.pop();
    all.push(entry(&edited));
    give(&all, "")?;
    run("2026-12-21T00:00:00Z").await?;
    let word = Some(json!("Synthetic: as it was edited"));
    let again = (covers(1), word, None, [Some(0); 2]);
    assert_eq!(told_of(&lab.feed()?), again);

    // Its source has it no more, in neither.
    give(&others, "")?;
    let told = run("2026-12-21T00:00:00Z").await?;
    let gone = (covers(0), None, None, [Some(0); 2]);
    assert_eq!(told_of(&lab.feed()?), gone);
    let said = "1 records of the last feed are in no archive any more, nor in its list, GHSA-weak-0001 the first";
    assert!(told.contains(said), "{told}");
    // And what stood still for weeks is told, where its date is by hand.
    let still = "the latest change that its list has is of 2026-12-01T00:00:00Z, and its date was given by hand";
    assert!(told.contains(still), "{told}");

    // As many as a feed can say, and they take of its room; with one more there is none, and the last one stands.
    let at = "2026-12-21T06:00:00Z";
    let since = |many: usize| (0..many).map(move |n| format!("{at},GHSA-late-{n:05}\n"));
    give(&others, &since(20_000).collect::<String>())?;
    run("2026-12-22T00:00:00Z").await?;
    let feed = lab.feed()?;
    let lacks = feed
        .pointer("/sources/0/lacks")
        .and_then(Value::as_object)
        .ok_or("what it lacks")?;
    assert_eq!(lacks.len(), 20_000);
    let before = std::fs::read(lab.out())?;
    give(&others, &since(20_001).collect::<String>())?;
    let said = run("2026-12-22T00:00:00Z").await.err().ok_or("refused")?;
    let why = "the lists have 20001 records that the archives do not have as they are listed";
    assert!(said.contains(why), "{said}");
    assert_eq!(std::fs::read(lab.out())?, before);
    Ok(())
}

/// Of a record that an archive has in an older text than its list says, the feed
/// has that text, and says of when it is: whoever was told a later one goes by
/// that. Where the list has the older one as well, or there is none, there is
/// nothing to say.
#[tokio::test]
async fn of_an_older_text_of_a_record_it_is_said_of_when_it_is() -> Outcome {
    let lab = Lab::new("behind")?;
    let of = |modified: &str, summary: &str| {
        let one = record("GHSA-weak-0001", 1, &[("npm", "lodash")]);
        entry(&with(with(one, "modified", modified), "summary", summary))
    };
    let other = entry(&record("GHSA-fine-0001", 1, &[("npm", "minimist")]));
    let from = lab.0.display().to_string();
    let run = async |one: &Entry, list: Option<&str>, as_of: &str| {
        lab.put("npm", &zip(&[one.clone(), other.clone()], false)?)?;
        let listed = std::slice::from_ref(&other);
        match list {
            Some(list) => lab.list("npm", &format!("{list}{}", list_of(listed)))?,
            None => std::fs::remove_file(lab.0.join("npm/modified_id.csv"))?,
        }
        let packages = "npm/lodash\nnpm/minimist\n";
        let more = ["--as-of", as_of];
        Ok::<_, Failure>(lab.run(&from, &more, &["npm"], packages).await?)
    };
    // The text of the one about lodash, and what the archive lacks.
    let has = |feed: &Value| {
        let of = |place: &str| at(feed, &format!("/sources/0/{place}")).cloned();
        (of("advisories/1/summary"), of("lacks"))
    };
    let late = of("2026-12-17T00:00:00Z", "Synthetic: the later text");
    let early = of("2026-12-02T00:00:00Z", "Synthetic: the text before it");
    let [later, before] = ["Synthetic: the later text", "Synthetic: the text before it"]
        .map(|text| Some(json!(text)));
    let listed = "2026-12-17T00:00:00Z,GHSA-weak-0001\n";
    run(&late, Some(listed), AS_OF).await?;
    assert_eq!(has(&lab.feed()?), (later, None));

    // It was edited since, or the list lost the later text as the archive did, or there is no list.
    let since = "2026-12-20T02:00:00Z,GHSA-weak-0001\n";
    let list_before = "2026-12-02T00:00:00Z,GHSA-weak-0001\n";
    let lacks = Some(json!({ "GHSA-weak-0001": "2026-12-02T00:00:00Z" }));
    for (list, as_of, lacks) in [
        (Some(since), "2026-12-20T06:00:00Z", lacks),
        (Some(list_before), "2026-12-20T07:00:00Z", None),
        (None, "2026-12-20T08:00:00Z", None),
    ] {
        let told = run(&early, list, as_of).await?;
        let is_said = told.contains(
            "1 records are in a list and in no archive as they are listed, GHSA-weak-0001 the first",
        );
        assert_eq!(is_said, lacks.is_some(), "{as_of}: {told}");
        assert_eq!(has(&lab.feed()?), (before.clone(), lacks), "{as_of}");
    }

    // The same instant, written with a fraction or without, is no older one.
    for (modified, as_of) in [
        ("2026-12-20T02:00:00.5Z", "2026-12-20T09:00:00Z"),
        ("2026-12-20T02:00:00Z", "2026-12-20T10:00:00Z"),
    ] {
        let line = format!("{modified},GHSA-weak-0001\n");
        run(&of(modified, modified), Some(&line), as_of).await?;
        assert_eq!(has(&lab.feed()?), (Some(json!(modified)), None));
    }
    Ok(())
}

/// A record about packages of two ecosystems is in the archives of both, made
/// at different hours. The latest text speaks, whatever it names: if it did so
/// only where somebody asks for what it names, what the feed has of one package
/// would tell that another is asked for.
#[tokio::test]
async fn the_latest_text_of_a_record_speaks_whoever_asks_for_what() -> Outcome {
    let (ours, theirs) = (("npm", "ours"), ("PyPI", "theirs"));
    let text = |day: u32, names: &[(&str, &str)]| entry(&record("GHSA-both-0001", day, names));
    // How much of the feed the package of this side takes, by the side that it is of.
    for (what, npm, pypi, asks, also, has) in [
        (
            "corrected in the archive that is read later",
            text(2, &[ours, theirs]),
            text(9, &[theirs]),
            "npm/ours",
            "pypi/theirs",
            0,
        ),
        (
            "corrected in the one that is read first",
            text(9, &[ours]),
            text(2, &[ours, theirs]),
            "pypi/theirs",
            "npm/ours",
            0,
        ),
        (
            "named only by now",
            text(2, &[theirs]),
            text(9, &[ours, theirs]),
            "npm/ours",
            "pypi/theirs",
            1,
        ),
    ] {
        for asked in [format!("{asks}\n"), format!("{asks}\n{also}\n")] {
            let lab = Lab::new("both")?;
            lab.give("npm", std::slice::from_ref(&npm))?;
            lab.give("PyPI", std::slice::from_ref(&pypi))?;
            lab.made(&["npm", "pypi"], &asked).await?;
            let feed = lab.feed()?;
            let covers = at(&feed, "/sources/0/covers").and_then(Value::as_array);
            let (ecosystem, name) = asks.split_once('/').ok_or("a package")?;
            let takes = covers.into_iter().flatten().find_map(|one| {
                let of = one.get("ecosystem")?.as_str()? == ecosystem;
                of.then(|| one.get("packages")?.get(name)?.as_i64())?
            });
            assert_eq!(takes, Some(has), "{what}: {asked}");
        }
    }
    Ok(())
}

/// The packages of the first source that it has all of, and those that it has
/// some of, each as `ecosystem/name` with how much of the feed it takes.
fn held(feed: &Value) -> [Vec<String>; 2] {
    ["covers", "partly"].map(|place| {
        let all = at(feed, &format!("/sources/0/{place}")).and_then(Value::as_array);
        let each = all.into_iter().flatten().filter_map(|one| {
            let of = one.get("ecosystem")?.as_str()?;
            let packages = one.get("packages")?.as_object()?.iter();
            Some(packages.map(move |(name, takes)| format!("{of}/{name} {takes}")))
        });
        each.flatten().collect()
    })
}

/// The latest text of a record may not say what it is about. What an earlier one
/// names, in the archive of another hour, it may be about still: so of that
/// nothing is known, whichever of the two archives is read first, and whether or
/// not anybody asks for a package beside the later one.
#[tokio::test]
async fn a_later_text_that_does_not_say_what_it_is_about_ends_nothing() -> Outcome {
    let text = |day: u32, names: &[(&str, &str)]| record("GHSA-both-0001", day, names);
    let entries = |affected: Value| entry(&with(text(9, &[]), "affected", affected));
    let nothing = json!([]);
    let nameless = |ours: &str, of: &str| json!([{ "package": { "ecosystem": of, "name": ours } }, { "package": { "ecosystem": of } }]);
    for (ours, theirs, first, other) in [
        ("npm", "PyPI", "npm", "pypi"),
        ("PyPI", "npm", "pypi", "npm"),
    ] {
        for later in [nothing.clone(), nameless("ours", ours)] {
            for also in ["", &format!("{other}/theirs\n")] {
                let lab = Lab::new("silent")?;
                let named = [(ours, "ours"), (theirs, "theirs")];
                lab.give(ours, &[entry(&text(2, &named))])?;
                lab.give(theirs, &[entries(later.clone())])?;
                let asked = format!("{first}/ours\n{also}");
                let told = lab.made(&["npm", "pypi"], &asked).await?;
                let [covers, partly] = held(&lab.feed()?);
                let what = format!("{ours}, {later}, {also:?}: {told}");
                assert_eq!(covers, Vec::<String>::new(), "{what}");
                let is_known = partly.contains(&format!("{first}/ours 0"));
                assert!(is_known, "{partly:?}: {what}");
                let says = format!("{first}/ours is not covered: \"GHSA-both-0001\"");
                assert!(told.contains(&says), "{what}");
            }
        }
    }
    Ok(())
}

/// Of two texts of one instant one speaks, and which of them does not hang on
/// what is asked for: else an owner would be told of one, or not, by what
/// another one uses.
#[tokio::test]
async fn which_of_two_texts_of_one_instant_speaks_is_nobodys_doing() -> Outcome {
    let mut speak = Vec::new();
    for swapped in [false, true] {
        for (ours, theirs) in [("pypi/two", "npm/one"), ("npm/one", "pypi/two")] {
            let mut told = Vec::new();
            for also in ["", theirs] {
                let lab = Lab::new("tie")?;
                let says = |text: &str, names: (&str, &str)| {
                    let one = record("GHSA-both-0001", 9, &[names]);
                    entry(&with(one, "summary", text))
                };
                let [one, other] = if swapped { ["b", "a"] } else { ["a", "b"] };
                lab.give("npm", &[says(one, ("npm", "one"))])?;
                lab.give("PyPI", &[says(other, ("PyPI", "two"))])?;
                lab.made(&["npm", "pypi"], &format!("{ours}\n{also}"))
                    .await?;
                let feed = lab.feed()?;
                let [covers, _] = held(&feed);
                let is_covered = covers.iter().any(|one| one.starts_with(ours));
                assert!(is_covered, "{swapped} {ours}: {covers:?}");
                // Whether the text that speaks is the one about this package.
                let name = ours.split_once('/').map_or("", |(_, name)| name);
                let named = format!("\"name\":\"{name}\"");
                let records = at(&feed, "/sources/0/advisories").ok_or("records")?;
                told.push(records.to_string().contains(&named));
            }
            assert_eq!(told.first(), told.last(), "{swapped} {ours}");
            speak.extend(told.first().copied());
        }
    }
    // One of the two speaks, and which of them hangs on what they say.
    let [a, b, c, d] = speak[..] else {
        return Err("four answers".into());
    };
    assert_eq!((a, c), (!b, !d));
    Ok(())
}

/// A source may go back to an earlier text of a record, and its list with it.
/// Whoever has nothing that this one names cannot be told so: that a feed has it
/// says that somebody else does. The operator is told.
#[tokio::test]
async fn that_a_source_went_back_to_an_earlier_text_is_told_of() -> Outcome {
    let lab = Lab::new("back")?;
    let packages = "npm/lodash\nnpm/minimist\n";
    let text = |at: &str, name: &str| {
        let one = record("GHSA-weak-0001", 1, &[("npm", name)]);
        entry(&with(one, "modified", at))
    };
    lab.give("npm", &[text("2026-12-19T00:00:00Z", "lodash")])?;
    lab.made(&["npm"], packages).await?;
    for (at, name, is_back) in [
        ("2026-12-19T00:00:00Z", "lodash", false),
        ("2026-12-10T00:00:00Z", "minimist", true),
        ("2026-12-10T00:00:00Z", "minimist", false),
        ("2026-12-09T00:00:00Z", "left-pad", true),
    ] {
        lab.give("npm", &[text(at, name)])?;
        let told = lab.made(&["npm"], packages).await?;
        let says = "1 records of the last feed are in the archives in an earlier text than it had, GHSA-weak-0001 the first";
        assert_eq!(told.contains(says), is_back, "{at} {name}: {told}");
        assert!(!told.contains("name nothing that is asked for"), "{told}");
    }
    Ok(())
}

/// One package whose records weigh more than all that is held at once leaves
/// itself out, and nobody else.
#[tokio::test]
async fn one_package_does_not_keep_a_feed_from_everybody() -> Outcome {
    let lab = Lab::new("heavy")?;
    let versions: Vec<String> = (0..2_000).map(|n| format!("1.0.0-beta.{n:05}")).collect();
    let heavy = |n: usize| {
        let mut names = vec![
            json!({ "package": { "ecosystem": "npm", "name": "heavy" }, "versions": versions }),
        ];
        if n == 0 {
            names.push(json!({ "package": { "ecosystem": "npm", "name": "light" } }));
        }
        let one = with(
            record(&format!("GHSA-many-{n:04}"), 1, &[]),
            "affected",
            names,
        );
        Entry {
            stored: true,
            ..entry(&one)
        }
    };
    let mut all: Vec<Entry> = (0..60).map(heavy).collect();
    all.push(entry(&record("GHSA-fine-0001", 1, &[("npm", "lodash")])));
    lab.give("npm", &all)?;
    // The last feed had all of it.
    let packages = "npm/heavy\nnpm/light\nnpm/lodash\n";
    lab.made(&["npm"], packages).await?;
    assert_eq!(ids(&lab.feed()?).len(), 61);
    let from = lab.0.display().to_string();
    let words = format!(
        "advisories import --from {from} --out {} --as-of {AS_OF} --ecosystem npm",
        lab.out().display()
    );
    let words: Vec<String> = words.split(' ').map(str::to_owned).collect();
    let Asked::Import(asked) = asked(&words)? else {
        return Err("it is no import".into());
    };
    let bounds = Bounds {
        held: 1 << 20,
        ..SHORT
    };
    let told = import(&asked, &listed(packages), &bounds).await?;
    // What the records about it said is not over: it is left out.
    assert!(!told.contains("name nothing that is asked for"), "{told}");
    let feed = lab.feed()?;
    let of = held(&feed).map(|all| {
        let names = all.iter().filter_map(|one| one.split_once(' '));
        names
            .map(|(name, _)| name.to_owned())
            .collect::<Vec<String>>()
    });
    // Of the one that weighs too much the feed does not say that it has a part: a record is there by what else it names.
    assert_eq!(of, [vec!["npm/light", "npm/lodash"], vec![]]);
    // What is about another package too is there for that one.
    assert_eq!(ids(&feed), ["GHSA-fine-0001", "GHSA-many-0000"]);
    let says = "npm/heavy is not covered: with the records about it, all of them are more than 1048576 bytes";
    assert!(told.contains(says), "{told}");
    Ok(())
}

/// Two runs may overlap. What lies there by the end of one has to be what it was
/// compared with: a slow run with older archives would else take the place of a
/// quick one with newer ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_does_not_take_the_place_of_one_that_was_quicker() -> Outcome {
    let lab = Lab::new("quicker")?;
    let good = [entry(&record("GHSA-good-0001", 1, &[("npm", "lodash")]))];
    let (bytes, list) = (zip(&good, false)?, list_of(&good));
    let answer = |hour: u32, parts: Vec<Vec<u8>>| {
        let long: usize = parts.iter().map(Vec::len).sum();
        let head = format!(
            "HTTP/1.1 200 OK\r\nlast-modified: Fri, 18 Dec 2026 {hour:02}:00:00 GMT\r\ncontent-length: {long}\r\n\r\n"
        );
        Answer {
            head,
            parts,
            holds: false,
        }
    };
    let slowly: Vec<Vec<u8>> = bytes.chunks(bytes.len() / 8).map(<[u8]>::to_vec).collect();
    let (base, heard) = serve(vec![
        ("/old/npm/all.zip", answer(8, slowly)),
        (
            "/old/npm/modified_id.csv",
            answer(9, vec![list.clone().into()]),
        ),
        ("/new/npm/all.zip", answer(10, vec![bytes])),
        ("/new/npm/modified_id.csv", answer(11, vec![list.into()])),
    ])
    .await?;
    let run = async |of: &str| {
        let packages = "npm/lodash\n";
        lab.run(
            &format!("{base}/{of}"),
            &["--allow-loopback-http"],
            &["npm"],
            packages,
        )
        .await
    };
    for round in 0..2 {
        let quick = async {
            // Once the slow one has asked for its archive it has read what lies there.
            let asked = || heard.lock().map_or(0, |all| all.len());
            let before = 6 * round;
            while asked() <= before {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            run("new").await
        };
        let (slow, quick) = tokio::join!(run("old"), quick);
        quick?;
        let newer = std::fs::read(lab.out())?;
        let said = slow.err().ok_or("refused")?;
        assert!(
            said.contains("is another feed than when this run began"),
            "{round}: {said}"
        );
        assert_eq!(std::fs::read(lab.out())?, newer);
        assert_eq!(lab.left()?, Vec::<String>::new());
        // The next round begins with an older feed there, and not with none.
        if round == 0 {
            std::fs::remove_file(lab.out())?;
            run("old").await?;
        }
    }
    Ok(())
}

/// An archive that is dated ahead of the clock would keep every right one of its
/// ecosystem out until then. So it is not taken either beside one that is right,
/// which would give the feed its date.
#[tokio::test]
async fn an_archive_ahead_of_the_clock_is_not_taken_beside_a_right_one() -> Outcome {
    let lab = Lab::new("ahead")?;
    let hours = |n: i64| -> Result<String, Failure> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let at = i64::try_from(now.as_secs())? + n * 3600;
        Ok(nv_github::codec::rfc3339_text(at * 1_000_000).ok_or("a date")?)
    };
    let good = [entry(&record("GHSA-good-0001", 1, &[("npm", "lodash")]))];
    let theirs = [entry(&record("PYSEC-2026-1", 1, &[("PyPI", "idna")]))];
    lab.give("npm", &good)?;
    lab.give("PyPI", &theirs)?;
    let packages = "npm/lodash\npypi/idna\n";
    let from = lab.0.display().to_string();
    let run = async |as_of: &str| {
        let more = ["--as-of", as_of];
        lab.run(&from, &more, &["npm", "pypi"], packages).await
    };
    run(&hours(-48)?).await?;
    let before = std::fs::read(lab.out())?;
    // Both are said to be of tomorrow. That of npm lacks what its list has since an hour ago, and is right up to then.
    let since = format!("{},GHSA-newr-0001\n{}", hours(-1)?, list_of(&good));
    lab.list("npm", &since)?;
    let said = run(&hours(24)?).await.err().ok_or("refused")?;
    assert!(
        said.contains("pypi: it is as of") && said.contains("ahead of this machine's clock"),
        "{said}"
    );
    assert_eq!(std::fs::read(lab.out())?, before);
    run(&hours(0)?).await?;
    Ok(())
}

/// The plane takes no copy of Node's list that is older than the last one, and
/// one that lost some of its releases is silent of them. So neither makes a
/// feed, as with an archive.
#[tokio::test]
async fn a_copy_of_nodes_list_is_not_behind_the_last_one() -> Outcome {
    let lab = Lab::new("node-behind")?;
    let good = [entry(&record("GHSA-good-0001", 1, &[("npm", "lodash")]))];
    let path = lab.0.join("index.json");
    let give = |changed: &str, releases: usize| -> Outcome {
        lab.give("npm", &good)?;
        // The archive is right up to the second before this.
        lab.list(
            "npm",
            &format!("{changed},GHSA-newr-0001\n{}", list_of(&good)),
        )?;
        let one = |n: usize| json!({ "version": format!("v26.{n}.0"), "date": "2026-12-07", "security": n == 1 });
        let all: Vec<Value> = (0..releases).map(one).collect();
        Ok(std::fs::write(&path, Value::from(all).to_string())?)
    };
    let (from, node) = (lab.0.display().to_string(), path.display().to_string());
    let run = async |as_of: &str, more: &[&str]| {
        let more = [&["--as-of", as_of, "--node", &node], more].concat();
        lab.run(&from, &more, &["npm"], "npm/lodash\nnpm/node\n")
            .await
    };
    give("2026-12-19T06:00:00Z", 100)?;
    run("2026-12-20T00:00:00Z", &[]).await?;
    let before = std::fs::read(lab.out())?;
    for (changed, releases, as_of, why) in [
        (
            "2026-12-19T12:00:00Z",
            100,
            "2026-12-19T18:00:00Z",
            "index.json: it is as of 2026-12-19T18:00:00Z, and the one that the feed that is there was made from as of 2026-12-20T00:00:00Z",
        ),
        (
            "2026-12-20T12:00:00Z",
            98,
            "2026-12-20T18:00:00Z",
            "index.json: it holds 98 records, and the one that the feed that is there was made from held 100. If that is right, say --fewer npm",
        ),
    ] {
        give(changed, releases)?;
        let said = run(as_of, &[]).await.err().ok_or("refused")?;
        assert!(said.contains(why), "{said}");
        assert_eq!(std::fs::read(lab.out())?, before, "{as_of}");
    }
    run("2026-12-20T18:00:00Z", &["--fewer", "npm"]).await?;
    Ok(())
}

/// A record that the last feed had about a package that is asked for, and that
/// names nothing that is asked for any more, ends what was said of it: whoever
/// runs the command is told. One that does not say what it is about, or names
/// only what is known to nobody here, may be about any package of its archive.
#[tokio::test]
async fn a_record_that_names_nothing_asked_for_any_more_is_told_of() -> Outcome {
    let lab = Lab::new("moved")?;
    let weak = |affected: Option<Value>| {
        let one = with(
            record("GHSA-weak-0001", 1, &[("npm", "lodash")]),
            "modified",
            "2026-12-19T00:00:00Z",
        );
        let Some(affected) = affected else {
            let mut one = one;
            if let Value::Object(fields) = &mut one {
                fields.remove("affected");
            }
            return entry(&one);
        };
        entry(&with(one, "affected", affected))
    };
    let named = |all: &[(&str, &str)]| {
        let of = record("GHSA-weak-0001", 1, all);
        of.get("affected").cloned()
    };
    // The one beside it is about what nobody asked for, and was in no feed.
    let others = [
        entry(&record("GHSA-fine-0001", 1, &[("npm", "minimist")])),
        entry(&record("GHSA-0ther-001", 1, &[("npm", "left-pad")])),
    ];
    let told = "1 records of the last feed name nothing that is asked for any more, GHSA-weak-0001 the first: what they said of it is over";
    let unread = "npm/* is not covered: \"GHSA-weak-0001\" is about it and cannot be read here";
    let (moved, open) = ((Some(true), Some(0)), (None, Some(1)));
    for (what, affected, came, says) in [
        ("left-pad alone", named(&[("npm", "left-pad")]), moved, told),
        (
            "commits alone",
            Some(json!([{ "ranges": [{ "type": "GIT" }] }])),
            moved,
            told,
        ),
        ("nothing", None, open, unread),
        ("an empty list", Some(json!([])), open, unread),
        (
            "an ecosystem that is not known",
            named(&[("Debian:12", "lodash"), ("Elsewhere", "lodash")]),
            open,
            unread,
        ),
    ] {
        let _ = std::fs::remove_file(lab.out());
        let packages = "npm/lodash\nnpm/minimist\n";
        let first = [&others[..], &[weak(named(&[("npm", "lodash")]))]].concat();
        lab.give("npm", &first)?;
        let began = lab.made(&["npm"], packages).await?;
        assert!(!began.contains("name nothing that is asked for"), "{began}");
        lab.give("npm", &[&others[..], &[weak(affected)]].concat())?;
        let now = lab.made(&["npm"], packages).await?;
        let feed = lab.feed()?;
        let covers = at(&feed, "/sources/0/covers/0/packages/lodash").map(|_| true);
        let left_out = at(&feed, "/sources/0/snapshots/0/leftOut").and_then(Value::as_u64);
        assert_eq!((covers, left_out), came, "{what}: {now}");
        assert_eq!(ids(&feed), ["GHSA-fine-0001"], "{what}");
        let lines = [told, unread].map(|line| now.contains(line));
        assert_eq!(lines, [says == told, says == unread], "{what}: {now}");
    }
    Ok(())
}

/// Nothing passes by a feed that is too old, so one that is so from the start
/// is said to be.
#[tokio::test]
async fn a_feed_that_is_old_when_it_is_made_is_said_to_be() -> Outcome {
    let lab = Lab::new("old")?;
    let good = record("GHSA-good-0001", 1, &[("npm", "lodash")]);
    lab.give("npm", &[entry(&good)])?;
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

/// Over the network two files are asked for of each ecosystem, its archive and
/// then the list of its records, and nothing else: what leads elsewhere, is
/// undated, breaks off, falls silent or does not end is refused in its time,
/// and nobody is told which packages are asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_address_is_asked_and_whatever_it_does_is_borne() -> Outcome {
    let lab = Lab::new("served")?;
    let good = [entry(&record("GHSA-good-0001", 1, &[("npm", "lodash")]))];
    let (bytes, list) = (zip(&good, false)?, list_of(&good));
    let dated = "last-modified: Fri, 18 Dec 2026 08:30:00 GMT\r\n";
    let long = format!("content-length: {}\r\n", bytes.len());
    let listed = format!(
        "last-modified: Fri, 18 Dec 2026 09:00:00 GMT\r\ncontent-length: {}\r\n",
        list.len()
    );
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
            "/good/npm/modified_id.csv",
            ok(&listed, vec![list.clone().into()], false),
        ),
        (
            "/good/PyPI/modified_id.csv",
            ok(&listed, vec![list.clone().into()], false),
        ),
        (
            "/unlisted/npm/all.zip",
            ok(&format!("{dated}{long}"), vec![bytes.clone()], false),
        ),
        (
            "/unlisted/npm/modified_id.csv",
            answer("503 Service Unavailable\r\n".into(), vec![], false),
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
    let complete =
        |n: usize| at(&feed, &format!("/sources/0/snapshots/{n}/complete")) == Some(&json!(true));
    assert!(complete(0) && complete(1), "each by its own list");
    let asked = heard
        .lock()
        .map_or_else(|_| String::new(), |all| all.concat());
    let paths = asked
        .lines()
        .filter_map(|line| line.strip_prefix("GET /good/"));
    let paths: Vec<&str> = paths.filter_map(|line| line.split(' ').next()).collect();
    let files = [
        "npm/all.zip",
        "npm/modified_id.csv",
        "PyPI/all.zip",
        "PyPI/modified_id.csv",
    ];
    assert_eq!(paths, files);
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
            "is as of 2026-12-18T08:30:00Z, and the one that the feed that is there was made from as of 2026-12-20T00:00:00Z",
        ),
        (
            "moved",
            "answered 302, and what leads elsewhere is not followed",
        ),
        ("nowhere", "its archive is not there"),
        // That there is no list is an answer. One that cannot be had now is none.
        ("unlisted", "modified_id.csv: it answered 503"),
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
        let asked = heard.lock().map_or_else(|_| Vec::new(), |all| all.clone());
        let files = [("all.zip", 0), ("modified_id.csv", 1)];
        let files = files.map(|(name, place)| (format!("GET /{how}/npm/{name} "), place));
        assert!((1..=2).contains(&asked.len()), "{how}: {asked:?}");
        for (file, place) in files {
            let is = asked.get(place).is_none_or(|one| one.starts_with(&file));
            assert!(is, "{how}: nothing else is asked: {asked:?}");
        }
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
        format!("{import} --node index.json --as-of {AS_OF}"),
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
        // Node's list says of each release its day, and not of when the copy is.
        format!("{import} --node index.json"),
        format!("{import} --as-of {AS_OF} --node"),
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
