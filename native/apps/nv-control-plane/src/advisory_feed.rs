//! The operator's own feed of advisories (NX-7, ADR-125): one local file, read
//! again when it changes, and every connected repository's inventory judged by
//! it again without its code being read.
//!
//! The file is `{"feed": …, "asOf": …, "advisories": […]}`, each advisory a
//! record in the OSV schema. The second form has `schema`, `madeAt`, `source`
//! and `covers` as well: what it was made from and when, and which packages it
//! holds every advisory of. One of the first form says none of it, and then no
//! package is known to have been asked about. The plane reads the file and asks
//! nobody anything: how it comes to be there is the operator's, who may have
//! this program make it ([`crate::advisory_import`]). It is taken whole or not
//! at all, and why one was not is kept beside what was taken last
//! (`nv_authority_pg::advisories`), where the owners of repositories see it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_authority_pg::StoreError;
use nv_authority_pg::advisories::{
    EVERY as WHOLE, Feed, LONGEST_RECORD, MOST_NAMED as MOST_COVERED, Provenance, Snapshot, Taken,
};
use nv_authority_pg::assets::AssetStore;
use nv_github::codec;
use nv_manifests::advisory::{self, Advisory, instant, package_key};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use tokio::sync::Notify;

use crate::mint_correlation_id;

/// How often the plane asks what is to be judged.
pub const EVERY: Duration = Duration::from_secs(5);
/// How often the file is looked at.
const LOOK: Duration = Duration::from_secs(15);
/// How long a repository that could not be judged is left before it is tried again.
const AGAIN: Duration = Duration::from_secs(60);
/// How many repositories are asked for at once.
const AT_ONCE: i64 = 100;
/// The largest file that is read, and the most advisories in one.
pub(crate) const LARGEST: u64 = 8 << 20;
pub(crate) const MOST: usize = 10_000;
/// The longest name a feed may have, and the longest id of its source.
const LONGEST_NAME: usize = 80;
const LONGEST_SOURCE: usize = 32;
/// What the file's second form calls itself.
pub const SCHEMA: &str = "nebulavisory.advisory-feed/2";
/// What is read of a record here. A file may leave any other field out of its
/// records, and says which.
const READ: [&str; 7] = [
    "id",
    "modified",
    "withdrawn",
    "aliases",
    "summary",
    "database_specific",
    "affected",
];

/// The operator's setting `NV_ADVISORY_FEED_FILE`: the file's absolute path, or
/// unset, and then nothing is read or judged.
///
/// # Errors
///
/// A path that is not absolute: where it leads would depend on where the plane
/// was started.
pub fn configured(setting: Option<&str>) -> Result<Option<PathBuf>, String> {
    match setting {
        None | Some("") => Ok(None),
        Some(path) if Path::new(path).is_absolute() => Ok(Some(PathBuf::from(path))),
        Some(_) => Err("NV_ADVISORY_FEED_FILE must be an absolute path when set".to_owned()),
    }
}

/// What the plane remembers between two looks: the file it saw last and what
/// came of it, and which repositories it could not judge, and when.
#[derive(Debug)]
pub struct Seen {
    file: Option<(String, Option<&'static str>)>,
    failed: HashMap<String, Instant>,
    at_once: i64,
    again: Duration,
    round: Duration,
}

impl Default for Seen {
    fn default() -> Self {
        Self::paced(AT_ONCE, AGAIN, LOOK)
    }
}

impl Seen {
    /// Nothing seen yet; so many repositories are asked for at once, one that
    /// could not be judged is left for so long, and a round takes no longer
    /// than that before it lets the next look have its turn.
    #[must_use]
    pub fn paced(at_once: i64, again: Duration, round: Duration) -> Self {
        Self {
            file: None,
            failed: HashMap::new(),
            at_once,
            again,
            round,
        }
    }
}

/// How many repositories were judged, and whether more are due already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    pub judged: usize,
    pub more: bool,
}

/// Looks at the file and judges what is due for as long as it is let run, and
/// tells `first` once it has looked. A round of judging ends where the next
/// look is due, however many are left.
pub async fn run(store: AssetStore, path: PathBuf, first: Arc<Notify>) {
    let (mut seen, mut looked) = (Seen::default(), None::<Instant>);
    loop {
        if looked.is_none_or(|at| at.elapsed() >= LOOK) {
            looked = Some(Instant::now());
            look(&store, &path, &mut seen).await;
            first.notify_one();
        }
        if !judge(&store, &mut seen).await.more {
            tokio::time::sleep(EVERY).await;
        }
    }
}

/// What a look at the file finds.
enum Found {
    /// The file it saw last, and what came of that.
    Same(Option<&'static str>),
    Other(Result<Feed, &'static str>),
}

/// Reads the file, and hands in what it states when it is another than before.
pub async fn look(store: &AssetStore, path: &Path, seen: &mut Seen) {
    let (path, before) = (path.to_owned(), seen.file.take());
    // Reading and parsing it take a while: not on a thread that answers requests.
    let read = tokio::task::spawn_blocking(move || {
        let bytes = file(&path)?;
        let digest = codec::sha256_hex(&bytes);
        Ok(match before {
            Some((last, came)) if last == digest => (digest, Found::Same(came)),
            _ => (digest.clone(), Found::Other(parse(&bytes, digest))),
        })
    })
    .await
    .unwrap_or(Err("feed_unreadable"));
    let kept = match read {
        Err(problem) => store.feed_checked(Some(problem)).await,
        Ok((digest, found)) => {
            let came = match found {
                Found::Other(Ok(feed)) => store.take_feed(feed).await.map(|taken| said(&taken)),
                Found::Same(came) => store.feed_checked(came).await.map(|()| came),
                Found::Other(Err(problem)) => {
                    let kept = store.feed_checked(Some(problem)).await;
                    kept.map(|()| Some(problem))
                }
            };
            // What the store did not keep is handed in again at the next look, and so is what is only ahead of its time.
            came.map(|came| seen.file = (came != Some("feed_ahead")).then_some((digest, came)))
        }
    };
    if let Err(error) = kept {
        tracing::warn!(?error, "what the advisory feed holds could not be kept");
    }
}

/// Says what came of a feed handed in, and why it was not taken, if it was not.
fn said(taken: &Taken) -> Option<&'static str> {
    match taken {
        Taken::Same => None,
        Taken::New { changed, older } => {
            tracing::info!(changed, older, "the advisory feed was taken");
            None
        }
        Taken::Refused(reason) => {
            tracing::warn!(reason, "the advisory feed was not taken");
            Some(reason)
        }
    }
}

/// Judges repositories that are due. One that cannot be is left for a while,
/// and holds up no other.
pub async fn judge(store: &AssetStore, seen: &mut Seen) -> Round {
    let (begun, again) = (Instant::now(), seen.again);
    let mut round = Round {
        judged: 0,
        more: false,
    };
    seen.failed.retain(|_, at| at.elapsed() < again);
    let left = seen.failed.len();
    let most = seen
        .at_once
        .saturating_add(i64::try_from(left).unwrap_or(i64::MAX));
    let due = match store.to_judge(most).await {
        Ok(due) => due,
        Err(error) => {
            tracing::warn!(?error, "what is to be judged by advisories is not known");
            return round;
        }
    };
    let listed = i64::try_from(due.len()).unwrap_or(i64::MAX);
    for asset in due {
        if begun.elapsed() >= seen.round {
            round.more = true;
            return round;
        }
        if seen.failed.contains_key(&asset) {
            continue;
        }
        match store.judge(&asset, &mint_correlation_id()).await {
            Ok(Some(one)) => {
                round.judged = round.judged.saturating_add(1);
                let (begun, ended) = (one.begun, one.ended);
                if begun > 0 || ended > 0 {
                    tracing::info!(begun, ended, "a repository was judged by advisories");
                }
            }
            // Judged by another plane, or no longer due.
            Ok(None) => {}
            Err(error @ (StoreError::Migrating | StoreError::Schema(_))) => {
                tracing::warn!(?error, "nothing is judged on another schema");
                return round;
            }
            Err(error) => {
                tracing::warn!(?error, asset, "a repository could not be judged");
                seen.failed.insert(asset, Instant::now());
            }
        }
    }
    // Where none of a full list was got through, another plane is at it.
    round.more = listed >= most && (round.judged > 0 || seen.failed.len() > left);
    round
}

/// The file's bytes, or why there are none.
fn file(path: &Path) -> Result<Vec<u8>, &'static str> {
    // Asked before it is opened: opening a pipe waits for whoever writes to it.
    let about = std::fs::metadata(path).map_err(|_| "feed_missing")?;
    if !about.is_file() {
        return Err("feed_missing");
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| "feed_missing")?
        .take(LARGEST.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| "feed_missing")?;
    if u64::try_from(bytes.len()).is_ok_and(|read| read <= LARGEST) {
        Ok(bytes)
    } else {
        Err("feed_too_large")
    }
}

/// What a file holds, read as the plane reads it, for whoever makes one.
pub(crate) fn read(path: &Path) -> Result<Feed, &'static str> {
    let bytes = file(path)?;
    let digest = codec::sha256_hex(&bytes);
    parse(&bytes, digest)
}

/// The file as an operator makes it: a name, a date and the advisories, or all
/// of these fields, which is its second form.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Stated {
    feed: String,
    as_of: String,
    advisories: Vec<Record>,
    #[serde(default, deserialize_with = "there")]
    schema: Option<String>,
    #[serde(default, deserialize_with = "there")]
    made_at: Option<String>,
    #[serde(default, deserialize_with = "there")]
    source: Option<Source>,
    #[serde(default, deserialize_with = "there")]
    covers: Option<Vec<Covered>>,
}

/// What it was made from: its source's id, what was left out of every record
/// because nothing here reads it, and the snapshot of each ecosystem.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Source {
    id: String,
    without: Vec<String>,
    snapshots: Vec<Snapshot>,
}

/// What it holds every advisory of that its source had: these packages of an
/// ecosystem, or all of them.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Covered {
    ecosystem: String,
    #[serde(default, deserialize_with = "there")]
    packages: Option<Vec<String>>,
    #[serde(default, deserialize_with = "there")]
    all: Option<bool>,
}

/// A field that is there has a value: `null` is not the same as leaving it out.
fn there<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

/// One of its records: read as the file is, so that no more than one is held
/// as JSON.
struct Record {
    /// As it is kept, or none when it is not an advisory.
    advisory: Option<(Advisory, String)>,
    /// Whether it does not say which packages it is about, or is about all of
    /// an ecosystem at once: then it is compared with none.
    vague: bool,
}

impl<'de> Deserialize<'de> for Record {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let record = Value::deserialize(from)?;
        let text = record.to_string();
        let named = advisory::named(&record);
        Ok(Self {
            advisory: Advisory::read(&record)
                .filter(|_| text.len() <= LONGEST_RECORD)
                .map(|advisory| (advisory.without_versions(), text)),
            vague: named.is_none_or(|all| all.iter().any(|(_, name)| name == WHOLE)),
        })
    }
}

/// Where a file of the second form is from and what it covers, or none where
/// what it says of that does not hold together: of an ecosystem it covers, it
/// says what it was made from.
fn provenance(
    as_of: &str,
    made_at: String,
    source: Source,
    covers: &[Covered],
) -> Option<Provenance> {
    let id = source.id.as_bytes();
    let word = (1..=LONGEST_SOURCE).contains(&id.len())
        && id.first().is_some_and(u8::is_ascii_lowercase)
        && id
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    let dated = codec::rfc3339_micros(as_of)? <= codec::rfc3339_micros(instant(&made_at)?)?;
    let kept = source.without.iter().all(|one| !READ.contains(&&**one));
    let mut from = HashSet::new();
    let traced = source.snapshots.iter().all(|one| {
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        advisory::covers(&one.ecosystem)
            && one.sha256.len() == 64
            && one.sha256.bytes().all(hex)
            && from.insert(one.ecosystem.as_str())
    });
    let mut covered = BTreeSet::new();
    for Covered {
        ecosystem,
        packages,
        all,
    } in covers
    {
        let names = match (packages, all) {
            _ if !from.contains(ecosystem.as_str()) => return None,
            (None, Some(true)) => vec![WHOLE.to_owned()],
            (Some(names), None) if !names.iter().any(|name| name == WHOLE) => {
                let keys = names.iter().map(|name| package_key(ecosystem, name));
                keys.collect::<Option<_>>()?
            }
            _ => return None,
        };
        covered.extend(names.into_iter().map(|name| (ecosystem.clone(), name)));
    }
    (word && dated && kept && traced).then_some(Provenance {
        made_at,
        source: source.id,
        snapshots: source.snapshots,
        covers: covered,
    })
}

/// What the file states, or why it is not taken: one record that is not an
/// advisory, or is there twice, and none of it is, since what is missing would
/// be missing from every judgement.
fn parse(bytes: &[u8], digest: String) -> Result<Feed, &'static str> {
    let unreadable = "feed_unreadable";
    let stated: Stated = serde_json::from_slice(bytes).map_err(|_| unreadable)?;
    let (name, as_of) = (stated.feed, stated.as_of);
    let named = (1..=LONGEST_NAME).contains(&name.len())
        && name.trim() == name
        && name.bytes().all(|b| (b' '..=b'~').contains(&b));
    if !named || instant(&as_of).is_none() {
        return Err(unreadable);
    }
    let covered = stated.covers.iter().flatten();
    let listed = covered
        .flat_map(|one| one.packages.iter().flatten())
        .count();
    if stated.advisories.len() > MOST || listed > MOST_COVERED {
        return Err("feed_too_large");
    }
    let provenance = match (
        stated.schema.as_deref(),
        stated.made_at,
        stated.source,
        &stated.covers,
    ) {
        (None, None, None, None) => None,
        (Some(SCHEMA), Some(made_at), Some(source), Some(covers)) => {
            let says = provenance(&as_of, made_at, source, covers);
            if says.is_none() {
                tracing::warn!(
                    "what the advisory feed says of its source and of what it covers does not hold together"
                );
                return Err(unreadable);
            }
            says
        }
        _ => {
            tracing::warn!("the advisory feed is neither of its first form nor of its second");
            return Err(unreadable);
        }
    };
    let (mut ids, mut advisories) = (HashSet::new(), Vec::new());
    for (place, record) in stated.advisories.into_iter().enumerate() {
        // A package that is said to be covered would pass, though this may be about it.
        if provenance.is_some() && record.vague {
            tracing::warn!(
                place,
                "a record of the advisory feed does not say which packages it is about"
            );
            return Err(unreadable);
        }
        let read = record.advisory;
        let Some(one) = read.filter(|(one, _)| ids.insert(one.id.clone())) else {
            tracing::warn!(place, "a record of the advisory feed is not an advisory");
            return Err(unreadable);
        };
        advisories.push(one);
    }
    Ok(Feed {
        name,
        as_of,
        digest,
        advisories,
        provenance,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{configured, file, parse};

    #[test]
    fn a_feed_is_named_by_an_absolute_path_or_not_at_all() {
        assert_eq!(configured(None), Ok(None));
        assert_eq!(configured(Some("")), Ok(None));
        assert_eq!(configured(Some("/a/f.json")), Ok(Some("/a/f.json".into())));
        assert!(configured(Some("f.json")).is_err());
    }

    #[test]
    fn what_is_no_plain_file_is_not_waited_for() {
        assert_eq!(file(&std::env::temp_dir()), Err("feed_missing"));
        assert_eq!(
            file(&std::env::temp_dir().join("nv-no-such-feed.json")),
            Err("feed_missing")
        );
    }

    #[test]
    fn a_feed_is_read_whole_or_not_at_all() {
        let one = r#"{"id":"GHSA-aaaa-bbbb-cccc","modified":"2026-12-01T00:00:00Z","affected":[]}"#;
        let feed = |name: &str, as_of: &str, records: &str| {
            let text = format!(r#"{{"feed":"{name}","asOf":"{as_of}","advisories":[{records}]}}"#);
            parse(text.as_bytes(), String::new()).map(|feed| feed.advisories.len())
        };
        let day = "2026-12-24T00:00:00Z";
        assert_eq!(feed("A local feed", day, one), Ok(1));
        assert_eq!(feed("A local feed", day, ""), Ok(0));
        let twice = format!("{one},{one}");
        let long = format!(
            r#"{{"id":"GHSA-dddd-eeee-ffff","modified":"{day}","details":"{}"}}"#,
            "x".repeat(256 << 10)
        );
        for (name, as_of, records) in [
            ("", day, one),
            (" padded", day, one),
            ("A local feed", "2026-12-24", one),
            ("A local feed", "2026-02-30T00:00:00Z", one),
            ("A local feed", day, "{}"),
            ("A local feed", day, r#"{"id":"GHSA-aaaa-bbbb-cccc"}"#),
            ("A local feed", day, &twice),
            ("A local feed", day, &long),
        ] {
            assert_eq!(feed(name, as_of, records), Err("feed_unreadable"));
        }
        assert_eq!(
            parse(b"{", String::new()).map(|_| ()),
            Err("feed_unreadable")
        );
        let many = vec!["0"; 10_001].join(",");
        assert_eq!(feed("A local feed", day, &many), Err("feed_too_large"));
    }

    /// The second form is closed as the first is, at every level: whatever is
    /// left out, or is there and is not known, refuses the whole of it.
    #[test]
    #[allow(clippy::too_many_lines)] // a row for each way to be wrong
    fn a_feed_that_says_what_it_covers_says_all_of_it_or_is_refused() {
        let whole = json!({
            "schema": "nebulavisory.advisory-feed/2", "feed": "A feed", "asOf": "2026-12-24T00:00:00Z", "madeAt": "2026-12-24T06:00:00.5Z",
            "source": { "id": "osv", "without": ["details"], "snapshots": [
                { "ecosystem": "npm", "sha256": "a".repeat(64), "bytes": 7, "records": 3, "leftOut": 0 },
                { "ecosystem": "pypi", "sha256": "b".repeat(64), "bytes": 7, "records": 3, "leftOut": 1 },
            ] },
            "covers": [{ "ecosystem": "npm", "packages": ["Lodash", "minimist"] }, { "ecosystem": "pypi", "all": true }],
            "advisories": [],
        });
        let read = |feed: &Value| parse(feed.to_string().as_bytes(), String::new());
        let says = read(&whole).map(|feed| feed.provenance);
        let covers = [("npm", "lodash"), ("npm", "minimist"), ("pypi", "*")];
        let covers = covers.map(|(ecosystem, name)| (ecosystem.to_owned(), name.to_owned()));
        assert_eq!(
            says.map(|says| says.map(|one| one.covers)),
            Ok(Some(covers.into()))
        );
        let first = r#"{"feed":"A feed","asOf":"2026-12-24T00:00:00Z","advisories":[]}"#;
        assert_eq!(
            parse(first.as_bytes(), String::new()).map(|feed| feed.provenance),
            Ok(None)
        );

        let with = |place: &str, value: Value| {
            let mut feed = whole.clone();
            let (at, key) = place.rsplit_once('/').unwrap_or_default();
            if let Some(Value::Object(fields)) = feed.pointer_mut(at) {
                fields.insert(key.to_owned(), value);
            }
            feed
        };
        for (what, feed) in [
            ("an unknown field", with("/coverage", json!([]))),
            (
                "another schema",
                with("/schema", "nebulavisory.advisory-feed/3".into()),
            ),
            ("a null", with("/covers", Value::Null)),
            ("a schema that is null", with("/schema", Value::Null)),
            (
                "made before it is as of",
                with("/madeAt", "2026-12-23T23:59:59Z".into()),
            ),
            ("made at no instant", with("/madeAt", "today".into())),
            ("a source with no word", with("/source/id", "".into())),
            (
                "a source that is no plain word",
                with("/source/id", "OSV dev".into()),
            ),
            (
                "a field of the source",
                with("/source/url", "https://example.test".into()),
            ),
            (
                "what is read left out",
                with("/source/without", json!(["affected"])),
            ),
            (
                "one ecosystem twice",
                with("/source/snapshots/1/ecosystem", "npm".into()),
            ),
            (
                "a digest that is none",
                with("/source/snapshots/0/sha256", "A".repeat(64).into()),
            ),
            (
                "fewer than none",
                with("/source/snapshots/0/records", (-1).into()),
            ),
            (
                "a snapshot's own field",
                with("/source/snapshots/0/url", "x".into()),
            ),
            (
                "covered and made of nothing",
                with("/covers/1/ecosystem", "cargo".into()),
            ),
            (
                "an ecosystem that is not read",
                with("/covers/1/ecosystem", "debian".into()),
            ),
            ("neither all nor any", with("/covers/1/all", false.into())),
            ("both", with("/covers/1/packages", json!(["idna"]))),
            (
                "all by another name",
                with("/covers/0/packages", json!(["lodash", "*"])),
            ),
            (
                "a name that is none",
                with("/covers/0/packages", json!([""])),
            ),
        ] {
            assert_eq!(read(&feed).map(|_| ()), Err("feed_unreadable"), "{what}");
        }
        for key in ["schema", "madeAt", "source", "covers"] {
            let mut feed = whole.clone();
            if let Value::Object(fields) = &mut feed {
                fields.remove(key);
            }
            assert_eq!(
                read(&feed).map(|_| ()),
                Err("feed_unreadable"),
                "without its {key}"
            );
        }
        let many: Vec<String> = (0..50_001).map(|n| format!("p{n}")).collect();
        let many = with("/covers/0/packages", json!(many));
        assert_eq!(read(&many).map(|_| ()), Err("feed_too_large"));
    }

    /// Where a feed says that it covers a package, a record that is compared
    /// with none would leave that package a pass: one about all of an
    /// ecosystem, or one that does not say what it is about.
    #[test]
    fn a_record_that_is_compared_with_no_package_has_no_place_in_a_feed_that_covers_any() {
        let read = |affected: &Value, says: bool| {
            let mut feed = json!({
                "feed": "A feed", "asOf": "2026-12-24T00:00:00Z",
                "advisories": [{ "id": "GHSA-made-0001", "modified": "2026-12-01T00:00:00Z", "affected": affected }],
            });
            if let (true, Value::Object(fields)) = (says, &mut feed) {
                fields.insert("schema".to_owned(), "nebulavisory.advisory-feed/2".into());
                fields.insert("madeAt".to_owned(), "2026-12-24T06:00:00Z".into());
                fields.insert(
                    "source".to_owned(),
                    json!({ "id": "osv", "without": [], "snapshots": [{ "ecosystem": "npm", "sha256": "a".repeat(64), "bytes": 7, "records": 3, "leftOut": 0 }] }),
                );
                fields.insert(
                    "covers".to_owned(),
                    json!([{ "ecosystem": "npm", "all": true }]),
                );
            }
            parse(feed.to_string().as_bytes(), String::new()).map(|feed| feed.advisories.len())
        };
        let of = |name: &str| json!([{ "package": { "ecosystem": "npm", "name": name } }]);
        assert_eq!(
            [read(&of("lodash"), true), read(&json!([]), true)],
            [Ok(1), Ok(1)]
        );
        for vague in [
            of("*"),
            json!([{ "package": { "ecosystem": "npm" } }]),
            json!("lodash"),
        ] {
            // One of the first form says nothing of what it covers, and is read as before.
            assert_eq!(read(&vague, false), Ok(1), "{vague}");
            assert_eq!(read(&vague, true), Err("feed_unreadable"), "{vague}");
        }
    }
}
