//! The operator's own feed of advisories (NX-7, ADR-125): one local file, read
//! again when it changes, and every connected repository's inventory judged by
//! it again without its code being read.
//!
//! The file is `{"feed": …, "asOf": …, "advisories": […]}`, each advisory a
//! record in the OSV schema. One of that form does not say where it is from,
//! and then no package is known to have been asked about. The other form has
//! `schema`, `madeAt` and `sources`: of each source what was read and when, its
//! advisories, which packages those are all of (`covers`) or only some of
//! (`partly`), and which records its own list has and its archives do not as
//! they are listed (`lacks`); and by `list` and `cut` which list of packages it
//! was made for and from where on it had no room, so that it speaks to each
//! workspace of its own (NX-9). The form between the two (NX-8) said what it
//! covers to everybody at once. It is read no more: such a feed is made again.
//!
//! The plane reads the file and asks nobody anything: how it comes to be there
//! is the operator's, who may have this program make it
//! ([`crate::advisory_import`]). It is taken whole or not at all, and why one
//! was not is kept beside what was taken last (`nv_authority_pg::advisories`),
//! where the owners of repositories see it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_authority_pg::StoreError;
use nv_authority_pg::advisories::{
    Covers, EVERY as WHOLE, Feed, LONGEST_RECORD, MOST_NAMED as MOST_COVERED, Provenance, Snapshot,
    Source, Taken,
};
use nv_authority_pg::assets::AssetStore;
use nv_github::codec;
use nv_manifests::advisory::{self, Advisory, instant, package_key};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use tokio::sync::Notify;

use crate::assurance::{AGAIN, Failed, aside, fails};
use crate::mint_correlation_id;

/// How often the plane asks what is to be judged.
pub const EVERY: Duration = Duration::from_secs(5);
/// How often the file is looked at.
const LOOK: Duration = Duration::from_secs(15);
/// How many repositories are asked for at once.
const AT_ONCE: i64 = 100;
/// The largest file that is read, and the most advisories in one.
pub(crate) const LARGEST: u64 = 8 << 20;
pub(crate) const MOST: usize = 10_000;
/// The longest name a feed may have, and the longest id of its source.
const LONGEST_NAME: usize = 80;
const LONGEST_SOURCE: usize = 32;
/// Of how many records it may say that their source's archives lack them.
pub(crate) const MOST_LACKED: usize = 20_000;
/// What the form that says where it is from calls itself.
pub const SCHEMA: &str = "nebulavisory.advisory-feed/3";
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
    absolute("NV_ADVISORY_FEED_FILE", setting)
}

/// The file that the operator's setting `name` names, or none where it is unset.
pub(crate) fn absolute(name: &str, setting: Option<&str>) -> Result<Option<PathBuf>, String> {
    match setting {
        None | Some("") => Ok(None),
        Some(path) if Path::new(path).is_absolute() => Ok(Some(PathBuf::from(path))),
        Some(_) => Err(format!("{name} must be an absolute path when set")),
    }
}

/// What the plane remembers between two looks: the file it saw last and what
/// came of it, and which repositories it could not judge by that.
#[derive(Debug)]
pub struct Seen {
    file: Option<(String, Option<&'static str>)>,
    failed: Failed,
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
    /// could not be judged is left for so long, and longer each time after, and
    /// a round takes no longer than that before it lets the next look have its
    /// turn.
    #[must_use]
    pub fn paced(at_once: i64, again: Duration, round: Duration) -> Self {
        Self {
            file: None,
            failed: Failed::new(),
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
                Found::Other(Ok(feed)) => store.take_feed(feed).await.map(|taken| {
                    if matches!(taken, Taken::New { .. }) {
                        // What could not be judged by the one before may be by this one, and does not wait for it.
                        seen.failed.clear();
                    }
                    said(&taken)
                }),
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
    let begun = Instant::now();
    let mut round = Round {
        judged: 0,
        more: false,
    };
    let (aside, most) = (aside(&mut seen.failed, seen.again), seen.at_once);
    let mut failed = false;
    let due = match store.to_judge(aside, most).await {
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
        match store.judge(&asset, &mint_correlation_id()).await {
            Ok(Some(one)) => {
                round.judged = round.judged.saturating_add(1);
                seen.failed.remove(&asset);
                let (begun, ended) = (one.begun, one.ended);
                if begun > 0 || ended > 0 {
                    tracing::info!(begun, ended, "a repository was judged by advisories");
                }
            }
            // Judged by another plane, or no longer due.
            Ok(None) => {
                seen.failed.remove(&asset);
            }
            Err(error @ (StoreError::Migrating | StoreError::Schema(_))) => {
                tracing::warn!(?error, "nothing is judged on another schema");
                return round;
            }
            Err(error) => {
                tracing::warn!(?error, asset, "a repository could not be judged");
                fails(&mut seen.failed, asset);
                failed = true;
            }
        }
    }
    // Where none of a full list was got through, another plane is at it.
    round.more = listed >= most && (round.judged > 0 || failed);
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

/// The file as an operator makes it: a name, a date and the advisories; or, in
/// the place of those, the fields that say where they are from.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Stated {
    feed: String,
    as_of: String,
    #[serde(default, deserialize_with = "there")]
    advisories: Option<Vec<Record>>,
    #[serde(default, deserialize_with = "there")]
    schema: Option<String>,
    #[serde(default, deserialize_with = "there")]
    made_at: Option<String>,
    #[serde(default, deserialize_with = "there")]
    list: Option<String>,
    #[serde(default, deserialize_with = "there")]
    cut: Option<i32>,
    #[serde(default, deserialize_with = "there")]
    sources: Option<Vec<Part>>,
}

/// What it has of one source: its id, what was left out of every record
/// because nothing here reads it, what was read of it, its advisories, the
/// packages that those are all of, and the packages that they are some of.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Part {
    id: String,
    without: Vec<String>,
    snapshots: Vec<Snapshot>,
    covers: Vec<Covered>,
    partly: Vec<Covered>,
    advisories: Vec<Record>,
    /// The records that its list has and its archives do not have as they are
    /// listed, by their ids: of when the text is that is there, or `null` where
    /// nothing is. Left out where there is none.
    #[serde(default)]
    lacks: BTreeMap<String, Option<String>>,
}

/// Packages of an ecosystem, each with how much of a feed it takes; or all of
/// the ecosystem.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Covered {
    ecosystem: String,
    #[serde(default, deserialize_with = "there")]
    packages: Option<BTreeMap<String, i32>>,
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

/// Whether these bytes are digits as SHA-256 and the id of a list are written.
fn is_hex(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && is_hex(text)
}

/// Whether it is written as the id of a list is, which is a UUID.
pub(crate) fn is_list(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let lengths: Vec<usize> = parts.iter().map(|one| one.len()).collect();
    lengths == [8, 4, 4, 4, 12] && parts.iter().all(|one| is_hex(one))
}

/// These records as advisories. One that is none, or is there twice, and none
/// of them is taken: what is missing would be missing from every judgement.
/// Where they are said to be all of a package, one that is compared with no
/// package has no place among them: it may be about that one, which would pass.
fn advisories(
    records: Vec<Record>,
    of_source: bool,
    ids: &mut HashSet<String>,
) -> Result<Vec<(Advisory, String)>, String> {
    let mut all = Vec::with_capacity(records.len());
    for (place, record) in records.into_iter().enumerate() {
        if of_source && record.vague {
            return Err(format!(
                "its record {place} does not say which packages it is about"
            ));
        }
        let one = record
            .advisory
            .filter(|(one, _)| ids.insert(one.id.clone()));
        all.push(
            one.ok_or_else(|| format!("its record {place} is not an advisory, or is there twice"))?,
        );
    }
    Ok(all)
}

/// What it has of a source, or why that does not hold together: it covers a
/// package only by a snapshot that has all that there was.
fn source(part: Part, ids: &mut HashSet<String>) -> Result<Source, String> {
    let id = part.id;
    let word = (1..=LONGEST_SOURCE).contains(&id.len())
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !word || part.without.iter().any(|one| READ.contains(&&**one)) {
        return Err(format!(
            "{id:?} is no id of a source, or it leaves out what is read here"
        ));
    }
    let mut read = HashMap::new();
    for one in &part.snapshots {
        let sound = advisory::covers(&one.ecosystem)
            && instant(&one.as_of).is_some()
            && is_digest(&one.sha256)
            && one.index.as_deref().map_or(!one.complete, is_digest);
        if !sound || read.insert(one.ecosystem.clone(), one.complete).is_some() {
            return Err(format!(
                "what it says of {id}'s {:?} does not hold together",
                one.ecosystem
            ));
        }
    }
    let mut covers = BTreeMap::new();
    for (complete, all) in [(true, part.covers), (false, part.partly)] {
        for one in all {
            let of = one.ecosystem;
            if read.get(&of).is_none_or(|had_all| complete && !had_all) {
                return Err(format!(
                    "it covers packages of {of:?} by no snapshot of {id} that would have them"
                ));
            }
            let names = match (one.packages, one.all) {
                (None, Some(true)) => vec![(Some(WHOLE.to_owned()), 0)],
                (Some(names), None) => names
                    .into_iter()
                    .map(|(name, shares)| {
                        let key = package_key(&of, &name).filter(|key| key != WHOLE);
                        (key.filter(|_| shares >= 0), shares)
                    })
                    .collect(),
                _ => return Err(format!("it covers neither all of {of} nor any of it")),
            };
            for (name, shares) in names {
                let has = Covers { complete, shares };
                let new = name.is_some_and(|name| covers.insert((of.clone(), name), has).is_none());
                if !new {
                    return Err(format!(
                        "a name that it covers of {of} is no package, or is there twice"
                    ));
                }
            }
        }
    }
    let mut lacks = part.lacks.iter();
    let sound = lacks.all(|(one, at)| {
        advisory::is_id(one) && at.as_deref().is_none_or(|at| instant(at).is_some())
    });
    if !sound || part.lacks.len() > MOST_LACKED {
        return Err(format!(
            "what it says that {id} lacks is not as a feed has it"
        ));
    }
    Ok(Source {
        advisories: advisories(part.advisories, true, ids)?,
        id,
        snapshots: part.snapshots,
        covers,
        lacks: part.lacks,
    })
}

/// Where it is from and what it was made for, or why what it says of that does
/// not hold together. It is of the oldest date that what it covers something
/// by is of, or that anything in it is where it covers nothing.
fn provenance(
    [as_of, made_at]: [&str; 2],
    (list, cut): (Option<String>, Option<i32>),
    parts: Vec<Part>,
) -> Result<Provenance, String> {
    if list.as_deref().is_some_and(|list| !is_list(list))
        || cut.is_some_and(|cut| cut < 1 || list.is_none())
    {
        return Err("it says for which list it was made in no way that is known".to_owned());
    }
    let (mut ids, mut words) = (HashSet::new(), HashSet::new());
    let mut sources = Vec::with_capacity(parts.len());
    for part in parts {
        let one = source(part, &mut ids)?;
        if !words.insert(one.id.clone()) {
            return Err(format!("{} is there twice", one.id));
        }
        sources.push(one);
    }
    let at = |text: &str| instant(text).and_then(codec::rfc3339_micros);
    let dated = |by_all: bool| {
        let read = sources.iter().flat_map(|one| &one.snapshots);
        let read = read.filter(|one| one.complete || by_all);
        read.filter_map(|one| at(&one.as_of)).min()
    };
    let (of, made) = (at(as_of), at(made_at));
    if of.is_none() || of != dated(false).or_else(|| dated(true)) || of > made {
        return Err("its dates do not hold together".to_owned());
    }
    Ok(Provenance {
        made_at: made_at.to_owned(),
        list,
        cut,
        sources,
    })
}

/// What the file states, or why it is not taken.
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
    let parts = || stated.sources.iter().flatten();
    // A package is one, however many sources have something of it.
    let covered = parts().flat_map(|one| one.covers.iter().chain(&one.partly));
    let covered: HashSet<(&str, &str)> = covered
        .flat_map(|one| {
            let each = one.packages.iter().flat_map(BTreeMap::keys);
            let all = one.all.map(|_| WHOLE);
            each.map(String::as_str)
                .chain(all)
                .map(|package| (one.ecosystem.as_str(), package))
        })
        .collect();
    let held = parts()
        .map(|one| one.advisories.len())
        .chain(stated.advisories.iter().map(Vec::len))
        .fold(0, usize::saturating_add);
    if held > MOST || covered.len() > MOST_COVERED {
        return Err("feed_too_large");
    }
    let of = (stated.list, stated.cut);
    let read = match (
        stated.schema.as_deref(),
        stated.made_at,
        stated.sources,
        stated.advisories,
    ) {
        (None, None, None, Some(records)) if of == (None, None) => {
            advisories(records, false, &mut HashSet::new()).map(|all| (all, None))
        }
        (Some(SCHEMA), Some(made_at), Some(parts), None) => {
            provenance([&as_of, &made_at], of, parts).map(|from| (Vec::new(), Some(from)))
        }
        _ => Err("it is of no form that is read here: make it again".to_owned()),
    };
    let (advisories, provenance) = read.map_err(|why| {
        tracing::warn!(why, "the advisory feed was not read");
        unreadable
    })?;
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
    use nv_authority_pg::advisories::Feed;
    use serde_json::{Value, json};

    use super::{MOST_LACKED, configured, file, parse};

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

    const DAY: &str = "2026-12-24T00:00:00Z";

    /// What was read of an ecosystem, whole or not.
    fn snapshot(ecosystem: &str, as_of: &str, complete: bool) -> Value {
        json!({ "ecosystem": ecosystem, "asOf": as_of, "sha256": "a".repeat(64), "bytes": 7, "records": 3, "leftOut": 0,
                "index": complete.then(|| "c".repeat(64)), "complete": complete, "absent": 0 })
    }

    /// A feed of two sources: of one ecosystem the first has all, of another
    /// what a day before had, and of a third what there was without a list. The
    /// second never has all.
    fn whole() -> Value {
        let of_osv = [
            snapshot("npm", DAY, true),
            snapshot("pypi", "2026-12-23T00:00:00Z", true),
            snapshot("go", "2026-12-20T00:00:00Z", false),
        ];
        json!({
            "schema": "nebulavisory.advisory-feed/3", "feed": "A feed", "asOf": "2026-12-23T00:00:00Z", "madeAt": "2026-12-24T06:00:00.5Z",
            "list": "1b4e28ba-2fa1-41d2-883f-0016d3cca427", "cut": 7,
            "sources": [
                { "id": "osv", "without": ["details"], "snapshots": of_osv,
                  "covers": [{ "ecosystem": "npm", "packages": { "Lodash": 2, "minimist": 0 } }, { "ecosystem": "pypi", "all": true }],
                  "partly": [{ "ecosystem": "npm", "packages": { "node": 1 } }, { "ecosystem": "go", "packages": { "example.test/a": 0 } }],
                  "advisories": [] },
                { "id": "nodejs", "without": [], "snapshots": [snapshot("npm", DAY, false)], "covers": [],
                  "partly": [{ "ecosystem": "npm", "packages": { "node": 1 } }], "advisories": [] },
            ],
        })
    }

    fn with(place: &str, value: Value) -> Value {
        let mut feed = whole();
        let (at, key) = place.rsplit_once('/').unwrap_or_default();
        if let Some(Value::Object(fields)) = feed.pointer_mut(at) {
            fields.insert(key.to_owned(), value);
        }
        feed
    }

    fn read(feed: &Value) -> Result<Feed, &'static str> {
        parse(feed.to_string().as_bytes(), String::new())
    }

    /// What it says of each source: whether it has all of a package, and how
    /// much of a feed that takes.
    #[test]
    fn a_feed_says_of_each_source_what_it_has() -> Result<(), &'static str> {
        let says = read(&whole())?.provenance;
        let says = says.ok_or("it says where it is from")?;
        assert_eq!((says.list.is_some(), says.cut), (true, Some(7)));
        let covers = |place: usize| -> Vec<(String, bool, i32)> {
            let one = says.sources.get(place).map(|one| &one.covers);
            let all = one
                .into_iter()
                .flatten()
                .map(|((of, name), has)| (format!("{of}/{name}"), has.complete, has.shares));
            all.collect()
        };
        let osv = [
            ("go/example.test/a", false, 0),
            ("npm/lodash", true, 2),
            ("npm/minimist", true, 0),
            ("npm/node", false, 1),
            ("pypi/*", true, 0),
        ];
        assert_eq!(
            covers(0),
            osv.map(|(name, all, takes)| (name.to_owned(), all, takes))
        );
        assert_eq!(covers(1), [("npm/node".to_owned(), false, 1)]);

        // Of no list it speaks to everybody of what it has whole, and to nobody of the rest.
        let mut of_none = whole();
        if let Value::Object(fields) = &mut of_none {
            fields.remove("list");
            fields.remove("cut");
        }
        assert!(read(&of_none).is_ok());
        // Where nothing is whole it is of the oldest there is.
        let mut parts = with("/asOf", "2026-12-20T00:00:00Z".into());
        for (at, says) in [
            ("/sources/0/snapshots/0/complete", json!(false)),
            ("/sources/0/snapshots/1/complete", json!(false)),
            ("/sources/0/covers", json!([])),
        ] {
            *parts.pointer_mut(at).ok_or(at)? = says;
        }
        assert!(read(&parts).is_ok());
        let first = format!(r#"{{"feed":"A feed","asOf":"{DAY}","advisories":[]}}"#);
        let first = parse(first.as_bytes(), String::new());
        assert_eq!(first.map(|feed| feed.provenance), Ok(None));
        Ok(())
    }

    /// It is closed as the first form is, at every level: whatever is left out,
    /// or is there and is not known, refuses the whole of it.
    #[test]
    #[allow(clippy::too_many_lines)] // a row for each way to be wrong
    fn a_feed_that_says_what_it_covers_says_all_of_it_or_is_refused() {
        let lacking = |many: usize| -> Value {
            let each = (0..many).map(|n| (format!("GHSA-made-made-{n:05}"), Value::Null));
            Value::Object(each.collect())
        };
        assert!(read(&with("/sources/0/lacks", lacking(MOST_LACKED))).is_ok());
        let earlier = json!({ "GHSA-made-0001": DAY, "GHSA-made-0002": null });
        let says = read(&with("/sources/0/lacks", earlier)).map(|feed| feed.provenance);
        let first = says
            .ok()
            .flatten()
            .and_then(|one| one.sources.into_iter().next());
        let of_when = first.map(|one| one.lacks.into_values().collect::<Vec<_>>());
        assert_eq!(of_when, Some(vec![Some(DAY.to_owned()), None]));
        let one = json!([{ "id": "GHSA-made-0001", "modified": DAY, "affected": [] }]);
        let mut in_both = with("/sources/0/advisories", one.clone());
        in_both
            .pointer_mut("/sources/1/advisories")
            .into_iter()
            .for_each(|all| *all = one.clone());
        for (what, feed) in [
            ("an unknown field", with("/coverage", json!([]))),
            (
                "the form before it",
                with("/schema", "nebulavisory.advisory-feed/2".into()),
            ),
            (
                "one after it",
                with("/schema", "nebulavisory.advisory-feed/4".into()),
            ),
            ("a null", with("/sources", Value::Null)),
            ("a schema that is null", with("/schema", Value::Null)),
            ("a list that is null", with("/list", Value::Null)),
            (
                "a list by another name",
                with("/list", "the last one".into()),
            ),
            (
                "a list in capitals",
                with("/list", "1B4E28BA-2FA1-41D2-883F-0016D3CCA427".into()),
            ),
            ("cut before the first", with("/cut", 0.into())),
            (
                "made before it is as of",
                with("/madeAt", "2026-12-22T23:59:59Z".into()),
            ),
            ("made at no instant", with("/madeAt", "today".into())),
            (
                "newer than the oldest that is whole",
                with("/asOf", DAY.into()),
            ),
            (
                "older than it",
                with("/asOf", "2026-12-20T00:00:00Z".into()),
            ),
            ("advisories of no source", with("/advisories", json!([]))),
            ("one advisory of two sources", in_both),
            ("a source with no word", with("/sources/0/id", "".into())),
            (
                "a source that is no plain word",
                with("/sources/0/id", "OSV dev".into()),
            ),
            ("a source twice", with("/sources/1/id", "osv".into())),
            (
                "a field of the source",
                with("/sources/0/url", "https://example.test".into()),
            ),
            (
                "what is read left out",
                with("/sources/0/without", json!(["affected"])),
            ),
            (
                "lacked, and there as of no instant",
                with("/sources/0/lacks", json!({ "GHSA-made-0001": "before" })),
            ),
            (
                "lacked, and not said whether anything is there",
                with("/sources/0/lacks", json!(["GHSA-made-0001"])),
            ),
            (
                "lacked by an id that is none",
                with("/sources/0/lacks", json!({ "made 1": null })),
            ),
            (
                "more lacked than is kept",
                with("/sources/0/lacks", lacking(MOST_LACKED + 1)),
            ),
            (
                "what the last feed had",
                with("/sources/0/lost", json!({ "GHSA-made-0001": DAY })),
            ),
            (
                "one ecosystem twice",
                with("/sources/0/snapshots/1/ecosystem", "npm".into()),
            ),
            (
                "an ecosystem that is not read",
                with("/sources/0/snapshots/2/ecosystem", "debian".into()),
            ),
            (
                "a snapshot of no instant",
                with("/sources/0/snapshots/2/asOf", "2026-12-20".into()),
            ),
            (
                "a digest that is none",
                with("/sources/0/snapshots/0/sha256", "A".repeat(64).into()),
            ),
            (
                "a list's digest that is none",
                with("/sources/0/snapshots/0/index", "c".into()),
            ),
            (
                "whole by no list",
                with("/sources/0/snapshots/0/index", Value::Null),
            ),
            (
                "fewer than none",
                with("/sources/0/snapshots/0/records", (-1).into()),
            ),
            (
                "a snapshot's own field",
                with("/sources/0/snapshots/0/url", "x".into()),
            ),
            (
                "covered by what is not whole",
                with("/sources/0/covers/1/ecosystem", "go".into()),
            ),
            (
                "covered and made of nothing",
                with("/sources/0/covers/1/ecosystem", "cargo".into()),
            ),
            (
                "some of what nothing was read of",
                with("/sources/0/partly/1/ecosystem", "cargo".into()),
            ),
            (
                "neither all nor any",
                with("/sources/0/covers/1/all", false.into()),
            ),
            (
                "both",
                with("/sources/0/covers/1/packages", json!({ "idna": 0 })),
            ),
            (
                "all by another name",
                with(
                    "/sources/0/covers/0/packages",
                    json!({ "lodash": 0, "*": 0 }),
                ),
            ),
            (
                "a name that is none",
                with("/sources/0/covers/0/packages", json!({ "": 0 })),
            ),
            (
                "one that takes less than nothing",
                with("/sources/0/covers/0/packages", json!({ "lodash": -1 })),
            ),
            (
                "names in the form before it",
                with("/sources/0/covers/0/packages", json!(["lodash"])),
            ),
            (
                "all and some of one package",
                with("/sources/0/partly/0/packages", json!({ "LODASH": 0 })),
            ),
        ] {
            assert_eq!(read(&feed).map(|_| ()), Err("feed_unreadable"), "{what}");
        }
        // Without its list it cannot say where that ended.
        let without = |at: &str, key: &str| {
            let mut feed = whole();
            if let Some(Value::Object(fields)) = feed.pointer_mut(at) {
                fields.remove(key);
            }
            feed
        };
        let own = ["schema", "madeAt", "sources", "list"].map(|key| ("", key));
        let of_source = [
            "id",
            "without",
            "snapshots",
            "covers",
            "partly",
            "advisories",
        ];
        let of_snapshot = [
            "asOf", "sha256", "records", "leftOut", "index", "complete", "absent",
        ];
        let of_source = of_source.map(|key| ("/sources/0", key));
        let of_snapshot = of_snapshot.map(|key| ("/sources/0/snapshots/0", key));
        for (at, key) in own.into_iter().chain(of_source).chain(of_snapshot) {
            let read = read(&without(at, key)).map(|_| ());
            assert_eq!(read, Err("feed_unreadable"), "without {at}/{key}");
        }
        // Beside these are all of PyPI, one of Go, and the runtime, which both sources have and which is one package.
        for (named, came) in [
            (49_997, Ok(())),
            (49_998, Err("feed_too_large")),
            (50_001, Err("feed_too_large")),
        ] {
            let many: std::collections::HashMap<String, i32> =
                (0..named).map(|n| (format!("p{n}"), 0)).collect();
            let many = with("/sources/0/covers/0/packages", json!(many));
            assert_eq!(read(&many).map(|_| ()), came, "{named}");
        }
        // So many are too many whichever source has them.
        let half = |of: usize| {
            (0..5_001).map(move |n| json!({ "id": format!("GHSA-{of}-{n:04}"), "modified": DAY, "affected": [] }))
        };
        let mut many = with("/sources/0/advisories", half(0).collect());
        assert!(read(&many).is_ok());
        many.pointer_mut("/sources/1/advisories")
            .into_iter()
            .for_each(|all| *all = half(1).collect());
        assert_eq!(read(&many).map(|_| ()), Err("feed_too_large"));
    }

    /// Where a feed says what it has of a source, a record that is compared
    /// with no package would leave one a pass: one about all of an ecosystem,
    /// or one that does not say what it is about.
    #[test]
    fn a_record_that_is_compared_with_no_package_has_no_place_in_a_feed_that_covers_any() {
        let read = |affected: &Value, says: bool| {
            let record = json!([{ "id": "GHSA-made-0001", "modified": "2026-12-01T00:00:00Z", "affected": affected }]);
            let feed = if says {
                with("/sources/0/advisories", record)
            } else {
                json!({ "feed": "A feed", "asOf": DAY, "advisories": record })
            };
            read(&feed).map(|feed| {
                let sources = feed.provenance.iter().flat_map(|one| &one.sources);
                let of_sources = sources.map(|one| one.advisories.len());
                of_sources.sum::<usize>().max(feed.advisories.len())
            })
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
