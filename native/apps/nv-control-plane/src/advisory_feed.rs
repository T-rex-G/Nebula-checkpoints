//! The operator's own feed of advisories (NX-7, ADR-125): one local file, read
//! again when it changes, and every connected repository's inventory judged by
//! it again without its code being read.
//!
//! The file is `{"feed": …, "asOf": …, "advisories": […]}`, each advisory a
//! record in the OSV schema. The plane reads it and asks nobody anything: how
//! it comes to be there, and from whom, is the operator's. It is taken whole or
//! not at all, and why one was not is kept beside what was taken last
//! (`nv_authority_pg::advisories`), where the owners of repositories see it.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_authority_pg::StoreError;
use nv_authority_pg::advisories::{Feed, LONGEST_RECORD, Taken};
use nv_authority_pg::assets::AssetStore;
use nv_github::codec;
use nv_manifests::advisory::{Advisory, instant};
use serde::Deserialize;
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
const LARGEST: u64 = 8 << 20;
const MOST: usize = 10_000;
/// The longest name a feed may have.
const LONGEST_NAME: usize = 80;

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

/// The file as an operator makes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Stated {
    feed: String,
    as_of: String,
    advisories: Vec<Record>,
}

/// One of its records as it is kept, or none when it is not an advisory: read
/// as the file is, so that no more than one is held as JSON.
struct Record(Option<(Advisory, String)>);

impl<'de> Deserialize<'de> for Record {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let record = Value::deserialize(from)?;
        let text = record.to_string();
        Ok(Self(
            Advisory::read(&record)
                .filter(|_| text.len() <= LONGEST_RECORD)
                .map(|advisory| (advisory.without_versions(), text)),
        ))
    }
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
    if stated.advisories.len() > MOST {
        return Err("feed_too_large");
    }
    let (mut ids, mut advisories) = (HashSet::new(), Vec::new());
    for (place, Record(read)) in stated.advisories.into_iter().enumerate() {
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
    })
}

#[cfg(test)]
mod tests {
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
}
