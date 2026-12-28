//! Node's own list of its releases as a source of advisories (NX-9, ADR-125).
//!
//! `https://nodejs.org/dist/index.json` has every release of the runtime, and
//! says of each whether it is a security release. One that is mends something of
//! its line, so whoever runs an earlier release of that line lacks it: that is
//! told, as an advisory that names those releases. In which release there was
//! first something to mend the list does not say. So each of them may be
//! affected, and none is said to be.
//!
//! **Its silence is no answer.** 26.15.1, of 17 December 2026, mended
//! CVE-2026-143945 and is not marked, since what it mended was understood only
//! after it was out. The project's own notices tell of that one, in prose. So
//! nothing is ever said to be covered by this list, and a runtime that it names
//! nothing of is still one of which nothing is known.
//!
//! An operator hands in a copy of it. Nothing here fetches one.

use std::collections::HashSet;

use nv_authority_pg::advisories::Snapshot;
use nv_github::codec;
use nv_manifests::advisory::{BEGINS_UNKNOWN, instant};
use serde::Deserialize;
use serde_json::{Value, json};

/// The id of this source, and the package that the runtime goes by.
pub(crate) const SOURCE: &str = "nodejs";
pub(crate) const PACKAGE: (&str, &str) = ("npm", "node");
/// The largest list that is read, and the most releases in one.
pub(crate) const LARGEST: u64 = 16 << 20;
const MOST: usize = 20_000;
/// How far a release may be dated after the day that the copy is said to be of:
/// the list has days, and not hours.
const DAY: i64 = 86_400_000_000;

/// What is read of a release. The list says more of each, of no use here.
#[derive(Deserialize)]
struct Release {
    version: String,
    date: String,
    security: bool,
}

/// What a copy of the list comes to.
#[derive(Debug, PartialEq)]
pub(crate) struct Releases {
    pub snapshot: Snapshot,
    /// An advisory for each security release, with the microsecond of its day.
    pub records: Vec<(i64, Value)>,
}

/// The line of a release: its first number, and before the first line of that
/// kind its first two. And whether it is the trial of a release to come.
fn line(version: &str) -> Option<(String, String, bool)> {
    let version = version.strip_prefix('v')?;
    let (release, trial) = match version.split_once('-') {
        Some((release, trial)) => (release, !trial.is_empty()),
        None => (version, false),
    };
    let is_number = |part: &str| {
        (1..=9).contains(&part.len())
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    };
    let numbers: Vec<&str> = release.split('.').collect();
    let [major, minor, patch] = numbers.as_slice() else {
        return None;
    };
    if ![major, minor, patch].iter().all(|part| is_number(part)) {
        return None;
    }
    let line = if *major == "0" {
        format!("0.{minor}")
    } else {
        (*major).to_owned()
    };
    let begins = if *major == "0" {
        format!("0.{minor}.0")
    } else {
        format!("{major}.0.0")
    };
    Some((line, begins, trial))
}

/// Reads a copy of the list that is said to be of this instant, whole or not at
/// all, and says why where it is none.
pub(crate) fn read(bytes: &[u8], as_of: &str) -> Result<Releases, String> {
    let unread = "it is no list of Node's releases";
    let releases: Vec<Release> =
        serde_json::from_slice(bytes).map_err(|error| format!("{unread}: {error}"))?;
    if releases.is_empty() || releases.len() > MOST {
        return Err(format!("{unread}: it has {} of them", releases.len()));
    }
    let of = codec::rfc3339_micros(as_of).ok_or("it is of no known instant")?;
    let (mut seen, mut records) = (HashSet::new(), Vec::new());
    for one in &releases {
        let version = one.version.as_str();
        let day = format!("{}T00:00:00Z", one.date);
        let at = instant(&day).and_then(codec::rfc3339_micros);
        let (Some((line, begins, trial)), Some(at)) = (line(version), at) else {
            return Err(format!("{unread}: {version:?} of {:?} is none", one.date));
        };
        if !seen.insert(version) {
            return Err(format!("{unread}: {version} is there twice"));
        }
        if at > of.saturating_add(DAY) {
            return Err(format!(
                "it has a release of {}, and is said to be of {as_of}",
                one.date
            ));
        }
        // A trial names no line that anybody is held to, and what it mended is of the trials before it.
        if !one.security || trial {
            continue;
        }
        let number = version.trim_start_matches('v');
        let (field, unknown) = BEGINS_UNKNOWN;
        records.push((
            at,
            json!({
                "id": format!("NODEJS-{version}"), "modified": day,
                "summary": format!("Node.js {number} is a security release. No earlier release of {line} has what it fixed."),
                "affected": [{
                    "package": { "ecosystem": "npm", "name": PACKAGE.1 },
                    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": format!("{begins}-0") }, { "fixed": number }] }],
                    "database_specific": { field: unknown },
                }],
            }),
        ));
    }
    Ok(Releases {
        snapshot: Snapshot {
            ecosystem: PACKAGE.0.to_owned(),
            as_of: as_of.to_owned(),
            sha256: codec::sha256_hex(bytes),
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            records: u64::try_from(releases.len()).unwrap_or(u64::MAX),
            left_out: 0,
            index: None,
            complete: false,
            absent: 0,
        },
        records,
    })
}

#[cfg(test)]
mod tests {
    use nv_manifests::advisory::{Advisory, Answer, Stated, Unsure};
    use serde_json::{Value, json};

    use super::{Releases, read};

    const AS_OF: &str = "2026-12-20T00:00:00Z";

    fn release(version: &str, date: &str, security: bool) -> Value {
        json!({ "version": version, "date": date, "files": ["src"], "lts": false, "security": security })
    }

    fn of(releases: &[Value]) -> Result<Releases, String> {
        read(json!(releases).to_string().as_bytes(), AS_OF)
    }

    /// The versions among these that a list's advisories name, and by which: each may be affected, since nobody says in
    /// which release what was mended began.
    fn named(read: &Releases, versions: &[&str]) -> Vec<Vec<String>> {
        let advisories: Vec<Advisory> = read
            .records
            .iter()
            .filter_map(|(_, record)| Advisory::read(record))
            .collect();
        assert_eq!(advisories.len(), read.records.len(), "each is an advisory");
        let by = |version: &&str| {
            let stated = Stated::read("npm", "node", version, true);
            let all = advisories.iter();
            let all = all.filter(|one| match one.judge(&stated) {
                Answer::NotAffected => false,
                answer => {
                    assert_eq!(answer, Answer::MayBe(Unsure::Begins), "{version}");
                    true
                }
            });
            all.map(|one| one.id.clone()).collect()
        };
        versions.iter().map(by).collect()
    }

    /// Whoever runs an earlier release of a line lacks what each later security release of it mended.
    #[test]
    fn a_security_release_names_what_came_before_it_in_its_line() -> Result<(), String> {
        let read = of(&[
            release("v26.15.1", "2026-12-17", false),
            release("v26.15.0", "2026-12-07", true),
            release("v26.14.0", "2026-11-30", false),
            release("v26.13.1", "2026-11-10", true),
            release("v24.24.0", "2026-12-07", true),
            release("v0.12.15", "2016-06-23", true),
        ])?;
        assert_eq!(
            named(
                &read,
                &[
                    "26.13.0", "26.14.0", "26.15.0", "24.23.0", "25.9.0", "0.12.14", "0.10.46"
                ]
            ),
            [
                vec!["NODEJS-v26.15.0", "NODEJS-v26.13.1"],
                vec!["NODEJS-v26.15.0"],
                vec![],
                vec!["NODEJS-v24.24.0"],
                vec![],
                vec!["NODEJS-v0.12.15"],
                vec![],
            ]
        );
        assert!(
            !read.snapshot.complete,
            "what it does not name is not known"
        );
        assert_eq!((read.snapshot.records, read.snapshot.index), (6, None));
        Ok(())
    }

    /// What came of a release that was not marked is not made up here: 26.15.0 is named by nothing.
    #[test]
    fn a_release_that_is_not_marked_is_told_of_nothing() -> Result<(), String> {
        let read = of(&[
            release("v26.15.1", "2026-12-17", false),
            release("v27.0.0-alpha.0.4.0", "2026-12-17", true),
        ])?;
        assert_eq!(read.records, []);
        Ok(())
    }

    #[test]
    fn a_list_is_read_whole_or_not_at_all() {
        let one = release("v26.15.0", "2026-12-07", true);
        for (what, releases) in [
            ("none", vec![]),
            ("no version", vec![release("26.15.0", "2026-12-07", true)]),
            (
                "too few numbers",
                vec![release("v26.15", "2026-12-07", true)],
            ),
            (
                "a number padded",
                vec![release("v26.015.0", "2026-12-07", true)],
            ),
            ("no day", vec![release("v26.15.0", "2026-02-30", true)]),
            ("one twice", vec![one.clone(), one.clone()]),
            (
                "after the copy",
                vec![release("v26.15.0", "2026-12-22", true)],
            ),
            (
                "not marked either way",
                vec![json!({ "version": "v26.15.0", "date": "2026-12-07" })],
            ),
        ] {
            assert!(of(&releases).is_err(), "{what}");
        }
        assert!(read(b"<html>", AS_OF).is_err());
        assert!(of(&[one]).is_ok());
    }
}
