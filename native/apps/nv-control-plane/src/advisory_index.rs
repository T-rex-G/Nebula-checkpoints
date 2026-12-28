//! A source's own list of its records, by which an archive of them is found to
//! be all that the source had (NX-9, ADR-125).
//!
//! OSV.dev publishes one beside each archive, `modified_id.csv`: a line for
//! each record of the ecosystem, `<when it was last changed>,<its id>`, the
//! latest first (<https://google.github.io/osv.dev/data/>). An archive that lost
//! something says nothing of it, and a feed's silence is an answer. So each
//! record that is listed has to be in the archive, no older than it is listed,
//! and each that is in the archive has to be listed. The archive is whole up to
//! just before the oldest change that it lacks. By a list that does not have
//! all that the archive has, nothing is known.
//!
//! The list has when a record was changed last, and not since when it is there.
//! One of which the archive has nothing, and that was changed since, is so
//! either new or old and lost. How many those are is told apart, and which
//! ([`crate::advisory_import`]): whoever was told of one knows that it is not
//! new.
//!
//! What both lost alike neither of them tells: how many records the last feed
//! was made from does.

use std::collections::HashMap;
use std::io::Read;

use nv_github::codec;
use nv_manifests::advisory::instant;

/// The largest list that is read, the most records in one, and the longest id.
const LARGEST: u64 = 96 << 20;
const MOST: usize = 1_500_000;
const LONGEST: usize = 128;
/// Dates are compared by the second: a record and the list may write the same
/// instant with another fraction.
const SECOND: i64 = 1_000_000;

/// The list, less what an archive was found to have of it.
#[derive(Debug, Default)]
pub(crate) struct Index {
    /// Each record that was not met yet, and the second that it was changed in.
    listed: HashMap<Box<str>, i64>,
    /// Those that the archive has as they were before a change that is listed,
    /// each with the second of that change.
    older: Vec<(Box<str>, i64)>,
    /// The latest change that is listed.
    latest: i64,
    lacking: u64,
    oldest: Option<(i64, String)>,
    unlisted: u64,
    one_unlisted: Option<String>,
}

/// What comparing an archive with its list came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Compared {
    /// How many records are listed and not in the archive as they were last
    /// changed; and the oldest of those changes, in microseconds, with its record.
    pub lacking: u64,
    pub oldest: Option<(i64, String)>,
    /// Of how many of those the archive has nothing at all.
    pub absent: u64,
    /// How many are in the archive and not listed, though they are no younger
    /// than the list, and the first that was met.
    pub unlisted: u64,
    pub one_unlisted: Option<String>,
}

impl Index {
    /// Reads a list, whole or not at all: a line that is cut short, or that is
    /// not where its date has it be, is no list that is known.
    pub(crate) fn read(from: impl Read) -> Result<Self, String> {
        let mut bytes = Vec::new();
        from.take(LARGEST.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| format!("it cannot be read: {error}"))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > LARGEST {
            return Err(format!("it is larger than {LARGEST} bytes"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "it is no text")?;
        let (mut index, mut before) = (Self::default(), i64::MAX);
        for (place, line) in text.lines().enumerate() {
            let place = place.saturating_add(1);
            let (at, id) = entry(line)
                .ok_or_else(|| format!("its line {place} is not a date and the id of a record"))?;
            if at > before {
                return Err(format!("its line {place} is later than the one before it"));
            }
            if index.listed.len() == MOST {
                return Err(format!("it lists more than {MOST} records"));
            }
            if index.listed.insert(id.into(), at).is_some() {
                return Err(format!("it lists {id} twice"));
            }
            if place == 1 {
                index.latest = at;
            }
            before = at;
        }
        if index.listed.is_empty() {
            return Err("it lists nothing".to_owned());
        }
        Ok(index)
    }

    /// The latest change that is listed, in microseconds.
    pub(crate) const fn latest(&self) -> i64 {
        self.latest.saturating_mul(SECOND)
    }

    /// Takes note of a record that the archive has, changed at that
    /// microsecond. One whose date cannot be read is there all the same.
    pub(crate) fn has(&mut self, id: &str, changed: Option<i64>) {
        let changed = changed.map(|at| at.div_euclid(SECOND));
        match self.listed.remove(id) {
            Some(at) if changed.is_some_and(|changed| changed < at) => {
                self.lacks(at, id);
                self.older.push((id.into(), at));
            }
            Some(_) => {}
            // One that came after the list was made is younger than all that it has.
            None if changed.is_some_and(|changed| changed > self.latest) => {}
            None => {
                self.unlisted = self.unlisted.saturating_add(1);
                self.one_unlisted.get_or_insert_with(|| id.to_owned());
            }
        }
    }

    /// Once every record of the archive was noted, those that it does not have as
    /// they are listed: nothing of them, or an earlier text. Each with the second
    /// of the change that is listed.
    pub(crate) fn lacking(&self) -> impl Iterator<Item = (&str, i64)> {
        let older = self.older.iter().map(|(id, at)| (&**id, *at));
        older.chain(self.listed.iter().map(|(id, at)| (&**id, *at)))
    }

    fn lacks(&mut self, at: i64, id: &str) {
        self.lacking = self.lacking.saturating_add(1);
        let is_older = |(than, one): &(i64, String)| (at, id) < (*than, one.as_str());
        if self.oldest.as_ref().is_none_or(is_older) {
            self.oldest = Some((at, id.to_owned()));
        }
    }

    /// What it comes to, once every record of the archive was noted.
    pub(crate) fn compared(mut self) -> Compared {
        let absent = std::mem::take(&mut self.listed);
        for (id, at) in &absent {
            self.lacks(*at, id);
        }
        Compared {
            absent: u64::try_from(absent.len()).unwrap_or(u64::MAX),
            lacking: self.lacking,
            oldest: self.oldest.map(|(at, id)| (at.saturating_mul(SECOND), id)),
            unlisted: self.unlisted,
            one_unlisted: self.one_unlisted,
        }
    }
}

/// A line's second and id.
fn entry(line: &str) -> Option<(i64, &str)> {
    let (at, id) = line.split_once(',')?;
    let at = codec::rfc3339_micros(instant(at)?)?;
    let plain =
        (1..=LONGEST).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic() && b != b',');
    plain.then_some((at.div_euclid(SECOND), id))
}

#[cfg(test)]
mod tests {
    use super::{Compared, Index, SECOND};
    use nv_github::codec::rfc3339_micros;

    const LIST: &str = "2026-12-20T08:00:00.123456Z,GHSA-c\n2026-12-19T00:00:00Z,GHSA-b\n2026-12-01T00:00:00Z,GHSA-a\n";

    fn at(text: &str) -> Option<i64> {
        rfc3339_micros(text)
    }

    fn compared(list: &str, has: &[(&str, Option<i64>)]) -> Result<Compared, String> {
        let mut index = Index::read(list.as_bytes())?;
        for (id, changed) in has {
            index.has(id, *changed);
        }
        Ok(index.compared())
    }

    /// All there is, as it is listed or changed since, and what is younger than the list.
    #[test]
    fn an_archive_that_has_all_that_is_listed_lacks_nothing() {
        let whole = compared(
            LIST,
            &[
                ("GHSA-a", at("2026-12-01T00:00:00.9Z")),
                ("GHSA-b", at("2026-12-25T00:00:00Z")),
                ("GHSA-c", at("2026-12-20T08:00:00Z")),
                ("GHSA-d", at("2026-12-20T08:00:01Z")),
            ],
        );
        let none = Compared {
            lacking: 0,
            absent: 0,
            oldest: None,
            unlisted: 0,
            one_unlisted: None,
        };
        assert_eq!(whole, Ok(none));
    }

    /// What is missing, and what is there as it was before a change that is
    /// listed, is lacking; the oldest of these is what it is whole up to. Of
    /// one of the two there is nothing at all, which is told apart.
    #[test]
    fn what_an_archive_lost_is_told_by_the_oldest_of_it() -> Result<(), String> {
        let mut index = Index::read(LIST.as_bytes())?;
        index.has("GHSA-c", at("2026-12-18T00:00:00Z"));
        index.has("GHSA-a", None);
        let second = |text: &str| at(text).unwrap_or(0).div_euclid(SECOND);
        let lacking: Vec<(&str, i64)> = index.lacking().collect();
        assert_eq!(
            lacking,
            [
                ("GHSA-c", second("2026-12-20T08:00:00Z")),
                ("GHSA-b", second("2026-12-19T00:00:00Z"))
            ],
            "the one of an earlier text, and the one that is not there"
        );
        let lost = index.compared();
        let oldest = at("2026-12-19T00:00:00Z").map(|at| (at, "GHSA-b".to_owned()));
        let told = (lost.lacking, lost.absent, lost.oldest, lost.unlisted);
        assert_eq!(told, (2, 1, oldest, 0));
        Ok(())
    }

    /// A list that lacks what the archive has says nothing of the rest either.
    #[test]
    fn a_list_that_was_cut_is_told_by_what_it_lacks() {
        let has = [
            ("GHSA-c", at("2026-12-20T08:00:00Z")),
            ("GHSA-b", at("2026-12-19T00:00:00Z")),
            ("GHSA-a", at("2026-12-01T00:00:00Z")),
            ("GHSA-0", None),
        ];
        let cut = LIST
            .lines()
            .take(2)
            .fold(String::new(), |all, one| all + one + "\n");
        let read = compared(&cut, &has).map(|one| (one.lacking, one.unlisted, one.one_unlisted));
        assert_eq!(read, Ok((0, 2, Some("GHSA-a".to_owned()))));
    }

    #[test]
    fn a_list_is_read_whole_or_not_at_all() {
        let first = "2026-12-20T08:00:00Z,GHSA-c\n";
        for (what, list) in [
            ("nothing", String::new()),
            ("a heading", format!("modified,id\n{first}")),
            ("a line cut in its date", format!("{first}2026-12-1")),
            (
                "a line cut before its id",
                format!("{first}2026-12-19T00:00:00Z,"),
            ),
            ("no date", format!("{first}yesterday,GHSA-b\n")),
            (
                "two ids",
                format!("{first}2026-12-19T00:00:00Z,GHSA-b,GHSA-a\n"),
            ),
            ("an empty line", format!("{first}\n")),
            (
                "out of order",
                format!("{first}2026-12-21T00:00:00Z,GHSA-b\n"),
            ),
            (
                "one record twice",
                format!("{first}2026-12-19T00:00:00Z,GHSA-c\n"),
            ),
        ] {
            assert!(Index::read(list.as_bytes()).is_err(), "{what}");
        }
        assert!(Index::read(&[0xff, 0xfe][..]).is_err(), "no text");
        let latest = Index::read(LIST.as_bytes()).map(|one| one.latest());
        assert_eq!(latest.ok(), at("2026-12-20T08:00:00Z"));
        assert_eq!(SECOND, 1_000_000);
    }
}
