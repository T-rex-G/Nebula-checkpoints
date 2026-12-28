//! An advisory in the OSV schema, read for one question (ADR-125): is a
//! package, at the version a repository states, among those it names?
//!
//! The evaluation is the schema's own
//! (<https://ossf.github.io/osv-schema/#evaluation>). What makes it safe to
//! use is the third answer. A version is judged only by an order this crate
//! knows to be its ecosystem's; where it does not, or where a manifest states
//! a range and no lockfile says what it resolves to, the answer is that it may
//! be affected and why that is not known, never that it is not.

use std::cmp::Ordering;

use serde_json::Value;

use crate::name_key;

/// The longest summary kept of a record, and the most other names.
const LONGEST_SUMMARY: usize = 300;
const MOST_ALIASES: usize = 64;
/// The longest name a package may have: no registry here takes a longer one.
const LONGEST_NAME: usize = 256;
/// The longest version that is told of as a fix.
const LONGEST_VERSION: usize = 128;

/// One advisory, as far as it says what is affected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    pub id: String,
    /// The database's own instant of its last change, as it wrote it.
    pub modified: String,
    pub withdrawn: Option<String>,
    /// Other names of the same weakness, a CVE among them.
    pub aliases: Vec<String>,
    pub summary: String,
    /// `critical`, `high`, `moderate` or `low`, where the database says one.
    pub severity: Option<&'static str>,
    pub affected: Vec<Affected>,
}

/// What an advisory says of one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Affected {
    /// The ecosystem, as an inventory names it.
    pub ecosystem: &'static str,
    /// [`name_key`] of the package.
    pub name: String,
    /// The versions it names one by one as they are written, and those of them
    /// whose place is known: both in order, to be looked up in.
    listed: Vec<String>,
    places: Vec<Version>,
    ranges: Vec<Range>,
    /// Whether it does not say where its range begins ([`BEGINS_UNKNOWN`]).
    begins_unknown: bool,
}

/// A version a repository states, read once for every advisory that may name it.
#[derive(Debug, Clone)]
pub struct Stated {
    ecosystem: String,
    name: String,
    version: String,
    /// Whether it is that version exactly, as a lockfile resolves it or a
    /// manifest pins it: no word of what is installed. Where only a range is
    /// declared, it is the lowest that range accepts, but for the pre-releases
    /// of that version: the inventory states `^5.0.0-beta.3` as `5.0.0`.
    exact: bool,
    semver: Option<Version>,
    numbers: Option<Version>,
}

/// One range of versions.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Range {
    /// Its events in the order of their versions, and that order.
    Read(Order, Vec<Event>),
    /// Written in a form not read here; and the one fix it names, where it names one.
    Unread(Option<String>),
}

/// What begins or ends at a version, and that version as it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Event {
    at: Version,
    edge: Edge,
    text: String,
}

/// What begins or ends at a version. Two at one version are taken in this
/// order: a fix there does not undo an introduction there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Edge {
    Fixed,
    Introduced,
    LastAffected,
}

/// Whether a version is affected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// It is; and the version it was fixed in, where that can be told from the advisory.
    Affected {
        fixed: Option<String>,
    },
    MayBe(Unsure),
    NotAffected,
}

/// Why it is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsure {
    /// The manifest states a range, and an affected version is not below it. Where the range ends is not known here.
    Declared,
    /// The version, or the advisory's range, is written in a form whose order is not known here.
    Unread,
    /// The source says which version mended it, and not since which there was something to mend ([`BEGINS_UNKNOWN`]).
    Begins,
}

impl Unsure {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Unread => "unread",
            Self::Begins => "begins",
        }
    }
}

/// What a source that is read here says beside a package whose range has to
/// begin somewhere, though the source does not say where: the field of the
/// package's own `database_specific`, and its value. The schema has no word for it.
pub const BEGINS_UNKNOWN: (&str, &str) = ("nebulavisory_begins", "unknown");

/// How versions are ordered: by Semantic Versioning, or as numbers with dots
/// between them and nothing else, which the other ecosystems here order alike.
/// `1.2.3-jre` comes after `1.2.3` for Maven and before it for npm, so a
/// version is never read by another ecosystem's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    Semver,
    Numbers,
}

/// A version whose place among others is known.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    /// The schema's `0`: before every other.
    least: bool,
    numbers: Vec<u64>,
    /// A pre-release's identifiers; none for a release.
    pre: Vec<Part>,
}

/// An identifier of a pre-release: numbers come before words.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Number(u64),
    Word(String),
}

impl Order {
    /// The order of a range of this type; none for one of commits, or of a type
    /// not known here. A record may write a range of any ecosystem as `SEMVER`,
    /// and the versions stated are still ordered as that ecosystem has them.
    fn of(kind: &str, ecosystem: &str) -> Option<Self> {
        match (kind, ecosystem) {
            ("SEMVER" | "ECOSYSTEM", "npm" | "cargo" | "go") => Some(Self::Semver),
            ("SEMVER" | "ECOSYSTEM", _) => Some(Self::Numbers),
            _ => None,
        }
    }

    fn read(self, text: &str) -> Option<Version> {
        let version = |least, numbers, pre| Version {
            least,
            numbers,
            pre,
        };
        match self {
            _ if text == "0" => Some(version(true, Vec::new(), Vec::new())),
            Self::Numbers => Some(version(false, numbers(text)?, Vec::new())),
            Self::Semver => {
                // Build metadata has a form, and no part in the order.
                let (whole, build) = text
                    .split_once('+')
                    .map_or((text, None), |(whole, build)| (whole, Some(build)));
                if !build.is_none_or(|build| build.split('.').all(|one| part(one).is_some())) {
                    return None;
                }
                let (core, pre) = whole
                    .split_once('-')
                    .map_or((whole, None), |(core, pre)| (core, Some(pre)));
                let core = numbers(core).filter(|core| core.len() == 3)?;
                let pre = pre.map_or_else(
                    || Some(Vec::new()),
                    |pre| pre.split('.').map(part).collect(),
                );
                Some(version(false, core, pre?))
            }
        }
    }
}

fn numbers(text: &str) -> Option<Vec<u64>> {
    text.split('.')
        .map(|part| {
            let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| part.parse().ok()).flatten()
        })
        .collect()
}

fn part(text: &str) -> Option<Part> {
    let shaped = !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    shaped.then(|| {
        text.parse()
            .map_or_else(|_| Part::Word(text.to_owned()), Part::Number)
    })
}

impl Version {
    fn compare(&self, other: &Self) -> Ordering {
        if self.least || other.least {
            return other.least.cmp(&self.least);
        }
        // 1.0 and 1.0.0 are one version wherever only numbers are compared.
        let longest = self.numbers.len().max(other.numbers.len());
        let at = |numbers: &[u64], place: usize| numbers.get(place).copied().unwrap_or(0);
        (0..longest)
            .map(|place| at(&self.numbers, place).cmp(&at(&other.numbers, place)))
            .find(|order| order.is_ne())
            .unwrap_or_else(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                // A pre-release comes before its release.
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }

    /// Whether it is a pre-release of `other`.
    fn precedes(&self, other: &Self) -> bool {
        !self.least && !self.pre.is_empty() && other.pre.is_empty() && self.numbers == other.numbers
    }
}

impl Stated {
    /// `version` as an inventory states it: that one exactly, or else the lowest a declared range accepts.
    #[must_use]
    pub fn read(ecosystem: &str, name: &str, version: &str, exact: bool) -> Self {
        let version = spelt(version);
        let read = |order: Order| order.read(version).filter(|version| !version.least);
        Self {
            ecosystem: ecosystem.to_owned(),
            name: name_key(ecosystem, name),
            version: version.to_owned(),
            exact,
            semver: read(Order::Semver),
            numbers: read(Order::Numbers),
        }
    }

    const fn by(&self, order: Order) -> Option<&Version> {
        match order {
            Order::Semver => self.semver.as_ref(),
            Order::Numbers => self.numbers.as_ref(),
        }
    }
}

impl Range {
    fn from(value: &Value, ecosystem: &str) -> Self {
        let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
        let read = Order::of(kind, ecosystem).and_then(|order| {
            let mut events = value
                .get("events")?
                .as_array()?
                .iter()
                .map(|event| {
                    // An event says one thing, and a limit is for commits.
                    let mut said = event.as_object()?.iter();
                    let (name, version) = said.next()?;
                    let edge = match name.as_str() {
                        "introduced" => Edge::Introduced,
                        "fixed" => Edge::Fixed,
                        "last_affected" => Edge::LastAffected,
                        _ => return None,
                    };
                    let text = spelt(version.as_str()?);
                    let at = order.read(text)?;
                    let text = text.to_owned();
                    said.next().is_none().then_some(Event { at, edge, text })
                })
                .collect::<Option<Vec<_>>>()?;
            events.sort_by(|a, b| a.at.compare(&b.at).then(a.edge.cmp(&b.edge)));
            let begins = events.iter().any(|one| one.edge == Edge::Introduced);
            begins.then_some(Self::Read(order, events))
        });
        read.unwrap_or_else(|| {
            // The one fix there is, where nothing begins again after it.
            let said = |edge: &'static str| {
                list(value, "events").filter_map(move |event| event.get(edge)?.as_str())
            };
            let one = said("fixed").count() == 1 && said("introduced").count() == 1;
            let fix = said("fixed").find(|text| one && plain(text));
            Self::Unread(fix.map(str::to_owned))
        })
    }

    /// The version's place among its events; none when that is not known.
    fn place<'a, 'b>(&'a self, stated: &'b Stated) -> Option<(&'b Version, &'a [Event])> {
        match self {
            Self::Read(order, events) => Some((stated.by(*order)?, events)),
            Self::Unread(_) => None,
        }
    }

    fn holds(&self, stated: &Stated) -> Option<bool> {
        let (version, events) = self.place(stated)?;
        Some(events.iter().fold(false, |held, one| {
            match (one.edge, version.compare(&one.at)) {
                (Edge::Introduced, Ordering::Equal | Ordering::Greater) => true,
                (Edge::Fixed, Ordering::Equal | Ordering::Greater)
                | (Edge::LastAffected, Ordering::Greater) => false,
                _ => held,
            }
        }))
    }

    /// The first fix after a version it holds.
    fn fix(&self, stated: &Stated) -> Option<&str> {
        let (version, events) = self.place(stated)?;
        events
            .iter()
            .find(|one| one.edge == Edge::Fixed && one.at.compare(version).is_gt())
            .map(|one| one.text.as_str())
    }

    /// Whether it holds a version that a range from this one may accept: the
    /// version itself, any after it, or a pre-release of it, which the range
    /// may have been written from. None when that is not known.
    fn reaches(&self, stated: &Stated) -> Option<bool> {
        let (from, events) = self.place(stated)?;
        let within = events.iter().any(|one| {
            (one.edge == Edge::Introduced && one.at.compare(from).is_gt()) || one.at.precedes(from)
        });
        Some(within || self.holds(stated)?)
    }
}

/// A version without the `v` that some write before it, as an inventory has it.
fn spelt(version: &str) -> &str {
    version.strip_prefix('v').unwrap_or(version)
}

/// Whether a version is a word that can be shown and kept as it is written.
fn plain(version: &str) -> bool {
    (1..=LONGEST_VERSION).contains(&version.len()) && version.bytes().all(|b| b.is_ascii_graphic())
}

/// The ecosystems whose advisories are read here, as an inventory names them and as OSV does.
const ECOSYSTEMS: [(&str, &str); 8] = [
    ("npm", "npm"),
    ("pypi", "PyPI"),
    ("go", "Go"),
    ("maven", "Maven"),
    ("packagist", "Packagist"),
    ("rubygems", "RubyGems"),
    ("cargo", "crates.io"),
    ("nuget", "NuGet"),
];

/// Whether advisories are read here for packages of this ecosystem, as an
/// inventory names it. Of any other an advisory would not be heard.
#[must_use]
pub fn covers(ecosystem: &str) -> bool {
    osv_name(ecosystem).is_some()
}

/// The ecosystems that advisories are read for here, as an inventory names them.
#[must_use]
pub fn ecosystems() -> [&'static str; 8] {
    ECOSYSTEMS.map(|(ours, _)| ours)
}

/// OSV's name of an ecosystem that an inventory names, by which its records and its archives have it.
#[must_use]
pub fn osv_name(ecosystem: &str) -> Option<&'static str> {
    let mut all = ECOSYSTEMS.iter();
    all.find(|(ours, _)| *ours == ecosystem)
        .map(|(_, osv)| *osv)
}

/// The inventory's name of an OSV ecosystem, in any letter case and a registry's address after it left aside.
fn ecosystem_of(osv: &str) -> Option<&'static str> {
    let name = osv.split(':').next()?.trim();
    let mut all = ECOSYSTEMS.iter();
    all.find(|(_, theirs)| theirs.eq_ignore_ascii_case(name))
        .map(|(ours, _)| *ours)
}

/// The key of a package's name, by which an advisory and an inventory are
/// compared; none of a name that no registry here would take. No name has a
/// space around it, so one that is written so is read as it was meant: passed
/// over, a record about that package would be missed in silence.
#[must_use]
pub fn package_key(ecosystem: &str, name: &str) -> Option<String> {
    let key = name_key(ecosystem, name.trim());
    let named = (1..=LONGEST_NAME).contains(&key.len()) && !key.contains(char::is_control);
    named.then_some(key)
}

/// Each package that a record names, by its ecosystem and [`name_key`], whether
/// or not the rest of it can be read. None where it does not say which: its
/// `affected` is no list, or has an entry whose package is without a name or an
/// ecosystem.
#[must_use]
pub fn named(record: &Value) -> Option<Vec<(&'static str, String)>> {
    let Some(affected) = record.get("affected") else {
        return Some(Vec::new());
    };
    let mut named = Vec::new();
    for entry in affected.as_array()? {
        // An entry may be of a repository's commits alone, and then it names no package.
        let Some(package) = entry.as_object()?.get("package") else {
            continue;
        };
        let ecosystem = package.get("ecosystem")?.as_str()?;
        let name = package.get("name")?.as_str()?;
        named.extend(ecosystem_of(ecosystem).and_then(|of| Some((of, package_key(of, name)?))));
    }
    Some(named)
}

/// Whether a record that [`named`] has no package of leaves open which it is
/// about: it has no entry at all, or one for a package of an ecosystem that is
/// not known here. One about a repository's commits alone leaves nothing open.
#[must_use]
pub fn leaves_open(record: &Value) -> bool {
    let unknown = |entry: &Value| {
        let of = entry.pointer("/package/ecosystem").and_then(Value::as_str);
        of.is_some_and(|of| ecosystem_of(of).is_none())
    };
    let affected = record.get("affected").and_then(Value::as_array);
    affected.is_none_or(|all| all.is_empty() || all.iter().any(unknown))
}

/// An instant as the schema writes it: `2026-12-24T14:00:00Z`, with or without a fraction.
#[must_use]
pub fn instant(text: &str) -> Option<&str> {
    let (whole, fraction) = text.strip_suffix('Z')?.split_at_checked(19)?;
    let shaped = whole.bytes().enumerate().all(|(place, b)| match place {
        4 | 7 => b == b'-',
        10 => b == b'T',
        13 | 16 => b == b':',
        _ => b.is_ascii_digit(),
    });
    let fraction = fraction.is_empty()
        || fraction.strip_prefix('.').is_some_and(|digits| {
            (1..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
        });
    let number = |from: usize, to: usize| whole.get(from..to)?.parse::<u16>().ok();
    let year = number(0, 4)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match number(5, 7)? {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    let real = year > 0
        && (1..=days).contains(&number(8, 10)?)
        && number(11, 13)? < 24
        && number(14, 16)? < 60
        && number(17, 19)? < 60;
    (shaped && fraction && real).then_some(text)
}

/// An advisory's or an alias's id, as the plane's store has it.
fn id_of(value: &Value) -> Option<String> {
    let text = value.as_str().filter(|text| is_id(text))?;
    Some(text.to_owned())
}

/// Whether an advisory that is kept may have this id.
#[must_use]
pub fn is_id(text: &str) -> bool {
    let mut bytes = text.bytes();
    (3..=64).contains(&text.len())
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn list<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

impl Advisory {
    /// The record, or none when it is not one: no id, no instant of its last
    /// change, or a withdrawal in another form. A package of an ecosystem no
    /// inventory has is left out, and a range not understood is kept as one.
    #[must_use]
    pub fn read(record: &Value) -> Option<Self> {
        let withdrawn = match record.get("withdrawn") {
            None | Some(Value::Null) => None,
            Some(said) => Some(instant(said.as_str()?)?.to_owned()),
        };
        let severity = record
            .get("database_specific")
            .and_then(|own| own.get("severity"))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        let severity = match severity.as_deref() {
            Some("critical") => Some("critical"),
            Some("high") => Some("high"),
            Some("moderate" | "medium") => Some("moderate"),
            Some("low") => Some("low"),
            _ => None,
        };
        let summary = record.get("summary").and_then(Value::as_str).unwrap_or("");
        Some(Self {
            id: id_of(record.get("id")?)?,
            modified: instant(record.get("modified")?.as_str()?)?.to_owned(),
            withdrawn,
            aliases: list(record, "aliases")
                .filter_map(id_of)
                .take(MOST_ALIASES)
                .collect(),
            summary: summary
                .chars()
                .filter(|c| !c.is_control())
                .take(LONGEST_SUMMARY)
                .collect(),
            severity,
            affected: list(record, "affected")
                .filter_map(Affected::read)
                .collect(),
        })
    }

    /// The advisory without the versions it names, for where only its packages
    /// are asked: a whole feed is held at once.
    #[must_use]
    pub fn without_versions(mut self) -> Self {
        for one in &mut self.affected {
            (one.listed, one.places, one.ranges) = (Vec::new(), Vec::new(), Vec::new());
        }
        self
    }

    /// Whether what a repository states is affected.
    #[must_use]
    pub fn judge(&self, stated: &Stated) -> Answer {
        match self.names(stated) {
            Answer::Affected { .. } => Answer::Affected {
                fixed: self.fix(stated),
            },
            answer => answer,
        }
    }

    /// What it says of the package, which may be more than one entry.
    fn of<'a>(&'a self, stated: &'a Stated) -> impl Iterator<Item = &'a Affected> {
        self.affected
            .iter()
            .filter(|one| one.ecosystem == stated.ecosystem && one.name == stated.name)
    }

    /// The answer, without a fix.
    fn names(&self, stated: &Stated) -> Answer {
        if self.withdrawn.is_some() {
            return Answer::NotAffected;
        }
        let mut found = Answer::NotAffected;
        for one in self.of(stated) {
            match one.judge(stated) {
                affected @ Answer::Affected { .. } => return affected,
                may @ Answer::MayBe(_) => found = may,
                Answer::NotAffected => {}
            }
        }
        found
    }

    /// The version it is fixed in: by the range that holds it, or, where that
    /// range is not read, the one fix it names. A fix that another range holds
    /// is none: that one's own is asked for then, which comes after it. Nor is
    /// one that the advisory names as affected all the same, or may.
    fn fix(&self, stated: &Stated) -> Option<String> {
        let ranges: Vec<&Range> = self.of(stated).flat_map(|one| &one.ranges).collect();
        let at = |version: &str| Stated::read(&stated.ecosystem, &stated.name, version, true);
        if let [Range::Unread(only)] = ranges.as_slice() {
            let named = |fix: &String| matches!(self.names(&at(fix)), Answer::Affected { .. });
            return only.clone().filter(|fix| !named(fix));
        }
        let (mut from, mut fixed) = (stated.clone(), None);
        while let Some(range) = ranges.iter().find(|one| one.holds(&from) == Some(true)) {
            let next = range.fix(&from)?.to_owned();
            from = at(&next);
            fixed = Some(next);
        }
        fixed.filter(|_| self.names(&from) == Answer::NotAffected)
    }
}

impl Affected {
    fn read(value: &Value) -> Option<Self> {
        let package = value.get("package")?;
        let ecosystem = ecosystem_of(package.get("ecosystem")?.as_str()?)?;
        let mut listed: Vec<String> = list(value, "versions")
            .filter_map(|version| Some(spelt(version.as_str()?).to_owned()))
            .collect();
        listed.sort_unstable();
        listed.dedup();
        let order = Order::of("ECOSYSTEM", ecosystem);
        let mut places: Vec<Version> = listed
            .iter()
            .filter_map(|version| order?.read(version))
            .collect();
        places.sort_by(Version::compare);
        // Commits say nothing of a version, and are left aside where something else does.
        let mut ranges: Vec<Range> = list(value, "ranges")
            .filter(|range| range.get("type").and_then(Value::as_str) != Some("GIT"))
            .map(|range| Range::from(range, ecosystem))
            .collect();
        if ranges.is_empty() && listed.is_empty() {
            ranges.push(Range::Unread(None));
        }
        let (field, unknown) = BEGINS_UNKNOWN;
        let own = value.get("database_specific");
        let begins = own.and_then(|own| own.get(field)?.as_str());
        Some(Self {
            ecosystem,
            name: package_key(ecosystem, package.get("name")?.as_str()?)?,
            listed,
            places,
            ranges,
            begins_unknown: begins == Some(unknown),
        })
    }

    fn judge(&self, stated: &Stated) -> Answer {
        let (mut within, mut without, mut unknown) = (false, false, false);
        for range in &self.ranges {
            let answer = if stated.exact {
                range.holds(stated)
            } else {
                range.reaches(stated)
            };
            match answer {
                Some(true) => within = true,
                Some(false) => without = true,
                None => unknown = true,
            }
        }
        let listed = if stated.exact {
            self.lists(stated)
        } else {
            // Where a range answers, one listed version that cannot be placed does not undo it.
            self.lists_from(stated).or(without.then_some(false))
        };
        match (within || listed == Some(true), stated.exact) {
            (true, true) if self.begins_unknown => Answer::MayBe(Unsure::Begins),
            (true, true) => Answer::Affected { fixed: None },
            (true, false) => Answer::MayBe(Unsure::Declared),
            (false, _) if unknown || listed.is_none() => Answer::MayBe(Unsure::Unread),
            (false, _) => Answer::NotAffected,
        }
    }

    /// The version's place in its ecosystem's order, where that is known.
    fn place<'a>(&self, stated: &'a Stated) -> Option<&'a Version> {
        stated.by(Order::of("ECOSYSTEM", self.ecosystem)?)
    }

    /// Whether it names the version by itself. None when it names some and the
    /// version's place is not known: it may be one of them, spelt otherwise.
    fn lists(&self, stated: &Stated) -> Option<bool> {
        let written = |one: &String| one.as_str().cmp(&stated.version);
        if self.listed.is_empty() || self.listed.binary_search_by(written).is_ok() {
            return Some(!self.listed.is_empty());
        }
        let here = self.place(stated)?;
        Some(
            self.places
                .binary_search_by(|one| one.compare(here))
                .is_ok(),
        )
    }

    /// Whether it names one that a range from this version may accept, as [`Range::reaches`] says it.
    fn lists_from(&self, stated: &Stated) -> Option<bool> {
        let last = self.places.last().zip(self.place(stated));
        if last.is_some_and(|(last, from)| last.compare(from).is_ge() || last.precedes(from)) {
            return Some(true);
        }
        let all_placed = self.places.len() == self.listed.len() && last.is_some();
        (self.listed.is_empty() || all_placed).then_some(false)
    }
}
