//! An advisory in the OSV schema, read for one question (ADR-125): is a
//! package, at the version a repository states, among those it names?
//!
//! The evaluation is the schema's own
//! (<https://ossf.github.io/osv-schema/#evaluation>). What makes it safe to
//! use is the third answer. A version is judged only by an order this crate
//! knows to be its ecosystem's; where it does not, or where a manifest states
//! a range and no lockfile says what was installed, the answer is that it may
//! be affected and why that is not known, never that it is not.

use std::cmp::Ordering;

use serde_json::Value;

use crate::name_key;

/// The longest summary kept of a record, and the most other names.
const LONGEST_SUMMARY: usize = 300;
const MOST_ALIASES: usize = 64;
/// The longest name a package may have: no registry here takes a longer one.
const LONGEST_NAME: usize = 256;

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
    versions: Vec<String>,
    ranges: Vec<Range>,
}

/// One range of versions, or that it was written in a form not read here.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Range {
    /// Its events in the order of their versions, and that order.
    Read(Order, Vec<(Version, Edge)>),
    Unread,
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
    /// It is; and the version it was fixed in, where the advisory names one.
    Affected {
        fixed: Option<String>,
    },
    MayBe(Unsure),
    NotAffected,
}

/// Why it is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsure {
    /// The manifest states a range, and an affected version is within its reach.
    Declared,
    /// The version, or the advisory's range, is written in a form whose order is not known here.
    Unread,
}

impl Unsure {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Unread => "unread",
        }
    }
}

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
    text: String,
}

/// An identifier of a pre-release: numbers come before words.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Number(u64),
    Word(String),
}

impl Order {
    /// The order of a range of this type; none for one of commits, or of a type not known here.
    fn of(kind: &str, ecosystem: &str) -> Option<Self> {
        match (kind, ecosystem) {
            ("SEMVER", _) | ("ECOSYSTEM", "npm" | "cargo" | "go") => Some(Self::Semver),
            ("ECOSYSTEM", _) => Some(Self::Numbers),
            _ => None,
        }
    }

    fn read(self, text: &str) -> Option<Version> {
        let version = |least, numbers, pre| Version {
            least,
            numbers,
            pre,
            text: text.to_owned(),
        };
        match self {
            _ if text == "0" => Some(version(true, Vec::new(), Vec::new())),
            Self::Numbers => Some(version(false, numbers(text)?, Vec::new())),
            Self::Semver => {
                // Build metadata has no part in the order.
                let whole = text.split_once('+').map_or(text, |(whole, _)| whole);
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
                    let version = order.read(spelt(ecosystem, version.as_str()?))?;
                    said.next().is_none().then_some((version, edge))
                })
                .collect::<Option<Vec<_>>>()?;
            events.sort_by(|(a, one), (b, other)| a.compare(b).then(one.cmp(other)));
            let begins = events.iter().any(|(_, edge)| *edge == Edge::Introduced);
            begins.then_some(Self::Read(order, events))
        });
        read.unwrap_or(Self::Unread)
    }

    /// The version's place among its events; none when that is not known.
    fn place(&self, version: &str) -> Option<(Version, &[(Version, Edge)])> {
        let Self::Read(order, events) = self else {
            return None;
        };
        let version = order.read(version).filter(|version| !version.least)?;
        Some((version, events))
    }

    fn holds(&self, version: &str) -> Option<bool> {
        let (version, events) = self.place(version)?;
        Some(events.iter().fold(false, |held, (at, edge)| {
            match (edge, version.compare(at)) {
                (Edge::Introduced, Ordering::Equal | Ordering::Greater) => true,
                (Edge::Fixed, Ordering::Equal | Ordering::Greater)
                | (Edge::LastAffected, Ordering::Greater) => false,
                _ => held,
            }
        }))
    }

    /// The first fix after a version it holds.
    fn fix(&self, version: &str) -> Option<&str> {
        let (version, events) = self.place(version)?;
        events
            .iter()
            .find(|(at, edge)| *edge == Edge::Fixed && at.compare(&version).is_gt())
            .map(|(at, _)| at.text.as_str())
    }

    /// Whether it holds `version` or any after it; none when that is not known.
    fn reaches(&self, version: &str) -> Option<bool> {
        let (from, events) = self.place(version)?;
        let later = events
            .iter()
            .any(|(at, edge)| *edge == Edge::Introduced && at.compare(&from).is_gt());
        Some(later || self.holds(version)?)
    }
}

/// A version as an inventory's key has it: Go's without its `v`.
fn spelt<'a>(ecosystem: &str, version: &'a str) -> &'a str {
    if ecosystem == "go" {
        version.strip_prefix('v').unwrap_or(version)
    } else {
        version
    }
}

/// The inventory's name of an OSV ecosystem, a registry's address after it left aside.
fn ecosystem_of(osv: &str) -> Option<&'static str> {
    Some(match osv.split(':').next()? {
        "npm" => "npm",
        "PyPI" => "pypi",
        "Go" => "go",
        "Maven" => "maven",
        "Packagist" => "packagist",
        "RubyGems" => "rubygems",
        "crates.io" => "cargo",
        "NuGet" => "nuget",
        _ => return None,
    })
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
    let text = value.as_str()?;
    let mut bytes = text.bytes();
    let shaped = (3..=64).contains(&text.len())
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    shaped.then(|| text.to_owned())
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

    /// Whether the package is affected at `version`: the one installed, or,
    /// where only a range is stated, the lowest that range accepts.
    #[must_use]
    pub fn judge(&self, ecosystem: &str, name: &str, version: &str, installed: bool) -> Answer {
        if self.withdrawn.is_some() {
            return Answer::NotAffected;
        }
        let (name, version) = (name_key(ecosystem, name), spelt(ecosystem, version));
        let mut found = Answer::NotAffected;
        for one in &self.affected {
            if one.ecosystem != ecosystem || one.name != name {
                continue;
            }
            match one.judge(version, installed) {
                affected @ Answer::Affected { .. } => return affected,
                may @ Answer::MayBe(_) => found = may,
                Answer::NotAffected => {}
            }
        }
        found
    }
}

impl Affected {
    fn read(value: &Value) -> Option<Self> {
        let package = value.get("package")?;
        let ecosystem = ecosystem_of(package.get("ecosystem")?.as_str()?)?;
        let versions: Vec<String> = list(value, "versions")
            .filter_map(|version| Some(spelt(ecosystem, version.as_str()?).to_owned()))
            .collect();
        // Commits say nothing of a version, and are left aside where something else does.
        let mut ranges: Vec<Range> = list(value, "ranges")
            .filter(|range| range.get("type").and_then(Value::as_str) != Some("GIT"))
            .map(|range| Range::from(range, ecosystem))
            .collect();
        if ranges.is_empty() && versions.is_empty() {
            ranges.push(Range::Unread);
        }
        let name = name_key(ecosystem, package.get("name")?.as_str()?);
        let plain = (1..=LONGEST_NAME).contains(&name.len()) && !name.contains(char::is_control);
        plain.then_some(Self {
            ecosystem,
            name,
            versions,
            ranges,
        })
    }

    fn judge(&self, version: &str, installed: bool) -> Answer {
        let order = Order::of("ECOSYSTEM", self.ecosystem);
        let read = |text: &str| order.and_then(|order| order.read(text));
        let here = read(version);
        // Its place against a version the advisory lists by itself.
        let against = |one: &String| Some(read(one)?.compare(here.as_ref()?));
        let known: Vec<Option<bool>> = if installed {
            let listed = self
                .versions
                .iter()
                .any(|one| one == version || against(one).is_some_and(Ordering::is_eq));
            let ranges = self.ranges.iter().map(|range| range.holds(version));
            ranges.chain([Some(listed)]).collect()
        } else {
            let listed = self
                .versions
                .iter()
                .map(|one| against(one).map(Ordering::is_ge));
            let ranges = self.ranges.iter().map(|range| range.reaches(version));
            ranges.chain(listed).collect()
        };
        if known.contains(&Some(true)) {
            if !installed {
                return Answer::MayBe(Unsure::Declared);
            }
            let fixed = self
                .ranges
                .iter()
                .filter(|range| range.holds(version) == Some(true))
                .find_map(|range| range.fix(version));
            return Answer::Affected {
                fixed: fixed.map(str::to_owned),
            };
        }
        if known.contains(&None) {
            Answer::MayBe(Unsure::Unread)
        } else {
            Answer::NotAffected
        }
    }
}
