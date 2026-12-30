//! Makes a feed of advisories from public sources (NX-8, NX-9, ADR-125): a
//! command that an operator runs. What serves never fetches anything.
//!
//! The first source is the export of OSV.dev, or a copy of it: for each
//! ecosystem one archive, `<Ecosystem>/all.zip`, with a file for each record,
//! and beside it the list of them. The whole of an archive is read and the
//! choice is made here, so nobody is told which packages a deployment uses.
//! What arrives is data from elsewhere. It is bounded in size and in time, no
//! redirect is followed, and no address in it is used. The second source is a
//! copy of Node's own list of its releases ([`crate::node_releases`]).
//!
//! **A feed's silence is an answer, so it says of what it has all.** An archive
//! is taken for all that its source had where the source's own list says so
//! ([`crate::advisory_index`]), and up to the date that it says it for. Without
//! that, and where a record that names a package cannot be read here, what
//! there is is told, and the package is not said to be covered.
//!
//! A list says when a record was changed, and not whether it is new. So the feed
//! names every record that a list has and that no archive has as it is listed,
//! and says of when the text is that is there, if there is one (`lacks`).
//! Whoever was told of one in a later text knows that it was lost, and the plane
//! goes on with that; nobody else is told. All of them are named, whatever they
//! are about: a list is public, and which of them somebody here was told of is
//! not. Nothing is remembered from the last feed for it, since that one had a
//! record because somebody here names a package of it.
//!
//! **It tells no workspace of another.** Each archive that the operator names is
//! read, whether or not somebody here names a package of it, and the latest text
//! that any of them has of a record is the one that speaks. So what an owner is
//! told does not hang on what others use. The packages are of a list that the
//! deployment gave out, with a turn for each workspace. A package stands at its
//! turn, and as many further as others take of a feed what it takes. Where
//! there is no room for all, those that stand at one place are in it together
//! or are not, and the feed says from which place on nothing is (`cut`). What a
//! package takes is counted for each workspace that has it, though it is in the
//! file once: else where the feed ends would say that another one has it too.
//!
//! The file is written beside the one it replaces, read as the plane reads it
//! ([`crate::advisory_feed`]), and only then put in its place. A run that fails
//! leaves that one as it was. That one says of when each archive was and how
//! many records it had, and one that is older, or has fewer by more than a few,
//! is not taken.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::hash::{DefaultHasher, Hasher as _};
use std::io::{ErrorKind, Read as _, Seek, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::body::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::body::Body;
use hyper::header::{ACCEPT_ENCODING, CONTENT_ENCODING, LAST_MODIFIED, USER_AGENT};
use hyper::{Request, StatusCode};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use nv_authority_pg::advisories::{
    EVERY, Feed, LONGEST_RECORD, MOST_NAMED, OLD_DAYS, Snapshot, Source,
};
use nv_github::{Base, codec};
use nv_manifests::advisory::{self, Advisory, Affected, instant, package_key};
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::time::timeout;

use crate::advisory_index::{Compared, Index};
use crate::assets::now_micros;
use crate::{advisory_feed, archive, lookups, node_releases};

/// What the program says of its arguments.
pub const USAGE: &str = "\
nv-control-plane serves when it is given no arguments. Its commands:

  nv-control-plane advisories packages
      prints the packages that the inventories and the records of this
      deployment name, as a list: its id, then a line for each package with its
      turn, the first of every workspace before the second of each. The database
      that NV_NATIVE_ASSETS_DATABASE_URL names keeps which workspace named
      which, and is asked nothing else; the lines do not say it.

  nv-control-plane advisories import --from <address or folder>
      --ecosystem <name> [--ecosystem <name> ...] [--packages <file>]
      [--node <file>] [--as-of <instant>] [--first] [--fewer <name> ...]
      [--loose] [--allow-loopback-http] --out <absolute file>
      makes the file that NV_ADVISORY_FEED_FILE names, from the archives
      <Ecosystem>/all.zip of OSV.dev and the lists <Ecosystem>/modified_id.csv
      beside them, or from a folder with a copy of both. An archive without its
      list covers nothing. The last feed has to lie at --out: each archive is
      compared with the one that it was made from.

      --from       https://storage.googleapis.com/osv-vulnerabilities, another
                   https address, or a folder of this machine
      --ecosystem  npm, pypi, go, maven, packagist, rubygems, cargo or nuget.
                   The archive of each is read, whether or not a package of it
                   is named, and one that is not right ends the run
      --packages   what it is to hold: the lines that the command above prints,
                   and cargo/* for all of one. Without it that command's
                   database is asked
      --node       a copy of https://nodejs.org/dist/index.json: its security
                   releases are told of npm/node, which they never cover
      --as-of      when what does not say so itself was made, such as
                   2026-12-26T00:00:00Z: a folder, and the copy of Node's list
      --first      there is no feed of OSV.dev at --out yet
      --fewer      this ecosystem's archive, and with npm the copy of Node's
                   list, is right, though it has fewer records than the last
                   one by more than one in a hundred
      --loose      the folder has the records of each ecosystem as files of
                   their own, <Ecosystem>/<id>.json, and no archive
";

/// How the feed is called, and the id of its first source.
const NAME: &str = "OSV.dev";
const SOURCE: &str = "osv";
/// What that source publishes of an ecosystem: all its records, and their list.
const ARCHIVE: &str = "all.zip";
const LIST: &str = "modified_id.csv";
/// What is left out of every record: long texts for people, and links. Nothing
/// here reads them, and they are most of what a record weighs.
const WITHOUT: [&str; 3] = ["credits", "details", "references"];
/// How far ahead of this machine's clock an archive may be dated, and a record
/// changed: as far as the plane lets a feed be.
const AHEAD: i64 = 300 * SECOND;
const SECOND: i64 = 1_000_000;
/// How far before its own date an archive has to be known to be whole, and how
/// old a feed may be that anything passes by.
const OLD: i64 = OLD_DAYS * 86_400 * SECOND;
/// What a feed's file has room for beside its own fields, and what of that one
/// of the most advisories that it may hold has.
const ROOM: usize = (8 << 20) - (16 << 10);
const SHARE: usize = ROOM.div_ceil(advisory_feed::MOST);
/// What stands in the file beside a package's name: how much of it that takes.
const BESIDE: usize = ":2147483647".len();
/// How many of the packages that there is no room for are told by name.
const TOLD: usize = 20;
/// What the source has some advisories of, and not all. The Node runtime goes by
/// the name of a package of npm, and Node publishes its own: when npm's were
/// asked on 22 December 2026 they had one of them, and nothing of what the
/// release of 7 December mended (scripts/audit-production.js). What there is is
/// told, and that is no word of the rest.
const IN_PART: [(&str, &str); 1] = [node_releases::PACKAGE];

/// What the program is asked for instead of serving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Which packages this deployment names.
    Packages,
    /// A new feed.
    Import(Import),
}

/// Where the archives are.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    Address(String),
    Folder(PathBuf),
}

/// What a feed is to be made from, and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    from: Place,
    ecosystems: BTreeSet<String>,
    /// The file that says what it is to hold. None: the database is asked.
    pub packages: Option<PathBuf>,
    /// A copy of Node's list of its releases.
    node: Option<PathBuf>,
    as_of: Option<String>,
    /// Whether there is no earlier feed of this source to compare with, and the
    /// ecosystems whose archives may have shrunk since.
    first: bool,
    fewer: BTreeSet<String>,
    /// Whether a folder has records and no archives.
    loose: bool,
    out: PathBuf,
}

/// What one archive may take.
#[derive(Debug, Clone, Copy)]
pub struct Bounds {
    /// The most bytes.
    pub largest: u64,
    /// How long nothing may arrive of it, and how long all of it may take.
    pub quiet: Duration,
    pub whole: Duration,
    /// The most bytes that are held at once of the records about what is asked for, of all archives.
    pub held: usize,
}

impl Bounds {
    pub const DEFAULT: Self = Self {
        largest: 1 << 30,
        quiet: Duration::from_secs(30),
        whole: Duration::from_mins(30),
        held: 256 << 20,
    };
}

/// What the program's arguments ask for.
///
/// # Errors
///
/// What is wrong with them: nothing is guessed, and nothing is left aside.
pub fn asked(arguments: &[String]) -> Result<Asked, String> {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let mut options = match words.as_slice() {
        ["advisories", "packages"] => return Ok(Asked::Packages),
        ["advisories", "import", options @ ..] => options.iter().copied(),
        _ => return Err("there is no such command".to_owned()),
    };
    let (mut ecosystems, mut fewer) = (BTreeSet::new(), BTreeSet::new());
    let (mut once, mut said) = (BTreeMap::new(), BTreeSet::new());
    let [with_value, without] = [
        &[
            "--from",
            "--ecosystem",
            "--packages",
            "--node",
            "--as-of",
            "--fewer",
            "--out",
        ][..],
        &["--allow-loopback-http", "--first", "--loose"][..],
    ];
    while let Some(option) = options.next() {
        if without.contains(&option) {
            said.insert(option);
            continue;
        }
        if !with_value.contains(&option) {
            return Err(format!("{option:?} is no option of this command"));
        }
        let value = options
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with("--"))
            .ok_or_else(|| format!("{option} needs a value"))?;
        let named = match option {
            "--ecosystem" => &mut ecosystems,
            "--fewer" => &mut fewer,
            _ if once.insert(option, value).is_some() => {
                return Err(format!("{option} is there twice"));
            }
            _ => continue,
        };
        if !advisory::covers(value) {
            return Err(format!(
                "{value:?} is no ecosystem that advisories are read for here"
            ));
        }
        named.insert(value.to_owned());
    }
    let (first, loose) = (said.contains("--first"), said.contains("--loose"));
    if ecosystems.is_empty() {
        return Err("--ecosystem is needed".to_owned());
    }
    if first && !fewer.is_empty() {
        return Err(
            "--fewer is of an earlier feed, and --first says that there is none".to_owned(),
        );
    }
    if let Some(other) = fewer.difference(&ecosystems).next() {
        return Err(format!(
            "--fewer {other} is of no ecosystem that is asked for"
        ));
    }
    let as_of = once.get("--as-of").map(|text| (*text).to_owned());
    if as_of.as_deref().is_some_and(|text| instant(text).is_none()) {
        return Err("--as-of has to be an instant such as 2026-12-26T00:00:00Z".to_owned());
    }
    let node = once.get("--node").map(PathBuf::from);
    if node.is_some() && as_of.is_none() {
        return Err("Node's list does not say of when a copy of it is: --as-of is needed".into());
    }
    let (from, out) = places(
        &once,
        loose,
        said.contains("--allow-loopback-http"),
        as_of.is_some(),
    )?;
    Ok(Asked::Import(Import {
        from,
        ecosystems,
        packages: once.get("--packages").map(PathBuf::from),
        node,
        as_of,
        first,
        fewer,
        loose,
        out,
    }))
}

/// Where the archives are, and where the feed goes.
fn places(
    once: &BTreeMap<&str, &str>,
    loose: bool,
    loopback: bool,
    dated: bool,
) -> Result<(Place, PathBuf), String> {
    let needed = |option: &str| {
        let value = once.get(option).copied();
        value.ok_or_else(|| format!("{option} is needed"))
    };
    let (from, out) = (needed("--from")?, PathBuf::from(needed("--out")?));
    if !out.is_absolute() || out.file_name().is_none() {
        return Err("--out has to be the absolute path of a file".to_owned());
    }
    let from = if from.contains("://") {
        if loose {
            return Err("--loose is of a folder, and --from is an address".to_owned());
        }
        let address = Base::parse(from, loopback);
        let address = address.map(|_| from.trim_end_matches('/').to_owned());
        Place::Address(address.ok_or("--from has to be an https address without a query, or with --allow-loopback-http an http one of this host")?)
    } else if dated {
        Place::Folder(PathBuf::from(from))
    } else {
        return Err("a folder does not say when its archives were made: --as-of is needed".into());
    };
    Ok((from, out))
}

/// What is asked for, and what the sources hold of it.
struct Gathered {
    /// The list that the packages are of.
    list: Option<String>,
    /// Each package that is asked for, once.
    asked: Vec<Wanted>,
    /// Their places in that order, by ecosystem.
    places: BTreeMap<String, Places>,
    /// Each record about one of them, by its id; how long all of them are, and may be.
    heard: BTreeMap<String, Heard>,
    size: usize,
    held: usize,
    /// What is asked for and cannot be covered, and the first record that is about it and cannot be read here.
    missed: BTreeMap<(String, String), String>,
    /// The latest text that an archive has of each record, whatever that names.
    newest: HashMap<Box<str>, Text>,
    /// The records whose latest text does not say what it is about, and with them
    /// those that are about what is asked for and cannot be read here.
    open: BTreeSet<Box<str>>,
    unread: BTreeSet<Box<str>>,
    /// The records that an archive does not have as its list has them, each with the second of the change that is listed.
    listed: BTreeMap<Box<str>, i64>,
    /// The places of what weighs more than can be held at once.
    heavy: BTreeSet<usize>,
    /// The latest instant that a record may have been changed at.
    latest: i64,
}

/// Which of two texts of one record is the later: by when it was changed. Of
/// two of one instant the text itself decides, before it is asked what they
/// name: else what others ask for would say which of them is heard.
type Text = (i64, u64);

/// A package by the key of its name, with its turn in each workspace that has
/// it; or all of its ecosystem ([`EVERY`]), which is of no list and before
/// every turn.
struct Wanted {
    ecosystem: String,
    name: String,
    turns: Vec<i32>,
}

/// The first place of an ecosystem's packages, and each by its name.
struct Places {
    first: usize,
    named: BTreeMap<String, usize>,
}

/// A record: whose it is, its latest text, and the places of what it is about
/// and is asked for.
struct Heard {
    of: &'static str,
    text: String,
    about: BTreeSet<usize>,
}

/// What a feed has room for: the places it holds, each with how much of it that
/// takes; its records by their ids; and from which place in the turns on there
/// was no room, where there was not.
#[derive(Default)]
struct Fitting<'a> {
    holds: BTreeMap<usize, i32>,
    records: BTreeMap<&'a str, &'a Heard>,
    cut: Option<i32>,
}

/// A package as one workspace has it: its place, what it takes of a feed, the
/// records about it, and how much of the file it and those are.
struct Counted<'n, 'a> {
    place: usize,
    shares: i32,
    by: &'n [(&'a str, &'a Heard)],
    size: usize,
}

/// What a feed that was read has of a source.
fn part<'a>(before: Option<&'a Feed>, source: &str) -> Option<&'a Source> {
    let mut sources = before?.provenance.as_ref()?.sources.iter();
    sources.find(|one| one.id == source)
}

/// What tells the texts of one record apart. In one run the same bytes have the
/// same.
fn hash(bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    hasher.write(bytes);
    hasher.finish()
}

/// What a name or a record takes of a feed's file, with the comma after it.
fn takes(text: &str) -> usize {
    text.len().saturating_add(1)
}

/// A line of the packages: which list they are of, or one of them.
enum Line<'a> {
    List(&'a str),
    /// The list's own end. The deployment that gave it out knows it.
    Cut,
    Package(Wanted),
}

impl<'a> Line<'a> {
    fn read(line: &'a str) -> Option<Self> {
        if let Some(said) = line.strip_prefix("# ") {
            let (key, value) = said.split_once(' ')?;
            let turn = value.parse::<i32>().is_ok_and(|turn| turn > 0);
            return match key {
                "list" if advisory_feed::is_list(value) => Some(Self::List(value)),
                "cut" if turn => Some(Self::Cut),
                _ => None,
            };
        }
        let (turn, package) = match line.split_once(' ') {
            Some((turn, package)) => (turn.parse::<i32>().ok().filter(|turn| *turn > 0)?, package),
            None => (0, line),
        };
        let (ecosystem, name) = package.split_once('/')?;
        let name = package_key(ecosystem, name).filter(|_| advisory::covers(ecosystem))?;
        // A package is told of to who had it in the list. All of an ecosystem is in none, and is everybody's to know.
        ((name == EVERY) == (turn == 0)).then(|| {
            Self::Package(Wanted {
                ecosystem: ecosystem.to_owned(),
                name,
                turns: vec![turn],
            })
        })
    }
}

impl Gathered {
    /// Nothing yet, of the packages in these lines, as a list is printed. What
    /// is named and is not asked for is told of.
    fn of(lines: &str, ecosystems: &BTreeSet<String>, told: &mut String) -> Result<Self, String> {
        let mut unasked = BTreeMap::<String, usize>::new();
        let mut all = Self {
            list: None,
            asked: Vec::new(),
            places: BTreeMap::new(),
            heard: BTreeMap::new(),
            size: 0,
            held: Bounds::DEFAULT.held,
            missed: BTreeMap::new(),
            newest: HashMap::new(),
            open: BTreeSet::new(),
            unread: BTreeSet::new(),
            listed: BTreeMap::new(),
            heavy: BTreeSet::new(),
            latest: now_micros().saturating_add(AHEAD),
        };
        for (before, line) in lines.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let read = Line::read(line).filter(|read| match read {
                Line::List(_) => all.list.is_none(),
                Line::Cut | Line::Package(_) => true,
            });
            let read = read.ok_or_else(|| {
                let line = before.saturating_add(1);
                format!("line {line} of the packages is not as a list has it: \"# list <id>\" once, \"12 npm/lodash\" with its turn, or \"cargo/*\" for all of one")
            })?;
            let one = match read {
                Line::List(list) => {
                    all.list = Some(list.to_owned());
                    continue;
                }
                Line::Cut => continue,
                Line::Package(one) => one,
            };
            if !ecosystems.contains(&one.ecosystem) {
                let count = unasked.entry(one.ecosystem).or_default();
                *count = count.saturating_add(1);
                continue;
            }
            let part = IN_PART.iter().find(|(of, _)| *of == one.ecosystem);
            if let Some((_, part)) = part.filter(|_| one.name == EVERY) {
                return Err(format!(
                    "{line} cannot be covered, since {NAME} has not every advisory of {part}: name its packages"
                ));
            }
            all.want(one);
        }
        let mut turns = all.asked.iter().flat_map(|one| &one.turns);
        if all.list.is_none() && turns.any(|turn| *turn > 0) {
            return Err("these packages are of no list, and a feed tells a workspace only of what it had in one: hand in all the lines that \"advisories packages\" prints".to_owned());
        }
        for (ecosystem, count) in unasked {
            let _ = writeln!(
                told,
                "{ecosystem}: {count} named and not asked for, so not covered"
            );
        }
        Ok(all)
    }

    /// Asks for a package, once and with every turn that it has.
    fn want(&mut self, one: Wanted) {
        let place = self.asked.len();
        let places = self.places.entry(one.ecosystem.clone());
        let places = places.or_insert_with(|| Places {
            first: place,
            named: BTreeMap::new(),
        });
        let at = *places.named.entry(one.name.clone()).or_insert(place);
        match self.asked.get_mut(at) {
            Some(was) => was.turns.extend(one.turns),
            None => self.asked.push(one),
        }
    }

    /// The places at which a package is asked for: that of its name, and that of
    /// all of its ecosystem. Of [`EVERY`], which may be any, the first there is.
    fn at(&self, ecosystem: &str, name: &str) -> Vec<usize> {
        let Some(places) = self.places.get(ecosystem) else {
            return Vec::new();
        };
        if name == EVERY {
            return vec![places.first];
        }
        let both = [name, EVERY];
        both.iter()
            .filter_map(|one| places.named.get(*one).copied())
            .collect()
    }

    /// Takes a record of this ecosystem's archive if it names a package that is
    /// asked for, and says whether it had to be left out though it does. The
    /// list is told of every record that is there, whatever it names.
    fn hear(
        &mut self,
        ecosystem: &str,
        stem: &str,
        bytes: &[u8],
        list: Option<&mut Index>,
    ) -> Result<bool, String> {
        let mut record: Value = serde_json::from_slice(bytes).map_err(|_| "is no JSON")?;
        let fields = record.as_object_mut().ok_or("is no record")?;
        for field in WITHOUT {
            fields.remove(field);
        }
        let changed = record.get("modified").and_then(Value::as_str);
        let changed = changed.and_then(instant).and_then(codec::rfc3339_micros);
        if let Some(list) = list {
            list.has(stem, changed);
        }
        // One that was changed ahead of the clock would keep every later word of it out.
        let changed = changed.filter(|changed| *changed <= self.latest);
        // What does not say which packages it is about may be about any of them. So is what names all of them at once,
        // which nothing here can compare with a version.
        let named: Option<Vec<(&str, String)>> = advisory::named(&record);
        let named = named.filter(|all| !all.is_empty() || !advisory::leaves_open(&record));
        let was = self.heard.get(stem).map(|was| was.about.clone());
        if self.is_said_later(stem, changed.map(|at| (at, hash(bytes)))) {
            // What an earlier text is about, a later one that does not say it may be about still.
            if self.open.contains(stem) {
                self.misses_all(named.into_iter().flatten(), stem);
            }
            return Ok(false);
        }
        if changed.is_some() {
            self.open.remove(stem);
            self.unread.remove(stem);
        }
        if named.is_none() {
            self.open.insert(stem.into());
            self.unread.insert(stem.into());
            let was = was.into_iter().flatten();
            let was = was.filter_map(|place| self.asked.get(place));
            let was: Vec<(String, String)> = was
                .map(|one| (one.ecosystem.clone(), one.name.clone()))
                .collect();
            self.misses_all(was.iter().map(|(of, name)| (&**of, name.clone())), stem);
        }
        let mut named = named.unwrap_or_else(|| vec![(ecosystem, EVERY.to_owned())]);
        named.retain(|(of, name)| !self.at(of, name).is_empty());
        if named.is_empty() {
            return Ok(false);
        }
        let text = record.to_string();
        let plain = named.iter().all(|(_, name)| name != EVERY) && text.len() <= LONGEST_RECORD;
        let read = Advisory::read(&record).filter(|one| plain && one.id == stem);
        let Some(Advisory { id, .. }) = read.filter(|_| changed.is_some()) else {
            self.misses_all(named, stem);
            self.unread.insert(stem.into());
            return Ok(true);
        };
        let about = named.iter().flat_map(|(of, name)| self.at(of, name));
        let about = about.filter(|place| !self.heavy.contains(place)).collect();
        let one = Heard {
            of: SOURCE,
            about,
            text,
        };
        // One about nothing but what weighs too much is left out with the others about it.
        let left_out = one.about.is_empty();
        if !left_out {
            self.keep(id, one);
        }
        Ok(left_out)
    }

    /// Has those of these packages that are asked for be ones that cannot be
    /// covered, since of what this record says of them nothing is known.
    fn misses_all<'n>(&mut self, named: impl IntoIterator<Item = (&'n str, String)>, record: &str) {
        for (of, name) in named {
            if !self.at(of, &name).is_empty() {
                self.misses(of, name, record);
            }
        }
    }

    /// Has a package that is asked for be one that cannot be covered.
    fn misses(&mut self, ecosystem: &str, name: String, record: &str) {
        // Where all of an ecosystem is asked for, one record leaves none of it covered.
        let places = self.places.get(ecosystem);
        let all = places.is_some_and(|one| one.named.contains_key(EVERY));
        let name = if all { EVERY.to_owned() } else { name };
        self.missed
            .entry((ecosystem.to_owned(), name))
            .or_insert_with(|| record.to_owned());
    }

    /// Whether an archive that was read before has a later text of this record.
    /// If not, what is there of an earlier one is over. So the latest speaks for
    /// every ecosystem, whatever it names: else it would hang on what others
    /// ask for which of two is heard.
    fn is_said_later(&mut self, id: &str, text: Option<Text>) -> bool {
        let Some(text) = text else {
            return false;
        };
        match self.newest.get_mut(id) {
            Some(newest) if *newest > text => return true,
            Some(newest) if *newest == text => return false,
            Some(newest) => *newest = text,
            None => {
                self.newest.insert(id.into(), text);
            }
        }
        let was = self.heard.remove(id).map_or(0, |was| was.text.len());
        self.size = self.size.saturating_sub(was);
        false
    }

    /// The records that a list has and no archive as it is listed, by their ids:
    /// of when the text is that is there, or none where nothing is.
    fn lacks(&self, told: &mut String) -> Result<BTreeMap<&str, Option<String>>, String> {
        let mut lacks = BTreeMap::new();
        for (id, listed) in &self.listed {
            let there = self.newest.get(id);
            let there = there.map(|(at, _)| at.div_euclid(SECOND));
            if there.is_none_or(|there| there < *listed) {
                let there = there.and_then(|at| codec::rfc3339_text(at.saturating_mul(SECOND)));
                lacks.insert(&**id, there);
            }
        }
        if lacks.len() > advisory_feed::MOST_LACKED {
            return Err(format!(
                "the lists have {} records that the archives do not have as they are listed. A feed can say it of {}: do this again once there are newer archives",
                lacks.len(),
                advisory_feed::MOST_LACKED
            ));
        }
        if let Some(first) = lacks.keys().next() {
            let _ = writeln!(
                told,
                "{} records are in a list and in no archive as they are listed, {first} the first: whoever was told of a later text of one is told of it still, and that what it names is not covered",
                lacks.len()
            );
        }
        Ok(lacks)
    }

    /// Says of how many records that the last feed had about what is asked for
    /// their source says nothing any more, or nothing about it, or what it said
    /// before that.
    fn over(
        &self,
        before: Option<&Feed>,
        lacks: &BTreeMap<&str, Option<String>>,
        told: &mut String,
    ) {
        // What weighs too much is left out with the records about it, and that is told of by itself.
        let is_asked = |of: &Affected| {
            let places = self.at(of.ecosystem, &of.name);
            places.iter().any(|place| !self.heavy.contains(place))
        };
        let had = part(before, SOURCE).map_or(&[][..], |one| &one.advisories);
        let had = had
            .iter()
            .filter(|(one, _)| one.affected.iter().any(is_asked))
            .filter(|(one, _)| !lacks.contains_key(&*one.id) && !self.unread.contains(&*one.id));
        let (mut back, mut moved, mut gone) = (Vec::new(), Vec::new(), Vec::new());
        for (one, _) in had {
            let then = instant(&one.modified).and_then(codec::rfc3339_micros);
            let which = match self.newest.get(&*one.id) {
                None => &mut gone,
                Some((there, _)) if Some(*there) < then => &mut back,
                Some(_) if !self.heard.contains_key(&*one.id) => &mut moved,
                Some(_) => continue,
            };
            which.push(&*one.id);
        }
        for (which, says, why) in [
            (
                back,
                "are in the archives in an earlier text than it had",
                "whoever has a package that this one names, and that the feed has a place for, goes on by the later one, and for everybody else what that said is over",
            ),
            (
                gone,
                "are in no archive any more, nor in its list",
                "their source says nothing of them",
            ),
            (
                moved,
                "name nothing that is asked for any more",
                "what they said of it is over",
            ),
        ] {
            if let Some(first) = which.first() {
                let _ = writeln!(
                    told,
                    "{} records of the last feed {says}, {first} the first: {why}",
                    which.len()
                );
            }
        }
    }

    /// Keeps a record. Where all of them are more than is held, what weighs most
    /// of what is asked for goes, and what is about nothing else with it: so
    /// nobody's one package keeps a feed from everybody.
    fn keep(&mut self, id: String, one: Heard) {
        self.size = self.size.saturating_add(one.text.len());
        let was = self.heard.insert(id, one).map_or(0, |was| was.text.len());
        self.size = self.size.saturating_sub(was);
        while self.size > self.held {
            let mut weights = BTreeMap::<usize, usize>::new();
            for one in self.heard.values() {
                for place in &one.about {
                    let weight = weights.entry(*place).or_default();
                    *weight = weight.saturating_add(one.text.len());
                }
            }
            let heaviest = weights.into_iter().max_by_key(|(_, weight)| *weight);
            let Some((heaviest, _)) = heaviest else {
                return;
            };
            self.heavy.insert(heaviest);
            self.heard.retain(|_, one| {
                one.about.remove(&heaviest);
                !one.about.is_empty()
            });
            let sizes = self.heard.values().map(|one| one.text.len());
            self.size = sizes.fold(0, usize::saturating_add);
        }
    }

    /// What a feed has room for. A package stands at its turn, and as many
    /// further as others take of a feed what it takes: neither whoever names a
    /// great number of them, nor one that hundreds of advisories name, keeps the
    /// others out. Those that stand at one place go in together or not at all,
    /// and nothing after them: which of them was left out would tell one
    /// workspace what others have there. Each is counted with all that it takes
    /// for every workspace that has it, though the file has it once. So the end
    /// says how much is named here, and not that two name the same.
    fn fit(&self, room: usize) -> Fitting<'_> {
        let mut named: Vec<Vec<(&str, &Heard)>> = vec![Vec::new(); self.asked.len()];
        for (id, one) in &self.heard {
            for place in &one.about {
                if let Some(by) = named.get_mut(*place) {
                    by.push((id, one));
                }
            }
        }
        let mut standing: BTreeMap<i32, Vec<Counted<'_, '_>>> = BTreeMap::new();
        for ((place, wanted), by) in self.asked.iter().enumerate().zip(&named) {
            let size = by.iter().map(|(_, one)| takes(&one.text));
            let size = size.fold(0, usize::saturating_add);
            let shares = by.len().max(size.div_ceil(SHARE));
            let shares = i32::try_from(shares).unwrap_or(i32::MAX);
            let name = takes(&json!(wanted.name).to_string()).saturating_add(BESIDE);
            for turn in &wanted.turns {
                let at = turn.saturating_add(shares);
                standing.entry(at).or_default().push(Counted {
                    place,
                    shares,
                    by,
                    size: size.saturating_add(name),
                });
            }
        }
        let mut fitting = Fitting::default();
        let (mut lines, mut advisories, mut bytes) = (0_usize, 0_usize, 0_usize);
        for (at, all) in standing {
            for one in &all {
                lines = lines.saturating_add(1);
                advisories = advisories.saturating_add(one.by.len());
                bytes = bytes.saturating_add(one.size);
            }
            if lines > MOST_NAMED || advisories > advisory_feed::MOST || bytes > room {
                fitting.cut = Some(at);
                return fitting;
            }
            for one in all {
                fitting.holds.insert(one.place, one.shares);
                fitting.records.extend(one.by.iter().copied());
            }
        }
        fitting
    }

    /// Of an ecosystem what the feed holds: the packages that the source is
    /// known to have been read whole for (`whole`) and that no record was left
    /// out of; and the others.
    fn covers(&self, ecosystem: &str, whole: bool, fitting: &Fitting<'_>) -> [Vec<Value>; 2] {
        let missed = self.missed.keys().filter(|(of, _)| of == ecosystem);
        let missed: BTreeSet<&str> = missed.map(|(_, name)| name.as_str()).collect();
        let [mut covers, mut partly] = [(); 2].map(|()| (Vec::new(), Map::new()));
        // Of what weighs too much the feed says nothing at all. A record about it is there only if it names something else
        // that is asked for: told by it, an owner would learn that somebody has that.
        let light = |(place, _): &(&usize, _)| !self.heavy.contains(place);
        for (place, shares) in fitting.holds.iter().filter(light) {
            let one = self.asked.get(*place);
            let Some(one) = one.filter(|one| one.ecosystem == ecosystem) else {
                continue;
            };
            let name = one.name.as_str();
            let left_out = match name {
                EVERY => !missed.is_empty(),
                _ => {
                    missed.contains(EVERY)
                        || missed.contains(name)
                        || IN_PART.contains(&(ecosystem, name))
                }
            };
            let (all, named) = if whole && !left_out {
                &mut covers
            } else {
                &mut partly
            };
            if name == EVERY {
                all.push(json!({ "ecosystem": ecosystem, "all": true }));
            } else {
                named.insert(name.to_owned(), Value::from(*shares));
            }
        }
        [covers, partly].map(|(mut all, named)| {
            if !named.is_empty() {
                all.push(json!({ "ecosystem": ecosystem, "packages": named }));
            }
            all
        })
    }

    /// Says what is asked for and is not covered, and why.
    fn tell(&self, fitting: &Fitting<'_>, told: &mut String) {
        for (of, name) in IN_PART {
            let places = self.places.get(of);
            if places.is_some_and(|one| one.named.contains_key(name)) {
                let _ = writeln!(
                    told,
                    "{of}/{name} is not covered: {NAME} has some of its advisories and not all, and what it has is in the feed"
                );
            }
        }
        for ((ecosystem, name), record) in &self.missed {
            let _ = writeln!(
                told,
                "{ecosystem}/{name} is not covered: {record:?} is about it and cannot be read here"
            );
        }
        for one in self.heavy.iter().filter_map(|place| self.asked.get(*place)) {
            let _ = writeln!(
                told,
                "{}/{} is not covered: with the records about it, all of them are more than {} bytes",
                one.ecosystem, one.name, self.held
            );
        }
        let left = self.asked.iter().enumerate();
        let left: Vec<String> = left
            .filter(|(place, _)| !fitting.holds.contains_key(place))
            .map(|(_, one)| format!("{}/{}", one.ecosystem, one.name))
            .collect();
        if let Some(first) = left
            .get(..left.len().min(TOLD))
            .filter(|one| !one.is_empty())
        {
            let _ = writeln!(
                told,
                "{} of the packages are not in the feed, since it has no room for them: {}{}",
                left.len(),
                first.join(", "),
                if left.len() > TOLD { " and others" } else { "" }
            );
        }
    }
}

/// The feed as [`advisory_feed`] reads it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Written<'a> {
    schema: &'static str,
    feed: &'static str,
    as_of: &'a str,
    made_at: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    list: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cut: Option<i32>,
    sources: Vec<Part<'a>>,
}

/// What it has of one source.
#[derive(Serialize)]
struct Part<'a> {
    id: &'static str,
    without: &'static [&'static str],
    snapshots: Vec<Snapshot>,
    covers: Vec<Value>,
    partly: Vec<Value>,
    advisories: Vec<Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    lacks: BTreeMap<&'a str, Option<String>>,
}

/// What the feed has of each source, of these snapshots of the first, which
/// lack these records, and this one of Node's.
fn parts<'a>(
    gathered: &Gathered,
    fitting: &Fitting<'_>,
    (osv, lacks): (Vec<Snapshot>, BTreeMap<&'a str, Option<String>>),
    node: Option<Snapshot>,
) -> Result<Vec<Part<'a>>, String> {
    let advisories = |of: &str| {
        let records = fitting.records.values().filter(|one| one.of == of);
        let records = records.map(|one| serde_json::from_str(&one.text));
        let records: Result<Vec<Value>, _> = records.collect();
        records.map_err(|_| "it could not be written as JSON".to_owned())
    };
    let (mut covers, mut partly) = (Vec::new(), Vec::new());
    for one in &osv {
        let [of, rest] = gathered.covers(&one.ecosystem, one.complete, fitting);
        covers.extend(of);
        partly.extend(rest);
    }
    let mut parts = vec![Part {
        id: SOURCE,
        without: &WITHOUT,
        snapshots: osv,
        covers,
        partly,
        advisories: advisories(SOURCE)?,
        lacks,
    }];
    if let Some(snapshot) = node {
        let (ecosystem, name) = node_releases::PACKAGE;
        let place = gathered.places.get(ecosystem);
        let place = place.and_then(|one| one.named.get(name));
        let shares = place.and_then(|place| fitting.holds.get(place));
        let holds = |shares| json!({ "ecosystem": ecosystem, "packages": { name: shares } });
        parts.push(Part {
            id: node_releases::SOURCE,
            without: &[],
            snapshots: vec![snapshot],
            covers: Vec::new(),
            partly: shares.map(holds).into_iter().collect(),
            advisories: advisories(node_releases::SOURCE)?,
            lacks: BTreeMap::new(),
        });
    }
    Ok(parts)
}

/// Makes the feed that covers these packages, and says what came of it.
///
/// # Errors
///
/// Why there is no new file. The one that was there is as it was.
pub async fn import(asked: &Import, packages: &str, bounds: &Bounds) -> Result<String, String> {
    let before = before(asked)?;
    let mut told = String::new();
    let mut gathered = Gathered::of(packages, &asked.ecosystems, &mut told)?;
    if gathered.asked.is_empty() {
        return Err(
            "no package of an ecosystem that was asked for is named, so there is nothing to cover"
                .to_owned(),
        );
    }
    gathered.held = bounds.held;
    let osv = gather(asked, before.as_ref(), &mut gathered, bounds, &mut told).await?;
    let node = node(asked, before.as_ref(), &mut gathered, &mut told)?;
    let lacks = gathered.lacks(&mut told)?;
    gathered.over(before.as_ref(), &lacks, &mut told);
    let all: Vec<&Snapshot> = osv.iter().chain(&node).collect();
    let as_of = as_of(&all, before.as_ref())?;
    let made_at = made_at(&as_of, before.as_ref())?;
    // What the archives lack takes of the feed what it takes, whoever asks for what.
    let of_lacks = json!(&lacks).to_string();
    let fitting = gathered.fit(ROOM.saturating_sub(of_lacks.len()));
    if fitting.holds.is_empty() {
        return Err(format!(
            "a feed holds {} advisories in {} bytes, and what stands first of these packages does not fit: ask for others",
            advisory_feed::MOST,
            advisory_feed::LARGEST
        ));
    }
    gathered.tell(&fitting, &mut told);
    let written = Written {
        schema: advisory_feed::SCHEMA,
        feed: NAME,
        as_of: &as_of,
        made_at: &made_at,
        list: gathered.list.as_deref(),
        cut: fitting.cut.filter(|_| gathered.list.is_some()),
        sources: parts(&gathered, &fitting, (osv, lacks), node)?,
    };
    let bytes = serde_json::to_vec(&written).map_err(|_| "it could not be written as JSON")?;
    let feed = put(&asked.out, &bytes, before.as_ref())?;
    let sources = feed.provenance.map_or_else(Vec::new, |one| one.sources);
    let covered = sources.iter().flat_map(|one| one.covers.values());
    let covered = covered.filter(|one| one.complete).count();
    let advisories = sources.iter().map(|one| one.advisories.len());
    let _ = writeln!(
        told,
        "{}: {} advisories in {} bytes, as of {as_of}, made {made_at}, {covered} covered",
        asked.out.display(),
        advisories.fold(0, usize::saturating_add),
        bytes.len()
    );
    let dated = codec::rfc3339_micros(&as_of);
    if dated.is_some_and(|dated| now_micros().saturating_sub(dated) > OLD) {
        let _ = writeln!(
            told,
            "that is more than {OLD_DAYS} days ago: nothing passes by a feed that old"
        );
    }
    Ok(told)
}

/// The feed that the new one is to take the place of. It says of when each
/// archive was and how many records it had, so without one nothing says whether
/// an archive is behind, and whoever knows that there is none has to say so.
fn before(asked: &Import) -> Result<Option<Feed>, String> {
    let there = advisory_feed::read(&asked.out);
    let ours = there.as_ref().is_ok_and(|feed| {
        let sources = feed.provenance.iter().flat_map(|one| &one.sources);
        sources.into_iter().any(|one| one.id == SOURCE)
    });
    let out = asked.out.display();
    if ours && asked.first {
        return Err(format!(
            "--first is for where there is no feed of {NAME} yet, and {out} is one"
        ));
    }
    if ours || asked.first {
        return Ok(there.ok());
    }
    let why = match there {
        Ok(_) => format!("{out} is no feed of {NAME}"),
        Err("feed_missing") => format!("there is no feed at {out}"),
        Err(why) => format!("{out} cannot be read as a feed ({why})"),
    };
    Err(format!(
        "{why}, and each archive is compared with what the last feed was made from. Put that one there, or say --first where there is none"
    ))
}

/// Reads every archive that is asked for, and says what they were.
async fn gather(
    asked: &Import,
    before: Option<&Feed>,
    gathered: &mut Gathered,
    bounds: &Bounds,
    told: &mut String,
) -> Result<Vec<Snapshot>, String> {
    let mut snapshots = Vec::new();
    // One that nobody here names a package of is read as well. A record may be about packages of two ecosystems, and
    // the later archive speaks for both: read for some alone, it would tell an owner of the one that others use the other.
    for ecosystem in &asked.ecosystems {
        let places = gathered.places.get(ecosystem);
        let count = places.map_or(0, |one| one.named.len());
        let read = snapshot(asked, ecosystem, gathered, bounds).await;
        let (
            Read {
                snapshot,
                others,
                whole,
            },
            had,
        ) = read
            .and_then(|read| {
                let fewer = asked.fewer.contains(ecosystem);
                let had = is_not_behind(SOURCE, &read.snapshot, before, fewer)?;
                Ok((read, had))
            })
            .map_err(|why| format!("{ecosystem}: {why}"))?;
        let _ = writeln!(
            told,
            "{ecosystem}: {} records in {} bytes, as of {}, sha256 {}, and {others} other files; {count} asked for, {} left out; {whole}{}{}",
            snapshot.records,
            snapshot.bytes,
            snapshot.as_of,
            snapshot.sha256,
            snapshot.left_out,
            if had {
                ""
            } else {
                "; there was none of it before to compare it with"
            },
            if asked.loose {
                "; they are files of a folder"
            } else {
                ""
            }
        );
        snapshots.push(snapshot);
    }
    Ok(snapshots)
}

/// Takes what Node's list of its releases says of the runtime, where a copy is
/// handed in and the runtime is asked for.
fn node(
    asked: &Import,
    before: Option<&Feed>,
    gathered: &mut Gathered,
    told: &mut String,
) -> Result<Option<Snapshot>, String> {
    let (Some(path), Some(as_of)) = (&asked.node, &asked.as_of) else {
        return Ok(None);
    };
    let (ecosystem, name) = node_releases::PACKAGE;
    let place = gathered.places.get(ecosystem);
    let Some(place) = place.and_then(|one| one.named.get(name)).copied() else {
        let _ = writeln!(
            told,
            "{ecosystem}/{name} is not asked for, so Node's list of its releases was not read"
        );
        return Ok(None);
    };
    let unread = |why: String| format!("{}: {why}", path.display());
    let file = File::open(path).map_err(|error| unread(format!("it cannot be read: {error}")))?;
    let (mut bytes, most) = (Vec::new(), node_releases::LARGEST);
    file.take(most.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| unread(format!("it cannot be read: {error}")))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > most {
        return Err(unread(format!("it is larger than {most} bytes")));
    }
    let read = node_releases::read(&bytes, as_of).map_err(unread)?;
    let fewer = asked.fewer.contains(ecosystem);
    is_not_behind(node_releases::SOURCE, &read.snapshot, before, fewer).map_err(unread)?;
    let _ = writeln!(
        told,
        "{ecosystem}/{name}: {} security releases among the {} of Node's own list, as of {as_of}; it does not mark all that mended something, so it covers nothing",
        read.records.len(),
        read.snapshot.records
    );
    for record in read.records {
        let id = record.get("id").and_then(Value::as_str).unwrap_or_default();
        let one = Heard {
            of: node_releases::SOURCE,
            text: record.to_string(),
            about: BTreeSet::from([place]),
        };
        gathered.keep(id.to_owned(), one);
    }
    Ok(Some(read.snapshot))
}

/// As of when the feed knows: the oldest date of what it covers something by,
/// or of anything in it where it covers nothing. The plane takes none that is
/// older than the one before.
fn as_of(snapshots: &[&Snapshot], before: Option<&Feed>) -> Result<String, String> {
    let at = |text: &str| codec::rfc3339_micros(text);
    let oldest = |by_all: bool| {
        let read = snapshots.iter().filter(|one| one.complete || by_all);
        read.min_by_key(|one| at(&one.as_of))
    };
    let oldest = oldest(false).or_else(|| oldest(true));
    let oldest = oldest.ok_or("there is nothing that it is made from")?;
    // The plane would refuse it, and the feed that stands would be gone from the disk.
    if let Some(later) = before.filter(|one| at(&oldest.as_of) < at(&one.as_of)) {
        return Err(format!(
            "what there is of {} is as of {}, and the feed that is there as of {}. A feed is as old as the oldest archive it is made from: do this again once that one is newer, or without it",
            oldest.ecosystem, oldest.as_of, later.as_of
        ));
    }
    Ok(oldest.as_of.clone())
}

/// Refuses what this source has of an ecosystem where it is ahead of the clock,
/// since every right one until then would be older; and where it is behind what
/// the feed that is there was made from: older, or with fewer records by more
/// than one in a hundred, unless that is said to be right, since what an
/// archive and its list lost alike neither tells. The plane would refuse the
/// first two. And whether there was one before.
fn is_not_behind(
    source: &str,
    snapshot: &Snapshot,
    before: Option<&Feed>,
    fewer: bool,
) -> Result<bool, String> {
    let (as_of, holds) = (&snapshot.as_of, snapshot.records);
    let at = |one: &Snapshot| codec::rfc3339_micros(&one.as_of);
    if at(snapshot) > Some(now_micros().saturating_add(AHEAD)) {
        return Err(format!(
            "it is as of {as_of}, which is ahead of this machine's clock"
        ));
    }
    if holds == 0 {
        return Err("it holds no record".to_owned());
    }
    let had = part(before, source)
        .into_iter()
        .flat_map(|one| &one.snapshots);
    let mut had = had.filter(|one| one.ecosystem == snapshot.ecosystem);
    let Some(had) = had.next() else {
        return Ok(false);
    };
    if at(snapshot) < at(had) {
        return Err(format!(
            "it is as of {as_of}, and the one that the feed that is there was made from as of {}",
            had.as_of
        ));
    }
    if !fewer && holds.saturating_mul(100) < had.records.saturating_mul(99) {
        return Err(format!(
            "it holds {holds} records, and the one that the feed that is there was made from held {}. If that is right, say --fewer {}",
            had.records, snapshot.ecosystem
        ));
    }
    Ok(true)
}

/// When the feed is made: now, or as late as what it was made from is dated by
/// a clock that is a little ahead of this one. Of two feeds of one date the
/// plane takes the one that was made later, so it is after the one that is
/// there.
fn made_at(as_of: &str, before: Option<&Feed>) -> Result<String, String> {
    let clock = "this machine's clock cannot be read";
    let (at, now) = (codec::rfc3339_micros, now_micros());
    let (dated, latest) = (at(as_of).ok_or(clock)?, now.saturating_add(AHEAD));
    let whole = |at: i64| at.saturating_sub(at.rem_euclid(SECOND));
    let mut made = whole(now).max(dated);
    let same = before.filter(|one| at(&one.as_of) == Some(dated));
    let last = same.and_then(|one| at(&one.provenance.as_ref()?.made_at));
    if let Some(last) = last.filter(|last| *last >= made) {
        made = whole(last).saturating_add(SECOND);
        if made > latest {
            return Err("the feed that is there was made ahead of this machine's clock".to_owned());
        }
    }
    if made == dated {
        return Ok(as_of.to_owned());
    }
    codec::rfc3339_text(made).ok_or_else(|| clock.to_owned())
}

/// What was read of an ecosystem: what it was, how many files of it are no
/// records, and what its list says of whether that was all, in words.
struct Read {
    snapshot: Snapshot,
    others: u64,
    whole: String,
}

/// Reads what there is of an ecosystem.
async fn snapshot(
    asked: &Import,
    ecosystem: &str,
    gathered: &mut Gathered,
    bounds: &Bounds,
) -> Result<Read, String> {
    let osv = advisory::osv_name(ecosystem).ok_or("it is no ecosystem of OSV")?;
    let archive = if asked.loose {
        None
    } else {
        let archive = published(asked, osv, ARCHIVE, bounds).await?;
        Some(archive.ok_or("its archive is not there")?)
    };
    let said = |dated: Option<&String>| dated.or(asked.as_of.as_ref()).cloned();
    let dated = said(archive.as_ref().and_then(|(_, dated)| dated.as_ref()))
        .and_then(|text| codec::rfc3339_micros(&text))
        .ok_or("its archive does not say when it was made: --as-of is needed")?;
    let mut list = match published(asked, osv, LIST, bounds).await? {
        None => None,
        Some((mut file, dated)) => {
            let unread = |why: String| format!("the list of its records is not read: {why}");
            let broken = |error: std::io::Error| unread(error.to_string());
            file.rewind().map_err(broken)?;
            let sha256 = codec::sha256_hex_of(&file).map_err(broken)?;
            file.rewind().map_err(broken)?;
            let index = Index::read(&file).map_err(unread)?;
            let latest = index.latest();
            let by_hand = dated.is_none();
            let dated = said(dated.as_ref()).and_then(|text| codec::rfc3339_micros(&text));
            let dated = dated.unwrap_or(latest);
            // A copy that stands still for weeks looks like one that is kept up of a source where nothing changes.
            let still = by_hand && dated.saturating_sub(latest) > OLD;
            Some((index, sha256, dated, still.then_some(latest)))
        }
    };
    let mut left_out = 0_u64;
    let mut each = |stem: &str, bytes: &[u8]| {
        let list = list.as_mut().map(|(index, ..)| index);
        let out = gathered.hear(ecosystem, stem, bytes, list)?;
        left_out = left_out.saturating_add(u64::from(out));
        Ok(())
    };
    let unread = |error: std::io::Error| format!("its archive cannot be read: {error}");
    let (counted, bytes, sha256) = match (archive, &asked.from) {
        (Some((mut file, _)), _) => {
            let bytes = file.metadata().map_err(unread)?.len();
            if bytes > bounds.largest {
                let largest = bounds.largest;
                return Err(format!("its archive is larger than {largest} bytes"));
            }
            file.rewind().map_err(unread)?;
            let sha256 = codec::sha256_hex_of(&file).map_err(unread)?;
            let counted = archive::records(&file, &mut each)
                .map_err(|why| format!("its archive is not read: {why}"))?;
            (counted, bytes, sha256)
        }
        (None, Place::Folder(folder)) if asked.loose => {
            archive::folder(&folder.join(osv), &mut each)
                .map_err(|why| format!("its folder is not read: {why}"))?
        }
        (None, _) => return Err("its archive is not there".to_owned()),
    };
    let (up_to, index, whole) = match list {
        None => (
            dated,
            None,
            "there is no list of its records, so it covers nothing".to_owned(),
        ),
        Some((index, sha256, listed, still)) => {
            // One that is about packages of two ecosystems is in the lists of both. What no advisory can go by, nobody was
            // told of.
            for (id, at) in index.lacking().filter(|(id, _)| advisory::is_id(id)) {
                let listed = gathered.listed.entry(id.into()).or_insert(at);
                *listed = at.max(*listed);
            }
            let compared = index.compared();
            let (up_to, all, mut words) = whole(&compared, dated, listed)?;
            if let Some(latest) = still.and_then(codec::rfc3339_text) {
                let _ = write!(
                    words,
                    "; the latest change that its list has is of {latest}, and its date was given by hand: if the copy stood still since then, it is as old as that"
                );
            }
            (up_to, Some((sha256, all, compared.absent)), words)
        }
    };
    let as_of = codec::rfc3339_text(up_to).ok_or("its archive is of no instant that is known")?;
    Ok(Read {
        snapshot: Snapshot {
            ecosystem: ecosystem.to_owned(),
            as_of,
            sha256,
            bytes,
            records: counted.records,
            left_out,
            complete: index.as_ref().is_some_and(|(_, all, _)| *all),
            absent: index.as_ref().map_or(0, |(_, _, absent)| *absent),
            index: index.map(|(sha256, ..)| sha256),
        },
        others: counted.others,
        whole,
    })
}

/// Up to when an archive of that date is known by its list, of that other date,
/// to have all that the source had; whether it is; and that in words.
///
/// The two are made one after the other, so an archive lacks what changed
/// between them. It lacks more where it was cut, and then something of long
/// ago is among it: that one is not taken.
fn whole(compared: &Compared, archive: i64, list: i64) -> Result<(i64, bool, String), String> {
    let text = |at: i64| codec::rfc3339_text(at).unwrap_or_else(|| "no known instant".to_owned());
    let mut up_to = archive.min(list);
    let mut why = format!("the list of its records is of {}", text(list));
    if let Some((oldest, id)) = &compared.oldest {
        let before = oldest.saturating_sub(SECOND);
        if before < up_to {
            up_to = before;
            why = format!(
                "it lacks {} of the records that its list has, {id} of {} the oldest of them",
                compared.lacking,
                text(*oldest)
            );
        }
    }
    if archive.saturating_sub(up_to) > OLD {
        return Err(format!(
            "its archive is of {}, and {why}: so it is not known to be whole",
            text(archive)
        ));
    }
    if let Some(one) = &compared.one_unlisted {
        let words = format!(
            "{} of them are not in the list of its records, {one} the first, so it covers nothing",
            compared.unlisted
        );
        return Ok((up_to, false, words));
    }
    let words = match (compared.lacking, compared.absent) {
        (0, _) => "it has all that its list has".to_owned(),
        (some, 0) => format!("its list has {some} that changed after it was made"),
        (some, absent) => format!(
            "its list has {some} that changed after it was made, and it has nothing at all of {absent} of them: whether those are new or were lost it does not say"
        ),
    };
    Ok((up_to, true, words))
}

/// A file that the source publishes of an ecosystem, and when it was made where
/// that is said with it. None where there is no such file.
async fn published(
    asked: &Import,
    ecosystem: &str,
    name: &str,
    bounds: &Bounds,
) -> Result<Option<(File, Option<String>)>, String> {
    match &asked.from {
        Place::Address(base) => {
            let address = format!("{base}/{ecosystem}/{name}");
            let fetched = fetch(&address, &asked.out, bounds);
            let fetched = timeout(bounds.whole, fetched).await.unwrap_or_else(|_| {
                let seconds = bounds.whole.as_secs();
                Err(format!("it was not there in {seconds} seconds"))
            });
            fetched.map_err(|why| format!("{address}: {why}"))
        }
        Place::Folder(folder) => {
            let path = folder.join(ecosystem).join(name);
            // Asked before it is opened: opening a pipe waits for whoever writes to it.
            let about = std::fs::metadata(&path).and_then(|about| {
                let plain = about.is_file().then_some(());
                plain.ok_or_else(|| std::io::Error::other("it is no file"))
            });
            match about.and_then(|()| File::open(&path)) {
                Ok(file) => Ok(Some((file, None))),
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
                Err(error) => Err(format!("{} cannot be read: {error}", path.display())),
            }
        }
    }
}

/// Fetches a file, and says when it was made, where its answer does; none where
/// the answer is that there is no such file. It goes into a file that has no
/// name by the time that anything is in it, so that nothing of it is left
/// behind, however this ends.
async fn fetch(
    address: &str,
    out: &Path,
    bounds: &Bounds,
) -> Result<Option<(File, Option<String>)>, String> {
    let quiet = |_| format!("nothing arrived for {} seconds", bounds.quiet.as_secs());
    let large = || format!("it is larger than {} bytes", bounds.largest);
    let request = Request::get(address)
        .header(USER_AGENT, lookups::AGENT)
        .header(ACCEPT_ENCODING, "identity")
        .body(Empty::<Bytes>::new())
        .map_err(|_| "it is no address that can be asked")?;
    let connector = lookups::connector(address.starts_with("http://"))?;
    let client: Client<HttpsConnector<HttpConnector>, _> =
        Client::builder(TokioExecutor::new()).build(connector);
    let answer = timeout(bounds.quiet, client.request(request)).await;
    let answer = answer.map_err(quiet)?.map_err(|error| {
        // What stopped it is under what the client says of it: a refusal, a name that is not known, a certificate.
        let mut cause: &dyn Error = &error;
        while let Some(under) = cause.source() {
            cause = under;
        }
        format!("it could not be reached: {cause}")
    })?;
    let status = answer.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if status != StatusCode::OK {
        let elsewhere = if status.is_redirection() {
            ", and what leads elsewhere is not followed"
        } else {
            ""
        };
        return Err(format!("it answered {}{elsewhere}", status.as_u16()));
    }
    let headers = answer.headers();
    if headers
        .get(CONTENT_ENCODING)
        .is_some_and(|by| by != "identity")
    {
        return Err("it was packed once more on its way".to_owned());
    }
    let dated = headers.get(LAST_MODIFIED);
    let dated = dated.and_then(|said| http_date(said.to_str().ok()?));
    if answer.body().size_hint().lower() > bounds.largest {
        return Err(large());
    }
    let (path, mut file) = beside(out)?;
    std::fs::remove_file(&path).map_err(|error| unwritten(&path, &error))?;
    let (mut body, mut size) = (answer.into_body(), 0_u64);
    while let Some(part) = timeout(bounds.quiet, body.frame()).await.map_err(quiet)? {
        let part = part.map_err(|_| "it broke off before its end")?;
        let Some(bytes) = part.data_ref() else {
            continue;
        };
        size = size.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if size > bounds.largest {
            return Err(large());
        }
        file.write_all(bytes)
            .map_err(|error| unwritten(&path, &error))?;
    }
    Ok(Some((file, dated)))
}

/// The instant of a header's date (`Sat, 26 Dec 2026 08:00:00 GMT`), as a feed has it.
fn http_date(text: &str) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = text.split(' ').collect();
    let [_, day, month, year, time, "GMT"] = parts.as_slice() else {
        return None;
    };
    let month = MONTHS.iter().position(|one| one == month)?.checked_add(1)?;
    let text = format!("{year}-{month:02}-{day}T{time}Z");
    instant(&text).map(str::to_owned)
}

fn unwritten(path: &Path, error: &std::io::Error) -> String {
    format!("{} cannot be written: {error}", path.display())
}

/// A new file beside another, on its disk, so that it can take its place at once.
fn beside(out: &Path) -> Result<(PathBuf, File), String> {
    let name = out.file_name().unwrap_or_default().to_string_lossy();
    let new = format!(".{name}.{}.{}", std::process::id(), now_micros());
    let path = out.with_file_name(new);
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create_new(true);
    // Its owner's alone to change. The shell it is made from may allow less than this, and never more: in a container it
    // may allow all, and the plane's own user would be able to write what it judges by.
    let file = options.mode(0o644).open(&path);
    file.map(|file| (path.clone(), file))
        .map_err(|error| unwritten(&path, &error))
}

/// Puts the feed in its place, once the plane's own reader has read it from
/// the disk, and says what that reads. What lies there has to be the one that it
/// was compared with: another run may have been quicker, with newer archives.
fn put(out: &Path, bytes: &[u8], before: Option<&Feed>) -> Result<Feed, String> {
    let (path, mut file) = beside(out)?;
    let mut place = || {
        let unwritten = |error| unwritten(out, &error);
        file.write_all(bytes).map_err(unwritten)?;
        file.sync_all().map_err(unwritten)?;
        let read = advisory_feed::read(&path);
        let feed = read.map_err(|why| format!("the feed that was made would be refused: {why}"))?;
        let there = advisory_feed::read(out).ok();
        if there.map(|one| one.digest).as_ref() != before.map(|one| &one.digest) {
            return Err(format!(
                "{} is another feed than when this run began, so nothing was put there: do this again",
                out.display()
            ));
        }
        std::fs::rename(&path, out).map_err(unwritten)?;
        // The name is the folder's to keep. Where it does not, a machine that stops now comes back with the old file,
        // which is whole too.
        let _ = out.parent().map(|of| File::open(of)?.sync_all());
        Ok(feed)
    };
    let placed = place();
    if placed.is_err() {
        let _ = std::fs::remove_file(&path);
    }
    placed
}
