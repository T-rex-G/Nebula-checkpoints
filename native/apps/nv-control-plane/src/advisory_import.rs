//! Makes a feed of advisories from a public source (NX-8, ADR-125): a command
//! that an operator runs. What serves never fetches anything.
//!
//! The source is the export of OSV.dev, or a copy of it: for each ecosystem one
//! archive, `<Ecosystem>/all.zip`, with a file for each record. The whole of an
//! archive is read and the choice is made here, so nobody is told which
//! packages a deployment uses. What arrives is data from elsewhere. It is
//! bounded in size and in time, no redirect is followed, and no address in it is
//! used. A record that names a package that was asked for, and that cannot be
//! read here, leaves that package not covered, and is told of. So is a package
//! that a feed has no room for: they stand in the order they are given, which
//! has a turn for each workspace, and the last of them are left out.
//!
//! The file is written beside the one it replaces, read as the plane reads it
//! ([`crate::advisory_feed`]), and only then put in its place. A run that fails
//! leaves that one as it was. That one says how many records each archive had,
//! and one that has far fewer now is not taken for the whole of its ecosystem.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Seek, Write};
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
use nv_authority_pg::advisories::{EVERY, Feed, LONGEST_RECORD, MOST_NAMED, OLD_DAYS, Snapshot};
use nv_github::{Base, codec};
use nv_manifests::advisory::{self, Advisory, instant, package_key};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::timeout;

use crate::assets::now_micros;
use crate::{advisory_feed, archive, lookups};

/// What the program says of its arguments.
pub const USAGE: &str = "\
nv-control-plane serves when it is given no arguments. Its commands:

  nv-control-plane advisories packages
      prints each package that the inventories and the records of this
      deployment name, as ecosystem/name: the first of every workspace, then the
      second of each. It asks the database that NV_NATIVE_ASSETS_DATABASE_URL
      names, and nobody else.

  nv-control-plane advisories import --from <address or folder>
      --ecosystem <name> [--ecosystem <name> ...] [--packages <file>]
      [--as-of <instant>] [--first] [--fewer <name> ...] [--loose]
      [--allow-loopback-http] --out <absolute file>
      makes the file that NV_ADVISORY_FEED_FILE names, from the archives
      <Ecosystem>/all.zip of OSV.dev, or of a folder with a copy of them. The
      last feed has to lie at --out: each archive is compared with the one that
      it was made from.

      --from       https://storage.googleapis.com/osv-vulnerabilities, another
                   https address, or a folder of this machine
      --ecosystem  npm, pypi, go, maven, packagist, rubygems, cargo or nuget
      --packages   what it is to cover, in lines as the command above prints
                   them; cargo/* is all of one. Where there is no room for all,
                   the last lines are left out. Without it that command's
                   database is asked
      --as-of      when an archive was made, such as 2026-12-26T00:00:00Z, where
                   it does not say so itself; a folder never does
      --first      there is no feed of this source at --out yet
      --fewer      this ecosystem's archive is right, though it has fewer than
                   half the records of the last one
      --loose      the folder has the records of each ecosystem as files of
                   their own, <Ecosystem>/<id>.json, and no archive
";

/// How the feed is called, and the id of its source.
const NAME: &str = "OSV.dev";
const SOURCE: &str = "osv";
/// What is left out of every record: long texts for people, and links. Nothing
/// here reads them, and they are most of what a record weighs.
const WITHOUT: [&str; 3] = ["credits", "details", "references"];
/// How far ahead of this machine's clock an archive may be dated, and a record
/// changed: as far as the plane lets a feed be.
const AHEAD: i64 = 300 * SECOND;
const SECOND: i64 = 1_000_000;
/// What a feed's file has room for beside its own fields, and what of that one
/// of the most advisories that it may hold has.
const ROOM: usize = (8 << 20) - (16 << 10);
const SHARE: usize = ROOM.div_ceil(advisory_feed::MOST);
/// The most that is held at once of the records about what is asked for.
const HELD: usize = 256 << 20;
/// How many of the packages that there is no room for are told by name.
const TOLD: usize = 20;
/// What the source has some advisories of, and not all. The Node runtime goes by
/// the name of a package of npm, and Node publishes its own: when npm's were
/// asked on 22 December 2026 they had one of them, and nothing of what the
/// release of 7 December mended (scripts/audit-production.js). What there is is
/// told, and that is no word of the rest.
const IN_PART: [(&str, &str); 1] = [("npm", "node")];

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
    /// The file that says what is to be covered. None: the database is asked.
    pub packages: Option<PathBuf>,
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
}

impl Bounds {
    pub const DEFAULT: Self = Self {
        largest: 1 << 30,
        quiet: Duration::from_secs(30),
        whole: Duration::from_mins(30),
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
    let needed = |option: &str| {
        let value = once.get(option).copied();
        value.ok_or_else(|| format!("{option} is needed"))
    };
    let (from, out) = (needed("--from")?, PathBuf::from(needed("--out")?));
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
    if !out.is_absolute() || out.file_name().is_none() {
        return Err("--out has to be the absolute path of a file".to_owned());
    }
    let as_of = once.get("--as-of").map(|text| (*text).to_owned());
    if as_of.as_deref().is_some_and(|text| instant(text).is_none()) {
        return Err("--as-of has to be an instant such as 2026-12-26T00:00:00Z".to_owned());
    }
    let from = if from.contains("://") {
        if loose {
            return Err("--loose is of a folder, and --from is an address".to_owned());
        }
        let address = Base::parse(from, said.contains("--allow-loopback-http"));
        let address = address.map(|_| from.trim_end_matches('/').to_owned());
        Place::Address(address.ok_or("--from has to be an https address without a query, or with --allow-loopback-http an http one of this host")?)
    } else if as_of.is_none() {
        return Err("a folder does not say when its archives were made: --as-of is needed".into());
    } else {
        Place::Folder(PathBuf::from(from))
    };
    Ok(Asked::Import(Import {
        from,
        ecosystems,
        packages: once.get("--packages").map(PathBuf::from),
        as_of,
        first,
        fewer,
        loose,
        out,
    }))
}

/// What is asked for, and what the archives hold of it.
struct Gathered {
    /// Each package that is asked for, its ecosystem and its name, in the order
    /// they are given. [`EVERY`] is all of an ecosystem.
    asked: Vec<(String, String)>,
    /// Their places in that order, by ecosystem.
    places: BTreeMap<String, Places>,
    /// Each record about one of them, by its id, and how long all of them are.
    heard: BTreeMap<String, Heard>,
    size: usize,
    /// What is asked for and cannot be covered, and the first record that it is so for.
    missed: BTreeMap<(String, String), String>,
    /// The latest instant that a record may have been changed at.
    latest: i64,
}

/// The first place of an ecosystem's packages, and each by its name.
struct Places {
    first: usize,
    named: BTreeMap<String, usize>,
}

/// A record: when it was last changed, its text, and the places of what it is
/// about and is asked for.
struct Heard {
    changed: i64,
    text: String,
    about: BTreeSet<usize>,
}

/// What a feed has room for: the places it covers, and its records by their ids.
#[derive(Default)]
struct Fitting<'a> {
    covered: BTreeSet<usize>,
    records: BTreeMap<&'a str, &'a str>,
}

/// What a name or a record takes of a feed's file, with the comma after it.
fn takes(text: &str) -> usize {
    text.len().saturating_add(1)
}

impl Gathered {
    /// Nothing yet, of these packages: a line for each, its ecosystem and its
    /// name. What is named and is not asked for is told of.
    fn of(lines: &str, ecosystems: &BTreeSet<String>, told: &mut String) -> Result<Self, String> {
        let (mut unasked, mut beyond) = (BTreeMap::<&str, usize>::new(), 0_usize);
        let mut all = Self {
            asked: Vec::new(),
            places: BTreeMap::new(),
            heard: BTreeMap::new(),
            size: 0,
            missed: BTreeMap::new(),
            latest: now_micros().saturating_add(AHEAD),
        };
        for (before, line) in lines.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let read = line
                .split_once('/')
                .filter(|(ecosystem, _)| advisory::covers(ecosystem))
                .and_then(|(ecosystem, name)| Some((ecosystem, package_key(ecosystem, name)?)));
            let (ecosystem, name) = read.ok_or_else(|| {
                let line = before.saturating_add(1);
                format!("line {line} of the packages is not an ecosystem and a name: npm/lodash")
            })?;
            if !ecosystems.contains(ecosystem) {
                let count = unasked.entry(ecosystem).or_default();
                *count = count.saturating_add(1);
                continue;
            }
            let part = IN_PART.iter().find(|(of, _)| *of == ecosystem);
            if let Some((_, part)) = part.filter(|_| name == EVERY) {
                return Err(format!(
                    "{line} cannot be covered, since {NAME} has not every advisory of {part}: name its packages"
                ));
            }
            let place = all.asked.len();
            let places = all.places.get(ecosystem);
            if places.is_some_and(|one| one.named.contains_key(&name)) {
                continue;
            }
            if place == MOST_NAMED {
                beyond = beyond.saturating_add(1);
                continue;
            }
            let places = all.places.entry(ecosystem.to_owned());
            let places = places.or_insert_with(|| Places {
                first: place,
                named: BTreeMap::new(),
            });
            places.named.insert(name.clone(), place);
            all.asked.push((ecosystem.to_owned(), name));
        }
        for (ecosystem, count) in unasked {
            let _ = writeln!(
                told,
                "{ecosystem}: {count} named and not asked for, so not covered"
            );
        }
        if beyond > 0 {
            let _ = writeln!(
                told,
                "the last {beyond} of the packages are not covered: a feed may cover {MOST_NAMED}"
            );
        }
        Ok(all)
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
    /// asked for, and says whether it had to be left out though it does.
    fn hear(&mut self, ecosystem: &str, stem: &str, bytes: &[u8]) -> Result<bool, String> {
        let mut record: Value = serde_json::from_slice(bytes).map_err(|_| "is no JSON")?;
        let fields = record.as_object_mut().ok_or("is no record")?;
        for field in WITHOUT {
            fields.remove(field);
        }
        // What does not say which packages it is about may be about any of them. So is what names all of them at once,
        // which nothing here can compare with a version.
        let named: Option<Vec<(&str, String)>> = advisory::named(&record);
        let mut named = named.unwrap_or_else(|| vec![(ecosystem, EVERY.to_owned())]);
        named.retain(|(of, name)| !self.at(of, name).is_empty());
        if named.is_empty() {
            return Ok(false);
        }
        let text = record.to_string();
        let plain = named.iter().all(|(_, name)| name != EVERY) && text.len() <= LONGEST_RECORD;
        let read = Advisory::read(&record).filter(|one| plain && one.id == stem);
        let read = read.and_then(|one| Some((codec::rfc3339_micros(&one.modified)?, one.id)));
        // One that was changed ahead of the clock would keep every later word of it out.
        let Some((changed, id)) = read.filter(|(changed, _)| *changed <= self.latest) else {
            for (of, name) in named {
                // Where all of an ecosystem is asked for, one record leaves none of it covered.
                let places = self.places.get(of);
                let all = places.is_some_and(|one| one.named.contains_key(EVERY));
                let name = if all { EVERY.to_owned() } else { name };
                let missed = self.missed.entry((of.to_owned(), name));
                missed.or_insert_with(|| stem.to_owned());
            }
            return Ok(true);
        };
        // One about packages of two ecosystems is in both archives, which may be of two hours: the later word stands.
        let was = self.heard.get(&id);
        if was.is_some_and(|was| (was.changed, &was.text) >= (changed, &text)) {
            return Ok(false);
        }
        let about = named.iter().flat_map(|(of, name)| self.at(of, name));
        let one = Heard {
            changed,
            about: about.collect(),
            text,
        };
        self.size = self.size.saturating_add(one.text.len());
        let was = self.heard.insert(id, one).map_or(0, |was| was.text.len());
        self.size = self.size.saturating_sub(was);
        if self.size > HELD {
            return Err(format!(
                "is one more about these packages than {HELD} bytes hold: ask for fewer"
            ));
        }
        Ok(false)
    }

    /// What a feed has room for. The packages have their turns in the order they
    /// are given, and one that takes as much of a feed as many others waits for
    /// as many: neither whoever names a great number of them, nor one that
    /// hundreds of advisories name, keeps the others out. What does not fit when
    /// its turn comes is left out.
    fn fit(&self) -> Fitting<'_> {
        let mut named: Vec<Vec<(&str, &str)>> = vec![Vec::new(); self.asked.len()];
        for (id, one) in &self.heard {
            for place in &one.about {
                if let Some(by) = named.get_mut(*place) {
                    by.push((id, &one.text));
                }
            }
        }
        let size = |all: &[(&str, &str)]| {
            let each = all.iter().map(|(_, text)| takes(text));
            each.fold(0, usize::saturating_add)
        };
        let turn = |(place, by): (usize, &Vec<(&str, &str)>)| {
            let shares = by.len().max(size(by).div_ceil(SHARE));
            (place.saturating_add(shares), place)
        };
        let mut turns: Vec<(usize, usize)> = named.iter().enumerate().map(turn).collect();
        turns.sort_unstable();
        let (mut fitting, mut taken) = (Fitting::default(), 0_usize);
        for (_, place) in turns {
            let (Some((_, name)), Some(by)) = (self.asked.get(place), named.get(place)) else {
                continue;
            };
            let held = |(id, _): &(&str, &str)| fitting.records.contains_key(id);
            let more: Vec<_> = by.iter().copied().filter(|one| !held(one)).collect();
            let count = fitting.records.len().saturating_add(more.len());
            let with = taken
                .saturating_add(takes(&json!(name).to_string()))
                .saturating_add(size(&more));
            if count <= advisory_feed::MOST && with <= ROOM {
                taken = with;
                fitting.covered.insert(place);
                fitting.records.extend(more);
            }
        }
        fitting
    }

    /// What of an ecosystem can be said to be covered: of what is asked for and
    /// there is room for, all that no record was left out of and that the source
    /// has every advisory of. None of it is nothing to say.
    fn covers(&self, ecosystem: &str, covered: &BTreeSet<usize>) -> Option<Value> {
        let named = &self.places.get(ecosystem)?.named;
        let missed = self.missed.keys().filter(|(of, _)| of == ecosystem);
        let missed: BTreeSet<&str> = missed.map(|(_, name)| name.as_str()).collect();
        if named
            .get(EVERY)
            .is_some_and(|place| covered.contains(place))
        {
            let all = missed.is_empty();
            return all.then(|| json!({ "ecosystem": ecosystem, "all": true }));
        }
        let packages: Vec<&str> = named
            .iter()
            .filter(|(_, place)| covered.contains(place))
            .map(|(name, _)| name.as_str())
            .filter(|name| !missed.contains(EVERY) && !missed.contains(name))
            .filter(|name| !IN_PART.contains(&(ecosystem, name)))
            .collect();
        (!packages.is_empty()).then(|| json!({ "ecosystem": ecosystem, "packages": packages }))
    }

    /// Says what is asked for and is not covered, and why.
    fn tell(&self, covered: &BTreeSet<usize>, told: &mut String) {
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
        let left = self.asked.iter().enumerate();
        let left: Vec<String> = left
            .filter(|(place, _)| !covered.contains(place))
            .map(|(_, (ecosystem, name))| format!("{ecosystem}/{name}"))
            .collect();
        if let Some(first) = left
            .get(..left.len().min(TOLD))
            .filter(|one| !one.is_empty())
        {
            let _ = writeln!(
                told,
                "{} of the packages are not covered, since a feed has no room for them: {}{}",
                left.len(),
                first.join(", "),
                if left.len() > TOLD { " and others" } else { "" }
            );
        }
    }
}

/// The feed's second form, as [`advisory_feed`] reads it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Written<'a> {
    schema: &'static str,
    feed: &'static str,
    as_of: &'a str,
    made_at: &'a str,
    source: Value,
    covers: Vec<Value>,
    advisories: Vec<Value>,
}

/// Makes the feed that covers these packages, a line for each, and says what
/// came of it.
///
/// # Errors
///
/// Why there is no new file. The one that was there is as it was.
pub async fn import(asked: &Import, packages: &str, bounds: &Bounds) -> Result<String, String> {
    let before = before(asked)?;
    let mut told = String::new();
    let mut gathered = Gathered::of(packages, &asked.ecosystems, &mut told)?;
    let (snapshots, as_of) =
        gather(asked, before.as_ref(), &mut gathered, bounds, &mut told).await?;
    let made_at = made_at(&as_of, before.as_ref())?;
    let fitting = gathered.fit();
    if fitting.covered.is_empty() {
        return Err(format!(
            "a feed holds {} advisories in {} bytes, and not one of these packages fits: ask for others",
            advisory_feed::MOST,
            advisory_feed::LARGEST
        ));
    }
    gathered.tell(&fitting.covered, &mut told);
    let ecosystems = asked.ecosystems.iter();
    let unwritten = |_| "it could not be written as JSON";
    let advisories = fitting
        .records
        .values()
        .map(|text| serde_json::from_str(text));
    let written = Written {
        schema: advisory_feed::SCHEMA,
        feed: NAME,
        as_of: &as_of,
        made_at: &made_at,
        source: json!({ "id": SOURCE, "without": WITHOUT, "snapshots": snapshots }),
        covers: ecosystems
            .filter_map(|of| gathered.covers(of, &fitting.covered))
            .collect(),
        advisories: advisories.collect::<Result<_, _>>().map_err(unwritten)?,
    };
    let bytes = serde_json::to_vec(&written).map_err(unwritten)?;
    let feed = put(&asked.out, &bytes)?;
    let covered = feed.provenance.map_or(0, |one| one.covers.len());
    let _ = writeln!(
        told,
        "{}: {} advisories in {} bytes, as of {as_of}, made {made_at}, {covered} covered",
        asked.out.display(),
        feed.advisories.len(),
        bytes.len()
    );
    let old = SECOND.saturating_mul(86_400).saturating_mul(OLD_DAYS);
    let dated = codec::rfc3339_micros(&as_of);
    if dated.is_some_and(|dated| now_micros().saturating_sub(dated) > old) {
        let _ = writeln!(
            told,
            "that is more than {OLD_DAYS} days ago: nothing passes by a feed that old"
        );
    }
    Ok(told)
}

/// The feed that the new one is to take the place of. It says how many records
/// each archive had, so without one nothing says whether an archive is whole,
/// and whoever knows that there is none has to say so.
fn before(asked: &Import) -> Result<Option<Feed>, String> {
    let there = advisory_feed::read(&asked.out);
    let ours = there.as_ref().is_ok_and(|feed| {
        let says = feed.provenance.as_ref();
        says.is_some_and(|one| one.source == SOURCE)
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

/// Reads every archive that is asked for, and says what they were and the
/// oldest of their dates, which is as of when the feed knows.
async fn gather(
    asked: &Import,
    before: Option<&Feed>,
    gathered: &mut Gathered,
    bounds: &Bounds,
    told: &mut String,
) -> Result<(Vec<Snapshot>, String), String> {
    let at = |text: &str| codec::rfc3339_micros(text);
    let (mut snapshots, mut oldest) = (Vec::new(), None::<(String, &str)>);
    for ecosystem in &asked.ecosystems {
        let Some(count) = gathered.places.get(ecosystem).map(|one| one.named.len()) else {
            let _ = writeln!(
                told,
                "{ecosystem}: no package of it is named, so nothing of it was read"
            );
            continue;
        };
        let read = snapshot(asked, ecosystem, gathered, bounds).await;
        let ((snapshot, dated, others), had) = read
            .and_then(|read| {
                let had = whole(&read.0, before, asked.fewer.contains(ecosystem))?;
                Ok((read, had))
            })
            .map_err(|why| format!("{ecosystem}: {why}"))?;
        let _ = writeln!(
            told,
            "{ecosystem}: {} records in {} bytes, as of {dated}, sha256 {}, and {others} other files; {count} asked for, {} left out{}{}",
            snapshot.records,
            snapshot.bytes,
            snapshot.sha256,
            snapshot.left_out,
            if had {
                ""
            } else {
                "; there was none of it before to compare it with"
            },
            if asked.loose {
                "; they are files of a folder, and nothing says that none is missing"
            } else {
                ""
            }
        );
        if oldest.as_ref().is_none_or(|(one, _)| at(&dated) < at(one)) {
            oldest = Some((dated, ecosystem));
        }
        snapshots.push(snapshot);
    }
    let (as_of, ecosystem) = oldest.ok_or(
        "no package of an ecosystem that was asked for is named, so there is nothing to cover",
    )?;
    // The plane would refuse it, and the feed that stands would be gone from the disk.
    if let Some(later) = before.filter(|one| at(&as_of) < at(&one.as_of)) {
        return Err(format!(
            "the archive of {ecosystem} is as of {as_of}, and the feed that is there as of {}. A feed is as old as the oldest archive it is made from: do this again once that one is newer, or without {ecosystem}",
            later.as_of
        ));
    }
    Ok((snapshots, as_of))
}

/// Refuses what cannot be all that its ecosystem has: no record, or fewer than
/// half as many as the feed that is there was made from, unless that is said to
/// be right. Cut short where it was made it would be silent of most of them, and
/// a feed's silence is an answer. And whether there was one to compare it with.
fn whole(snapshot: &Snapshot, before: Option<&Feed>, fewer: bool) -> Result<bool, String> {
    let before = before.and_then(|feed| feed.provenance.as_ref());
    let mut had = before
        .filter(|one| one.source == SOURCE)
        .into_iter()
        .flat_map(|one| &one.snapshots);
    let had = had.find(|one| one.ecosystem == snapshot.ecosystem);
    let (holds, had) = (snapshot.records, had.map(|one| one.records));
    if holds == 0 {
        return Err("its archive holds no record".to_owned());
    }
    if let Some(had) = had.filter(|had| !fewer && holds.saturating_mul(2) < *had) {
        return Err(format!(
            "its archive holds {holds} records, and the one that the feed that is there was made from held {had}. If that is right, say --fewer {}",
            snapshot.ecosystem
        ));
    }
    Ok(had.is_some())
}

/// When the feed is made: now, or as late as what it was made from is dated by
/// a clock that is a little ahead of this one. Of two feeds of one date the
/// plane takes the one that was made later, so it is after the one that is
/// there.
fn made_at(as_of: &str, before: Option<&Feed>) -> Result<String, String> {
    let clock = "this machine's clock cannot be read";
    let (at, now) = (codec::rfc3339_micros, now_micros());
    let (dated, latest) = (at(as_of).ok_or(clock)?, now.saturating_add(AHEAD));
    if dated > latest {
        return Err(format!(
            "its archives are dated {as_of}, which is ahead of this machine's clock"
        ));
    }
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

/// Reads what there is of an ecosystem, and says what it was, when it was made,
/// and how many files of it are no records.
async fn snapshot(
    asked: &Import,
    ecosystem: &str,
    gathered: &mut Gathered,
    bounds: &Bounds,
) -> Result<(Snapshot, String, u64), String> {
    let osv = advisory::osv_name(ecosystem).ok_or("it is no ecosystem of OSV")?;
    let mut left_out = 0_u64;
    let mut each = |stem: &str, bytes: &[u8]| {
        left_out = left_out.saturating_add(u64::from(gathered.hear(ecosystem, stem, bytes)?));
        Ok(())
    };
    let unread = |error: std::io::Error| format!("its archive cannot be read: {error}");
    let (file, dated) = match &asked.from {
        Place::Address(base) => {
            let address = format!("{base}/{osv}/all.zip");
            let fetched = fetch(&address, &asked.out, bounds);
            let fetched = timeout(bounds.whole, fetched).await.unwrap_or_else(|_| {
                let seconds = bounds.whole.as_secs();
                Err(format!("it was not there in {seconds} seconds"))
            });
            let (file, dated) = fetched.map_err(|why| format!("{address}: {why}"))?;
            (Some(file), dated)
        }
        Place::Folder(_) if asked.loose => (None, None),
        Place::Folder(folder) => {
            let file = File::open(folder.join(osv).join("all.zip")).map_err(unread)?;
            (Some(file), None)
        }
    };
    let dated = dated.or_else(|| asked.as_of.clone());
    let dated = dated.ok_or("its archive does not say when it was made: --as-of is needed")?;
    let (counted, bytes, sha256) = match (file, &asked.from) {
        (Some(mut file), _) => {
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
        (None, Place::Folder(folder)) => archive::folder(&folder.join(osv), &mut each)
            .map_err(|why| format!("its folder is not read: {why}"))?,
        (None, Place::Address(_)) => return Err("nothing arrived".to_owned()),
    };
    let snapshot = Snapshot {
        ecosystem: ecosystem.to_owned(),
        sha256,
        bytes,
        records: counted.records,
        left_out,
    };
    Ok((snapshot, dated, counted.others))
}

/// Fetches an archive, and says when it was made, where its answer does. It
/// goes into a file that has no name by the time that anything is in it, so
/// that nothing of it is left behind, however this ends.
async fn fetch(
    address: &str,
    out: &Path,
    bounds: &Bounds,
) -> Result<(File, Option<String>), String> {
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
    Ok((file, dated))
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
/// the disk, and says what that reads.
fn put(out: &Path, bytes: &[u8]) -> Result<Feed, String> {
    let (path, mut file) = beside(out)?;
    let mut place = || {
        let unwritten = |error| unwritten(out, &error);
        file.write_all(bytes).map_err(unwritten)?;
        file.sync_all().map_err(unwritten)?;
        let read = advisory_feed::read(&path);
        let feed = read.map_err(|why| format!("the feed that was made would be refused: {why}"))?;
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
