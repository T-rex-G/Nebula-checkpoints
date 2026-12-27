//! Makes a feed of advisories from a public source (NX-8, ADR-125): a command
//! that an operator runs. What serves never fetches anything.
//!
//! The source is the export of OSV.dev, or a copy of it: for each ecosystem one
//! archive, `<Ecosystem>/all.zip`, with a file for each record. The whole of an
//! archive is read and the choice is made here, so nobody is told which
//! packages a deployment uses. What arrives is data from elsewhere. It is
//! bounded in size and in time, no redirect is followed, and no address in it is
//! used. A record that names a package that was asked for, and that cannot be
//! read here, leaves that package not covered, and is told of.
//!
//! The file is written beside the one it replaces, read as the plane reads it
//! ([`crate::advisory_feed`]), and only then put in its place. A run that fails
//! leaves that one as it was.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Seek, Write};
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
use nv_authority_pg::advisories::{EVERY, Feed, LONGEST_RECORD, Snapshot};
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
      deployment name, as ecosystem/name. It asks the database that
      NV_NATIVE_ASSETS_DATABASE_URL names, and nobody else.

  nv-control-plane advisories import --from <address or folder>
      --ecosystem <name> [--ecosystem <name> ...] [--packages <file>]
      [--as-of <instant>] [--allow-loopback-http] --out <absolute file>
      makes the file that NV_ADVISORY_FEED_FILE names, from the archives
      <Ecosystem>/all.zip of OSV.dev, or of a folder with a copy of them.

      --from       https://storage.googleapis.com/osv-vulnerabilities, another
                   https address, or a folder of this machine
      --ecosystem  npm, pypi, go, maven, packagist, rubygems, cargo or nuget
      --packages   what it is to cover, in lines as the command above prints
                   them; cargo/* is all of one. Without it that command's
                   database is asked
      --as-of      when an archive was made, such as 2026-12-26T00:00:00Z, where
                   it does not say so itself; a folder never does
";

/// How the feed is called, and the id of its source.
const NAME: &str = "OSV.dev";
const SOURCE: &str = "osv";
/// What is left out of every record: long texts for people, and links. Nothing
/// here reads them, and they are most of what a record weighs.
const WITHOUT: [&str; 3] = ["credits", "details", "references"];
/// How far ahead of this machine's clock an archive may be dated: as far as the
/// plane lets a feed be.
const AHEAD: i64 = 5 * 60 * 1_000_000;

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
    let (mut ecosystems, mut once, mut loopback) = (BTreeSet::new(), BTreeMap::new(), false);
    while let Some(option) = options.next() {
        if option == "--allow-loopback-http" {
            loopback = true;
            continue;
        }
        if !["--from", "--ecosystem", "--packages", "--as-of", "--out"].contains(&option) {
            return Err(format!("{option:?} is no option of this command"));
        }
        let value = options
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with("--"))
            .ok_or_else(|| format!("{option} needs a value"))?;
        if option != "--ecosystem" {
            if once.insert(option, value).is_some() {
                return Err(format!("{option} is there twice"));
            }
        } else if advisory::covers(value) {
            ecosystems.insert(value.to_owned());
        } else {
            return Err(format!(
                "{value:?} is no ecosystem that advisories are read for here"
            ));
        }
    }
    let needed = |option: &str| {
        let value = once.get(option).copied();
        value.ok_or_else(|| format!("{option} is needed"))
    };
    let (from, out) = (needed("--from")?, PathBuf::from(needed("--out")?));
    if ecosystems.is_empty() {
        return Err("--ecosystem is needed".to_owned());
    }
    if !out.is_absolute() || out.file_name().is_none() {
        return Err("--out has to be the absolute path of a file".to_owned());
    }
    let as_of = once.get("--as-of").map(|text| (*text).to_owned());
    if as_of.as_deref().is_some_and(|text| instant(text).is_none()) {
        return Err("--as-of has to be an instant such as 2026-12-26T00:00:00Z".to_owned());
    }
    let from = if from.contains("://") {
        let address = Base::parse(from, loopback).map(|_| from.trim_end_matches('/').to_owned());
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
        out,
    }))
}

/// What is asked for, by ecosystem, and what the archives hold of it.
struct Gathered {
    /// [`EVERY`] among them is all of one.
    chosen: BTreeMap<String, BTreeSet<String>>,
    /// Each record that is kept by its id, with the instant of its last change.
    kept: BTreeMap<String, (i64, Value)>,
    size: usize,
    /// What is asked for and is not covered, and the first record that it is so for.
    missed: BTreeMap<(String, String), String>,
}

impl Gathered {
    /// Nothing yet, of these packages: a line for each, its ecosystem and its name.
    fn of(lines: &str) -> Result<Self, String> {
        let mut chosen = BTreeMap::<String, BTreeSet<String>>::new();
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
            chosen.entry(ecosystem.to_owned()).or_default().insert(name);
        }
        Ok(Self {
            chosen,
            kept: BTreeMap::new(),
            size: 0,
            missed: BTreeMap::new(),
        })
    }

    /// Whether more is kept already than a feed may hold.
    fn full(&self) -> bool {
        self.kept.len() > advisory_feed::MOST
            || u64::try_from(self.size).is_ok_and(|size| size > advisory_feed::LARGEST)
    }

    /// Whether this package is asked for, by its name or with all of its ecosystem.
    fn asks(&self, ecosystem: &str, name: &str) -> bool {
        let chosen = self.chosen.get(ecosystem);
        chosen.is_some_and(|all| name == EVERY || all.contains(EVERY) || all.contains(name))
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
        let mut about = named.unwrap_or_else(|| vec![(ecosystem, EVERY.to_owned())]);
        about.retain(|(of, name)| self.asks(of, name));
        if about.is_empty() || self.full() {
            return Ok(false);
        }
        let text = record.to_string();
        let plain = about.iter().all(|(_, name)| name != EVERY) && text.len() <= LONGEST_RECORD;
        let read = Advisory::read(&record).filter(|one| plain && one.id == stem);
        let Some(one) = read else {
            for (of, name) in about {
                let missed = self.missed.entry((of.to_owned(), name));
                missed.or_insert_with(|| stem.to_owned());
            }
            return Ok(true);
        };
        // One about packages of two ecosystems is in both archives, which may be of two hours: the later word stands.
        let changed = codec::rfc3339_micros(&one.modified).unwrap_or(i64::MIN);
        let before = self.kept.get(&one.id);
        let before = before.map(|(at, was)| (*at, was.to_string()));
        let later = |(at, was): &(i64, String)| (changed, &text) > (*at, was);
        if before.as_ref().is_none_or(later) {
            let was = before.map_or(0, |(_, was)| was.len());
            self.size = self.size.saturating_add(text.len()).saturating_sub(was);
            self.kept.insert(one.id, (changed, record));
        }
        Ok(false)
    }

    /// What of an ecosystem can be said to be covered, once every archive was
    /// read: of what is asked for, all that no record was left out of. None of
    /// it is nothing to say.
    fn covers(&self, ecosystem: &str) -> Option<Value> {
        let chosen = self.chosen.get(ecosystem)?;
        let mut missed = self.missed.keys().filter(|(of, _)| of == ecosystem);
        if chosen.contains(EVERY) {
            let all = missed.next().is_none();
            return all.then(|| json!({ "ecosystem": ecosystem, "all": true }));
        }
        let missed: BTreeSet<&str> = missed.map(|(_, name)| name.as_str()).collect();
        let packages: Vec<&String> = chosen
            .iter()
            .filter(|name| !missed.contains(EVERY) && !missed.contains(name.as_str()))
            .collect();
        (!packages.is_empty()).then(|| json!({ "ecosystem": ecosystem, "packages": packages }))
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
    advisories: Vec<&'a Value>,
}

/// Makes the feed that covers these packages, a line for each, and says what
/// came of it.
///
/// # Errors
///
/// Why there is no new file. The one that was there is as it was.
pub async fn import(asked: &Import, packages: &str, bounds: &Bounds) -> Result<String, String> {
    let mut gathered = Gathered::of(packages)?;
    let mut told = String::new();
    for (ecosystem, names) in &gathered.chosen {
        if !asked.ecosystems.contains(ecosystem) {
            let count = names.len();
            let _ = writeln!(
                told,
                "{ecosystem}: {count} named and not asked for, so not covered"
            );
        }
    }
    let asks = |of: &String, _: &mut BTreeSet<String>| asked.ecosystems.contains(of);
    gathered.chosen.retain(asks);
    let before = advisory_feed::read(&asked.out).ok();
    let (snapshots, as_of) =
        gather(asked, before.as_ref(), &mut gathered, bounds, &mut told).await?;
    if gathered.full() {
        return Err(format!(
            "these packages have more advisories than one feed may hold ({} of them, {} bytes): ask for fewer",
            advisory_feed::MOST,
            advisory_feed::LARGEST
        ));
    }
    for ((ecosystem, name), record) in &gathered.missed {
        let _ = writeln!(
            told,
            "{ecosystem}/{name} is not covered: {record:?} is about it and cannot be read here"
        );
    }
    let made_at = made_at(&as_of)?;
    let ecosystems = asked.ecosystems.iter();
    let written = Written {
        schema: advisory_feed::SCHEMA,
        feed: NAME,
        as_of: &as_of,
        made_at: &made_at,
        source: json!({ "id": SOURCE, "without": WITHOUT, "snapshots": snapshots }),
        covers: ecosystems.filter_map(|of| gathered.covers(of)).collect(),
        advisories: gathered.kept.values().map(|(_, record)| record).collect(),
    };
    let bytes = serde_json::to_vec(&written).map_err(|_| "it could not be written as JSON")?;
    let feed = put(&asked.out, &bytes)?;
    let covered = feed.provenance.map_or(0, |one| one.covers.len());
    let _ = writeln!(
        told,
        "{}: {} advisories in {} bytes, as of {as_of}, made {made_at}, {covered} covered",
        asked.out.display(),
        feed.advisories.len(),
        bytes.len()
    );
    Ok(told)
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
    let (mut snapshots, mut as_of) = (Vec::new(), None::<String>);
    for ecosystem in &asked.ecosystems {
        if !gathered.chosen.contains_key(ecosystem) {
            let _ = writeln!(
                told,
                "{ecosystem}: no package of it is named, so nothing of it was read"
            );
            continue;
        }
        let read = snapshot(asked, ecosystem, gathered, bounds).await;
        let (snapshot, dated, others) = read
            .and_then(|read| whole(&read.0, before).map(|()| read))
            .map_err(|why| format!("{ecosystem}: {why}"))?;
        as_of = as_of.filter(|one| at(one) <= at(&dated)).or(Some(dated));
        let _ = writeln!(
            told,
            "{ecosystem}: {} records in {} bytes, sha256 {}, and {others} other files; {} asked for, {} left out",
            snapshot.records,
            snapshot.bytes,
            snapshot.sha256,
            gathered.chosen.get(ecosystem).map_or(0, BTreeSet::len),
            snapshot.left_out
        );
        snapshots.push(snapshot);
    }
    let as_of = as_of.ok_or(
        "no package of an ecosystem that was asked for is named, so there is nothing to cover",
    )?;
    // The plane would refuse it, and the feed that stands would be gone from the disk.
    if before.is_some_and(|one| at(&as_of) < at(&one.as_of)) {
        return Err(format!(
            "what there is is as of {as_of}, and the feed that is there is later"
        ));
    }
    Ok((snapshots, as_of))
}

/// Refuses what cannot be all that its ecosystem has: no record, or fewer than
/// half as many as the feed that is there was made from. Cut short where it was
/// made it would be silent of most of them, and a feed's silence is an answer.
fn whole(snapshot: &Snapshot, before: Option<&Feed>) -> Result<(), String> {
    let before = before.and_then(|feed| feed.provenance.as_ref());
    let mut had = before
        .filter(|one| one.source == SOURCE)
        .into_iter()
        .flat_map(|one| &one.snapshots);
    let had = had.find(|one| one.ecosystem == snapshot.ecosystem);
    let (holds, had) = (snapshot.records, had.map_or(0, |one| one.records));
    if holds == 0 {
        return Err("its archive holds no record".to_owned());
    }
    if holds.saturating_mul(2) < had {
        return Err(format!(
            "its archive holds {holds} records, and the one that the feed that is there was made from held {had}. If that is right, move that feed away first"
        ));
    }
    Ok(())
}

/// When the feed is made: now, or as late as what it was made from is dated by
/// a clock that is a little ahead of this one.
fn made_at(as_of: &str) -> Result<String, String> {
    let clock = "this machine's clock cannot be read";
    let now = now_micros();
    let dated = codec::rfc3339_micros(as_of).ok_or(clock)?;
    if dated > now.saturating_add(AHEAD) {
        return Err(format!(
            "its archives are dated {as_of}, which is ahead of this machine's clock"
        ));
    }
    let now = codec::rfc3339_text(now).ok_or(clock)?;
    let behind = codec::rfc3339_micros(&now).is_none_or(|now| now < dated);
    Ok(if behind { as_of.to_owned() } else { now })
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
        Place::Folder(folder) => match File::open(folder.join(osv).join("all.zip")) {
            Ok(file) => (Some(file), None),
            Err(error) if error.kind() == ErrorKind::NotFound => (None, None),
            Err(error) => return Err(format!("its archive cannot be read: {error}")),
        },
    };
    let dated = dated.or_else(|| asked.as_of.clone());
    let dated = dated.ok_or("its archive does not say when it was made: --as-of is needed")?;
    let unread = |error: std::io::Error| format!("its archive cannot be read: {error}");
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
    let file = options.read(true).write(true).create_new(true).open(&path);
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
