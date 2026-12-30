//! What is known of a dependency, judged again when it changes (NX-7, ADR-125).
//!
//! The plane hands in what its operator's file states ([`Feed`]); this keeps
//! it, and judges against it the inventory that each selected repository's
//! latest scan published. The code is not read again and nobody is asked
//! anything: both sides of the judgement are already here.
//!
//! A judgement is made once for each state of the feed and each inventory. It
//! compares what it finds with what stands, ends what no longer does, saying
//! why, and begins what is new, so making it twice changes nothing. What an
//! inventory that is not whole leaves out is not taken for gone: it is judged
//! on as it was last known.
//!
//! A feed is silent of what it does not hold. So it says which packages it
//! covers, and a judgement keeps which of an inventory's it does not: of those
//! nothing is known, whatever is found of the others. Of what it does cover its
//! silence is an answer: an advisory of the same source that it leaves out
//! names the package no more. Any other stays.
//!
//! **It speaks to each workspace of its own.** A feed is made for a list of
//! what every workspace here names (`lists`). A workspace is judged by it only
//! of what that one had in the list, and is told in words that are kept with it
//! (`told`): an owner's read never reaches the feed.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use nv_manifests::advisory::{self, Advisory, Answer};
use nv_manifests::name_key;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::assets::{AssetStore, Scope, selected};
use crate::scans::digest;
use crate::told::{self, Hears, Known as Heard};

pub use crate::lists::Named;

/// How long a feed may take to be kept, and each statement of that. It may name
/// 50,000 packages and hold 10,000 advisories, and one that is not taken in time
/// never is: the same file is found again each time that it is looked at. Nobody
/// waits for it, and an owner's pages go on meanwhile.
const TAKEN_WITHIN: Duration = Duration::from_secs(60);
const EACH_WITHIN: &str = "SET LOCAL statement_timeout = '30s'";

/// The most that is kept of what names one repository's dependencies: the
/// gravest, whether they stood before or not. The rest is counted.
pub const MAX_KEPT: usize = 2000;
/// How many packages are judged before other work has its turn, and the bound
/// on a transaction is asked about.
pub(crate) const JUDGED_AT_ONCE: usize = 64;
/// The most that is told of what no longer stands, the latest first.
const MAX_ENDED: i64 = 100;
/// How long after its own date a feed is said to be old.
pub const OLD_DAYS: i64 = 7;
/// How long after a look at its file nobody is taken to look at it any more; a
/// plane that has one looks four times a minute.
pub(crate) const LOOKED_MINUTES: i64 = 5;
/// How far ahead of the clock a feed may be dated. One dated further would
/// keep every later one out.
pub(crate) const AHEAD_MINUTES: i64 = 5;
/// The most advisories that are kept, and the most their records take as they
/// are stored: a feed of a workspace's ecosystems, and not a mirror of a database.
/// Past it a file that does not say where it is from is refused. Of one that
/// does, what came before it from a source goes, so it always has room.
const MAX_ADVISORIES: i64 = 20_000;
const MAX_STORED: i64 = 64 << 20;
/// The most packages that a feed may cover, and that are told of as named here.
pub const MOST_NAMED: usize = 50_000;
/// How many records are held in memory at once while they are written, which has
/// several copies of each.
const TAKEN_AT_ONCE: usize = 250;
/// The longest an advisory's record may be (057).
pub const LONGEST_RECORD: usize = 256 << 10;
/// In the place of a package's name: every package of its ecosystem. The OSV
/// schema has it so, and no registry read here gives it to a package.
pub const EVERY: &str = "*";
/// How many of the states of the feed that were taken stay known, the latest;
/// and beside them each that a judgement was made by.
const REMEMBERED: i64 = 1000;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// A feed as its file states it, whole: the plane has read every record of it.
#[derive(Debug, Clone)]
pub struct Feed {
    pub name: String,
    pub as_of: String,
    /// The SHA-256 of the file.
    pub digest: String,
    /// Each advisory once, with its record's own text, of a file that does not
    /// say where it is from. One that does has them with their sources.
    pub advisories: Vec<(Advisory, String)>,
    /// None for a file of the first form: it does not say where it is from,
    /// nor what it covers.
    pub provenance: Option<Provenance>,
}

/// Where a feed is from, when its file was made, and for what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    /// Of two files of one date the one that was made later is the newer.
    pub made_at: String,
    /// The list of packages that it was made for ([`Named`]). None where it is
    /// of none: then it speaks to a workspace only of what it has whole.
    pub list: Option<String>,
    /// From where on it had no room: a package is in it for a workspace while
    /// its turn in the list and its [`Covers::shares`] together are less.
    pub cut: Option<i32>,
    pub sources: Vec<Source>,
}

/// What a feed has of one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Its id, such as `osv`.
    pub id: String,
    pub snapshots: Vec<Snapshot>,
    /// Each package that the feed was asked for and had room for, by its
    /// ecosystem and [`name_key`]; or [`EVERY`] one of an ecosystem.
    pub covers: BTreeMap<(String, String), Covers>,
    /// Each advisory once, with its record's own text.
    pub advisories: Vec<(Advisory, String)>,
    /// Those that the source's own list has, and its copy does not have as they
    /// are listed, whatever they are about: of when the text is that the copy
    /// has, or none where it has nothing. To a workspace that was told a later
    /// text of one the copy's word of it, or its silence, is no answer.
    pub lacks: BTreeMap<String, Option<String>>,
}

/// How a feed has a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Covers {
    /// Whether it has every advisory of it that its source had then.
    pub complete: bool,
    /// How much of a feed those take, beside the package's turn.
    pub shares: i32,
}

/// What a feed was made from: one ecosystem's archive, or a folder of records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    /// As an inventory names it.
    pub ecosystem: String,
    /// Up to when it is known to have what its source had.
    pub as_of: String,
    pub sha256: String,
    pub bytes: u64,
    /// How many records it held, and how many of those that name a package
    /// that was asked for could not be read here, and are not in the feed.
    pub records: u64,
    pub left_out: u64,
    /// The SHA-256 of the source's own index of its records, where there was
    /// one; and whether by that index nothing was missing at that date.
    pub index: Option<String>,
    pub complete: bool,
    /// How many records that index has, each changed after that date, of which
    /// there was nothing at all. It says when a record was changed last, and
    /// not whether it is new: so one of them may be older, and lost.
    pub absent: u64,
}

/// What came of handing in a feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// It is what is kept already.
    Same,
    /// It is not taken, for this reason.
    Refused(&'static str),
    /// It is taken: how many advisories it brought or changed, and how many it
    /// states otherwise than its database did later.
    New { changed: usize, older: i64 },
}

/// One repository judged again: how many matches of an advisory with a version
/// it states began, and how many there are no longer. One that is only known
/// another way now has begun, and has not gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub begun: usize,
    pub ended: usize,
}

/// What this deployment knows of advisories, and of one repository by them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Known {
    pub feed: Option<Standing>,
    pub judged: Option<Judgement>,
    /// What stands, the gravest first.
    pub found: Vec<Found>,
    /// What no longer does, the latest first.
    pub ended: Vec<Found>,
}

/// How many advisories name a version of one repository, beside its findings:
/// each once, however many versions it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownCount {
    pub affected: i64,
    pub possible: i64,
    /// Whether that is by its latest scan and the feed as it is now.
    pub current: bool,
    /// Whether it is by its latest scan, whatever became of the feed since.
    /// Else `compared` is of the packages that an earlier one listed.
    pub of_latest: bool,
    /// Whether every match found is kept, and so counted.
    pub all: bool,
    /// How many packages the inventory that was judged lists: of none, `compared`
    /// is all where it is whole, and nothing was compared for all that.
    pub packages: i64,
    pub compared: Compared,
}

/// How many of a repository's packages the feed was asked about. All of them
/// are where its inventory is whole and the feed covers each that is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Compared {
    All,
    Some,
    /// Then that no advisory names one says nothing.
    None,
}

impl Compared {
    /// As the count's own statement says it.
    pub(crate) fn of(said: Option<&str>) -> Self {
        match said {
            Some("all") => Self::All,
            Some("some") => Self::Some,
            _ => Self::None,
        }
    }
}

/// The feed: what was last taken of it, and how reading it goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Standing {
    /// None before any was taken.
    pub name: Option<String>,
    /// The id of the first of its sources. None where it does not say where it
    /// is from, and then neither does it say which packages it covers.
    pub source: Option<String>,
    /// The oldest date of what the repositories asked about were judged by.
    /// The feed's own is of the oldest copy that it was made from for anybody,
    /// and says what others use. None where they were judged by nothing.
    pub as_of: Option<String>,
    pub taken_at: Option<String>,
    pub checked_at: String,
    /// Why the file as it is now was not taken.
    pub problem: Option<String>,
    /// Whether that date is more than a week ago.
    pub old: bool,
    /// Whether a plane still looks at the file: not where the setting was taken away, or no plane runs that has it.
    pub looked_at: bool,
}

/// What a repository was last judged by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Judgement {
    pub scan_id: String,
    /// Up to when it is known by what it was judged by: the oldest date of its
    /// `sources` that were known to be whole, or of all of them where none was;
    /// of a feed that did not say where it is from, that one's own. None where
    /// the feed had nothing of its packages.
    pub as_of: Option<String>,
    pub judged_at: String,
    /// Whether that is its latest inventory and the feed as it is now.
    pub current: bool,
    /// Whether that inventory is of its latest result, which may have published none.
    pub of_latest: bool,
    /// Whether every manifest and lockfile of the repository is in the inventory, as its scan says.
    pub whole: bool,
    pub components: i32,
    /// The places in the inventory of the packages that the feed does not
    /// cover for this workspace: of those it was not asked, or cannot say that
    /// it has all, and nothing is known by it. None where the feed does not say
    /// what it covers.
    pub uncovered: Option<Vec<i32>>,
    pub found: i32,
    pub kept: i32,
    /// What the feed it was judged by was made from, as far as it had something
    /// of this repository's packages for this workspace. None where it did not say.
    pub sources: Vec<Origin>,
}

/// The snapshot of one ecosystem that a feed was made from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Origin {
    /// The source's id.
    pub source: String,
    pub ecosystem: String,
    pub sha256: String,
    /// Up to when it had what its source had, and whether that was all of it,
    /// by the source's own index.
    pub as_of: String,
    pub complete: bool,
    /// How many records that index has, changed after that date, of which there
    /// was nothing: nobody knows whether each is new or was lost.
    #[serde(default)]
    pub absent: i64,
}

/// An advisory that names a version the repository states, as its workspace was
/// told of it last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own, as the page says it
pub struct Found {
    pub judgement_id: String,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub summary: String,
    /// None where only the id is known (060).
    pub modified: Option<String>,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    /// `lock` (resolved by a lockfile), `pin` (required exactly) or `range` (the lowest it accepts). None of them says
    /// what is installed or deployed: nobody looked.
    pub source: String,
    pub direct: bool,
    pub dev: bool,
    pub path: String,
    /// `affected` or `possible`.
    pub state: String,
    /// Why it is only possible: `declared` or `unread`.
    pub uncertain: Option<String>,
    pub fixed: Option<String>,
    pub since: String,
    /// What changed when it was first judged so: `inventory` (a scan brought another) or `advisory` (the code did not).
    pub brought: String,
    /// Whether the inventory last judged states it. One that is not whole may leave out what is still there.
    pub stated: bool,
    /// Whether a finding of the latest scan names it, by this id or another it goes by.
    pub in_findings: bool,
    /// The id of the source whose feed stated it last. None where that did not say where it is from.
    pub stated_by: Option<String>,
    /// Whether it is the word of the feed that this was judged by. What an earlier one stated stands where that one does
    /// not cover the package.
    pub of_feed: bool,
    pub ended_at: Option<String>,
    /// `withdrawn`, `corrected`, `silent`, `restated`, `not_declared` or `not_kept` (057, 060).
    pub ended_reason: Option<String>,
}

/// One version a repository states, as its inventory has it.
#[derive(Clone)]
struct Stated {
    ecosystem: String,
    /// As it is written there, and the key that every spelling of it shares.
    name: String,
    key: String,
    version: String,
    source: String,
    direct: bool,
    dev: bool,
    path: String,
    /// Its place in the inventory judged, where that lists it.
    place: Option<i32>,
    /// The earlier scan that listed it, where the one judged was not read whole and does not.
    scan: Option<String>,
}

impl Stated {
    fn of(row: &PgRow) -> Result<Self, sqlx::Error> {
        let (ecosystem, name): (String, String) = (row.try_get("ecosystem")?, row.try_get("name")?);
        Ok(Self {
            key: name_key(&ecosystem, &name),
            ecosystem,
            name,
            version: row.try_get("version")?,
            source: row.try_get("source")?,
            direct: row.try_get("direct")?,
            dev: row.try_get("dev")?,
            path: row.try_get("path")?,
            place: row.try_get("place")?,
            scan: row.try_get("scan_id")?,
        })
    }

    fn version(&self) -> (&str, &str, &str) {
        (&self.ecosystem, &self.key, &self.version)
    }

    /// Whether it is that version exactly, resolved or pinned, or only the lowest a range accepts.
    fn exact(&self) -> bool {
        self.source != "range"
    }
}

/// An advisory that names one of them.
struct Finding<'a> {
    by: &'a Heard,
    of: &'a Stated,
    state: &'static str,
    uncertain: Option<&'static str>,
    fixed: Option<String>,
}

/// What a judgement is of, however often it is made: the advisory, and the ecosystem, name and version.
type Key<'a> = (&'a str, &'a str, &'a str, &'a str);

impl<'a> Finding<'a> {
    fn key(&self) -> Key<'a> {
        let (ecosystem, name, version) = self.of.version();
        (&self.by.advisory.id, ecosystem, name, version)
    }

    /// The gravest first, and in one order whatever order they were read in.
    fn rank(&self) -> (bool, usize, Key<'_>) {
        let severity = ["critical", "high", "moderate", "low"]
            .iter()
            .position(|one| self.by.advisory.severity == Some(one))
            .unwrap_or(usize::MAX);
        (self.state != "affected", severity, self.key())
    }

    /// Its row, under the id it stands by already, if it does.
    fn row(&self, id: Option<&&str>) -> Value {
        json!({
            "id": id, "advisory_id": self.by.advisory.id, "revision": self.by.revision,
            "ecosystem": self.of.ecosystem, "name": self.of.name, "version": self.of.version, "source": self.of.source,
            "direct": self.of.direct, "dev": self.of.dev, "path": self.of.path, "scan_id": self.of.scan,
            "state": self.state, "uncertain": self.uncertain, "fixed": self.fixed,
        })
    }
}

/// What stands of a repository, as the last judgement left it.
struct Open {
    id: String,
    advisory: String,
    of: Stated,
    state: String,
    uncertain: Option<String>,
    /// The digest of the text that it was judged by, and whose word that was.
    revision: String,
    by: Option<String>,
    /// Whether what is kept of the advisory now is of a file that does not say
    /// where it is from: then what it names no more is everybody's to know.
    everybodys: bool,
    /// Whether that text is later than its source's copy ([`later_than_its_copy`]).
    later: bool,
}

impl Open {
    fn key(&self) -> Key<'_> {
        let (ecosystem, name, version) = self.of.version();
        (&self.advisory, ecosystem, name, version)
    }

    fn package(&self) -> (&str, &str) {
        (&self.of.ecosystem, &self.of.key)
    }
}

/// Adds what is known from before to an inventory that was not read whole:
/// what it leaves out may only not have been read. A version stated exactly
/// is not undone either by a range that accepts it, for the same reason. One
/// that a manifest stated is gone where that manifest was read, which the
/// inventory shows by anything else it has from it, and states it no more.
fn remember(stated: &mut Vec<Stated>, open: &[Open]) {
    let known: HashSet<_> = stated.iter().map(|of| (of.version(), of.exact())).collect();
    let read: HashSet<&str> = stated.iter().map(|of| of.path.as_str()).collect();
    let mut added = HashSet::new();
    let remembered: Vec<Stated> = open
        .iter()
        .map(|one| &one.of)
        .filter(|of| of.source == "lock" || !read.contains(of.path.as_str()))
        .filter(|of| {
            !known.contains(&(of.version(), true))
                && (of.exact() || !known.contains(&(of.version(), false)))
                && added.insert((of.version(), of.exact()))
        })
        .cloned()
        .collect();
    stated.extend(remembered);
}

/// Every advisory that stands and names a version these state, each version once and the gravest first.
async fn judge<'a>(stated: &'a [Stated], known: &'a [Heard]) -> Vec<Finding<'a>> {
    let named = told::by_package(known);
    let mut found = Vec::new();
    for (n, of) in stated.iter().enumerate() {
        if n % JUDGED_AT_ONCE == 0 {
            tokio::task::yield_now().await;
        }
        let Some(naming) = named.get(&(of.ecosystem.as_str(), of.key.as_str())) else {
            continue;
        };
        let asked = advisory::Stated::read(&of.ecosystem, &of.name, &of.version, of.exact());
        for by in naming.iter().copied().filter(|one| one.stands()) {
            let (state, uncertain, fixed) = match by.advisory.judge(&asked) {
                Answer::NotAffected => continue,
                Answer::Affected { fixed } => ("affected", None, fixed),
                Answer::MayBe(why) => ("possible", Some(why.code()), None),
            };
            found.push(Finding {
                by,
                of,
                state,
                uncertain,
                fixed: fixed.filter(|fixed| fixed.len() <= 128),
            });
        }
    }
    found.sort_by(|a, b| a.rank().cmp(&b.rank()));
    // One version may be stated more than once, exactly here and by a range there: the graver answer is the one.
    let mut seen = HashSet::new();
    found.retain(|one| seen.insert(one.key()));
    found
}

/// The latest result of the repository `r` that published an inventory. One
/// without says nothing of its packages, and does not take the one before it away.
pub(crate) const LISTED: &str = "SELECT s.scan_id, s.attempts, s.coverage, i.listed, i.kept
              FROM nv_code_scans s JOIN nv_code_scan_inventories i ON i.workspace_id = s.workspace_id AND i.scan_id = s.scan_id AND i.attempt = s.attempts
             WHERE s.workspace_id = r.workspace_id AND s.asset_id = r.asset_id AND s.state = 'succeeded'
             ORDER BY s.finished_at DESC, s.scan_id LIMIT 1";
/// Whether that inventory, of the scan `s`, is whole: its scan says so of it,
/// whatever else that scan did not read, and all that it listed is kept. One
/// from before scans said so is not.
pub(crate) const WHOLE: &str = "(COALESCE(s.coverage -> 'inventoryComplete' = 'true'::jsonb AND s.coverage -> 'treeTruncated' = 'false'::jsonb, false) AND s.kept = s.listed)";

/// Whose latest inventory was not judged against the feed as it is: all of
/// them, or the one `$1` names. Only a repository its owner has selected is:
/// what is kept of one let go of stays as it was.
fn due() -> String {
    format!(
        "SELECT r.asset_id::text AS asset_id, r.workspace_id::text AS workspace_id, s.scan_id::text AS scan_id, s.attempts, f.seq, j.judged_at,
                COALESCE(j.scan_id = s.scan_id, false) AS same_inventory, {WHOLE} AS whole
           FROM nv_advisory_feed f
           JOIN nv_asset_repositories r ON f.seq > 0 AND r.asset_id = COALESCE($1::uuid, r.asset_id)
            AND {selected}
          CROSS JOIN LATERAL ({LISTED}) s
           LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = r.asset_id
          WHERE j.asset_id IS NULL OR j.scan_id <> s.scan_id OR j.seq <> f.seq",
        selected = selected("r.workspace_id")
    )
}

/// What may still be told of the feed as it is now ([`unsettled`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Untold {
    /// The latest inventory of a repository was not compared with it yet.
    Waits,
    /// That, or more was named in one than is kept.
    Any,
}

/// Whether the feed as it is may say something of this workspace's packages
/// that is not told: of the repository asked for, or of each that its owner has
/// selected.
pub(crate) async fn unsettled(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
    untold: Untold,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM nv_advisory_feed f JOIN nv_asset_repositories r ON f.seq > 0 AND r.workspace_id = $1::uuid
              AND CASE WHEN $2::uuid IS NULL THEN {selected} ELSE r.asset_id = $2::uuid END
            CROSS JOIN LATERAL ({LISTED}) s LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = r.asset_id
          WHERE j.asset_id IS NULL OR j.scan_id <> s.scan_id OR j.seq <> f.seq OR ($3 AND j.found > j.kept))",
        selected = selected("$1::uuid")
    )))
    .bind(workspace)
    .bind(asset)
    .bind(untold == Untold::Any)
    .fetch_one(c)
    .await
}

/// How many advisories name a version of the repository `r`, whose latest
/// result is `ss`, as its last judgement left it: the count beside its findings.
pub(crate) fn counted() -> String {
    format!(
        "SELECT n.known_affected, n.known_possible, j.kept = j.found AS known_all, j.components::int8 AS known_packages,
                CASE WHEN j.whole AND COALESCE(cardinality(j.uncovered) = 0, j.components = 0) THEN 'all'
                     WHEN cardinality(j.uncovered) < j.components THEN 'some' ELSE 'none' END AS known_compared,
                j.scan_id = ss.scan_id AS known_of_latest, j.scan_id = ss.scan_id AND j.seq = f.seq AND f.checked_at > now() - interval '{LOOKED_MINUTES} minutes' AS known_current
           FROM nv_asset_advisory_judgements j CROSS JOIN nv_advisory_feed f CROSS JOIN LATERAL (
                SELECT count(*) FILTER (WHERE a.affected) AS known_affected, count(*) FILTER (WHERE NOT a.affected) AS known_possible
                  FROM (SELECT bool_or(o.state = 'affected') AS affected FROM nv_asset_advisories o
                         WHERE o.workspace_id = j.workspace_id AND o.asset_id = j.asset_id AND o.ended_at IS NULL GROUP BY o.advisory_id) a) n
          WHERE j.workspace_id = r.workspace_id AND j.asset_id = r.asset_id"
    )
}

impl AssetStore {
    /// Keeps what a feed states: each advisory its database changed since, the
    /// feed's own date, and what it says that it covers. One that is no newer
    /// than what is kept, ahead of the clock, made for a list that is not known
    /// here, or made from an older copy of a source than was seen already, is
    /// not taken, and why is kept beside what was.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn take_feed(&self, feed: Feed) -> Result<Taken, StoreError> {
        let store = self.unhurried(TAKEN_WITHIN);
        let taken = store.transact(Scope::System, move |c| {
            Box::pin(async move {
                sqlx::raw_sql(EACH_WITHIN).execute(&mut *c).await?;
                Ok(Ok(take(c, &feed).await?))
            })
        });
        taken.await?.map_err(|_| StoreError::Unavailable)
    }

    /// Keeps that the feed's file was looked at and holds nothing new, or why
    /// it could not be read. What was last taken stays.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn feed_checked(&self, problem: Option<&'static str>) -> Result<(), StoreError> {
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(checked(c, problem).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// The repositories that are to be judged, but those of `aside`: one of each
    /// workspace in turn, so that none waits for all of another's, and of one
    /// workspace the one longest without a judgement first.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn to_judge(
        &self,
        aside: Vec<String>,
        limit: i64,
    ) -> Result<Vec<String>, StoreError> {
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move {
                let due = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT asset_id FROM (
                       SELECT asset_id, judged_at, row_number() OVER (PARTITION BY workspace_id ORDER BY judged_at NULLS FIRST, asset_id) AS turn
                         FROM ({}) due WHERE asset_id <> ALL($2::text[])) each
                      ORDER BY turn, judged_at NULLS FIRST, asset_id LIMIT $3",
                    due()
                )))
                .bind(None::<String>)
                .bind(aside)
                .bind(limit)
                .fetch_all(&mut *c)
                .await?;
                Ok(Ok(due))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Judges a repository, if it still is to be judged once no other plane is
    /// at it.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`]; nothing of the judgement is kept then.
    pub async fn judge(
        &self,
        asset: &str,
        correlation: &str,
    ) -> Result<Option<Judged>, StoreError> {
        let (asset, correlation) = (asset.to_owned(), correlation.to_owned());
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(judge_one(c, &asset, &correlation).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }
}

/// Writes down that the feed's file was looked at, and what was wrong with it.
/// It was read where nothing was, or where it is only older than what was
/// taken, which then stands (058).
async fn checked(c: &mut sqlx::PgConnection, problem: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_advisory_feed AS f (feed, checked_at, problem, read_at)
         VALUES (true, clock_timestamp(), $1, CASE WHEN $1 IS NULL OR $1 = 'feed_older' THEN clock_timestamp() END)
         ON CONFLICT (feed) DO UPDATE SET checked_at = EXCLUDED.checked_at, problem = EXCLUDED.problem, read_at = COALESCE(EXCLUDED.read_at, f.read_at)",
    )
    .bind(problem)
    .execute(&mut *c)
    .await?;
    Ok(())
}

async fn take(c: &mut sqlx::PgConnection, feed: &Feed) -> Result<Taken, sqlx::Error> {
    // Its row is held from here on, so two planes take one after the other.
    sqlx::query(
        "INSERT INTO nv_advisory_feed(feed, checked_at) VALUES (true, clock_timestamp()) ON CONFLICT (feed) DO UPDATE SET checked_at = EXCLUDED.checked_at",
    )
    .execute(&mut *c)
    .await?;
    let provenance = feed.provenance.as_ref();
    let made_at = provenance.map(|one| one.made_at.as_str());
    // Each part of it has a date of its own, and one ahead of the clock would keep every right one of that part out.
    let of_sources = provenance.map_or(&[][..], |one| &one.sources);
    let of_parts = of_sources.iter().flat_map(|one| &one.snapshots);
    let of_parts = of_parts.map(|one| one.as_of.as_str());
    let dates: Vec<&str> = of_parts.chain(made_at).chain([&*feed.as_of]).collect();
    // Of two of one date the one made later is the newer. Where a file does not say when it was made, nothing says which is.
    let now = sqlx::query(
        "SELECT COALESCE(digest = $1, false) AS same,
                COALESCE($2::timestamptz < as_of OR ($2::timestamptz = as_of AND $4::timestamptz < made_at), false) AS older,
                COALESCE($2::timestamptz = as_of AND ($4::timestamptz IS NULL OR $4::timestamptz = made_at), false) AS dated_the_same,
                (SELECT max(one::timestamptz) FROM unnest($5::text[]) AS one) > clock_timestamp() + $3 * interval '1 minute' AS ahead
           FROM nv_advisory_feed",
    )
    .bind(&feed.digest)
    .bind(&feed.as_of)
    .bind(AHEAD_MINUTES)
    .bind(made_at)
    .bind(dates)
    .fetch_one(&mut *c)
    .await?;
    if now.try_get("same")? {
        checked(c, None).await?;
        return Ok(Taken::Same);
    }
    let mut refused = None;
    for (column, why) in [
        ("ahead", "feed_ahead"),
        ("older", "feed_older"),
        ("dated_the_same", "feed_same_date"),
    ] {
        if refused.is_none() && now.try_get(column)? {
            refused = Some(why);
        }
    }
    if refused.is_none() {
        refused = match provenance {
            Some(one) => unfit(c, one).await?,
            None => too_many(c, feed).await?.then_some("feed_too_large"),
        };
    }
    if let Some(why) = refused {
        checked(c, refused).await?;
        return Ok(Taken::Refused(why));
    }
    let_go(c, of_sources).await?;
    let parts = of_sources
        .iter()
        .map(|one| (Some(one.id.as_str()), &one.advisories));
    let (mut changed, mut older) = (0_usize, 0_i64);
    for (source, advisories) in parts.chain([(None, &feed.advisories)]) {
        for part in advisories.chunks(TAKEN_AT_ONCE) {
            let (new, before) = take_part(c, part, source).await?;
            changed = changed.saturating_add(new);
            older = older.saturating_add(before);
        }
    }
    let seq: i64 = sqlx::query_scalar(
        "UPDATE nv_advisory_feed SET seq = seq + 1, name = $1, as_of = $2::timestamptz, digest = $3, made_at = $4::timestamptz, source = $5, list_id = $6::uuid,
                cut = LEAST($7::int, (SELECT l.cut FROM nv_advisory_lists l WHERE l.list_id = $6::uuid)), taken_at = clock_timestamp() RETURNING seq",
    )
    .bind(&feed.name)
    .bind(&feed.as_of)
    .bind(&feed.digest)
    .bind(made_at)
    .bind(of_sources.first().map(|one| one.id.as_str()))
    .bind(provenance.and_then(|one| one.list.as_deref()))
    .bind(provenance.and_then(|one| one.cut))
    .fetch_one(&mut *c)
    .await?;
    cover(c, of_sources).await?;
    lack(c, of_sources).await?;
    remember_sources(c, of_sources, seq).await?;
    remember_state(c, feed, changed, older).await?;
    checked(c, None).await?;
    Ok(Taken::New { changed, older })
}

/// Why a feed that says where it is from is not taken, if it is not: it was
/// made for a list that is not known here, and then nobody could say of whom it
/// speaks; or from an older copy of a source than was seen already, which is
/// silent of what came since.
async fn unfit(
    c: &mut sqlx::PgConnection,
    provenance: &Provenance,
) -> Result<Option<&'static str>, sqlx::Error> {
    let known: bool = sqlx::query_scalar(
        "SELECT $1::uuid IS NULL OR EXISTS (SELECT 1 FROM nv_advisory_lists l WHERE l.list_id = $1::uuid)",
    )
    .bind(provenance.list.as_deref())
    .fetch_one(&mut *c)
    .await?;
    if !known {
        return Ok(Some("feed_unknown_list"));
    }
    let (mut sources, mut ecosystems, mut dates) = (Vec::new(), Vec::new(), Vec::new());
    for source in &provenance.sources {
        for one in &source.snapshots {
            sources.push(source.id.as_str());
            ecosystems.push(one.ecosystem.as_str());
            dates.push(one.as_of.as_str());
        }
    }
    let older: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM unnest($1::text[], $2::text[], $3::text[]) AS n(source, ecosystem, as_of)
                          JOIN nv_advisory_snapshots s USING (source, ecosystem) WHERE n.as_of::timestamptz < s.as_of)",
    )
    .bind(sources)
    .bind(ecosystems)
    .bind(dates)
    .fetch_one(&mut *c)
    .await?;
    Ok(older.then_some("feed_source_older"))
}

/// Whether more would be kept than may be, once this feed is taken, of what
/// came from files that do not say where they are from: it adds up, since
/// nothing takes it away.
async fn too_many(c: &mut sqlx::PgConnection, feed: &Feed) -> Result<bool, sqlx::Error> {
    let ids: Vec<&str> = feed.advisories.iter().map(|(one, _)| &*one.id).collect();
    let bytes = feed
        .advisories
        .iter()
        .fold(0_usize, |sum, (_, text)| sum.saturating_add(text.len()));
    sqlx::query_scalar(
        "SELECT count(*) FILTER (WHERE a.advisory_id <> ALL($1)) + cardinality($1) > $2 OR COALESCE(sum(pg_column_size(a.record)), 0) + $3 > $4
           FROM nv_advisories a WHERE a.source IS NULL",
    )
    .bind(ids)
    .bind(MAX_ADVISORIES)
    .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
    .bind(MAX_STORED)
    .fetch_one(&mut *c)
    .await
}

/// Lets go of what a source stated and the feed just taken does not: an
/// advisory that names its source is one of the feed as it is now, and in the
/// words of that. What an earlier one had, it had since somebody here named a
/// package of it, and to keep that would tell whoever names the package now.
/// Whoever was told of one keeps what they were told (`told`), and a match
/// stands until a feed that covers its package is silent of it.
async fn let_go(c: &mut sqlx::PgConnection, of_sources: &[Source]) -> Result<(), sqlx::Error> {
    let stated = of_sources.iter().flat_map(|source| {
        let of = source.advisories.iter();
        of.map(|(one, _)| (one.id.as_str(), source.id.as_str()))
    });
    let (stated, by): (Vec<&str>, Vec<&str>) = stated.unzip();
    sqlx::query(
        "WITH said AS MATERIALIZED (SELECT * FROM unnest($1::text[], $2::text[]) AS s(advisory_id, source))
         DELETE FROM nv_advisories a WHERE a.source IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM said s WHERE s.advisory_id = a.advisory_id AND s.source = a.source)",
    )
    .bind(stated)
    .bind(by)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Has what the sources' copies lack be what the feed just taken says.
async fn lack(c: &mut sqlx::PgConnection, sources: &[Source]) -> Result<(), sqlx::Error> {
    let lacks = sources.iter().flat_map(|source| {
        let of = source.lacks.iter();
        of.map(|(id, has)| (source.id.as_str(), id.as_str(), has.as_deref()))
    });
    let (mut by, mut ids, mut has) = (Vec::new(), Vec::new(), Vec::new());
    for one in lacks {
        by.push(one.0);
        ids.push(one.1);
        has.push(one.2);
    }
    // From one feed to the next most of them are others.
    sqlx::query("DELETE FROM nv_advisory_lacks")
        .execute(&mut *c)
        .await?;
    sqlx::query(
        "INSERT INTO nv_advisory_lacks(source, advisory_id, has)
         SELECT source, advisory_id, date_trunc('second', has::timestamptz) FROM unnest($1::text[], $2::text[], $3::text[]) AS l(source, advisory_id, has)",
    )
    .bind(by)
    .bind(ids)
    .bind(has)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Has what is covered be what the feed just taken says, which is nothing
/// where it does not say.
async fn cover(c: &mut sqlx::PgConnection, sources: &[Source]) -> Result<(), sqlx::Error> {
    let covered: Vec<Value> = sources
        .iter()
        .flat_map(|one| one.covers.iter().map(move |(package, how)| (one, package, how)))
        .map(|(one, (ecosystem, name), how)| {
            json!({ "source": one.id, "ecosystem": ecosystem, "name": name, "complete": how.complete, "shares": how.shares })
        })
        .collect();
    // From one feed to the next few of them change, and only those are written.
    sqlx::query(
        "WITH said AS MATERIALIZED (SELECT * FROM jsonb_to_recordset($1::jsonb) AS s(source text, ecosystem text, name text, complete boolean, shares integer)),
         gone AS (
           DELETE FROM nv_advisory_coverage k
            WHERE NOT EXISTS (SELECT 1 FROM said s WHERE (s.ecosystem, s.name, s.source, s.complete, s.shares) = (k.ecosystem, k.name, k.source, k.complete, k.shares))
           RETURNING k.ecosystem, k.name, k.source)
         SELECT count(*) FROM gone",
    )
    .bind(Value::from(covered.clone()).to_string())
    .execute(&mut *c)
    .await?;
    sqlx::query(
        "INSERT INTO nv_advisory_coverage(ecosystem, name, source, complete, shares)
         SELECT ecosystem, name, source, complete, shares FROM jsonb_to_recordset($1::jsonb) AS s(source text, ecosystem text, name text, complete boolean, shares integer)
             ON CONFLICT DO NOTHING",
    )
    .bind(Value::from(covered).to_string())
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Keeps what each source's part was made from, by ecosystem. One that a later
/// feed leaves out stays with its date, so that it does not go back either.
async fn remember_sources(
    c: &mut sqlx::PgConnection,
    sources: &[Source],
    seq: i64,
) -> Result<(), sqlx::Error> {
    let each = |of: &Source| {
        let row = |one: &Snapshot| {
            json!({
                "source": of.id, "ecosystem": one.ecosystem, "as_of": one.as_of, "sha256": one.sha256, "bytes": one.bytes, "records": one.records,
                "left_out": one.left_out, "index_sha256": one.index, "complete": one.complete, "absent": one.absent,
            })
        };
        of.snapshots.iter().map(row).collect::<Vec<_>>()
    };
    let snapshots: Vec<Value> = sources.iter().flat_map(each).collect();
    sqlx::query(
        "INSERT INTO nv_advisory_snapshots(source, ecosystem, as_of, sha256, bytes, records, left_out, index_sha256, complete, absent, seq)
         SELECT s.*, $2 FROM jsonb_to_recordset($1::jsonb)
             AS s(source text, ecosystem text, as_of timestamptz, sha256 text, bytes int8, records int8, left_out int8, index_sha256 text, complete boolean, absent int8)
             ON CONFLICT (source, ecosystem) DO UPDATE
            SET as_of = EXCLUDED.as_of, sha256 = EXCLUDED.sha256, bytes = EXCLUDED.bytes, records = EXCLUDED.records, left_out = EXCLUDED.left_out,
                index_sha256 = EXCLUDED.index_sha256, complete = EXCLUDED.complete, absent = EXCLUDED.absent, seq = EXCLUDED.seq",
    )
    .bind(Value::from(snapshots).to_string())
    .bind(seq)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Adds the state of the feed just taken to those that are remembered, by
/// which a judgement is traced to what the feed was made from.
async fn remember_state(
    c: &mut sqlx::PgConnection,
    feed: &Feed,
    changed: usize,
    older: i64,
) -> Result<(), sqlx::Error> {
    // One of this number or a later one is of a count that somebody began anew by hand.
    sqlx::query(
        "DELETE FROM nv_advisory_feed_history h USING nv_advisory_feed f
          WHERE h.seq >= f.seq OR (h.seq <= f.seq - $1 AND NOT EXISTS (SELECT 1 FROM nv_asset_advisory_judgements j WHERE j.seq = h.seq))",
    )
    .bind(REMEMBERED)
    .execute(&mut *c)
    .await?;
    let provenance = feed.provenance.as_ref();
    let sources = provenance.map_or(&[][..], |one| &one.sources);
    let each = |one: &Source| json!({ "source": one.id, "snapshots": one.snapshots });
    let snapshots: Vec<Value> = sources.iter().map(each).collect();
    let stated = sources.iter().map(|one| one.advisories.len());
    let stated = stated.fold(feed.advisories.len(), usize::saturating_add);
    let covered = sources.iter().map(|one| one.covers.len());
    let covered = covered.fold(0, usize::saturating_add);
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    sqlx::query(
        "INSERT INTO nv_advisory_feed_history(seq, name, source, as_of, made_at, digest, taken_at, snapshots, advisories, changed, older, packages)
         SELECT seq, name, source, as_of, made_at, digest, taken_at, $1::jsonb, $2, $3, $4, $5 FROM nv_advisory_feed",
    )
    .bind(Value::from(snapshots).to_string())
    .bind(count(stated))
    .bind(count(changed))
    .bind(i32::try_from(older).unwrap_or(i32::MAX))
    .bind(provenance.map(|_| count(covered)))
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Keeps what some of a feed's advisories say: how many of them are new or say
/// something else than before, and how many are stated as they were before.
///
/// What a `source` states is what is kept of its word, be it an earlier text
/// than before. A later one that is here is here since somebody named a package
/// of it, and whoever was told that one goes on with it ([`told::naming`]). A
/// file that does not say where it is from may be older than it says: there a
/// record takes the place of another only where its database changed it later.
/// A change dated ahead of the clock is no later word.
async fn take_part(
    c: &mut sqlx::PgConnection,
    part: &[(Advisory, String)],
    source: Option<&str>,
) -> Result<(usize, i64), sqlx::Error> {
    let (mut records, mut packages) = (Vec::new(), Vec::new());
    for (advisory, text) in part {
        records.push(json!({
            "advisory_id": advisory.id, "revision": digest(text), "modified": advisory.modified, "withdrawn": advisory.withdrawn,
            "severity": advisory.severity, "summary": advisory.summary, "aliases": advisory.aliases, "record": text,
        }));
        packages.extend(advisory.affected.iter().map(|affected| {
            json!({ "ecosystem": affected.ecosystem, "name": affected.name, "advisory_id": advisory.id })
        }));
    }
    let records = Value::from(records).to_string();
    let changed: Vec<String> = sqlx::query_scalar(
        "INSERT INTO nv_advisories AS a (advisory_id, revision, modified, withdrawn, severity, summary, aliases, record, source, taken_seq)
         SELECT g.advisory_id, g.revision, g.modified, g.withdrawn, g.severity, g.summary, g.aliases, g.record, $2, f.seq + 1
           FROM nv_advisory_feed f, jsonb_to_recordset($1::jsonb)
                AS g(advisory_id text, revision text, modified timestamptz, withdrawn timestamptz, severity text, summary text, aliases text[], record text)
         ON CONFLICT (advisory_id, of_source) DO UPDATE
            SET revision = EXCLUDED.revision, modified = EXCLUDED.modified, withdrawn = EXCLUDED.withdrawn, severity = EXCLUDED.severity,
                summary = EXCLUDED.summary, aliases = EXCLUDED.aliases, record = EXCLUDED.record, taken_seq = EXCLUDED.taken_seq
          WHERE a.revision <> EXCLUDED.revision
            AND (a.source IS NOT NULL OR a.modified < EXCLUDED.modified OR a.modified > clock_timestamp() + $3 * interval '1 minute')
         RETURNING advisory_id",
    )
    .bind(&records)
    .bind(source)
    .bind(AHEAD_MINUTES)
    .fetch_all(&mut *c)
    .await?;
    let older: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jsonb_to_recordset($1::jsonb) AS g(advisory_id text, revision text)
           JOIN nv_advisories a ON a.advisory_id = g.advisory_id AND a.of_source = COALESCE($2, '') WHERE a.revision <> g.revision",
    )
    .bind(&records)
    .bind(source)
    .fetch_one(&mut *c)
    .await?;
    sqlx::query("DELETE FROM nv_advisory_packages WHERE advisory_id = ANY($1) AND of_source = COALESCE($2, '')")
        .bind(&changed)
        .bind(source)
        .execute(&mut *c)
        .await?;
    sqlx::query(
        "INSERT INTO nv_advisory_packages(ecosystem, name, advisory_id, of_source)
         SELECT p.ecosystem, p.name, p.advisory_id, COALESCE($3, '') FROM jsonb_to_recordset($1::jsonb) AS p(ecosystem text, name text, advisory_id text)
          WHERE p.advisory_id = ANY($2) ON CONFLICT DO NOTHING",
    )
    .bind(Value::from(packages).to_string())
    .bind(&changed)
    .bind(source)
    .execute(&mut *c)
    .await?;
    Ok((changed.len(), older))
}

#[allow(clippy::too_many_lines)] // one judgement, in the order it is made
async fn judge_one(
    c: &mut sqlx::PgConnection,
    asset: &str,
    correlation: &str,
) -> Result<Option<Judged>, sqlx::Error> {
    // One feed for the whole of it: another plane that takes a newer one waits.
    sqlx::query("SELECT 1 FROM nv_advisory_feed FOR SHARE")
        .execute(&mut *c)
        .await?;
    // Waited for, and only then asked whether it is still to be judged.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.advisory-judgement'), hashtext($1))")
        .bind(asset)
        .execute(&mut *c)
        .await?;
    let due = sqlx::query(sqlx::AssertSqlSafe(due()))
        .bind(asset)
        .fetch_optional(&mut *c)
        .await?;
    let Some(due) = due else {
        return Ok(None);
    };
    let (workspace, scan): (String, String) =
        (due.try_get("workspace_id")?, due.try_get("scan_id")?);
    let (seq, whole): (i64, bool) = (due.try_get("seq")?, due.try_get("whole")?);
    let brought = if due.try_get("same_inventory")? {
        "advisory"
    } else {
        "inventory"
    };
    let mut stated = stated(c, &scan, due.try_get("attempts")?).await?;
    let (components, open) = (stated.len(), open(c, asset).await?);
    let cited = cited(c, &scan).await?;
    let mut packages = keys(&stated);
    packages.extend(open.iter().map(Open::package));
    // A finding may be about a package that the inventory does not list.
    let of_findings = cited
        .iter()
        .map(|(_, (of, name))| (of.as_str(), name.as_str()));
    packages.extend(of_findings);
    let hears = told::hears(c, &workspace, &packages).await?;
    let known = told::naming(c, &workspace, &packages, &hears).await?;
    // Of what the inventory itself lists: a page says of each of those whether it was asked about.
    let uncovered = hears.says().then(|| places(&stated, &hears));
    if !whole {
        remember(&mut stated, &open);
    }

    let found = judge(&stated, &known).await;
    let gravest = found.get(..MAX_KEPT).unwrap_or(&found);
    let kept: HashMap<Key<'_>, &Finding<'_>> = gravest.iter().map(|one| (one.key(), one)).collect();
    let named: HashSet<Key<'_>> = found.iter().map(Finding::key).collect();
    let ways: HashSet<_> = stated.iter().map(|of| (of.version(), of.exact())).collect();
    let by_id: HashMap<&str, &Heard> = known
        .iter()
        .map(|one| (one.advisory.id.as_str(), one))
        .collect();
    let listed = stated.iter().filter(|of| of.place.is_some());
    let listed: HashSet<_> = listed.map(Stated::version).collect();
    let (mut ended, mut gone, mut standing) = (Vec::new(), 0_usize, HashMap::new());
    let (mut unsaid, mut listed_again) = (0_usize, Vec::new());
    for one in &open {
        let (key, now) = (one.key(), kept.get(&one.key()));
        if now
            .is_some_and(|now| now.state == one.state && now.uncertain == one.uncertain.as_deref())
        {
            standing.insert(key, one.id.as_str());
            continue;
        }
        let (version, exact) = (one.of.version(), one.of.exact());
        let says = by_id.get(key.0).filter(|by| by.names(one.package()));
        // Where the feed says nothing here of the advisory and the package, that is an answer only where it covers that one.
        let heard_out = !one.later && hears.heard_out(one.package(), one.by.as_deref());
        let answered = one.everybodys || heard_out;
        if says.is_none() && !answered && ways.contains(&(version, exact)) {
            unsaid = unsaid.saturating_add(1);
            listed_again.extend(listed.contains(&version).then_some(one.id.as_str()));
            continue;
        }
        let corrected = says.is_none_or(|by| by.revision != one.revision);
        let why = if says.is_some_and(|by| !by.stands()) {
            "withdrawn"
        } else if now.is_none() && named.contains(&key) {
            "not_kept"
        } else if says.is_none() && !one.everybodys && ways.contains(&(version, exact)) {
            // Its source covers the package and has nothing of it there any more. Why, nobody says.
            "silent"
        } else if corrected && ways.contains(&(version, exact)) {
            "corrected"
        } else if ways.contains(&(version, true)) || ways.contains(&(version, false)) {
            "restated"
        } else {
            // Of an inventory that is not whole, what it leaves out was remembered above.
            "not_declared"
        };
        gone = gone.saturating_add(usize::from(!named.contains(&key)));
        ended.push(json!({ "id": one.id, "why": why }));
    }
    // What is told of an advisory is kept with the workspace, and every match is of what is kept there.
    let matched: HashSet<&str> = kept.keys().map(|key| key.0).collect();
    let is_cited = |one: &Heard| {
        let mut by = cited.iter();
        by.any(|(name, package)| one.goes_by(name) && one.names((&package.0, &package.1)))
    };
    let anew = |one: &Heard| matched.contains(one.advisory.id.as_str()) || is_cited(one);
    told::tell(c, &workspace, &known, anew).await?;
    stands_unsaid(c, &scan, &listed_again).await?;
    // What stands keeps its row, and what is new has one.
    let (stand, new): (Vec<&Finding<'_>>, Vec<_>) = gravest
        .iter()
        .partition(|one| standing.contains_key(&one.key()));
    let stand: Vec<Value> = stand
        .iter()
        .map(|one| one.row(standing.get(&one.key())))
        .collect();
    let begun: Vec<Value> = new.iter().map(|one| one.row(None)).collect();
    let judged = Judged {
        begun: begun.len(),
        ended: gone,
    };
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    write(
        c,
        [asset, &workspace, &scan, brought],
        [ended, stand, begun],
    )
    .await?;
    // What the feed was made from, and of when, is told of the sources that had something of these packages here: which
    // others it holds, and how old those are, says what others here use.
    let (sources, ecosystems) = hears.told_by();
    sqlx::query(
        "WITH own AS MATERIALIZED (
           SELECT s.* FROM nv_advisory_snapshots s JOIN nv_advisory_feed f ON s.seq = f.seq
             JOIN unnest($10::text[], $11::text[]) AS o(source, ecosystem) ON o.source = s.source AND o.ecosystem = s.ecosystem)
         INSERT INTO nv_asset_advisory_judgements(asset_id, workspace_id, scan_id, seq, as_of, whole, components, found, kept, uncovered, sources)
         SELECT $1::uuid, $2::uuid, $3::uuid, $4,
                CASE WHEN f.source IS NULL THEN f.as_of ELSE (SELECT COALESCE(min(own.as_of) FILTER (WHERE own.complete), min(own.as_of)) FROM own) END,
                $5, $6, $7, $8, $9,
                (SELECT COALESCE(jsonb_agg(jsonb_build_object('source', own.source, 'ecosystem', own.ecosystem, 'sha256', own.sha256, 'complete', own.complete,
                                                              'absent', own.absent,
                                                              'asOf', to_char(own.as_of AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'))
                                           ORDER BY own.ecosystem, own.source), '[]') FROM own)
           FROM nv_advisory_feed f
         ON CONFLICT (asset_id) DO UPDATE SET scan_id = EXCLUDED.scan_id, seq = EXCLUDED.seq, as_of = EXCLUDED.as_of, whole = EXCLUDED.whole,
                components = EXCLUDED.components, found = EXCLUDED.found, kept = EXCLUDED.kept, uncovered = EXCLUDED.uncovered, sources = EXCLUDED.sources,
                judged_at = clock_timestamp()",
    )
    .bind(asset)
    .bind(&workspace)
    .bind(&scan)
    .bind(seq)
    .bind(whole)
    .bind(count(components))
    .bind(count(found.len().saturating_add(unsaid)))
    .bind(count(gravest.len().saturating_add(unsaid)))
    .bind(uncovered)
    .bind(sources)
    .bind(ecosystems)
    .execute(&mut *c)
    .await?;
    if judged.begun > 0 || judged.ended > 0 {
        sqlx::query(
            "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, asset_id, job_id, advisories_begun, advisories_ended)
             VALUES (gen_random_uuid(), $2::uuid, clock_timestamp(), 'advisory', 'record', $7 || '_changed', $4, $1::uuid, $3::uuid, $5, $6)",
        )
        .bind(asset)
        .bind(&workspace)
        .bind(&scan)
        .bind(correlation)
        .bind(count(judged.begun))
        .bind(count(judged.ended))
        .bind(brought)
        .execute(&mut *c)
        .await?;
    }
    Ok(Some(judged))
}

/// The versions an inventory states.
async fn stated(
    c: &mut sqlx::PgConnection,
    scan: &str,
    attempt: i32,
) -> Result<Vec<Stated>, sqlx::Error> {
    sqlx::query(
        "SELECT ecosystem, name, version, source, direct, dev, path, ordinal AS place, NULL::text AS scan_id FROM nv_code_scan_components
          WHERE scan_id = $1::uuid AND attempt = $2 ORDER BY ordinal",
    )
    .bind(scan)
    .bind(attempt)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(Stated::of)
    .collect()
}

/// The packages these are versions of, each once.
fn keys(stated: &[Stated]) -> HashSet<(&str, &str)> {
    stated
        .iter()
        .map(|of| (of.ecosystem.as_str(), of.key.as_str()))
        .collect()
}

/// The places in the inventory of those whose package the feed does not cover here.
fn places(stated: &[Stated], hears: &Hears) -> Vec<i32> {
    stated
        .iter()
        .filter(|of| !hears.covers((&of.ecosystem, &of.key)))
        .filter_map(|of| of.place)
        .collect()
}

/// By which names the findings of a scan cite advisories, and for which
/// package each: its ecosystem, and the key of its name.
async fn cited(
    c: &mut sqlx::PgConnection,
    scan: &str,
) -> Result<Vec<(String, (String, String))>, sqlx::Error> {
    let rows: Vec<(String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT DISTINCT n.advisory_id, n.cve, f.evidence -> 'subject' ->> 'ecosystem', f.evidence -> 'subject' ->> 'package'
           FROM nv_code_scan_finding_advisories n JOIN nv_code_scan_findings f ON f.scan_id = n.scan_id AND f.finding_id = n.finding_id
          WHERE n.scan_id = $1::uuid AND f.evidence -> 'subject' ->> 'ecosystem' IS NOT NULL AND f.evidence -> 'subject' ->> 'package' IS NOT NULL",
    )
    .bind(scan)
    .fetch_all(&mut *c)
    .await?;
    Ok(rows
        .into_iter()
        .flat_map(|(id, cve, ecosystem, name)| {
            let key = name_key(&ecosystem, &name);
            let names = std::iter::once(id).chain(cve);
            names
                .map(|name| (name, (ecosystem.clone(), key.clone())))
                .collect::<Vec<_>>()
        })
        .collect())
}

/// Has these matches be of the scan whose inventory lists their versions. They
/// stand as they did else: the feed says nothing of them here, and that is no
/// answer.
async fn stands_unsaid(
    c: &mut sqlx::PgConnection,
    scan: &str,
    ids: &[&str],
) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE nv_asset_advisories o SET scan_id = $2::uuid WHERE o.judgement_id = ANY($1::uuid[]) AND o.scan_id <> $2::uuid",
    )
    .bind(ids)
    .bind(scan)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Whether a text is dated ahead of the clock. Then it is no later word than
/// another: a wrong date would else keep every right one out until it comes.
pub(crate) fn ahead(modified: &str) -> String {
    format!("({modified} > clock_timestamp() + {AHEAD_MINUTES} * interval '1 minute')")
}

/// Whether a file that does not say where it is from has an advisory in a text
/// no earlier than the one of `a`, which a workspace was told: that is
/// everybody's to know, and where it names a package no more, that is an answer.
pub(crate) fn everybodys() -> String {
    format!(
        "EXISTS (SELECT 1 FROM nv_advisories p WHERE p.advisory_id = a.advisory_id AND p.source IS NULL
                    AND NOT {} AND ((p.modified < a.modified) IS NOT TRUE OR {}))",
        ahead("p.modified"),
        ahead("a.modified")
    )
}

/// Whether the text of `a`, as a workspace was told it, was changed after the
/// date of the copy that the feed was last made from, of its source and this
/// ecosystem: that copy may not have known it, and then its silence is no
/// answer.
pub(crate) fn later_than_its_copy(ecosystem: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM nv_advisory_snapshots n WHERE n.source = a.source AND n.ecosystem = {ecosystem} AND n.as_of < a.modified AND NOT {})",
        ahead("a.modified")
    )
}

async fn open(c: &mut sqlx::PgConnection, asset: &str) -> Result<Vec<Open>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT o.judgement_id::text AS id, o.advisory_id, o.ecosystem, o.name, o.version, o.source, o.direct, o.dev, o.path, NULL::int4 AS place, o.scan_id::text AS scan_id,
                o.state, o.uncertain, o.revision, a.source AS by, {} AS everybodys, {} AS later
           FROM nv_asset_advisories o JOIN nv_workspace_advisories a USING (workspace_id, advisory_id)
          WHERE o.asset_id = $1::uuid AND o.ended_at IS NULL",
        everybodys(),
        later_than_its_copy("o.ecosystem")
    )))
    .bind(asset)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        Ok(Open {
            id: row.try_get("id")?,
            advisory: row.try_get("advisory_id")?,
            of: Stated::of(row)?,
            state: row.try_get("state")?,
            uncertain: row.try_get("uncertain")?,
            revision: row.try_get("revision")?,
            by: row.try_get("by")?,
            everybodys: row.try_get("everybodys")?,
            later: row.try_get("later")?,
        })
    })
    .collect()
}

/// Ends what no longer stands, brings what still does up to date, and begins
/// what is new, in that order: a judgement that changed is both.
async fn write(
    c: &mut sqlx::PgConnection,
    [asset, workspace, scan, brought]: [&str; 4],
    [ended, kept, begun]: [Vec<Value>; 3],
) -> Result<(), sqlx::Error> {
    if !ended.is_empty() {
        sqlx::query(
            "UPDATE nv_asset_advisories o SET ended_at = clock_timestamp(), ended_reason = e.why
               FROM jsonb_to_recordset($1::jsonb) AS e(id uuid, why text) WHERE o.judgement_id = e.id",
        )
        .bind(Value::from(ended).to_string())
        .execute(&mut *c)
        .await?;
    }
    if !kept.is_empty() {
        sqlx::query(
            "UPDATE nv_asset_advisories o
                SET revision = k.revision, name = k.name, source = k.source, direct = k.direct, dev = k.dev, path = k.path, fixed = k.fixed,
                    scan_id = COALESCE(k.scan_id, $2::uuid)
               FROM jsonb_to_recordset($1::jsonb) AS k(id uuid, revision text, name text, source text, direct boolean, dev boolean, path text, fixed text, scan_id uuid)
              WHERE o.judgement_id = k.id",
        )
        .bind(Value::from(kept).to_string())
        .bind(scan)
        .execute(&mut *c)
        .await?;
    }
    if !begun.is_empty() {
        sqlx::query(
            "INSERT INTO nv_asset_advisories(judgement_id, workspace_id, asset_id, scan_id, advisory_id, revision, ecosystem, name, version, source,
                                             direct, dev, path, state, uncertain, fixed, brought)
             SELECT gen_random_uuid(), $2::uuid, $3::uuid, COALESCE(b.scan_id, $4::uuid), b.advisory_id, b.revision, b.ecosystem, b.name, b.version, b.source,
                    b.direct, b.dev, b.path, b.state, b.uncertain, b.fixed, $5
               FROM jsonb_to_recordset($1::jsonb) AS b(advisory_id text, revision text, ecosystem text, name text, version text, source text,
                    direct boolean, dev boolean, path text, state text, uncertain text, fixed text, scan_id uuid)",
        )
        .bind(Value::from(begun).to_string())
        .bind(workspace)
        .bind(asset)
        .bind(scan)
        .bind(brought)
        .execute(&mut *c)
        .await?;
    }
    Ok(())
}

/// The feed as it is now: what was last taken of it, and how reading it goes;
/// and of when that is for the repository asked about, or for all of the
/// workspace that its owner has selected. None where no deployment of this
/// database ever had one.
pub(crate) async fn feed_now(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
) -> Result<Option<Standing>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT f.name, f.source, to_char(own.as_of AT TIME ZONE 'UTC', {TIME}) AS as_of, to_char(f.taken_at AT TIME ZONE 'UTC', {TIME}) AS taken_at,
                to_char(f.checked_at AT TIME ZONE 'UTC', {TIME}) AS checked_at, f.problem, COALESCE(own.as_of < now() - $1 * interval '1 day', false) AS old,
                f.checked_at > now() - $2 * interval '1 minute' AS looked_at
           FROM nv_advisory_feed f CROSS JOIN LATERAL (
                SELECT min(j.as_of) AS as_of FROM nv_asset_repositories r JOIN nv_asset_advisory_judgements j ON j.asset_id = r.asset_id
                 WHERE f.seq > 0 AND r.workspace_id = $3::uuid
                   AND CASE WHEN $4::uuid IS NULL THEN {selected} ELSE r.asset_id = $4::uuid END) own",
        selected = selected("$3::uuid")
    )))
    .bind(OLD_DAYS)
    .bind(LOOKED_MINUTES)
    .bind(workspace)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await?
    .as_ref()
    .map(standing_of)
    .transpose()
}

/// What is known of an asset by advisories, for the read of its dependencies;
/// `scan` is its latest that succeeded.
pub(crate) async fn known_of(
    c: &mut sqlx::PgConnection,
    [workspace, asset, scan]: [&str; 3],
) -> Result<Known, sqlx::Error> {
    let feed = feed_now(c, workspace, Some(asset)).await?;
    let judged = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT j.scan_id::text AS scan_id, to_char(j.as_of AT TIME ZONE 'UTC', {TIME}) AS as_of, to_char(j.judged_at AT TIME ZONE 'UTC', {TIME}) AS judged_at,
                j.seq = f.seq AND j.scan_id = s.scan_id AS current, j.scan_id = $3::uuid AS of_latest, j.whole, j.components, j.found, j.kept, j.uncovered,
                j.sources::text AS sources
           FROM nv_asset_advisory_judgements j CROSS JOIN nv_advisory_feed f JOIN nv_asset_repositories r ON r.workspace_id = j.workspace_id AND r.asset_id = j.asset_id
          CROSS JOIN LATERAL ({LISTED}) s
          WHERE j.workspace_id = $1::uuid AND j.asset_id = $2::uuid"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(scan)
    .fetch_optional(&mut *c)
    .await?
    .as_ref()
    .map(judgement_of)
    .transpose()?;
    let of = [workspace, asset, scan];
    let most = i64::try_from(MAX_KEPT).unwrap_or(i64::MAX);
    let gravest = "o.state, array_position(ARRAY['critical', 'high', 'moderate', 'low'], a.severity) NULLS LAST";
    Ok(Known {
        feed,
        judged,
        found: rows(c, of, ["o.ended_at IS NULL", gravest], most).await?,
        ended: rows(
            c,
            of,
            ["o.ended_at IS NOT NULL", "o.ended_at DESC"],
            MAX_ENDED,
        )
        .await?,
    })
}

async fn rows(
    c: &mut sqlx::PgConnection,
    [workspace, asset, scan]: [&str; 3],
    [which, order]: [&str; 2],
    limit: i64,
) -> Result<Vec<Found>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT o.judgement_id::text AS judgement_id, o.advisory_id, a.aliases, a.severity, a.summary,
                to_char(a.modified AT TIME ZONE 'UTC', {TIME}) AS modified, o.ecosystem, o.name, o.version, o.source, o.direct, o.dev, o.path,
                o.state, o.uncertain, o.fixed, o.brought, to_char(o.since AT TIME ZONE 'UTC', {TIME}) AS since, o.scan_id = j.scan_id AS stated,
                EXISTS (SELECT 1 FROM nv_code_scan_finding_advisories n WHERE n.scan_id = $3::uuid AND n.advisory_id = ANY(a.aliases || a.advisory_id)) AS in_findings, a.source AS stated_by,
                a.told_seq > 0 AND a.told_seq >= j.seq AS of_feed,
                to_char(o.ended_at AT TIME ZONE 'UTC', {TIME}) AS ended_at, o.ended_reason
           FROM nv_asset_advisories o
           JOIN nv_workspace_advisories a USING (workspace_id, advisory_id)
           JOIN nv_asset_advisory_judgements j ON j.asset_id = o.asset_id
          WHERE o.workspace_id = $1::uuid AND o.asset_id = $2::uuid AND {which}
          ORDER BY {order}, o.advisory_id, o.ecosystem, o.name, o.version, o.judgement_id
          LIMIT {limit}"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(scan)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(found_of)
    .collect()
}

fn standing_of(row: &PgRow) -> Result<Standing, sqlx::Error> {
    Ok(Standing {
        name: row.try_get("name")?,
        source: row.try_get("source")?,
        as_of: row.try_get("as_of")?,
        taken_at: row.try_get("taken_at")?,
        checked_at: row.try_get("checked_at")?,
        problem: row.try_get("problem")?,
        old: row.try_get("old")?,
        looked_at: row.try_get("looked_at")?,
    })
}

fn judgement_of(row: &PgRow) -> Result<Judgement, sqlx::Error> {
    let sources: Option<String> = row.try_get("sources")?;
    Ok(Judgement {
        scan_id: row.try_get("scan_id")?,
        as_of: row.try_get("as_of")?,
        judged_at: row.try_get("judged_at")?,
        current: row.try_get("current")?,
        of_latest: row.try_get("of_latest")?,
        whole: row.try_get("whole")?,
        components: row.try_get("components")?,
        uncovered: row.try_get("uncovered")?,
        found: row.try_get("found")?,
        kept: row.try_get("kept")?,
        sources: sources
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default(),
    })
}

fn found_of(row: &PgRow) -> Result<Found, sqlx::Error> {
    Ok(Found {
        judgement_id: row.try_get("judgement_id")?,
        advisory_id: row.try_get("advisory_id")?,
        aliases: row.try_get("aliases")?,
        severity: row.try_get("severity")?,
        summary: row.try_get("summary")?,
        modified: row.try_get("modified")?,
        ecosystem: row.try_get("ecosystem")?,
        name: row.try_get("name")?,
        version: row.try_get("version")?,
        source: row.try_get("source")?,
        direct: row.try_get("direct")?,
        dev: row.try_get("dev")?,
        path: row.try_get("path")?,
        state: row.try_get("state")?,
        uncertain: row.try_get("uncertain")?,
        fixed: row.try_get("fixed")?,
        since: row.try_get("since")?,
        brought: row.try_get("brought")?,
        stated: row.try_get("stated")?,
        in_findings: row.try_get("in_findings")?,
        stated_by: row.try_get("stated_by")?,
        of_feed: row.try_get("of_feed")?,
        ended_at: row.try_get("ended_at")?,
        ended_reason: row.try_get("ended_reason")?,
    })
}
