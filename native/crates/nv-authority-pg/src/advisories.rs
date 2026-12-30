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
//! nothing is known, whatever is found of the others. That list is made of the
//! packages of every workspace here, and is read by the service's own work alone.
//! Of what it does cover its silence is an answer: an advisory of the same
//! source that it leaves out names the package no more. Any other stays.

use std::collections::{BTreeSet, HashMap, HashSet};

use nv_manifests::advisory::{self, Advisory, Answer};
use nv_manifests::name_key;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::assets::{AssetStore, Scope};
use crate::scans::digest;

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
const AHEAD_MINUTES: i64 = 5;
/// The most advisories that are kept, and the most their records take as they
/// are stored: a feed of a workspace's ecosystems, and not a mirror of a database.
/// Past it a file that does not say what it covers is refused, and for one that
/// does the room is made.
const MAX_ADVISORIES: i64 = 20_000;
const MAX_STORED: i64 = 64 << 20;
/// The most packages that a feed may cover, and that are told of as named here.
pub const MOST_NAMED: usize = 50_000;
/// How many records are held in memory at once while they are read, and while
/// they are written, which has several copies of each.
const RECORDS_AT_ONCE: i64 = 100;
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
    /// Each advisory once, with its record's own text.
    pub advisories: Vec<(Advisory, String)>,
    /// None for a file of the first form: it does not say where it is from,
    /// nor what it covers.
    pub provenance: Option<Provenance>,
}

/// Where a feed is from, when its file was made, and what it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    /// Of two files of one date the one that was made later is the newer.
    pub made_at: String,
    /// The source's id, such as `osv`.
    pub source: String,
    pub snapshots: Vec<Snapshot>,
    /// Each package of which the feed holds every advisory that its source had
    /// then, by its ecosystem and [`name_key`]; or [`EVERY`] one of an ecosystem.
    pub covers: BTreeSet<(String, String)>,
}

/// What a feed was made from: one ecosystem's archive, or a folder of records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    /// As an inventory names it.
    pub ecosystem: String,
    pub sha256: String,
    pub bytes: u64,
    /// How many records it held, and how many of those that name a package
    /// that was asked for could not be read here, and are not in the feed.
    pub records: u64,
    pub left_out: u64,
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
    /// Whether every match found is kept, and so counted.
    pub all: bool,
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

/// The packages that a deployment names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Each as `ecosystem/name`, by the key of its name.
    pub packages: Vec<String>,
    /// Whether there are more than are told of.
    pub more: bool,
}

/// The feed: what was last taken of it, and how reading it goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Standing {
    /// None before any was taken.
    pub name: Option<String>,
    /// The id of what it was made from. None where it does not say, and then
    /// neither does it say which packages it covers.
    pub source: Option<String>,
    pub as_of: Option<String>,
    pub taken_at: Option<String>,
    pub checked_at: String,
    /// Why the file as it is now was not taken.
    pub problem: Option<String>,
    /// Whether what was last taken is dated more than a week ago.
    pub old: bool,
    /// Whether a plane still looks at the file: not where the setting was taken away, or no plane runs that has it.
    pub looked_at: bool,
}

/// What a repository was last judged by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Judgement {
    pub scan_id: String,
    pub as_of: String,
    pub judged_at: String,
    /// Whether that is its latest inventory and the feed as it is now.
    pub current: bool,
    /// Whether that inventory is of its latest result, which may have published none.
    pub of_latest: bool,
    /// Whether every manifest and lockfile of the repository is in the inventory, as its scan says.
    pub whole: bool,
    pub components: i32,
    /// The places in the inventory of the packages that the feed does not
    /// cover: of those it was not asked, and nothing is known by it. None
    /// where the feed does not say what it covers.
    pub uncovered: Option<Vec<i32>>,
    pub found: i32,
    pub kept: i32,
    /// What the feed it was judged by was made from, as far as that is of this
    /// inventory's own ecosystems. None where it did not say.
    pub source: Option<String>,
    pub snapshots: Vec<Origin>,
}

/// The snapshot of one ecosystem that a feed was made from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    pub ecosystem: String,
    pub sha256: String,
}

/// An advisory that names a version the repository states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own, as the page says it
pub struct Found {
    pub judgement_id: String,
    pub advisory_id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub summary: String,
    pub modified: String,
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
    pub ended_at: Option<String>,
    /// `withdrawn`, `corrected`, `restated`, `not_declared` or `not_kept` (057).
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
    advisory: &'a Advisory,
    revision: &'a str,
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
        (&self.advisory.id, ecosystem, name, version)
    }

    /// The gravest first, and in one order whatever order they were read in.
    fn rank(&self) -> (bool, usize, Key<'_>) {
        let severity = ["critical", "high", "moderate", "low"]
            .iter()
            .position(|one| self.advisory.severity == Some(one))
            .unwrap_or(usize::MAX);
        (self.state != "affected", severity, self.key())
    }

    /// Its row, under the id it stands by already, if it does.
    fn row(&self, id: Option<&&str>) -> Value {
        json!({
            "id": id, "advisory_id": self.advisory.id, "revision": self.revision,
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
    /// Whether the advisory is another than it was judged by, and whether it is withdrawn.
    changed: bool,
    withdrawn: bool,
}

impl Open {
    fn key(&self) -> Key<'_> {
        let (ecosystem, name, version) = self.of.version();
        (&self.advisory, ecosystem, name, version)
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

/// Those of `known` that name each package, by its ecosystem and the key of its name.
pub(crate) fn by_package(
    known: &[(Advisory, String)],
) -> HashMap<(&str, &str), Vec<&(Advisory, String)>> {
    let mut named: HashMap<(&str, &str), Vec<&(Advisory, String)>> = HashMap::new();
    for one in known {
        let packages: HashSet<_> = one
            .0
            .affected
            .iter()
            .map(|affected| (affected.ecosystem, affected.name.as_str()))
            .collect();
        for package in packages {
            named.entry(package).or_default().push(one);
        }
    }
    named
}

/// Every advisory that names a version these state, each version once and the gravest first.
async fn judge<'a>(stated: &'a [Stated], known: &'a [(Advisory, String)]) -> Vec<Finding<'a>> {
    let named = by_package(known);
    let mut found = Vec::new();
    for (n, of) in stated.iter().enumerate() {
        if n % JUDGED_AT_ONCE == 0 {
            tokio::task::yield_now().await;
        }
        let Some(naming) = named.get(&(of.ecosystem.as_str(), of.key.as_str())) else {
            continue;
        };
        let asked = advisory::Stated::read(&of.ecosystem, &of.name, &of.version, of.exact());
        for (advisory, revision) in naming {
            let (state, uncertain, fixed) = match advisory.judge(&asked) {
                Answer::NotAffected => continue,
                Answer::Affected { fixed } => ("affected", None, fixed),
                Answer::MayBe(why) => ("possible", Some(why.code()), None),
            };
            found.push(Finding {
                advisory,
                revision,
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
pub(crate) const LISTED: &str = "SELECT s.scan_id, s.attempts, s.coverage, i.kept = i.listed AS all_kept
              FROM nv_code_scans s JOIN nv_code_scan_inventories i ON i.scan_id = s.scan_id AND i.attempt = s.attempts
             WHERE s.workspace_id = r.workspace_id AND s.asset_id = r.asset_id AND s.state = 'succeeded'
             ORDER BY s.finished_at DESC, s.scan_id LIMIT 1";

/// Whose latest inventory was not judged against the feed as it is, the one
/// longest without a judgement first: all of them, or the one `$1` names. Only
/// a repository its owner has selected is: what is kept of one let go of stays
/// as it was. An inventory is whole where its scan says so of it, whatever else
/// that scan did not read, and one from before scans did is not.
fn due() -> String {
    format!(
        "SELECT r.asset_id::text AS asset_id, r.workspace_id::text AS workspace_id, s.scan_id::text AS scan_id, s.attempts, f.seq,
                f.as_of::text AS as_of, COALESCE(j.scan_id = s.scan_id, false) AS same_inventory,
                COALESCE(s.coverage -> 'inventoryComplete' = 'true'::jsonb AND s.coverage -> 'treeTruncated' = 'false'::jsonb, false) AND s.all_kept AS whole
           FROM nv_advisory_feed f
           JOIN nv_asset_repositories r ON f.seq > 0 AND r.asset_id = COALESCE($1::uuid, r.asset_id)
            AND EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.asset_id = r.asset_id AND g.state = 'verified')
          CROSS JOIN LATERAL ({LISTED}) s
           LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = r.asset_id
          WHERE j.asset_id IS NULL OR j.scan_id <> s.scan_id OR j.seq <> f.seq
          ORDER BY j.judged_at NULLS FIRST, r.asset_id
          LIMIT $2"
    )
}

/// Whether the feed as it is may name a version of this workspace that is not
/// told: the latest inventory of a repository was not compared with it yet, or
/// more was named in one than is kept. Of the repository asked for, or of each
/// that its owner has selected.
pub(crate) async fn unsettled(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: Option<&str>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT 1 FROM nv_advisory_feed f JOIN nv_asset_repositories r ON f.seq > 0 AND r.workspace_id = $1::uuid
              AND CASE WHEN $2::uuid IS NULL THEN EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.asset_id = r.asset_id AND g.state = 'verified')
                       ELSE r.asset_id = $2::uuid END
            CROSS JOIN LATERAL ({LISTED}) s LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = r.asset_id
          WHERE j.asset_id IS NULL OR j.scan_id <> s.scan_id OR j.seq <> f.seq OR j.found > j.kept)"
    )))
    .bind(workspace)
    .bind(asset)
    .fetch_one(c)
    .await
}

/// How many advisories name a version of the repository `r`, whose latest
/// result is `ss`, as its last judgement left it: the count beside its findings.
pub(crate) fn counted() -> String {
    format!(
        "SELECT n.known_affected, n.known_possible, j.kept = j.found AS known_all,
                CASE WHEN j.whole AND COALESCE(cardinality(j.uncovered) = 0, j.components = 0) THEN 'all'
                     WHEN cardinality(j.uncovered) < j.components THEN 'some' ELSE 'none' END AS known_compared,
                j.scan_id = ss.scan_id AND j.seq = f.seq AND f.checked_at > now() - interval '{LOOKED_MINUTES} minutes' AS known_current
           FROM nv_asset_advisory_judgements j CROSS JOIN nv_advisory_feed f CROSS JOIN LATERAL (
                SELECT count(*) FILTER (WHERE a.affected) AS known_affected, count(*) FILTER (WHERE NOT a.affected) AS known_possible
                  FROM (SELECT bool_or(o.state = 'affected') AS affected FROM nv_asset_advisories o
                         WHERE o.workspace_id = j.workspace_id AND o.asset_id = j.asset_id AND o.ended_at IS NULL GROUP BY o.advisory_id) a) n
          WHERE j.workspace_id = r.workspace_id AND j.asset_id = r.asset_id"
    )
}

impl AssetStore {
    /// The packages that a feed is asked to cover, `most` of them at the most:
    /// what the latest inventories hold, what is still known from an earlier
    /// one, and the parts of the records. It is an operator's read of every
    /// workspace at once, and says neither whose a name is nor at which version.
    ///
    /// Their order is a turn for each workspace: the first package of each, then
    /// the second. Where there is no room for all, those at the end are left
    /// out, so a workspace that names many takes none from one that names few.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn packages(&self, most: usize) -> Result<Named, StoreError> {
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(packages(c, most).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Keeps what a feed states: each advisory its database changed since, the
    /// feed's own date, and what it says that it covers. One that is no newer
    /// than what is kept, or ahead of the clock, is not taken, and why is kept
    /// beside what was.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn take_feed(&self, feed: Feed) -> Result<Taken, StoreError> {
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(take(c, &feed).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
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

    /// The repositories that are to be judged, the one longest without a
    /// judgement first.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn to_judge(&self, limit: i64) -> Result<Vec<String>, StoreError> {
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move {
                let due = sqlx::query(sqlx::AssertSqlSafe(due()))
                    .bind(None::<String>)
                    .bind(limit)
                    .fetch_all(&mut *c)
                    .await?;
                Ok(Ok(due
                    .iter()
                    .map(|row| row.try_get("asset_id"))
                    .collect::<Result<_, _>>()?))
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
    let ids: Vec<&str> = feed.advisories.iter().map(|(one, _)| &*one.id).collect();
    let provenance = feed.provenance.as_ref();
    let made_at = provenance.map(|one| one.made_at.as_str());
    // Of two of one date the one made later is the newer. Where a file does not say when it was made, nothing says which is.
    let now = sqlx::query(
        "SELECT COALESCE(digest = $1, false) AS same,
                COALESCE($2::timestamptz < as_of OR ($2::timestamptz = as_of AND $4::timestamptz < made_at), false) AS older,
                COALESCE($2::timestamptz = as_of AND ($4::timestamptz IS NULL OR $4::timestamptz = made_at), false) AS dated_the_same,
                GREATEST($2::timestamptz, $4::timestamptz) > clock_timestamp() + $3 * interval '1 minute' AS ahead
           FROM nv_advisory_feed",
    )
    .bind(&feed.digest)
    .bind(&feed.as_of)
    .bind(AHEAD_MINUTES)
    .bind(made_at)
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
    if refused.is_none() && too_many(c, feed, &ids).await? {
        match provenance {
            Some(one) => let_go(c, &one.source, &ids).await?,
            None => refused = Some("feed_too_large"),
        }
    }
    if let Some(why) = refused {
        checked(c, refused).await?;
        return Ok(Taken::Refused(why));
    }
    let (mut changed, mut older) = (0_usize, 0_i64);
    let from = provenance.map(|one| (one.source.as_str(), feed.as_of.as_str()));
    for part in feed.advisories.chunks(TAKEN_AT_ONCE) {
        let (new, before) = take_part(c, part, from).await?;
        changed = changed.saturating_add(new);
        older = older.saturating_add(before);
    }
    sqlx::query(
        "UPDATE nv_advisory_feed SET seq = seq + 1, name = $1, as_of = $2::timestamptz, digest = $3, made_at = $4::timestamptz, source = $5, taken_at = clock_timestamp()",
    )
    .bind(&feed.name)
    .bind(&feed.as_of)
    .bind(&feed.digest)
    .bind(made_at)
    .bind(provenance.map(|one| one.source.as_str()))
    .execute(&mut *c)
    .await?;
    let none = BTreeSet::new();
    cover(c, provenance.map_or(&none, |one| &one.covers)).await?;
    hear(c, provenance.map(|one| one.source.as_str()), &ids).await?;
    remember_state(c, feed, changed, older).await?;
    checked(c, None).await?;
    Ok(Taken::New { changed, older })
}

/// Whether more would be kept than may be, once this feed is taken. What names
/// no package any more and is only what an ended match was of is not counted:
/// it is history, as that match is.
async fn too_many(
    c: &mut sqlx::PgConnection,
    feed: &Feed,
    ids: &[&str],
) -> Result<bool, sqlx::Error> {
    let bytes = feed
        .advisories
        .iter()
        .fold(0_usize, |sum, (_, text)| sum.saturating_add(text.len()));
    sqlx::query_scalar(
        "SELECT count(*) FILTER (WHERE a.advisory_id <> ALL($1)) + cardinality($1) > $2 OR COALESCE(sum(pg_column_size(a.record)), 0) + $3 > $4
           FROM nv_advisories a WHERE EXISTS (SELECT 1 FROM nv_advisory_packages p WHERE p.advisory_id = a.advisory_id)
             OR NOT EXISTS (SELECT 1 FROM nv_asset_advisories o WHERE o.advisory_id = a.advisory_id)",
    )
    .bind(ids)
    .bind(MAX_ADVISORIES)
    .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
    .bind(MAX_STORED)
    .fetch_one(&mut *c)
    .await
}

/// Makes room for a feed that says what it covers: of what its source stated
/// before and this one does not, all goes but what stands in a repository or is
/// about a part of a record. Which packages are named here changes, and what
/// was once asked about would otherwise add up until no feed is taken any more.
/// A package that is named again is covered by the next feed, and until then is
/// not. What an ended match was of keeps its row, and names no package.
async fn let_go(
    c: &mut sqlx::PgConnection,
    source: &str,
    stated: &[&str],
) -> Result<(), sqlx::Error> {
    for statement in [
        "DELETE FROM nv_advisory_packages p USING nv_advisories a
          WHERE a.advisory_id = p.advisory_id AND a.source = $1 AND a.advisory_id <> ALL($2)
            AND NOT EXISTS (SELECT 1 FROM nv_asset_advisories o WHERE o.advisory_id = a.advisory_id AND o.ended_at IS NULL)
            AND NOT EXISTS (SELECT 1 FROM nv_advisory_packages q JOIN nv_assurance_components n ON n.kind = q.ecosystem AND n.part = q.name WHERE q.advisory_id = a.advisory_id)",
        "DELETE FROM nv_advisories a
          WHERE a.source = $1 AND a.advisory_id <> ALL($2)
            AND NOT EXISTS (SELECT 1 FROM nv_advisory_packages p WHERE p.advisory_id = a.advisory_id)
            AND NOT EXISTS (SELECT 1 FROM nv_asset_advisories o WHERE o.advisory_id = a.advisory_id)",
    ] {
        sqlx::query(statement)
            .bind(source)
            .bind(stated)
            .execute(&mut *c)
            .await?;
    }
    Ok(())
}

/// Has what is covered be what the feed just taken says, which is nothing
/// where it does not say.
async fn cover(
    c: &mut sqlx::PgConnection,
    covers: &BTreeSet<(String, String)>,
) -> Result<(), sqlx::Error> {
    let (ecosystems, names): (Vec<&str>, Vec<&str>) = covers
        .iter()
        .map(|(ecosystem, name)| (ecosystem.as_str(), name.as_str()))
        .unzip();
    // From one feed to the next few of them change, and only those are written.
    sqlx::query(
        "WITH said AS MATERIALIZED (SELECT * FROM unnest($1::text[], $2::text[]) AS s(ecosystem, name)),
         gone AS (DELETE FROM nv_advisory_coverage k WHERE NOT EXISTS (SELECT 1 FROM said s WHERE s.ecosystem = k.ecosystem AND s.name = k.name))
         INSERT INTO nv_advisory_coverage(ecosystem, name) SELECT ecosystem, name FROM said ON CONFLICT DO NOTHING",
    )
    .bind(ecosystems)
    .bind(names)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Says who stated each advisory last, and hears what the feed just taken does
/// not say. It holds every advisory that its source had of a package it
/// covers, so one of that source that is not among `stated` names such a
/// package no more: it was corrected, or taken back without a word. What was
/// changed after the feed's own date is another matter: that date is the oldest
/// of what the feed was made from, and part of it may not have known yet. What
/// another source stated stays, and so does what names a package that is not
/// covered. One that does not say where it is from is silent of nothing.
async fn hear(
    c: &mut sqlx::PgConnection,
    source: Option<&str>,
    stated: &[&str],
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE nv_advisories SET source = $1 WHERE advisory_id = ANY($2) AND source IS DISTINCT FROM $1")
        .bind(source)
        .bind(stated)
        .execute(&mut *c)
        .await?;
    let Some(source) = source else {
        return Ok(());
    };
    sqlx::query(
        "DELETE FROM nv_advisory_packages p USING nv_advisories a, nv_advisory_feed f
          WHERE a.advisory_id = p.advisory_id AND a.source = $1 AND a.advisory_id <> ALL($2) AND a.modified <= f.as_of
            AND EXISTS (SELECT 1 FROM nv_advisory_coverage k WHERE k.ecosystem = p.ecosystem AND k.name IN (p.name, $3))",
    )
    .bind(source)
    .bind(stated)
    .bind(EVERY)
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
    let snapshots = provenance.map_or_else(|| json!([]), |one| json!(one.snapshots));
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    sqlx::query(
        "INSERT INTO nv_advisory_feed_history(seq, name, source, as_of, made_at, digest, taken_at, snapshots, advisories, changed, older, packages)
         SELECT seq, name, source, as_of, made_at, digest, taken_at, $1::jsonb, $2, $3, $4, $5 FROM nv_advisory_feed",
    )
    .bind(snapshots.to_string())
    .bind(count(feed.advisories.len()))
    .bind(count(changed))
    .bind(i32::try_from(older).unwrap_or(i32::MAX))
    .bind(provenance.map(|one| count(one.covers.len())))
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The packages that the judged repositories name, by the key of their names
/// and in turns of the workspaces: of each its inventories first, then what is
/// still known from an earlier one, then the parts of its records.
async fn packages(c: &mut sqlx::PgConnection, most: usize) -> Result<Named, sqlx::Error> {
    let named: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH named AS (
           SELECT r.workspace_id, r.asset_id, c.ecosystem, c.name, 0 AS known FROM nv_asset_repositories r CROSS JOIN LATERAL ({LISTED}) l
             JOIN nv_code_scan_components c ON c.scan_id = l.scan_id AND c.attempt = l.attempts
           UNION ALL SELECT o.workspace_id, o.asset_id, o.ecosystem, o.name, 1 FROM nv_asset_advisories o WHERE o.ended_at IS NULL
           -- A record names parts that no advisory is of as well: a toolchain, a tree of sources.
           UNION ALL SELECT p.workspace_id, p.asset_id, p.kind, p.name, 2 FROM nv_assurance_components p WHERE p.kind = ANY($1)
         ), turns AS (
           SELECT ecosystem, name, row_number() OVER (PARTITION BY workspace_id ORDER BY min(known), ecosystem COLLATE \"C\", name COLLATE \"C\") AS turn
             FROM named n WHERE EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.asset_id = n.asset_id AND g.state = 'verified')
            GROUP BY workspace_id, ecosystem, name)
         SELECT ecosystem, name FROM turns GROUP BY ecosystem, name ORDER BY min(turn), ecosystem COLLATE \"C\", name COLLATE \"C\" LIMIT $2"
    )))
    .bind(advisory::ecosystems().map(str::to_owned).to_vec())
    .bind(i64::try_from(most).unwrap_or(i64::MAX).saturating_add(1))
    .fetch_all(&mut *c)
    .await?;
    let mut seen = HashSet::new();
    // A name is what somebody wrote into a lockfile or a record. One that no registry takes is none, and `*` is
    // every package of an ecosystem, which nobody has.
    let key = |(ecosystem, name): &(String, String)| {
        let key = advisory::package_key(ecosystem, name).filter(|key| key != EVERY)?;
        Some(format!("{ecosystem}/{key}"))
    };
    Ok(Named {
        packages: named
            .iter()
            .take(most)
            .filter_map(key)
            .filter(|one| seen.insert(one.clone()))
            .collect(),
        more: named.len() > most,
    })
}

/// Those of these packages, each an ecosystem and the key of a name in it,
/// that the feed does not say it covers. None where it does not say of any, or
/// where there is no feed.
pub(crate) async fn uncovered(
    c: &mut sqlx::PgConnection,
    packages: HashSet<(&str, &str)>,
) -> Result<Option<HashSet<(String, String)>>, sqlx::Error> {
    let (ecosystems, names): (Vec<&str>, Vec<&str>) = packages.into_iter().unzip();
    let rows = sqlx::query(
        "SELECT f.source IS NOT NULL AS says, missing.ecosystem, missing.name FROM nv_advisory_feed f LEFT JOIN (
           SELECT w.ecosystem, w.name FROM unnest($1::text[], $2::text[]) AS w(ecosystem, name)
            WHERE NOT EXISTS (SELECT 1 FROM nv_advisory_coverage k WHERE k.ecosystem = w.ecosystem AND k.name IN (w.name, $3))) missing ON true",
    )
    .bind(ecosystems)
    .bind(names)
    .bind(EVERY)
    .fetch_all(&mut *c)
    .await?;
    let mut found = None;
    for row in &rows {
        if !row.try_get::<bool, _>("says")? {
            return Ok(None);
        }
        let missing: (Option<String>, Option<String>) =
            (row.try_get("ecosystem")?, row.try_get("name")?);
        let found = found.get_or_insert_with(HashSet::new);
        if let (Some(ecosystem), Some(name)) = missing {
            found.insert((ecosystem, name));
        }
    }
    Ok(found)
}

/// Keeps what some of a feed's advisories say where their database changed
/// them since: how many did, and how many are stated as they were before.
///
/// `from` is the source that a feed names, and its date. By that date the
/// source had what is kept, if it changed no later; where the source states
/// another text all the same, it has taken that one back. Without this, one
/// text of a wrong date would keep every later one out. A date ahead of the
/// clock is no date of a change.
async fn take_part(
    c: &mut sqlx::PgConnection,
    part: &[(Advisory, String)],
    from: Option<(&str, &str)>,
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
        "INSERT INTO nv_advisories(advisory_id, revision, modified, withdrawn, severity, summary, aliases, record, taken_seq)
         SELECT g.advisory_id, g.revision, g.modified, g.withdrawn, g.severity, g.summary, g.aliases, g.record, f.seq + 1
           FROM nv_advisory_feed f, jsonb_to_recordset($1::jsonb)
                AS g(advisory_id text, revision text, modified timestamptz, withdrawn timestamptz, severity text, summary text, aliases text[], record text)
         ON CONFLICT (advisory_id) DO UPDATE
            SET revision = EXCLUDED.revision, modified = EXCLUDED.modified, withdrawn = EXCLUDED.withdrawn, severity = EXCLUDED.severity,
                summary = EXCLUDED.summary, aliases = EXCLUDED.aliases, record = EXCLUDED.record, taken_seq = EXCLUDED.taken_seq
          WHERE nv_advisories.modified < EXCLUDED.modified
             OR (nv_advisories.source = $2 AND nv_advisories.revision <> EXCLUDED.revision
                 AND (nv_advisories.modified <= $3::timestamptz OR nv_advisories.modified > clock_timestamp() + $4 * interval '1 minute'))
         RETURNING advisory_id",
    )
    .bind(&records)
    .bind(from.map(|(source, _)| source))
    .bind(from.map(|(_, as_of)| as_of))
    .bind(AHEAD_MINUTES)
    .fetch_all(&mut *c)
    .await?;
    let older: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jsonb_to_recordset($1::jsonb) AS g(advisory_id text, revision text)
           JOIN nv_advisories a USING (advisory_id) WHERE a.revision <> g.revision",
    )
    .bind(&records)
    .fetch_one(&mut *c)
    .await?;
    sqlx::query("DELETE FROM nv_advisory_packages WHERE advisory_id = ANY($1)")
        .bind(&changed)
        .execute(&mut *c)
        .await?;
    // Of one that did not change as well: a feed in between may have left it out.
    sqlx::query(
        "INSERT INTO nv_advisory_packages(ecosystem, name, advisory_id)
         SELECT p.ecosystem, p.name, p.advisory_id FROM jsonb_to_recordset($1::jsonb) AS p(ecosystem text, name text, advisory_id text)
         ON CONFLICT DO NOTHING",
    )
    .bind(Value::from(packages).to_string())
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
        .bind(1_i64)
        .fetch_optional(&mut *c)
        .await?;
    let Some(due) = due else {
        return Ok(None);
    };
    let (workspace, scan): (String, String) =
        (due.try_get("workspace_id")?, due.try_get("scan_id")?);
    let (seq, as_of): (i64, String) = (due.try_get("seq")?, due.try_get("as_of")?);
    let whole: bool = due.try_get("whole")?;
    let brought = if due.try_get("same_inventory")? {
        "advisory"
    } else {
        "inventory"
    };
    let mut stated = stated(c, &scan, due.try_get("attempts")?).await?;
    let (components, open) = (stated.len(), open(c, asset).await?);
    // Of what the inventory itself lists: a page says of each of those whether it was asked about.
    let uncovered = places(&stated, uncovered(c, keys(&stated)).await?.as_ref());
    if !whole {
        remember(&mut stated, &open);
    }
    let known = known(c, &stated).await?;

    let found = judge(&stated, &known).await;
    let gravest = found.get(..MAX_KEPT).unwrap_or(&found);
    let kept: HashMap<Key<'_>, &Finding<'_>> = gravest.iter().map(|one| (one.key(), one)).collect();
    let named: HashSet<Key<'_>> = found.iter().map(Finding::key).collect();
    let ways: HashSet<_> = stated.iter().map(|of| (of.version(), of.exact())).collect();
    let still: HashSet<(&str, &str, &str)> = known
        .iter()
        .flat_map(|(one, _)| one.affected.iter().map(|of| (&*one.id, of)))
        .map(|(id, of)| (id, of.ecosystem, of.name.as_str()))
        .collect();
    let (mut ended, mut gone, mut standing) = (Vec::new(), 0_usize, HashMap::new());
    for one in &open {
        let (key, now) = (one.key(), kept.get(&one.key()));
        // An advisory that its source has name the package no more was corrected, though what is kept of it is as before.
        let corrected = one.changed || !still.contains(&(key.0, key.1, key.2));
        if now
            .is_some_and(|now| now.state == one.state && now.uncertain == one.uncertain.as_deref())
        {
            standing.insert(key, one.id.as_str());
            continue;
        }
        let (version, exact) = (one.of.version(), one.of.exact());
        let why = if one.withdrawn {
            "withdrawn"
        } else if now.is_none() && named.contains(&key) {
            "not_kept"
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
    sqlx::query(
        "INSERT INTO nv_asset_advisory_judgements(asset_id, workspace_id, scan_id, seq, as_of, whole, components, found, kept, uncovered)
         VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5::timestamptz, $6, $7, $8, $9, $10)
         ON CONFLICT (asset_id) DO UPDATE SET scan_id = EXCLUDED.scan_id, seq = EXCLUDED.seq, as_of = EXCLUDED.as_of, whole = EXCLUDED.whole,
                components = EXCLUDED.components, found = EXCLUDED.found, kept = EXCLUDED.kept, uncovered = EXCLUDED.uncovered, judged_at = clock_timestamp()",
    )
    .bind(asset)
    .bind(&workspace)
    .bind(&scan)
    .bind(seq)
    .bind(as_of)
    .bind(whole)
    .bind(count(components))
    .bind(count(found.len()))
    .bind(count(gravest.len()))
    .bind(uncovered)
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

/// The places in the inventory of those whose package is among `missing`,
/// where that is known.
fn places(stated: &[Stated], missing: Option<&HashSet<(String, String)>>) -> Option<Vec<i32>> {
    let missing: HashSet<(&str, &str)> = missing?
        .iter()
        .map(|(ecosystem, name)| (ecosystem.as_str(), name.as_str()))
        .collect();
    let left_out = |of: &&Stated| missing.contains(&(of.ecosystem.as_str(), of.key.as_str()));
    Some(
        stated
            .iter()
            .filter(left_out)
            .filter_map(|of| of.place)
            .collect(),
    )
}

/// The advisories that name a package of theirs, each with its revision.
async fn known(
    c: &mut sqlx::PgConnection,
    stated: &[Stated],
) -> Result<Vec<(Advisory, String)>, sqlx::Error> {
    naming(c, keys(stated)).await
}

/// The advisories that stand and name one of these packages, each an
/// ecosystem and the key of a name in it, and each with its revision. Of what
/// one names, only those of these packages that its source still has it name.
pub(crate) async fn naming(
    c: &mut sqlx::PgConnection,
    packages: HashSet<(&str, &str)>,
) -> Result<Vec<(Advisory, String)>, sqlx::Error> {
    let (ecosystems, names): (Vec<&str>, Vec<&str>) = packages.into_iter().unzip();
    let (mut known, mut after): (Vec<(Advisory, String)>, String) = (Vec::new(), String::new());
    loop {
        // A part at a time: a record is far larger than what is read of it.
        let part = sqlx::query(
            "SELECT a.advisory_id, a.record, a.revision, n.ecosystems, n.names FROM nv_advisories a JOIN (
                    SELECT p.advisory_id, array_agg(p.ecosystem) AS ecosystems, array_agg(p.name) AS names FROM nv_advisory_packages p
                      JOIN unnest($1::text[], $2::text[]) AS w(ecosystem, name) ON p.ecosystem = w.ecosystem AND p.name = w.name
                     WHERE p.advisory_id > $3 GROUP BY p.advisory_id) n USING (advisory_id)
              WHERE a.withdrawn IS NULL ORDER BY a.advisory_id LIMIT $4",
        )
        .bind(&ecosystems)
        .bind(&names)
        .bind(&after)
        .bind(RECORDS_AT_ONCE)
        .fetch_all(&mut *c)
        .await?;
        for row in &part {
            // It was read before it was kept. One this build cannot read has the
            // judgement fail: what stood stays, and is said to be of before.
            let record: String = row.try_get("record")?;
            let mut advisory = serde_json::from_str(&record)
                .ok()
                .and_then(|record: Value| Advisory::read(&record))
                .ok_or_else(|| sqlx::Error::Decode("an advisory".into()))?;
            let of: Vec<String> = row.try_get("ecosystems")?;
            let names: Vec<String> = row.try_get("names")?;
            let still: HashSet<(&str, &str)> = of
                .iter()
                .map(String::as_str)
                .zip(names.iter().map(String::as_str))
                .collect();
            advisory
                .affected
                .retain(|one| still.contains(&(one.ecosystem, one.name.as_str())));
            known.push((advisory, row.try_get("revision")?));
            after = row.try_get("advisory_id")?;
        }
        if i64::try_from(part.len()).unwrap_or(i64::MAX) < RECORDS_AT_ONCE {
            return Ok(known);
        }
    }
}

async fn open(c: &mut sqlx::PgConnection, asset: &str) -> Result<Vec<Open>, sqlx::Error> {
    sqlx::query(
        "SELECT o.judgement_id::text AS id, o.advisory_id, o.ecosystem, o.name, o.version, o.source, o.direct, o.dev, o.path, NULL::int4 AS place, o.scan_id::text AS scan_id,
                o.state, o.uncertain, o.revision <> a.revision AS changed, a.withdrawn IS NOT NULL AS withdrawn
           FROM nv_asset_advisories o JOIN nv_advisories a USING (advisory_id)
          WHERE o.asset_id = $1::uuid AND o.ended_at IS NULL",
    )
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
            changed: row.try_get("changed")?,
            withdrawn: row.try_get("withdrawn")?,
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

/// The feed as it is now: what was last taken of it, and how reading it goes.
/// None where no deployment of this database ever had one.
pub(crate) async fn feed_now(c: &mut sqlx::PgConnection) -> Result<Option<Standing>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT name, source, to_char(as_of AT TIME ZONE 'UTC', {TIME}) AS as_of, to_char(taken_at AT TIME ZONE 'UTC', {TIME}) AS taken_at,
                to_char(checked_at AT TIME ZONE 'UTC', {TIME}) AS checked_at, problem, COALESCE(as_of < now() - $1 * interval '1 day', false) AS old,
                checked_at > now() - $2 * interval '1 minute' AS looked_at
           FROM nv_advisory_feed"
    )))
    .bind(OLD_DAYS)
    .bind(LOOKED_MINUTES)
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
    let feed = feed_now(c).await?;
    let judged = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT j.scan_id::text AS scan_id, to_char(j.as_of AT TIME ZONE 'UTC', {TIME}) AS as_of, to_char(j.judged_at AT TIME ZONE 'UTC', {TIME}) AS judged_at,
                j.seq = f.seq AND j.scan_id = s.scan_id AS current, j.scan_id = $3::uuid AS of_latest, j.whole, j.components, j.found, j.kept, j.uncovered,
                h.source,
                -- Of its own ecosystems alone: which others the feed holds says what others here use.
                (SELECT json_agg(json_build_object('ecosystem', e.ecosystem, 'sha256', e.sha256) ORDER BY e.ecosystem) FROM jsonb_to_recordset(h.snapshots) AS e(ecosystem text, sha256 text)
                  WHERE e.ecosystem IN (SELECT o.ecosystem FROM nv_code_scan_components o WHERE o.scan_id = j.scan_id))::text AS snapshots
           FROM nv_asset_advisory_judgements j CROSS JOIN nv_advisory_feed f JOIN nv_asset_repositories r ON r.asset_id = j.asset_id
          CROSS JOIN LATERAL ({LISTED}) s
           LEFT JOIN nv_advisory_feed_history h ON h.seq = j.seq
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
                to_char(o.ended_at AT TIME ZONE 'UTC', {TIME}) AS ended_at, o.ended_reason
           FROM nv_asset_advisories o
           JOIN nv_advisories a USING (advisory_id)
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
    let snapshots: Option<String> = row.try_get("snapshots")?;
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
        source: row.try_get("source")?,
        snapshots: snapshots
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
        ended_at: row.try_get("ended_at")?,
        ended_reason: row.try_get("ended_reason")?,
    })
}
