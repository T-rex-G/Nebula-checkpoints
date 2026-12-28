//! One question about a workspace's records, followed from where it starts
//! (NX-8, ADR-129): an `nv.investigation/1` document.
//!
//! It starts at an advisory, and holds the versions of the workspace that it
//! names, the repositories, commits and scans those are of, the findings that
//! are about them, the results that rested on them with every change of
//! whether they stand, and what the activity recorded of it. Or it starts at a
//! finding, and holds every result that was asked about it, where it was seen,
//! what was decided of it, and what was claimed from those results. Or it
//! starts at one such claim, and holds what that was made from, every answer
//! to whether it stands with the reasons of each, and the claim that it took
//! the place of or that took its place.
//!
//! It is read in one snapshot under the owner's scope, as every other read of
//! the store is. What it says of a claim, of a finding and of a match is what
//! their own pages say, since it is read by the same functions.
//!
//! **When.** Every record says when it came to be and, where it ended or
//! another took its place, when that was. So a reader can go back to a moment
//! with what is here, and nothing is made up for it. What cannot be gone back
//! to, since only what is so now is kept, is said in `unknown`.
//!
//! **How it is known.** A relation is the word of a record, which it names, or
//! of a rule, which it states ([`Basis`]). A chain of them says how records
//! are joined. It does not say that a fault can be reached, or was used.
//!
//! **What is left out is said.** Each part is held to a bound. Of the
//! repositories that an advisory names, the first few are followed to their
//! claims; the others are named, and are followed when they are asked for alone.
//!
//! **What others use is not told.** The feed holds advisories of packages that
//! somebody here names, so that it has one says something of others. An
//! advisory is looked up among those that this workspace was told of, and is
//! told in the words that it was told in, now and before. The feed itself is
//! not read here, and row security has it be so.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use crate::advisories::{Untold, feed_now, unsettled};
use crate::assets::{AssetStore, Outcome, Refused, Scope};
use crate::assurance::ClaimView;
use crate::assurance_view;
use crate::findings::{HISTORY, size};
use crate::relationships::{Basis, Bound, Evidence, VIEW, evidence};

mod claim;
mod claims;
mod finding;
mod joined;
mod nodes;
mod rows;

use joined::records_of;
use rows::{AdvisoryRow, MatchRow, RepositoryRow};

/// The document's schema: its name and version.
pub const SCHEMA: &str = "nv.investigation/1";
/// The most matches of one advisory that are told, those that stand first.
pub const MATCHES: i64 = 200;
/// The most repositories that are named, and of how many of them the scans,
/// findings and claims are read.
pub const REPOSITORIES: usize = 40;
pub const FOLLOWED: usize = 6;
/// After so long no further repository is followed: a transaction has three
/// seconds.
const FOLLOW_FOR: Duration = Duration::from_millis(1200);
/// The most findings of one repository that are told, and the most of its
/// latest result that are asked whether they are about a package.
pub const FINDINGS: usize = 40;
const ASKED: i64 = 2000;
/// The most claims of one repository that are told.
pub const CLAIMS: usize = 60;
/// How many of the latest results of its repository a finding is looked for in:
/// the latest, and those before it that the Findings page looks back over.
pub const RESULTS: i64 = HISTORY.saturating_add(1);
/// The most decisions of one finding that are told, the latest first.
pub const DECISIONS: i64 = 50;
/// The most earlier texts of an advisory that are told, the latest first.
pub const TEXTS: i64 = 20;
/// The most advisories behind one claim that are told, those of its latest
/// answers first.
pub const CITED: usize = 12;

/// How a change is joined to the activity's record of it, and a decision to its.
pub const RECORDED_WITH: &str = "The first record of such a change in this repository's activity, within five seconds of when it was written. The record counts what changed and names none of it.";
pub const DECIDED_WITH: &str = "The first record in the activity that says the same was decided of this finding, within five seconds of the decision. The record names the finding and not the decision.";
/// How a scan's result is joined to the version that it was put in doubt by.
pub const SPELLED_WITH: &str = "The version that the result's reason names, in any spelling of its package's name, where the advisory named it in this repository at that time. The reason says the package and the version and names no other record.";

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";
const API: &str = "/api/code-security/v1";

/// Where a question starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start<'a> {
    /// An advisory, by its id or another it goes by; of one repository, or of all.
    Advisory {
        id: &'a str,
        asset: Option<&'a str>,
    },
    Finding {
        asset: &'a str,
        finding: &'a str,
    },
    Claim {
        asset: &'a str,
        claim: &'a str,
    },
}

/// One record.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    /// `kind:` and the record's own key: the same for as long as the record is there.
    pub id: String,
    /// `advisory`, `text`, `dependency`, `part`, `repository`, `revision`,
    /// `scan`, `finding`, `place`, `decision`, `record`, `claim`, `standing`
    /// or `event`.
    pub kind: &'static str,
    pub label: String,
    pub state: Option<String>,
    pub severity: Option<String>,
    /// When it came to be; none where its record does not say.
    pub at: Option<String>,
    /// When it ended, or another took its place; none while it stands.
    pub until: Option<String>,
    /// The repository it is of; none for an advisory and its texts, which are
    /// of no repository.
    pub asset_id: Option<String>,
    /// What else its record says, by name.
    pub facts: BTreeMap<&'static str, Value>,
}

/// How two records are joined, read source to target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Edge {
    pub id: String,
    pub source: String,
    pub target: String,
    /// `names`, `may_name`, `goes_by`, `said_before`, `states`, `scanned_by`,
    /// `read`, `listed`, `found`, `cites`, `about`, `decided`, `shown_by`,
    /// `then`, `claimed`, `made_from`, `part_of`, `rests_on`, `became`,
    /// `because`, `followed_by`, `replaced_by` or `recorded_with`.
    pub relation: &'static str,
    pub basis: Basis,
    pub evidence: Evidence,
    /// For an inferred relation, the rule that joined its ends.
    pub rule: Option<&'static str>,
    pub at: Option<String>,
    pub until: Option<String>,
}

/// What is not known here, why, and of which repository, where it is of one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Gap {
    pub part: &'static str,
    pub reason: &'static str,
    pub asset_id: Option<String>,
}

/// The document.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Investigation {
    pub schema: &'static str,
    pub view: &'static str,
    /// The record it starts at.
    pub root: String,
    /// The snapshot's instant.
    pub as_of: String,
    /// In an order that is the same for the same records.
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub limits: Vec<Bound>,
    pub unknown: Vec<Gap>,
    /// What each repository has of the bounds.
    #[serde(skip)]
    shares: Vec<Share>,
}

/// What was read of a part, of one repository or of all, and whether there is more.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Share {
    part: &'static str,
    asset_id: Option<String>,
    read: usize,
    most: usize,
    more: bool,
}

/// The bound of each part, which several repositories may share.
fn bounds(shares: &[Share]) -> Vec<Bound> {
    let mut limits: Vec<Bound> = Vec::new();
    for one in shares {
        if let Some(limit) = limits.iter_mut().find(|limit| limit.part == one.part) {
            limit.read = limit.read.saturating_add(one.read);
            limit.truncated |= one.more;
        } else {
            limits.push(Bound {
                part: one.part,
                read: one.read,
                cap: i64::try_from(one.most).unwrap_or(i64::MAX),
                truncated: one.more,
            });
        }
    }
    limits
}

impl Investigation {
    /// The document cut to about `limit` bytes: of the repositories that are
    /// followed the last is only named, and then the one before it, until it
    /// fits. The first is followed however large that is.
    #[must_use]
    pub fn within(mut self, limit: usize) -> Self {
        while size(&self) > limit {
            let followed: Vec<&Node> = self
                .nodes
                .iter()
                .filter(|one| one.facts.get(FOLLOWS) == Some(&Value::Bool(true)))
                .collect();
            let [_, .., last] = followed.as_slice() else {
                break;
            };
            let Some(asset) = last.asset_id.clone() else {
                break;
            };
            self.name_alone(&asset);
        }
        self
    }

    /// Leaves of a repository that was followed what is told of one that is
    /// not: itself, the versions of it that are named, and what joins those.
    fn name_alone(&mut self, asset: &str) {
        self.nodes.retain(|one| {
            one.asset_id.as_deref() != Some(asset)
                || ["repository", "dependency"].contains(&one.kind)
        });
        for one in &mut self.nodes {
            if one.kind == "repository" && one.asset_id.as_deref() == Some(asset) {
                one.facts.insert(FOLLOWS, Value::from(false));
            }
        }
        let ids: HashSet<&str> = self.nodes.iter().map(|one| one.id.as_str()).collect();
        self.edges
            .retain(|one| ids.contains(one.source.as_str()) && ids.contains(one.target.as_str()));
        self.unknown
            .retain(|one| one.asset_id.as_deref() != Some(asset) || one.part == "access");
        self.shares
            .retain(|one| one.asset_id.as_deref() != Some(asset));
        for one in self.shares.iter_mut().filter(|one| one.part == FOLLOWS) {
            one.read = one.read.saturating_sub(1);
            one.more = true;
        }
        self.limits = bounds(&self.shares);
    }
}

/// Whether a repository is followed, as its record says it, and the bound of those that are.
const FOLLOWS: &str = "followed";

/* ---- The document as it is put together ---- */

#[derive(Default)]
struct Graph {
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    ids: HashSet<String>,
    edge_ids: HashSet<String>,
    unknown: Vec<Gap>,
    shares: Vec<Share>,
}

impl Graph {
    fn node(&mut self, node: Node) {
        if self.ids.insert(node.id.clone()) {
            self.nodes.push(node);
        }
    }

    /// A relation between two records that are here, once.
    fn edge(&mut self, edge: Edge) {
        if self.ids.contains(&edge.source)
            && self.ids.contains(&edge.target)
            && self.edge_ids.insert(edge.id.clone())
        {
            self.edges.push(edge);
        }
    }

    fn unknown(&mut self, part: &'static str, reason: &'static str, asset: Option<&str>) {
        self.unknown.push(Gap {
            part,
            reason,
            asset_id: asset.map(str::to_owned),
        });
    }

    /// Adds to the bound of a part, which several repositories may share: how
    /// many were read of it, of so many at the most, and whether there are more.
    fn limit(
        &mut self,
        part: &'static str,
        asset: Option<&str>,
        [read, most]: [usize; 2],
        more: bool,
    ) {
        self.shares.push(Share {
            part,
            asset_id: asset.map(str::to_owned),
            read,
            most,
            more,
        });
    }

    fn done(self, root: String, as_of: String) -> Investigation {
        Investigation {
            schema: SCHEMA,
            view: VIEW,
            root,
            as_of,
            nodes: self.nodes,
            edges: self.edges,
            limits: bounds(&self.shares),
            unknown: self.unknown,
            shares: self.shares,
        }
    }
}

fn node(id: String, kind: &'static str, label: String, asset: Option<&str>) -> Node {
    Node {
        id,
        kind,
        label,
        state: None,
        severity: None,
        at: None,
        until: None,
        asset_id: asset.map(str::to_owned),
        facts: BTreeMap::new(),
    }
}

/// An observed relation, from when and until when it was so.
fn link(
    relation: &'static str,
    [source, target]: [&str; 2],
    evidence: Evidence,
    [at, until]: [Option<&str>; 2],
) -> Edge {
    Edge {
        id: format!("{relation}:{source}>{target}"),
        source: source.to_owned(),
        target: target.to_owned(),
        relation,
        basis: Basis::Observed,
        evidence,
        rule: None,
        at: at.map(str::to_owned),
        until: until.map(str::to_owned),
    }
}

/// The path that reads a repository's `what`.
fn of_asset(asset: &str, what: &str) -> String {
    format!("{API}/assets/{asset}/{what}")
}

/// The same, one of several that two records may have: a relation that ended
/// and began again is told once for each time.
fn again(edge: Edge, seq: i32) -> Edge {
    Edge {
        id: format!("{}@{seq}", edge.id),
        ..edge
    }
}

/// A change that the activity may have recorded: its node, when it was
/// written, when the next one took its place, whose record is not its own, the
/// stage that tells of such, and of a decision what its record says was decided.
struct Moment {
    node: String,
    at: String,
    until: Option<String>,
    stage: &'static str,
    said: Option<String>,
}

/// The advisory a question starts at: its node, the id that reasons and
/// matches know it by, and every id it goes by.
struct Advised<'a> {
    node: &'a str,
    id: &'a str,
    ids: &'a [String],
}

/* ---- From an advisory ---- */

/// One repository followed: its scans, the findings about what the advisory
/// names, its claims with what became of them, and what the activity says.
async fn follow(
    c: &mut sqlx::PgConnection,
    g: &mut Graph,
    who: [&str; 2],
    asset: &str,
    advised: &Advised<'_>,
    matches: &[&MatchRow],
) -> Result<(), sqlx::Error> {
    let [workspace, principal] = who;
    let Ok(assurance) = assurance_view::read(c, who, Some(asset)).await? else {
        return Ok(());
    };
    let all: Vec<&ClaimView> = assurance
        .assets
        .iter()
        .flat_map(|one| &one.claims)
        .collect();
    let ids: Vec<&str> = all.iter().map(|one| one.claim_id.as_str()).collect();
    let doubted = rows::doubted(c, [workspace, advised.id], &ids).await?;
    // The latest result, and the scans that a match or a claim that stands is of.
    let latest = rows::latest(c, [workspace, asset]).await?;
    let mut scans: Vec<String> = all
        .iter()
        .filter(|one| claims::is_told(one, &doubted))
        .filter_map(|one| one.evidence.scan_id.clone())
        .chain(matches.iter().map(|one| one.scan_id.clone()))
        .chain(latest.clone())
        .collect();
    scans.sort();
    scans.dedup();
    let read = rows::scans(c, [workspace, asset], &scans).await?;
    nodes::scans(g, asset, &read, false);
    for one in matches {
        let held = evidence(
            "nv_asset_advisories",
            one.judgement_id.clone(),
            of_asset(asset, "dependencies"),
        );
        let scan = format!("scan:{}", one.scan_id);
        g.edge(link("listed", [&scan, &one.node()], held, [None, None]));
    }
    if let Some(latest) = &latest {
        let versions = matches.iter().map(|one| one.subject()).collect();
        let found = rows::about(c, [workspace, asset, latest], advised.ids, &versions).await?;
        let mut done = read.iter().filter(|one| one.scan_id == *latest);
        let done = done.next().and_then(|one| one.finished_at.as_deref());
        nodes::findings(g, [asset, latest], done, advised.node, matches, &found);
    } else {
        g.unknown("findings", "no_result", Some(asset));
    }
    let mut moments = Vec::new();
    for one in matches {
        let begun = (Some(&one.since), one.ended_at.clone());
        for (at, until) in [begun, (one.ended_at.as_ref(), None)] {
            moments.extend(at.map(|at| Moment {
                node: one.node(),
                at: at.clone(),
                until,
                stage: "advisory",
                said: None,
            }));
        }
    }
    let written = rows::written(c, &ids).await?;
    for one in &assurance.assets {
        let of = claims::told(g, one, advised, &doubted, matches, &written);
        moments.extend(of);
    }
    let events = rows::recorded(c, [workspace, principal, asset], &moments, None).await?;
    nodes::events(g, asset, &events, RECORDED_WITH);
    Ok(())
}

/// The repositories a question is about, in the order they are followed:
/// those a version of which is named now, those a record or a finding speaks
/// of, and those that were named once. One that may not be read any more comes
/// after all of these: what is kept of it is judged no more.
fn in_order<'a>(
    matches: &[MatchRow],
    told: Vec<String>,
    held: &'a HashMap<String, RepositoryRow>,
) -> Vec<&'a RepositoryRow> {
    let named = |ended: bool| {
        matches
            .iter()
            .filter(move |one| one.ended_at.is_some() == ended)
            .map(|one| one.asset_id.clone())
    };
    let mut seen = HashSet::new();
    let mut order: Vec<&RepositoryRow> = named(false)
        .chain(told)
        .chain(named(true))
        .filter(|one| seen.insert(one.clone()))
        .filter_map(|one| held.get(&one))
        .collect();
    order.sort_by_key(|one| !one.access);
    order
}

/// Each of these repositories, with the versions of it that are named; the
/// first few of them followed. How many were.
async fn each(
    c: &mut sqlx::PgConnection,
    g: &mut Graph,
    who: [&str; 2],
    repositories: &[&RepositoryRow],
    advised: &Advised<'_>,
    matches: &[MatchRow],
    started: Instant,
) -> Result<usize, sqlx::Error> {
    let mut followed = 0_usize;
    for row in repositories {
        let of: Vec<&MatchRow> = matches
            .iter()
            .filter(|one| one.asset_id == row.asset_id)
            .collect();
        let follows = followed < FOLLOWED && (followed == 0 || started.elapsed() < FOLLOW_FOR);
        nodes::repository(g, row, follows);
        for one in &of {
            nodes::dependency(g, advised.node, one);
        }
        if follows {
            follow(c, g, who, &row.asset_id, advised, &of).await?;
            followed = followed.saturating_add(1);
        }
    }
    Ok(followed)
}

/// The advisory with its earlier texts, those that go by the same id, and what
/// is not known of them.
async fn heads(
    c: &mut sqlx::PgConnection,
    g: &mut Graph,
    [workspace, id]: [&str; 2],
    asset: Option<&str>,
    (known, others): (Option<&AdvisoryRow>, &[AdvisoryRow]),
) -> Result<String, sqlx::Error> {
    // The feed as it is now is named beside its own word, and beside no other. What a file stated that did not say
    // where it is from stays through every later one, so that is nobody's by now.
    let feed = match known {
        Some(one) if one.now && one.of_source => feed_now(c, workspace, None)
            .await?
            .and_then(|feed| feed.name),
        _ => None,
    };
    let root = nodes::advisory(g, id, known, feed.as_ref());
    for one in others {
        nodes::goes_by(g, &root, one);
    }
    if !others.is_empty() {
        g.unknown("advisory", "others_go_by_it", None);
    }
    match known {
        Some(one) if one.modified.is_some() => {
            nodes::texts(g, &root, id, &rows::texts(c, [workspace, id]).await?);
            if one.had_others {
                g.unknown("advisory", "texts_not_kept", None);
            }
            if !one.of_source {
                g.unknown("advisory", "of_unnamed_source", None);
            } else if !one.now {
                // What the feed as it is now says of it is known once everything here that it may name was compared with it.
                let awaited = unsettled(c, workspace, None, Untold::Waits).await?
                    || assurance_view::waits(c, workspace).await?;
                if awaited {
                    g.unknown("advisory", "to_compare", None);
                } else {
                    g.unknown("advisory", "told_before", None);
                }
            }
        }
        // Only its id was kept (060). It was told here, and nobody knows in which words.
        Some(_) => g.unknown("advisory", "id_only", None),
        None => g.unknown("advisory", "not_in_feed", None),
    }
    // One that stands may come to name what is still to be compared with it, whether or not it is told yet.
    let over = known.is_some_and(|one| one.withdrawn.is_some());
    if !over && unsettled(c, workspace, asset, Untold::Any).await? {
        g.unknown("repositories", "not_compared", None);
    }
    Ok(root)
}

async fn from_advisory(
    c: &mut sqlx::PgConnection,
    who: [&str; 2],
    asked: &str,
    asset: Option<&str>,
    started: Instant,
) -> Result<Result<Investigation, Refused>, sqlx::Error> {
    let [workspace, _] = who;
    if let Some(asset) = asset {
        // A repository of another workspace is refused before anything is read of it.
        let held = rows::repositories(c, workspace, &[asset.to_owned()]).await?;
        if !held.contains_key(asset) {
            return Ok(Err(Refused::Unknown));
        }
    }
    let mut records = records_of(c, workspace, &[asked], asset).await?;
    let (known, others) = records.pop().unwrap_or_default();
    let id = known.as_ref().map_or(asked, |one| one.id.as_str());
    let ids: Vec<String> = known
        .iter()
        .flat_map(|one| one.aliases.iter().cloned())
        .chain([id.to_owned(), asked.to_owned()])
        .collect();
    let (matches, more) = rows::matches(c, workspace, id, asset).await?;
    let mut told = rows::told_of(c, [workspace, id], asset).await?;
    let mut citing = rows::cited(c, workspace, asset, &ids, 1).await?;
    // Joined to it now is a version that it names, a finding of a latest result, and what a record states while the
    // feed as it is now has it about that. Where nothing is, a finding that is gone may have named it.
    let named = matches.iter().any(|one| one.ended_at.is_none());
    let is_of_now = known.as_ref().is_some_and(|one| one.now) && !told.is_empty();
    let now = named || !citing.is_empty() || is_of_now;
    if !now {
        citing = rows::cited(c, workspace, asset, &ids, RESULTS).await?;
    }
    told.extend(citing);
    if matches.is_empty() && told.is_empty() {
        return Ok(Err(Refused::Unknown));
    }
    let named = matches.iter().map(|one| one.asset_id.clone());
    let named: Vec<String> = named.chain(told.iter().cloned()).collect();
    let held = rows::repositories(c, workspace, &named).await?;
    let order = in_order(&matches, told, &held);
    let first: Vec<&RepositoryRow> = order.iter().take(REPOSITORIES).copied().collect();

    let mut g = Graph::default();
    let both = (known.as_ref(), others.as_slice());
    let root = heads(c, &mut g, [workspace, id], asset, both).await?;
    let advised = Advised {
        node: &root,
        id,
        ids: &ids,
    };
    let followed = each(c, &mut g, who, &first, &advised, &matches, started).await?;
    // The versions that were cut off may be of repositories that are here, or of others.
    let beyond = more && asset.is_none() && rows::elsewhere(c, [workspace, id], &named).await?;
    let most = usize::try_from(MATCHES).unwrap_or(usize::MAX);
    g.limit("matches", None, [matches.len(), most], more);
    let unnamed = beyond || order.len() > first.len();
    g.limit("repositories", None, [first.len(), REPOSITORIES], unnamed);
    let left = beyond || order.len() > followed;
    g.limit(FOLLOWS, None, [followed, FOLLOWED], left);
    if now && asset.is_none() {
        g.unknown("repositories", "once_not_looked_for", None);
    }
    // A record may state what runs where. Nothing of this service looks.
    g.unknown("deployed", "no_collector", None);
    let as_of = rows::moment(c).await?;
    Ok(Ok(g.done(root, as_of)))
}

impl AssetStore {
    /// What is joined to an advisory, to a finding or to a claim, for the
    /// workspace's owner, from one snapshot. A repository that this workspace
    /// does not hold, a finding that none of its repository's latest
    /// [`RESULTS`] has, a claim that is not among those its repository is told
    /// with, and an advisory that nothing of the workspace is joined to are
    /// [`Refused::Unknown`]; a caller who is not an active owner is
    /// [`Refused::NotOwner`].
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn investigation(
        &self,
        principal: &str,
        workspace: &str,
        start: Start<'_>,
    ) -> Outcome<Investigation> {
        // The time a read has begins before it has a connection.
        let started = Instant::now();
        let (p, w) = (principal.to_owned(), workspace.to_owned());
        let (asset, [advisory, finding, claim]) = match start {
            Start::Advisory { id, asset } => (asset, [Some(id), None, None]),
            Start::Finding { asset, finding } => (Some(asset), [None, Some(finding), None]),
            Start::Claim { asset, claim } => (Some(asset), [None, None, Some(claim)]),
        };
        let asset = asset.map(str::to_owned);
        let [advisory, finding, claim] =
            [advisory, finding, claim].map(|one| one.map(str::to_owned));
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let who = [w.as_str(), p.as_str()];
                    match (&finding, &claim, &asset) {
                        (Some(finding), _, Some(asset)) => {
                            finding::from(c, who, asset, finding).await
                        }
                        (_, Some(claim), Some(asset)) => claim::from(c, who, asset, claim).await,
                        _ => {
                            let advisory = advisory.as_deref().unwrap_or_default();
                            from_advisory(c, who, advisory, asset.as_deref(), started).await
                        }
                    }
                })
            },
        )
        .await
    }
}
