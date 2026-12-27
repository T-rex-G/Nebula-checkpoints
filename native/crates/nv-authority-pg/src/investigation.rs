//! One question about a workspace's records, followed from where it starts
//! (NX-8, ADR-129): an `nv.investigation/1` document.
//!
//! It starts at an advisory, and holds the versions of the workspace that it
//! names, the repositories, commits and scans those are of, the findings that
//! are about them, the results that rested on them with every change of
//! whether they stand, and what the activity recorded of it. Or it starts at a
//! finding, and holds every result that was asked about it, where it was seen,
//! what was decided of it, and what was claimed from those results.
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

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use crate::advisories::feed_now;
use crate::assets::{AssetStore, Outcome, Refused, Scope};
use crate::assurance_view;
use crate::findings::HISTORY;
use crate::relationships::{Basis, Bound, Evidence, VIEW, evidence};

mod claims;
mod finding;
mod nodes;
mod rows;

use rows::MatchRow;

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

/// How a change is joined to the activity's record of it, and a decision to its.
pub const RECORDED_WITH: &str = "The first record of such a change in this repository's activity, within five seconds of when it was written. The record counts what changed and names none of it.";
pub const DECIDED_WITH: &str = "The first record about this finding in the activity, within five seconds of the decision. The record names the finding and not the decision.";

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
}

/// One record.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    /// `kind:` and the record's own key: the same for as long as the record is there.
    pub id: String,
    /// `advisory`, `dependency`, `part`, `repository`, `revision`, `scan`,
    /// `finding`, `place`, `decision`, `record`, `claim`, `standing` or `event`.
    pub kind: &'static str,
    pub label: String,
    pub state: Option<String>,
    pub severity: Option<String>,
    /// When it came to be; none where its record does not say.
    pub at: Option<String>,
    /// When it ended, or another took its place; none while it stands.
    pub until: Option<String>,
    /// The repository it is of; none for an advisory, which is nobody's.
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
    /// `names`, `states`, `scanned_by`, `read`, `listed`, `found`, `cites`,
    /// `about`, `decided`, `shown_by`, `then`, `claimed`, `made_from`,
    /// `part_of`, `rests_on`, `became`, `because`, `followed_by`,
    /// `replaced_by` or `recorded_with`.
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
}

/* ---- The document as it is put together ---- */

#[derive(Default)]
struct Graph {
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    ids: HashSet<String>,
    edge_ids: HashSet<String>,
    unknown: Vec<Gap>,
    limits: Vec<Bound>,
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
    /// many were read, of so many at the most, and whether there are more.
    fn limit(&mut self, part: &'static str, read: usize, most: usize, more: bool) {
        if let Some(one) = self.limits.iter_mut().find(|one| one.part == part) {
            one.read = one.read.saturating_add(read);
            one.truncated |= more;
        } else {
            self.limits.push(Bound {
                part,
                read,
                cap: i64::try_from(most).unwrap_or(i64::MAX),
                truncated: more,
            });
        }
    }

    fn done(self, root: String, as_of: String) -> Investigation {
        Investigation {
            schema: SCHEMA,
            view: VIEW,
            root,
            as_of,
            nodes: self.nodes,
            edges: self.edges,
            limits: self.limits,
            unknown: self.unknown,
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

/// A change that the activity may have recorded: its node, when it was
/// written, when the next one took its place, whose record is not its own, and
/// the stage that tells of such.
struct Moment {
    node: String,
    at: String,
    until: Option<String>,
    stage: &'static str,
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
    // The latest result, and the scans that a match or a claim that stands is of.
    let latest = rows::latest(c, [workspace, asset]).await?;
    let mut scans: Vec<String> = assurance
        .assets
        .iter()
        .flat_map(|one| &one.claims)
        .filter(|one| claims::is_told(one, advised.id))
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
        nodes::findings(g, [asset, latest], advised.node, matches, &found);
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
            }));
        }
    }
    let written = rows::written(c, [workspace, asset]).await?;
    for one in &assurance.assets {
        moments.extend(claims::told(g, one, advised, matches, &written));
    }
    let events = rows::recorded(c, [workspace, principal, asset], &moments, None).await?;
    nodes::events(g, asset, &events, RECORDED_WITH);
    Ok(())
}

/// The repositories a question is about, in the order they are followed:
/// those a version of which is named now, those a record or a finding speaks
/// of, and those that were named once.
fn in_order(matches: &[MatchRow], told: Vec<String>) -> Vec<String> {
    let named = |ended: bool| {
        matches
            .iter()
            .filter(move |one| one.ended_at.is_some() == ended)
            .map(|one| one.asset_id.clone())
    };
    let mut seen = HashSet::new();
    named(false)
        .chain(told)
        .chain(named(true))
        .filter(|one| seen.insert(one.clone()))
        .collect()
}

async fn from_advisory(
    c: &mut sqlx::PgConnection,
    who: [&str; 2],
    asked: &str,
    asset: Option<&str>,
) -> Result<Result<Investigation, Refused>, sqlx::Error> {
    let started = Instant::now();
    let [workspace, _] = who;
    if let Some(asset) = asset {
        // A repository of another workspace is refused before anything is read of it.
        let held = rows::repositories(c, workspace, &[asset.to_owned()]).await?;
        if !held.contains_key(asset) {
            return Ok(Err(Refused::Unknown));
        }
    }
    let known = rows::advisory(c, asked).await?;
    let id = known.as_ref().map_or(asked, |one| one.id.as_str());
    let ids: Vec<String> = known
        .iter()
        .flat_map(|one| one.aliases.iter().cloned())
        .chain([id.to_owned()])
        .collect();
    let (matches, more) = rows::matches(c, workspace, id, asset).await?;
    let told = rows::told_of(c, workspace, id, asset, &ids).await?;
    if known.is_none() && matches.is_empty() && told.is_empty() {
        return Ok(Err(Refused::Unknown));
    }
    let order = in_order(&matches, told);
    let named: Vec<String> = order.iter().take(REPOSITORIES).cloned().collect();
    let held = rows::repositories(c, workspace, &named).await?;

    let mut g = Graph::default();
    let feed = feed_now(c).await?;
    let root = nodes::advisory(&mut g, id, known.as_ref(), feed.as_ref());
    if known.is_none() {
        g.unknown("advisory", "not_in_feed", None);
    }
    let advised = Advised {
        node: &root,
        id,
        ids: &ids,
    };
    let mut followed = 0_usize;
    for row in named.iter().filter_map(|one| held.get(one)) {
        let of: Vec<&MatchRow> = matches
            .iter()
            .filter(|one| one.asset_id == row.asset_id)
            .collect();
        let follows = followed < FOLLOWED && (followed == 0 || started.elapsed() < FOLLOW_FOR);
        nodes::repository(&mut g, row, follows);
        for one in &of {
            nodes::dependency(&mut g, &root, one);
        }
        if follows {
            follow(c, &mut g, who, &row.asset_id, &advised, &of).await?;
            followed = followed.saturating_add(1);
        }
    }
    let most = usize::try_from(MATCHES).unwrap_or(usize::MAX);
    g.limit("matches", matches.len(), most, more);
    let unnamed = order.len() > named.len();
    g.limit("repositories", named.len(), REPOSITORIES, unnamed);
    g.limit("followed", followed, FOLLOWED, order.len() > followed);
    if order.is_empty() {
        g.unknown("repositories", "none_named", asset);
    }
    // A record may state what runs where. Nothing of this service looks.
    g.unknown("deployed", "no_collector", None);
    g.unknown("advisory", "kept_as_it_is_now", None);
    let as_of = rows::moment(c).await?;
    Ok(Ok(g.done(root, as_of)))
}

impl AssetStore {
    /// What is joined to an advisory or to a finding, for the workspace's
    /// owner, from one snapshot. A repository or a finding that this workspace
    /// does not hold, and an advisory that neither the feed nor anything of
    /// the workspace names, are [`Refused::Unknown`]; a caller who is not an
    /// active owner is [`Refused::NotOwner`].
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
        let (p, w) = (principal.to_owned(), workspace.to_owned());
        let (advisory, asset, finding) = match start {
            Start::Advisory { id, asset } => (id.to_owned(), asset.map(str::to_owned), None),
            Start::Finding { asset, finding } => (
                String::new(),
                Some(asset.to_owned()),
                Some(finding.to_owned()),
            ),
        };
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let who = [w.as_str(), p.as_str()];
                    match (&finding, &asset) {
                        (Some(finding), Some(asset)) => finding::from(c, who, asset, finding).await,
                        _ => from_advisory(c, who, &advisory, asset.as_deref()).await,
                    }
                })
            },
        )
        .await
    }
}
