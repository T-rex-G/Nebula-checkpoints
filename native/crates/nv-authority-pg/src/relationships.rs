//! How one repository asset's records relate, as its owner reads them (NX-6
//! section 7): an `nv.relationships/1` document.
//!
//! Computed on read from the rows the plane already keeps, in one snapshot
//! under the owner's scope: row security and the owner check gate every row,
//! and every statement names the workspace and the asset, so nothing here
//! reaches another workspace or another asset. Every node is a record: the
//! repository and its connection, the commits its newest scans read, those
//! scans, the findings of its latest succeeded scan with their decisions and
//! the files they name, that scan's packages and the advisories recorded for
//! them, and the asset's audit events. Every edge says how it is known:
//!
//! - `observed`: a column of one record names the other;
//! - `verified`: a verification record proves the link, here a verified,
//!   unexpired authority over the repository through a verified connection;
//! - `inferred`: a stated rule joins two records no column joins.
//!
//! Each edge carries the record that holds it (its table and key), the API
//! path that reads that record, and its time. Every part is held to a fixed
//! cap and says whether it was cut; what the store does not record is listed
//! in `unknown` and never filled in. A relationship grants nothing: reading
//! one is held to the same owner check as every other read. No source text,
//! finding explanation or fix, lookup body, correlation id or principal id is
//! read.
//!
//! shortcut: computed per read, bounded per asset; upgrade to a versioned
//! edge table when cross-provider identities or non-derivable evidence edges
//! arrive.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::activity::actor;
use crate::assets::{AssetStore, Outcome, Refused, Scope};
use crate::dependencies::{one_spelling_each, subject_keys};
use crate::findings::past;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// The document's schema: its name and version.
pub const SCHEMA: &str = "nv.relationships/1";
/// Which view the ids are namespaced by: code security, not an assessment.
pub const VIEW: &str = "code_security";

/// The newest scans read, whatever their end.
pub const SCANS: i64 = 20;
/// The latest succeeded scan's findings, most severe first.
pub const FINDINGS: i64 = 500;
/// The latest succeeded scan's packages, direct dependencies first.
pub const PACKAGES: i64 = 500;
/// Links from a package or a finding to an advisory.
pub const ADVISORIES: i64 = 500;
/// The asset's newest audit events (`activity::MAX_EVENTS`).
pub const EVENTS: i64 = crate::activity::MAX_EVENTS;
/// A scan asks OSV at most 20 batch questions (the plane's `osv_query`
/// quota); this bounds the read should that ever change.
const OSV_LOOKUPS: i64 = 64;

/// The rule an inferred same-rule edge states.
pub const SAME_RULE: &str = "Findings of the same rule in this repository: the same weakness in another place, not the same instance.";

const API: &str = "/api/code-security/v1";
const OVERVIEW: &str = "/api/assets/v1/overview";

/// How an edge is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Basis {
    Observed,
    Verified,
    Inferred,
}

/// One record.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    /// `kind:` and the record's own key, scoped to the asset or scan where
    /// the key alone is not unique: never two records merged by a name.
    pub id: String,
    /// `repository`, `connection`, `revision`, `scan`, `finding`, `decision`,
    /// `file`, `package`, `advisory` or `event`.
    pub kind: &'static str,
    /// The record's own name: a repository's, a commit, a title, a path, a
    /// package version, an advisory id, or a code.
    pub label: String,
    /// A state a reader narrows by, as `kind:state`.
    pub state: Option<String>,
    pub severity: Option<String>,
    pub at: Option<String>,
    /// What else the record says, by name: text, numbers and flags only.
    pub facts: BTreeMap<&'static str, Value>,
}

/// The record that holds an edge, and where it is read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    /// The table.
    pub record: &'static str,
    /// The row's key there.
    pub key: String,
    /// The API path that reads it.
    pub path: String,
}

/// How two records relate, read source to target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Edge {
    pub id: String,
    pub source: String,
    pub target: String,
    /// `lists`, `scanned_by`, `read`, `found`, `decided`, `names`, `listed`,
    /// `matches`, `cites`, `about` or `same_rule`.
    pub relation: &'static str,
    pub basis: Basis,
    pub evidence: Evidence,
    /// For an inferred edge, the rule that joined its ends.
    pub rule: Option<&'static str>,
    pub at: Option<String>,
}

/// How much of one part was read, of how much it may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Bound {
    pub part: &'static str,
    pub read: usize,
    pub cap: i64,
    /// More exist than were read.
    pub truncated: bool,
}

/// A part the store does not record, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Unknown {
    pub part: &'static str,
    pub reason: &'static str,
}

/// The document.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Relationships {
    pub schema: &'static str,
    pub view: &'static str,
    pub asset_id: String,
    /// The snapshot's instant: everything here is as of then.
    pub as_of: String,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    /// Every part's bound, in a fixed order: scans, findings, packages,
    /// advisories, events.
    pub limits: Vec<Bound>,
    pub unknown: Vec<Unknown>,
}

/// The repository with its connection, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryRow {
    pub asset_id: String,
    pub full_name: String,
    pub default_branch: String,
    pub private: bool,
    pub presence: String,
    pub updated_at: String,
    pub connection_id: String,
    pub account_login: String,
    pub connection_state: String,
    pub connection_reason: String,
    pub connection_verified_at: Option<String>,
    /// A verified, unexpired authority over it through a verified
    /// connection: its id and when its proof was verified.
    pub authority: Option<(String, String)>,
    pub as_of: String,
}

/// A scan, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRow {
    pub scan_id: String,
    pub commit_sha: String,
    pub state: String,
    pub stage: String,
    pub reason: String,
    pub failed_stage: Option<String>,
    pub finding_count: Option<i32>,
    pub attempts: i32,
    pub requested_at: String,
    /// When the commit's tree was read for it; none before that.
    pub listed_at: Option<String>,
    pub finished_at: Option<String>,
    /// Whether its coverage said it read the whole commit; none before it published any.
    pub complete: Option<bool>,
}

/// A finding's latest decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionRow {
    pub decision_id: String,
    pub disposition: String,
    pub reason: String,
    pub expires_at: Option<String>,
    pub decided_at: String,
    /// An accepted risk past its day.
    pub lapsed: bool,
}

/// A finding of the latest succeeded scan: no explanation, no fix, no source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingRow {
    pub finding_id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub verdict: String,
    pub title: String,
    pub path: Option<String>,
    pub line: Option<i32>,
    pub decision: Option<DecisionRow>,
}

/// The inventory the latest succeeded scan's attempt published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryRow {
    pub listed: i64,
    pub kept: i64,
    pub published_at: String,
}

/// A package version of that inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRow {
    pub ordinal: i32,
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: Option<String>,
    pub source: String,
    pub direct: bool,
    pub dev: bool,
    /// The manifest or lockfile that named it.
    pub path: String,
}

/// One OSV batch question the scan asked: what it was asked about and,
/// when it answered one result per subject, the advisory ids of each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsvRow {
    pub lookup_id: String,
    pub status: String,
    pub subjects: Vec<String>,
    pub incomplete: Vec<String>,
    pub advisories: Option<Vec<Vec<String>>>,
    pub fetched_at: Option<String>,
}

/// An advisory a finding names (044's finding advisories).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CitedRow {
    pub finding_id: String,
    pub advisory_id: String,
}

/// An audit event about the asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRow {
    pub event_id: String,
    pub stage: String,
    pub decision: String,
    pub reason: String,
    /// `you`, `member` or `service`.
    pub actor: String,
    pub scan_id: Option<String>,
    pub finding_id: Option<String>,
    pub at: String,
}

/// Everything one read holds, each list read one past its cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub repository: RepositoryRow,
    /// Newest first.
    pub scans: Vec<ScanRow>,
    /// The latest succeeded scan, wherever it falls.
    pub latest: Option<ScanRow>,
    pub findings: Vec<FindingRow>,
    pub cited: Vec<CitedRow>,
    pub inventory: Option<InventoryRow>,
    pub packages: Vec<PackageRow>,
    pub osv: Vec<OsvRow>,
    pub events: Vec<EventRow>,
}

/* ---- Assembly: pure, from what was read ---- */

#[derive(Default)]
struct Graph {
    nodes: Vec<Node>,
    edges: Vec<Edge>,
    ids: HashSet<String>,
    edge_ids: HashSet<String>,
    unknown: Vec<Unknown>,
}

impl Graph {
    fn has(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    fn node(&mut self, node: Node) {
        if self.ids.insert(node.id.clone()) {
            self.nodes.push(node);
        }
    }

    /// An edge between two nodes the graph holds, once; whether it was added.
    fn edge(&mut self, edge: Edge) -> bool {
        let new = self.has(&edge.source)
            && self.has(&edge.target)
            && self.edge_ids.insert(edge.id.clone());
        if new {
            self.edges.push(edge);
        }
        new
    }

    fn unknown(&mut self, part: &'static str, reason: &'static str) {
        self.unknown.push(Unknown { part, reason });
    }
}

fn node(id: String, kind: &'static str, label: String) -> Node {
    Node {
        id,
        kind,
        label,
        state: None,
        severity: None,
        at: None,
        facts: BTreeMap::new(),
    }
}

/// The named facts that are present.
pub(crate) fn facts<const N: usize>(
    pairs: [(&'static str, Option<Value>); N],
) -> BTreeMap<&'static str, Value> {
    pairs
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name, value)))
        .collect()
}

pub(crate) fn text(value: &str) -> Value {
    Value::from(value)
}

pub(crate) fn evidence(record: &'static str, key: String, path: String) -> Evidence {
    Evidence { record, key, path }
}

/// An observed edge.
fn link(relation: &'static str, ends: [&str; 2], evidence: Evidence, at: Option<&str>) -> Edge {
    let [source, target] = ends;
    Edge {
        id: format!("{relation}:{source}>{target}"),
        source: source.to_owned(),
        target: target.to_owned(),
        relation,
        basis: Basis::Observed,
        evidence,
        rule: None,
        at: at.map(str::to_owned),
    }
}

fn scan_path(scan: &str) -> String {
    format!("{API}/scans/{scan}")
}

fn dependencies_path(asset: &str) -> String {
    format!("{API}/assets/{asset}/dependencies")
}

/// The repository, its connection, and how the two are known to be joined.
fn hub(g: &mut Graph, repo: &RepositoryRow) -> String {
    let id = format!("repository:{}", repo.asset_id);
    g.node(Node {
        state: Some(format!("repository:{}", repo.presence)),
        at: Some(repo.updated_at.clone()),
        facts: facts([
            ("provider", Some(text("github"))),
            ("defaultBranch", Some(text(&repo.default_branch))),
            ("private", Some(Value::from(repo.private))),
            ("presence", Some(text(&repo.presence))),
            (
                "authority",
                Some(text(if repo.authority.is_some() {
                    "verified"
                } else {
                    "none"
                })),
            ),
        ]),
        ..node(id.clone(), "repository", repo.full_name.clone())
    });
    let connection = format!("connection:{}", repo.connection_id);
    g.node(Node {
        state: Some(format!("connection:{}", repo.connection_state)),
        at: repo.connection_verified_at.clone(),
        facts: facts([
            ("provider", Some(text("github"))),
            ("reason", Some(text(&repo.connection_reason))),
        ]),
        ..node(connection.clone(), "connection", repo.account_login.clone())
    });
    let ends = [connection.as_str(), id.as_str()];
    let lists = if let Some((authority, proved)) = &repo.authority {
        Edge {
            basis: Basis::Verified,
            ..link(
                "lists",
                ends,
                evidence("nv_asset_grants", authority.clone(), OVERVIEW.to_owned()),
                Some(proved),
            )
        }
    } else {
        // No verified authority covers it now: what follows is what was recorded before.
        g.unknown("authority", "no_verified_authority");
        link(
            "lists",
            ends,
            evidence(
                "nv_asset_repositories",
                repo.asset_id.clone(),
                OVERVIEW.to_owned(),
            ),
            Some(&repo.updated_at),
        )
    };
    g.edge(lists);
    id
}

/// A scan, the commit it read, and their edges to the repository.
fn scan(g: &mut Graph, repository: &str, asset: &str, one: &ScanRow) {
    let id = format!("scan:{}", one.scan_id);
    let coverage = one
        .complete
        .map(|complete| Value::from(if complete { "complete" } else { "incomplete" }));
    g.node(Node {
        state: Some(format!("scan:{}", one.state)),
        at: Some(one.requested_at.clone()),
        facts: facts([
            ("stage", Some(text(&one.stage))),
            ("reason", Some(text(&one.reason))),
            ("failedStage", one.failed_stage.as_deref().map(text)),
            ("findingCount", one.finding_count.map(Value::from)),
            ("attempts", Some(Value::from(one.attempts))),
            ("finishedAt", one.finished_at.as_deref().map(text)),
            ("coverage", coverage),
            ("commit", Some(text(&one.commit_sha))),
        ]),
        ..node(id.clone(), "scan", one.commit_sha.clone())
    });
    let held = || {
        evidence(
            "nv_code_scans",
            one.scan_id.clone(),
            scan_path(&one.scan_id),
        )
    };
    g.edge(link(
        "scanned_by",
        [repository, &id],
        held(),
        Some(&one.requested_at),
    ));
    // A scan still queued, or ended before its commit was listed, read no revision.
    if let Some(listed) = &one.listed_at {
        let revision = format!("revision:{asset}/{}", one.commit_sha);
        g.node(node(revision.clone(), "revision", one.commit_sha.clone()));
        g.edge(link("read", [&id, &revision], held(), Some(listed)));
    }
}

/// Whether a scan is over and published nothing.
fn ended_without_result(one: &ScanRow) -> bool {
    matches!(one.state.as_str(), "failed" | "cancelled" | "fenced")
}

/// The findings of the latest succeeded scan, their decisions and files,
/// and the inferred same-rule chain between them.
fn findings(g: &mut Graph, asset: &str, latest: &ScanRow, rows: &[FindingRow]) {
    let scan = format!("scan:{}", latest.scan_id);
    let at = latest.finished_at.as_deref();
    let mut by_rule: HashMap<&str, String> = HashMap::new();
    for one in rows {
        let id = format!("finding:{asset}/{}", one.finding_id);
        let state = match &one.decision {
            Some(decision) if !decision.lapsed => decision.disposition.as_str(),
            _ => "open",
        };
        g.node(Node {
            state: Some(format!("finding:{state}")),
            severity: Some(one.severity.clone()),
            at: at.map(str::to_owned),
            facts: facts([
                ("ruleId", Some(text(&one.rule_id))),
                ("category", Some(text(&one.category))),
                ("verdict", Some(text(&one.verdict))),
                ("path", one.path.as_deref().map(text)),
                ("line", one.line.map(Value::from)),
            ]),
            ..node(id.clone(), "finding", one.title.clone())
        });
        let key = format!("{}/{}", latest.scan_id, one.finding_id);
        let held = || {
            evidence(
                "nv_code_scan_findings",
                key.clone(),
                scan_path(&latest.scan_id),
            )
        };
        g.edge(link("found", [&scan, &id], held(), at));
        if let Some(path) = &one.path {
            let file = format!("file:{asset}/{}/{path}", latest.commit_sha);
            g.node(node(file.clone(), "file", path.clone()));
            g.edge(link("names", [&id, &file], held(), at));
        }
        if let Some(decision) = &one.decision {
            let target = format!("decision:{}", decision.decision_id);
            g.node(Node {
                at: Some(decision.decided_at.clone()),
                facts: facts([
                    ("disposition", Some(text(&decision.disposition))),
                    ("reason", Some(text(&decision.reason))),
                    ("expiresAt", decision.expires_at.as_deref().map(text)),
                    ("lapsed", Some(Value::from(decision.lapsed))),
                ]),
                ..node(target.clone(), "decision", decision.disposition.clone())
            });
            let path = format!("{API}/assets/{asset}/findings/{}/decisions", one.finding_id);
            g.edge(link(
                "decided",
                [&id, &target],
                evidence(
                    "nv_code_finding_decisions",
                    decision.decision_id.clone(),
                    path,
                ),
                Some(&decision.decided_at),
            ));
        }
        // A chain, so n findings of one rule add at most n - 1 edges.
        if let Some(before) = by_rule.insert(&one.rule_id, id.clone()) {
            g.edge(Edge {
                basis: Basis::Inferred,
                rule: Some(SAME_RULE),
                ..link(
                    "same_rule",
                    [&before, &id],
                    evidence(
                        "nv_code_scan_findings",
                        one.rule_id.clone(),
                        scan_path(&latest.scan_id),
                    ),
                    None,
                )
            });
        }
    }
}

/// Links to advisories, counted against [`ADVISORIES`]: whether one was refused for the cap.
struct Advised {
    links: usize,
    cut: bool,
}

impl Advised {
    fn add(&mut self, g: &mut Graph, scan: &str, advisory: &str, edge: impl FnOnce(&str) -> Edge) {
        if i64::try_from(self.links).unwrap_or(i64::MAX) >= ADVISORIES {
            self.cut = true;
            return;
        }
        let id = format!("advisory:{scan}/{advisory}");
        g.node(Node {
            facts: facts([("source", Some(text("osv")))]),
            ..node(id.clone(), "advisory", advisory.to_owned())
        });
        if g.edge(edge(&id)) {
            self.links = self.links.saturating_add(1);
        }
    }
}

/// The packages of the latest succeeded scan and the advisories its own
/// OSV answers named for each; what was not asked or not answered is unknown.
fn packages(g: &mut Graph, asset: &str, latest: &ScanRow, read: &Read, advised: &mut Advised) {
    let scan = format!("scan:{}", latest.scan_id);
    let Some(inventory) = &read.inventory else {
        g.unknown("packages", "inventory_not_published");
        return;
    };
    if inventory.listed > inventory.kept {
        g.unknown("packages", "inventory_truncated");
    }
    // The latest lookup naming a subject speaks for it, as on the dependencies read.
    let mut answered: HashMap<&str, (&OsvRow, Option<&Vec<String>>)> = HashMap::new();
    for lookup in &read.osv {
        for (i, subject) in lookup.subjects.iter().enumerate() {
            let ids = lookup.advisories.as_ref().and_then(|all| all.get(i));
            answered.insert(subject.as_str(), (lookup, ids));
        }
    }
    let mut incomplete = false;
    for one in &read.packages {
        let id = format!("package:{}/{}", latest.scan_id, one.ordinal);
        g.node(Node {
            facts: facts([
                ("ecosystem", Some(text(&one.ecosystem))),
                ("name", Some(text(&one.name))),
                ("version", Some(text(&one.version))),
                ("purl", one.purl.as_deref().map(text)),
                ("source", Some(text(&one.source))),
                ("direct", Some(Value::from(one.direct))),
                ("dev", Some(Value::from(one.dev))),
                ("manifest", Some(text(&one.path))),
            ]),
            ..node(
                id.clone(),
                "package",
                format!("{}@{}", one.name, one.version),
            )
        });
        let key = format!("{}/{}/{}", latest.scan_id, latest.attempts, one.ordinal);
        g.edge(link(
            "listed",
            [&scan, &id],
            evidence("nv_code_scan_components", key, dependencies_path(asset)),
            Some(&inventory.published_at),
        ));
        let [subject, ..] = subject_keys(&one.ecosystem, &one.name, &one.version);
        let Some(&(lookup, ids)) = answered.get(subject.as_str()) else {
            incomplete = true;
            continue;
        };
        let whole =
            lookup.status == "checked" && ids.is_some() && !lookup.incomplete.contains(&subject);
        incomplete |= !whole;
        for advisory in ids.into_iter().flatten() {
            advised.add(g, &latest.scan_id, advisory, |target| {
                link(
                    "matches",
                    [&id, target],
                    evidence(
                        "nv_code_scan_lookups",
                        lookup.lookup_id.clone(),
                        dependencies_path(asset),
                    ),
                    lookup.fetched_at.as_deref(),
                )
            });
        }
    }
    if !read.packages.is_empty() {
        if read.osv.is_empty() {
            g.unknown("advisories", "not_looked_up");
        } else if incomplete {
            g.unknown("advisories", "lookup_incomplete");
        }
        // A dependency finding keeps no link to the component it is about.
        if !read.findings.is_empty() {
            g.unknown("finding_packages", "not_recorded");
        }
    }
}

/// The asset's audit events, each joined to the most specific record it names that the graph holds.
fn events(g: &mut Graph, asset: &str, repository: &str, rows: &[EventRow]) {
    for one in rows {
        let id = format!("event:{}", one.event_id);
        g.node(Node {
            at: Some(one.at.clone()),
            facts: facts([
                ("stage", Some(text(&one.stage))),
                ("decision", Some(text(&one.decision))),
                ("reason", Some(text(&one.reason))),
                ("actor", Some(text(&one.actor))),
            ]),
            ..node(id.clone(), "event", format!("{}:{}", one.stage, one.reason))
        });
        let finding = one
            .finding_id
            .as_ref()
            .map(|f| format!("finding:{asset}/{f}"));
        let scan = one.scan_id.as_ref().map(|s| format!("scan:{s}"));
        let target = [finding, scan]
            .into_iter()
            .flatten()
            .find(|target| g.has(target))
            .unwrap_or_else(|| repository.to_owned());
        g.edge(link(
            "about",
            [&id, &target],
            evidence(
                "nv_asset_audit",
                one.event_id.clone(),
                format!("/api/assets/v1/activity?assetId={asset}"),
            ),
            Some(&one.at),
        ));
    }
}

fn bound(part: &'static str, read: usize, cap: i64, truncated: bool) -> Bound {
    Bound {
        part,
        read,
        cap,
        truncated,
    }
}

/// The document a read holds: each list cut back to its cap and said to be,
/// every node a record, every edge between two of them.
#[must_use]
pub fn assemble(mut read: Read) -> Relationships {
    let mut g = Graph::default();
    let asset = read.repository.asset_id.clone();
    let repository = hub(&mut g, &read.repository);

    let scans_cut = past(&mut read.scans, SCANS);
    for one in &read.scans {
        scan(&mut g, &repository, &asset, one);
    }
    let findings_cut = past(&mut read.findings, FINDINGS);
    let packages_cut = past(&mut read.packages, PACKAGES);
    let events_cut = past(&mut read.events, EVENTS);
    // Cited rows past the cap were not read, whatever becomes of the rest.
    let mut advised = Advised {
        links: 0,
        cut: past(&mut read.cited, ADVISORIES),
    };
    match read.latest.clone() {
        None => {
            g.unknown("findings", "no_succeeded_scan");
            g.unknown("packages", "no_succeeded_scan");
        }
        Some(latest) => {
            // Older than the newest read: kept, so its findings hang from it.
            scan(&mut g, &repository, &asset, &latest);
            // Times as text sort as they happened: every one is written alike, in UTC.
            let newer = |one: &&ScanRow| one.requested_at > latest.requested_at;
            if read.scans.iter().filter(newer).any(ended_without_result) {
                g.unknown("findings", "newer_scan_unsuccessful");
            }
            if latest.complete != Some(true) {
                g.unknown("findings", "coverage_incomplete");
            }
            findings(&mut g, &asset, &latest, &read.findings);
            for cited in &read.cited {
                let finding = format!("finding:{asset}/{}", cited.finding_id);
                if !g.has(&finding) {
                    continue;
                }
                let key = format!(
                    "{}/{}/{}",
                    latest.scan_id, cited.finding_id, cited.advisory_id
                );
                advised.add(&mut g, &latest.scan_id, &cited.advisory_id, |target| {
                    link(
                        "cites",
                        [&finding, target],
                        evidence(
                            "nv_code_scan_finding_advisories",
                            key,
                            dependencies_path(&asset),
                        ),
                        latest.finished_at.as_deref(),
                    )
                });
            }
            packages(&mut g, &asset, &latest, &read, &mut advised);
        }
    }
    events(&mut g, &asset, &repository, &read.events);
    let count = |kind: &str| g.nodes.iter().filter(|one| one.kind == kind).count();
    let limits = vec![
        // The latest succeeded scan is drawn whatever its age, and not counted here.
        bound("scans", read.scans.len(), SCANS, scans_cut),
        bound("findings", count("finding"), FINDINGS, findings_cut),
        bound("packages", count("package"), PACKAGES, packages_cut),
        bound("advisories", advised.links, ADVISORIES, advised.cut),
        bound("events", count("event"), EVENTS, events_cut),
    ];
    Relationships {
        schema: SCHEMA,
        view: VIEW,
        asset_id: asset,
        as_of: read.repository.as_of.clone(),
        nodes: g.nodes,
        edges: g.edges,
        limits,
        unknown: g.unknown,
    }
}

/* ---- Reading: one statement per part, each bounded ---- */

fn repository_of(row: &PgRow, asset: &str) -> Result<RepositoryRow, sqlx::Error> {
    let authority: Option<String> = row.try_get("authority_id")?;
    let proved: Option<String> = row.try_get("proof_text")?;
    Ok(RepositoryRow {
        asset_id: asset.to_owned(),
        full_name: row.try_get("full_name")?,
        default_branch: row.try_get("default_branch")?,
        private: row.try_get("private")?,
        presence: row.try_get("presence")?,
        updated_at: row.try_get("updated_text")?,
        connection_id: row.try_get("connection_id")?,
        account_login: row.try_get("account_login")?,
        connection_state: row.try_get("connection_state")?,
        connection_reason: row.try_get("connection_reason")?,
        connection_verified_at: row.try_get("verified_text")?,
        authority: authority.zip(proved),
        as_of: row.try_get("as_of")?,
    })
}

fn scan_of(row: &PgRow) -> Result<ScanRow, sqlx::Error> {
    Ok(ScanRow {
        scan_id: row.try_get("scan_id")?,
        commit_sha: row.try_get("commit_sha")?,
        state: row.try_get("state")?,
        stage: row.try_get("stage")?,
        reason: row.try_get("reason")?,
        failed_stage: row.try_get("failed_stage")?,
        finding_count: row.try_get("finding_count")?,
        attempts: row.try_get("attempts")?,
        requested_at: row.try_get("requested_text")?,
        listed_at: row.try_get("listed_text")?,
        finished_at: row.try_get("finished_text")?,
        complete: row.try_get("complete")?,
    })
}

fn finding_of(row: &PgRow) -> Result<FindingRow, sqlx::Error> {
    let decision_id: Option<String> = row.try_get("decision_id")?;
    let decision = match decision_id {
        Some(decision_id) => Some(DecisionRow {
            decision_id,
            disposition: row.try_get("disposition")?,
            reason: row.try_get("decided_reason")?,
            expires_at: row.try_get("expires_text")?,
            decided_at: row.try_get("decided_text")?,
            lapsed: row.try_get("lapsed")?,
        }),
        None => None,
    };
    Ok(FindingRow {
        finding_id: row.try_get("finding_id")?,
        rule_id: row.try_get("rule_id")?,
        category: row.try_get("category")?,
        severity: row.try_get("severity")?,
        verdict: row.try_get("verdict")?,
        title: row.try_get("title")?,
        path: row.try_get("path")?,
        line: row.try_get("line")?,
        decision,
    })
}

fn package_of(row: &PgRow) -> Result<PackageRow, sqlx::Error> {
    Ok(PackageRow {
        ordinal: row.try_get("ordinal")?,
        ecosystem: row.try_get("ecosystem")?,
        name: row.try_get("name")?,
        version: row.try_get("version")?,
        purl: row.try_get("purl")?,
        source: row.try_get("source")?,
        direct: row.try_get("direct")?,
        dev: row.try_get("dev")?,
        path: row.try_get("path")?,
    })
}

fn osv_of(row: &PgRow) -> Result<OsvRow, sqlx::Error> {
    let advisories: Option<String> = row.try_get("advisories")?;
    Ok(OsvRow {
        lookup_id: row.try_get("lookup_id")?,
        status: row.try_get("status")?,
        subjects: one_spelling_each(&row.try_get::<Vec<String>, _>("subjects")?),
        incomplete: one_spelling_each(&row.try_get::<Vec<String>, _>("incomplete")?),
        // 044 holds it to one list per subject; one that does not parse reads as none.
        advisories: advisories.and_then(|ids| serde_json::from_str(&ids).ok()),
        fetched_at: row.try_get("fetched_text")?,
    })
}

fn event_of(row: &PgRow) -> Result<EventRow, sqlx::Error> {
    Ok(EventRow {
        event_id: row.try_get("event_id")?,
        stage: row.try_get("stage")?,
        decision: row.try_get("decision")?,
        reason: row.try_get("reason")?,
        actor: row.try_get("actor")?,
        scan_id: row.try_get("scan_id")?,
        finding_id: row.try_get("finding_id")?,
        at: row.try_get("at_text")?,
    })
}

/// The repository and its connection, with the authority that verifies the
/// link when one does; the snapshot's instant.
fn repository_query() -> String {
    format!(
        "SELECT r.full_name, r.default_branch, r.private, r.presence,
                to_char(r.updated_at AT TIME ZONE 'UTC', {TIME}) AS updated_text,
                c.connection_id::text AS connection_id, c.account_login, c.state AS connection_state, c.reason AS connection_reason,
                to_char(c.verified_at AT TIME ZONE 'UTC', {TIME}) AS verified_text,
                g.authority_id::text AS authority_id,
                to_char(g.proof_verified_at AT TIME ZONE 'UTC', {TIME}) AS proof_text,
                to_char(now() AT TIME ZONE 'UTC', {TIME}) AS as_of
           FROM nv_asset_repositories r
           JOIN nv_asset_connections c ON c.connection_id = r.connection_id AND c.workspace_id = r.workspace_id
           LEFT JOIN LATERAL (
             SELECT g.authority_id, g.proof_verified_at FROM nv_asset_grants g
              WHERE g.workspace_id = r.workspace_id AND g.asset_id = r.asset_id AND g.state = 'verified' AND g.expires_at > now()
              ORDER BY g.issued_at DESC LIMIT 1) g ON c.state = 'verified'
          WHERE r.workspace_id = $1::uuid AND r.asset_id = $2::uuid"
    )
}

/// The asset's scans narrowed by `filter`, in `order`, at most `$3`.
fn scans_query(filter: &str, order: &str) -> String {
    format!(
        "SELECT s.scan_id::text AS scan_id, s.commit_sha, s.state, s.stage, s.reason, s.finding_count, s.attempts,
                CASE WHEN s.state = 'running' AND s.lease_expires_at < clock_timestamp() THEN s.stage ELSE s.failed_stage END AS failed_stage,
                to_char(s.requested_at AT TIME ZONE 'UTC', {TIME}) AS requested_text,
                to_char(s.listed_at AT TIME ZONE 'UTC', {TIME}) AS listed_text,
                to_char(s.finished_at AT TIME ZONE 'UTC', {TIME}) AS finished_text,
                CASE WHEN s.coverage IS NOT NULL THEN COALESCE(s.coverage -> 'complete' = 'true'::jsonb, false) END AS complete
           FROM nv_code_scans s
          WHERE s.workspace_id = $1::uuid AND s.asset_id = $2::uuid {filter}
          ORDER BY {order} LIMIT $3"
    )
}

fn findings_query() -> String {
    format!(
        "SELECT f.finding_id, f.rule_id, f.category, f.severity, f.verdict, f.title, f.path, f.line,
                d.decision_id::text AS decision_id, d.disposition, d.reason AS decided_reason,
                to_char(d.expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_text,
                to_char(d.decided_at AT TIME ZONE 'UTC', {TIME}) AS decided_text,
                COALESCE(d.expires_at <= now(), false) AS lapsed
           FROM nv_code_scan_findings f
           LEFT JOIN LATERAL (
             SELECT d.decision_id, d.disposition, d.reason, d.expires_at, d.decided_at FROM nv_code_finding_decisions d
              WHERE d.workspace_id = $1::uuid AND d.asset_id = $2::uuid AND d.finding_id = f.finding_id
              ORDER BY d.decided_at DESC, d.decision_id DESC LIMIT 1) d ON true
          WHERE f.workspace_id = $1::uuid AND f.scan_id = $3::uuid
          ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'serious' THEN 1 ELSE 2 END, f.path NULLS LAST, f.line NULLS LAST, f.finding_id
          LIMIT $4"
    )
}

fn events_query() -> String {
    format!(
        "SELECT a.audit_id::text AS event_id, a.stage, a.decision, a.reason, a.job_id::text AS scan_id, a.finding_id,
                CASE WHEN a.actor_principal_id IS NULL THEN '{service}'
                     WHEN a.actor_principal_id = $3::uuid THEN '{you}'
                     ELSE '{member}' END AS actor,
                to_char(a.at AT TIME ZONE 'UTC', {TIME}) AS at_text
           FROM nv_asset_audit a
          WHERE a.workspace_id = $1::uuid AND a.asset_id = $2::uuid
          ORDER BY a.at DESC, a.audit_id DESC LIMIT $4",
        service = actor::SERVICE,
        you = actor::YOU,
        member = actor::MEMBER,
    )
}

/// What the latest succeeded scan published: its findings and the
/// advisories they name, and its own attempt's inventory with the OSV
/// answers the scan was given.
async fn published(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
    latest: &ScanRow,
    read: &mut Read,
) -> Result<(), sqlx::Error> {
    let scan = latest.scan_id.as_str();
    read.findings = sqlx::query(sqlx::AssertSqlSafe(findings_query()))
        .bind(workspace)
        .bind(asset)
        .bind(scan)
        .bind(FINDINGS.saturating_add(1))
        .fetch_all(&mut *c)
        .await?
        .iter()
        .map(finding_of)
        .collect::<Result<_, _>>()?;
    // Of the findings read above, chosen by severity, and in their order: a
    // row of a finding the document leaves out takes no place under the cap.
    let shown: Vec<&str> = read
        .findings
        .iter()
        .map(|finding| finding.finding_id.as_str())
        .collect();
    read.cited = sqlx::query(
        "SELECT finding_id, advisory_id FROM nv_code_scan_finding_advisories
          WHERE workspace_id = $1::uuid AND scan_id = $2::uuid AND finding_id = ANY($4::text[])
          ORDER BY array_position($4::text[], finding_id), advisory_id LIMIT $3",
    )
    .bind(workspace)
    .bind(scan)
    .bind(ADVISORIES.saturating_add(1))
    .bind(&shown)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        Ok::<_, sqlx::Error>(CitedRow {
            finding_id: row.try_get("finding_id")?,
            advisory_id: row.try_get("advisory_id")?,
        })
    })
    .collect::<Result<_, _>>()?;
    // The succeeded attempt's own inventory: one a lapsed attempt published is not it.
    read.inventory = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT listed::int8 AS listed, kept::int8 AS kept, to_char(published_at AT TIME ZONE 'UTC', {TIME}) AS published_text
           FROM nv_code_scan_inventories WHERE workspace_id = $1::uuid AND scan_id = $2::uuid AND attempt = $3"
    )))
    .bind(workspace)
    .bind(scan)
    .bind(latest.attempts)
    .fetch_optional(&mut *c)
    .await?
    .map(|row| {
        Ok::<_, sqlx::Error>(InventoryRow {
            listed: row.try_get("listed")?,
            kept: row.try_get("kept")?,
            published_at: row.try_get("published_text")?,
        })
    })
    .transpose()?;
    if read.inventory.is_none() {
        return Ok(());
    }
    read.packages = sqlx::query(
        "SELECT ordinal, ecosystem, name, version, purl, source, direct, dev, path FROM nv_code_scan_components
          WHERE workspace_id = $1::uuid AND scan_id = $2::uuid AND attempt = $3 ORDER BY direct DESC, ordinal LIMIT $4",
    )
    .bind(workspace)
    .bind(scan)
    .bind(latest.attempts)
    .bind(PACKAGES.saturating_add(1))
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(package_of)
    .collect::<Result<_, _>>()?;
    read.osv = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT lookup_id::text AS lookup_id, status, subjects, incomplete, advisories::text AS advisories,
                to_char(fetched_at AT TIME ZONE 'UTC', {TIME}) AS fetched_text
           FROM nv_code_scan_lookups
          -- The succeeded attempt's own. One charged before 046 names none: the first attempt's, if there was no other.
          WHERE workspace_id = $1::uuid AND scan_id = $2::uuid AND kind = 'osv_query' AND COALESCE(attempt, 1) = $4
          ORDER BY asked_at, lookup_id LIMIT $3"
    )))
    .bind(workspace)
    .bind(scan)
    .bind(OSV_LOOKUPS)
    .bind(latest.attempts)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(osv_of)
    .collect::<Result<_, _>>()?;
    Ok(())
}

async fn read(
    c: &mut sqlx::PgConnection,
    [workspace, principal, asset]: [&str; 3],
) -> Result<Result<Read, Refused>, sqlx::Error> {
    let Some(repository) = sqlx::query(sqlx::AssertSqlSafe(repository_query()))
        .bind(workspace)
        .bind(asset)
        .fetch_optional(&mut *c)
        .await?
    else {
        return Ok(Err(Refused::Unknown));
    };
    let scans = sqlx::query(sqlx::AssertSqlSafe(scans_query(
        "",
        "s.requested_at DESC, s.scan_id DESC",
    )))
    .bind(workspace)
    .bind(asset)
    .bind(SCANS.saturating_add(1))
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(scan_of)
    .collect::<Result<_, _>>()?;
    // Chosen as the findings read chooses it, so both speak of the same scan.
    let latest = sqlx::query(sqlx::AssertSqlSafe(scans_query(
        "AND s.state = 'succeeded'",
        "s.finished_at DESC, s.scan_id",
    )))
    .bind(workspace)
    .bind(asset)
    .bind(1_i64)
    .fetch_optional(&mut *c)
    .await?
    .as_ref()
    .map(scan_of)
    .transpose()?;
    let mut answer = Read {
        repository: repository_of(&repository, asset)?,
        scans,
        latest: latest.clone(),
        findings: Vec::new(),
        cited: Vec::new(),
        inventory: None,
        packages: Vec::new(),
        osv: Vec::new(),
        events: Vec::new(),
    };
    if let Some(latest) = &latest {
        published(c, [workspace, asset], latest, &mut answer).await?;
    }
    answer.events = sqlx::query(sqlx::AssertSqlSafe(events_query()))
        .bind(workspace)
        .bind(asset)
        .bind(principal)
        .bind(EVENTS.saturating_add(1))
        .fetch_all(&mut *c)
        .await?
        .iter()
        .map(event_of)
        .collect::<Result<_, _>>()?;
    Ok(Ok(answer))
}

impl AssetStore {
    /// How one repository asset's records relate, for the workspace's
    /// owner, from one snapshot: a write that commits meanwhile is in all
    /// of it or in none. An asset of another workspace, or none, is
    /// [`Refused::Unknown`]; a caller who is not an active owner,
    /// [`Refused::NotOwner`].
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn relationships(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<Relationships> {
        let (w, p, a) = (
            workspace.to_owned(),
            principal.to_owned(),
            asset_id.to_owned(),
        );
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| Box::pin(async move { Ok(read(c, [&w, &p, &a]).await?.map(assemble)) }),
        )
        .await
    }
}
