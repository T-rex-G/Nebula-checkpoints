//! The Code Security Neural's document (ADR-116) as `relationships::assemble`
//! makes it from one bounded read, with no database: every node a typed
//! record and every edge between two of them, said observed, verified or
//! inferred with its evidence; each part cut at its cap and saying so; what
//! was not recorded named unknown, never shown as empty; and no explanation,
//! fix, source or secret in it. Every row is synthetic.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::BTreeSet;

use nv_authority_pg::relationships::{
    ADVISORIES, Basis, CitedRow, DecisionRow, EVENTS, Edge, EventRow, FINDINGS, FindingRow,
    InventoryRow, Node, OsvRow, PACKAGES, PackageRow, Read, Relationships, RepositoryRow,
    SAME_RULE, SCANS, SCHEMA, ScanRow, VIEW, assemble,
};

const ASSET: &str = "a0000000-0000-4000-8000-000000000001";
const LATEST: &str = "50000000-0000-4000-8000-000000000001";
const FAILED: &str = "50000000-0000-4000-8000-000000000002";
const LAPSED: &str = "d0000000-0000-4000-8000-000000000001";
const DISMISSED: &str = "d0000000-0000-4000-8000-000000000002";

fn sha(digit: char) -> String {
    std::iter::repeat_n(digit, 40).collect()
}

fn scan(id: &str, commit: &str, state: &str, complete: Option<bool>, at: &str) -> ScanRow {
    ScanRow {
        scan_id: id.to_owned(),
        commit_sha: commit.to_owned(),
        state: state.to_owned(),
        stage: "finished".to_owned(),
        reason: "done".to_owned(),
        failed_stage: None,
        finding_count: Some(3),
        attempts: 1,
        requested_at: at.to_owned(),
        listed_at: Some(at.to_owned()),
        finished_at: Some(at.to_owned()),
        complete,
    }
}

fn finding(
    id: &str,
    rule: &str,
    severity: &str,
    path: Option<&str>,
    decision: Option<DecisionRow>,
) -> FindingRow {
    FindingRow {
        finding_id: id.to_owned(),
        rule_id: rule.to_owned(),
        category: "injection".to_owned(),
        severity: severity.to_owned(),
        verdict: "confirmed".to_owned(),
        title: format!("Title {id}"),
        path: path.map(str::to_owned),
        line: Some(4),
        decision,
    }
}

fn package(ordinal: i32, name: &str, version: &str) -> PackageRow {
    PackageRow {
        ordinal,
        ecosystem: "npm".to_owned(),
        name: name.to_owned(),
        version: version.to_owned(),
        purl: Some(format!("pkg:npm/{name}@{version}")),
        source: "lock".to_owned(),
        direct: ordinal == 0,
        dev: false,
        path: "package-lock.json".to_owned(),
    }
}

fn event(
    id: &str,
    stage: &str,
    reason: &str,
    scan: Option<&str>,
    finding: Option<&str>,
) -> EventRow {
    EventRow {
        event_id: id.to_owned(),
        stage: stage.to_owned(),
        decision: "record".to_owned(),
        reason: reason.to_owned(),
        actor: "you".to_owned(),
        scan_id: scan.map(str::to_owned),
        finding_id: finding.map(str::to_owned),
        at: "2026-12-20T09:30:00Z".to_owned(),
    }
}

/// A repository with a verified grant, a failed and a succeeded scan, three
/// findings (two of one rule, one lapsed accepted risk, one false positive),
/// an advisory cited by a finding and one cited by a finding not read, three
/// packages of which two were asked about, and three events.
fn read() -> Read {
    let latest = scan(
        LATEST,
        &sha('1'),
        "succeeded",
        Some(false),
        "2026-12-20T09:00:00Z",
    );
    Read {
        repository: RepositoryRow {
            asset_id: ASSET.to_owned(),
            full_name: "octo/payments".to_owned(),
            default_branch: "main".to_owned(),
            private: true,
            presence: "listed".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
            connection_id: "c0000000-0000-4000-8000-000000000001".to_owned(),
            account_login: "octo".to_owned(),
            connection_state: "verified".to_owned(),
            connection_reason: "verified".to_owned(),
            connection_verified_at: Some("2026-12-20T08:00:00Z".to_owned()),
            authority: Some((
                "90000000-0000-4000-8000-000000000001".to_owned(),
                "2026-12-20T08:00:00Z".to_owned(),
            )),
            as_of: "2026-12-21T00:00:00Z".to_owned(),
        },
        scans: vec![
            scan(FAILED, &sha('2'), "failed", None, "2026-12-20T10:00:00Z"),
            latest.clone(),
        ],
        latest: Some(latest),
        findings: vec![
            finding("f-sql-1", "js/sql", "critical", Some("src/db.js"), None),
            finding(
                "f-sql-2",
                "js/sql",
                "serious",
                Some("src/orders.js"),
                Some(DecisionRow {
                    decision_id: LAPSED.to_owned(),
                    disposition: "accepted_risk".to_owned(),
                    reason: "Behind VPN".to_owned(),
                    expires_at: Some("2026-12-01T00:00:00Z".to_owned()),
                    decided_at: "2026-11-01T00:00:00Z".to_owned(),
                    lapsed: true,
                }),
            ),
            finding(
                "f-md5",
                "js/md5",
                "warning",
                None,
                Some(DecisionRow {
                    decision_id: DISMISSED.to_owned(),
                    disposition: "false_positive".to_owned(),
                    reason: "Test only".to_owned(),
                    expires_at: None,
                    decided_at: "2026-12-20T09:30:00Z".to_owned(),
                    lapsed: false,
                }),
            ),
        ],
        cited: vec![
            CitedRow {
                finding_id: "f-sql-1".to_owned(),
                advisory_id: "GHSA-aaaa-bbbb-cccc".to_owned(),
            },
            CitedRow {
                finding_id: "f-gone".to_owned(),
                advisory_id: "GHSA-gone-gone-gone".to_owned(),
            },
        ],
        inventory: Some(InventoryRow {
            listed: 3,
            kept: 3,
            published_at: "2026-12-20T09:00:00Z".to_owned(),
        }),
        packages: vec![
            package(0, "lodash", "4.17.20"),
            package(1, "minimist", "1.2.0"),
            package(2, "left-pad", "1.0.0"),
        ],
        osv: vec![OsvRow {
            lookup_id: "l0000000-0000-4000-8000-000000000001".to_owned(),
            status: "checked".to_owned(),
            subjects: vec![
                "npm/lodash@4.17.20".to_owned(),
                "npm/minimist@1.2.0".to_owned(),
            ],
            incomplete: Vec::new(),
            advisories: Some(vec![
                vec![
                    "GHSA-aaaa-bbbb-cccc".to_owned(),
                    "GHSA-dddd-eeee-ffff".to_owned(),
                ],
                Vec::new(),
            ]),
            fetched_at: Some("2026-12-20T09:05:00Z".to_owned()),
        }],
        events: vec![
            event(
                "e0000000-0000-4000-8000-000000000001",
                "triage",
                "false_positive",
                None,
                Some("f-md5"),
            ),
            event(
                "e0000000-0000-4000-8000-000000000002",
                "scan",
                "published",
                Some(LATEST),
                None,
            ),
            event(
                "e0000000-0000-4000-8000-000000000003",
                "scan",
                "admitted",
                Some("70000000-0000-4000-8000-000000000009"),
                None,
            ),
        ],
    }
}

fn node<'a>(doc: &'a Relationships, id: &str) -> Option<&'a Node> {
    doc.nodes.iter().find(|node| node.id == id)
}

fn finding_id(id: &str) -> String {
    format!("finding:{ASSET}/{id}")
}

fn edges<'a>(doc: &'a Relationships, relation: &str) -> Vec<&'a Edge> {
    doc.edges
        .iter()
        .filter(|edge| edge.relation == relation)
        .collect()
}

fn unknown(doc: &Relationships) -> BTreeSet<(&'static str, &'static str)> {
    doc.unknown
        .iter()
        .map(|one| (one.part, one.reason))
        .collect()
}

fn limit(doc: &Relationships, part: &str) -> Option<(usize, i64, bool)> {
    doc.limits
        .iter()
        .find(|bound| bound.part == part)
        .map(|bound| (bound.read, bound.cap, bound.truncated))
}

#[test]
fn every_node_is_a_typed_record_and_every_edge_joins_two() {
    let doc = assemble(read());
    assert_eq!(
        (doc.schema, doc.view, doc.asset_id.as_str()),
        (SCHEMA, VIEW, ASSET)
    );
    assert_eq!((doc.nodes.len(), doc.edges.len()), (21, 22));
    let ids: BTreeSet<&str> = doc.nodes.iter().map(|node| node.id.as_str()).collect();
    assert_eq!(ids.len(), doc.nodes.len(), "node ids are unique");
    let edge_ids: BTreeSet<&str> = doc.edges.iter().map(|edge| edge.id.as_str()).collect();
    assert_eq!(edge_ids.len(), doc.edges.len(), "edge ids are unique");
    for edge in &doc.edges {
        assert!(
            ids.contains(edge.source.as_str()) && ids.contains(edge.target.as_str()),
            "{edge:?}"
        );
        assert!(edge.evidence.path.starts_with("/api/"), "{edge:?}");
        assert!(
            !edge.evidence.record.is_empty() && !edge.evidence.key.is_empty(),
            "{edge:?}"
        );
    }
    for node in &doc.nodes {
        assert!(
            node.id.starts_with(&format!("{}:", node.kind)),
            "the id names its kind: {}",
            node.id
        );
        assert!(!node.label.is_empty(), "{}", node.id);
    }
    for expected in [
        format!("repository:{ASSET}"),
        "connection:c0000000-0000-4000-8000-000000000001".to_owned(),
        format!("scan:{LATEST}"),
        format!("scan:{FAILED}"),
        format!("revision:{ASSET}/{}", sha('1')),
        format!("revision:{ASSET}/{}", sha('2')),
        finding_id("f-sql-1"),
        finding_id("f-sql-2"),
        finding_id("f-md5"),
        format!("decision:{LAPSED}"),
        format!("decision:{DISMISSED}"),
        format!("file:{ASSET}/{}/src/db.js", sha('1')),
        format!("file:{ASSET}/{}/src/orders.js", sha('1')),
        format!("package:{LATEST}/0"),
        format!("package:{LATEST}/1"),
        format!("package:{LATEST}/2"),
        format!("advisory:{LATEST}/GHSA-aaaa-bbbb-cccc"),
        format!("advisory:{LATEST}/GHSA-dddd-eeee-ffff"),
    ] {
        assert!(ids.contains(expected.as_str()), "{expected}");
    }
    // Each relation is held by the record that holds it.
    for (relation, record) in [
        ("lists", "nv_asset_grants"),
        ("scanned_by", "nv_code_scans"),
        ("read", "nv_code_scans"),
        ("found", "nv_code_scan_findings"),
        ("names", "nv_code_scan_findings"),
        ("decided", "nv_code_finding_decisions"),
        ("cites", "nv_code_scan_finding_advisories"),
        ("listed", "nv_code_scan_components"),
        ("matches", "nv_code_scan_lookups"),
        ("about", "nv_asset_audit"),
    ] {
        let held = edges(&doc, relation);
        assert!(!held.is_empty(), "{relation}");
        assert!(
            held.iter().all(|edge| edge.evidence.record == record),
            "{relation}: {held:?}"
        );
    }
}

/// A scan is pinned to a commit when it is asked for, and reads it only once
/// the commit's tree is listed: a queued one, or one cancelled in the queue,
/// has read nothing.
#[test]
fn a_scan_that_listed_nothing_read_no_revision() {
    let mut early = read();
    for one in early.scans.iter_mut().filter(|one| one.scan_id == FAILED) {
        one.state = "queued".to_owned();
        one.listed_at = None;
        one.finished_at = None;
    }
    let doc = assemble(early);
    let from = format!("scan:{FAILED}");
    assert!(node(&doc, &from).is_some(), "the scan itself is drawn");
    assert!(
        edges(&doc, "read").iter().all(|edge| edge.source != from),
        "it read nothing"
    );
    assert!(node(&doc, &format!("revision:{ASSET}/{}", sha('2'))).is_none());
    let latest = format!("scan:{LATEST}");
    assert!(edges(&doc, "read").iter().any(|edge| edge.source == latest));
}

/// Rows past the cap were not read: what they cite is unknown, and said so,
/// even where the rows that were read cite findings the document leaves out.
#[test]
fn cited_rows_past_the_cap_are_said_to_be_cut() {
    let mut many = read();
    many.cited = (0..=ADVISORIES)
        .map(|n| CitedRow {
            finding_id: "f-gone".to_owned(),
            advisory_id: format!("GHSA-{n:04}-aaaa-aaaa"),
        })
        .collect();
    let doc = assemble(many);
    assert!(
        limit(&doc, "advisories").is_some_and(|(_, _, truncated)| truncated),
        "{:?}",
        limit(&doc, "advisories")
    );
}

#[test]
fn a_lapsed_risk_reads_open() {
    let doc = assemble(read());
    let state = |id: &str| node(&doc, id).and_then(|node| node.state.clone());
    assert_eq!(
        state(&finding_id("f-sql-2")).as_deref(),
        Some("finding:open"),
        "an accepted risk past its day"
    );
    assert_eq!(
        state(&finding_id("f-sql-1")).as_deref(),
        Some("finding:open")
    );
    assert_eq!(
        state(&finding_id("f-md5")).as_deref(),
        Some("finding:false_positive")
    );
    let lapsed =
        node(&doc, &format!("decision:{LAPSED}")).map(|node| node.facts.get("lapsed").cloned());
    assert_eq!(lapsed, Some(Some(serde_json::json!(true))));
}

#[test]
fn verified_only_through_a_verified_authority() {
    let doc = assemble(read());
    let verified: Vec<&Edge> = doc
        .edges
        .iter()
        .filter(|edge| edge.basis == Basis::Verified)
        .collect();
    assert_eq!(
        verified.len(),
        1,
        "only the grant is verified: {verified:?}"
    );
    let lists = edges(&doc, "lists");
    assert_eq!(lists.len(), 1);
    assert!(lists.iter().all(|edge| edge.basis == Basis::Verified
        && edge.evidence.record == "nv_asset_grants"
        && edge.at.as_deref() == Some("2026-12-20T08:00:00Z")));
    assert!(!unknown(&doc).contains(&("authority", "no_verified_authority")));

    // Disconnected: the listing is only observed, the authority unknown, and the history is still shown.
    let mut disconnected = read();
    disconnected.repository.connection_state = "revoked".to_owned();
    disconnected.repository.connection_reason = "disconnected".to_owned();
    disconnected.repository.authority = None;
    let doc = assemble(disconnected);
    assert!(doc.edges.iter().all(|edge| edge.basis != Basis::Verified));
    assert!(edges(&doc, "lists").iter().all(
        |edge| edge.basis == Basis::Observed && edge.evidence.record == "nv_asset_repositories"
    ));
    assert!(unknown(&doc).contains(&("authority", "no_verified_authority")));
    assert_eq!(
        node(&doc, &format!("repository:{ASSET}"))
            .and_then(|node| node.facts.get("authority").cloned()),
        Some(serde_json::json!("none"))
    );
    assert_eq!(
        doc.nodes
            .iter()
            .filter(|node| node.kind == "finding")
            .count(),
        3
    );
    assert_eq!(
        doc.nodes
            .iter()
            .filter(|node| node.kind == "decision")
            .count(),
        2
    );
    assert_eq!(
        doc.nodes
            .iter()
            .filter(|node| node.kind == "package")
            .count(),
        3
    );
}

#[test]
fn the_only_inferred_edge_is_the_same_rule_chain() {
    let doc = assemble(read());
    let inferred: Vec<&Edge> = doc
        .edges
        .iter()
        .filter(|edge| edge.basis == Basis::Inferred)
        .collect();
    assert_eq!(inferred.len(), 1);
    assert!(
        inferred
            .iter()
            .all(|edge| edge.source == finding_id("f-sql-1")
                && edge.target == finding_id("f-sql-2")
                && edge.relation == "same_rule"
                && edge.rule == Some(SAME_RULE))
    );
    assert!(
        doc.edges
            .iter()
            .filter(|edge| edge.basis != Basis::Inferred)
            .all(|edge| edge.rule.is_none())
    );

    // Five findings of one rule: a chain of four, not every pair.
    let mut five = read();
    five.findings = ["f-1", "f-2", "f-3", "f-4", "f-5"]
        .into_iter()
        .map(|id| finding(id, "js/xss", "serious", Some("src/a.js"), None))
        .collect();
    let doc = assemble(five);
    assert_eq!(edges(&doc, "same_rule").len(), 4);
    let sources: BTreeSet<&str> = edges(&doc, "same_rule")
        .iter()
        .map(|edge| edge.source.as_str())
        .collect();
    assert_eq!(sources.len(), 4, "each finding leads to at most one other");
}

#[test]
fn each_part_is_cut_at_its_cap_and_says_so() {
    let cap = |cap: i64| usize::try_from(cap).unwrap_or_default();
    let (scans, findings, packages, events) =
        (cap(SCANS), cap(FINDINGS), cap(PACKAGES), cap(EVENTS));
    let over = |count: usize| count.saturating_add(1);

    let mut full = read();
    let latest = full.latest.clone();
    full.scans = (0..over(scans))
        .map(|n| {
            scan(
                &format!("60000000-0000-4000-8000-{n:012}"),
                &sha('3'),
                "failed",
                None,
                "2026-12-19T10:00:00Z",
            )
        })
        .chain(latest)
        .collect();
    full.findings = (0..over(findings))
        .map(|n| {
            finding(
                &format!("f-{n}"),
                &format!("js/rule-{n}"),
                "warning",
                Some("a.js"),
                None,
            )
        })
        .collect();
    full.packages = (0..over(packages))
        .map(|n| {
            package(
                i32::try_from(n).unwrap_or_default(),
                &format!("p{n}"),
                "1.0.0",
            )
        })
        .collect();
    full.events = (0..over(events))
        .map(|n| {
            event(
                &format!("e0000000-0000-4000-8000-{n:012}"),
                "scan",
                "published",
                Some(LATEST),
                None,
            )
        })
        .collect();
    full.cited = (0..over(cap(ADVISORIES)))
        .map(|n| CitedRow {
            finding_id: "f-0".to_owned(),
            advisory_id: format!("GHSA-{n:04}-aaaa-aaaa"),
        })
        .collect();
    let doc = assemble(full);
    assert_eq!(
        doc.limits
            .iter()
            .map(|bound| bound.part)
            .collect::<Vec<_>>(),
        ["scans", "findings", "packages", "advisories", "events"]
    );
    for (part, read, cap) in [
        ("scans", scans, SCANS),
        ("findings", findings, FINDINGS),
        ("packages", packages, PACKAGES),
        ("advisories", cap(ADVISORIES), ADVISORIES),
        ("events", events, EVENTS),
    ] {
        assert_eq!(limit(&doc, part), Some((read, cap, true)), "{part}");
    }
    assert!(
        doc.nodes
            .iter()
            .filter(|node| node.kind == "finding")
            .count()
            <= findings
    );
    assert!(
        doc.nodes
            .iter()
            .filter(|node| node.kind == "package")
            .count()
            <= packages
    );
    assert!(doc.nodes.iter().filter(|node| node.kind == "event").count() <= events);
    // lists, scanned_by and read per scan, found, names, decided and same_rule per finding, listed, advisory links, about.
    let most = 1_usize
        .saturating_add(scans.saturating_add(1).saturating_mul(2))
        .saturating_add(findings.saturating_mul(4))
        .saturating_add(packages)
        .saturating_add(cap(ADVISORIES).saturating_mul(2))
        .saturating_add(events);
    assert!(
        doc.edges.len() <= most,
        "{} edges, at most {most}",
        doc.edges.len()
    );

    // Exactly at each cap, nothing is cut.
    let mut exact = read();
    exact.findings = (0..findings)
        .map(|n| {
            finding(
                &format!("f-{n}"),
                &format!("js/rule-{n}"),
                "warning",
                Some("a.js"),
                None,
            )
        })
        .collect();
    exact.events = (0..events)
        .map(|n| {
            event(
                &format!("e0000000-0000-4000-8000-{n:012}"),
                "scan",
                "published",
                Some(LATEST),
                None,
            )
        })
        .collect();
    let doc = assemble(exact);
    assert_eq!(limit(&doc, "findings"), Some((findings, FINDINGS, false)));
    assert_eq!(limit(&doc, "events"), Some((events, EVENTS, false)));
    assert_eq!(
        doc.nodes
            .iter()
            .filter(|node| node.kind == "finding")
            .count(),
        findings
    );
}

#[test]
fn a_latest_older_than_the_newest_scans_is_still_drawn() {
    let mut buried = read();
    let latest = buried.latest.clone();
    buried.scans = (0..25)
        .map(|n| {
            scan(
                &format!("60000000-0000-4000-8000-{n:012}"),
                &sha('3'),
                "failed",
                None,
                "2026-12-21T10:00:00Z",
            )
        })
        .chain(latest)
        .collect();
    let doc = assemble(buried);
    assert_eq!(limit(&doc, "scans"), Some((20, SCANS, true)));
    let latest = format!("scan:{LATEST}");
    assert!(
        node(&doc, &latest).is_some(),
        "the latest succeeded scan is drawn past the cut"
    );
    let found: Vec<&Edge> = edges(&doc, "found");
    assert_eq!(found.len(), 3);
    assert!(
        found.iter().all(|edge| edge.source == latest),
        "its findings hang from it"
    );
}

#[test]
fn what_is_not_recorded_is_unknown_never_empty() {
    let doc = assemble(read());
    assert_eq!(
        unknown(&doc),
        BTreeSet::from([
            ("findings", "newer_scan_unsuccessful"),
            ("findings", "coverage_incomplete"),
            ("advisories", "lookup_incomplete"),
            ("finding_packages", "not_recorded"),
        ]),
        "a newer scan failed, left-pad was not asked about, and the scan read part of the tree"
    );
    for (state, at) in [
        ("running", "2026-12-20T10:00:00Z"),
        ("failed", "2026-12-20T08:00:00Z"),
    ] {
        let mut other = read();
        other.scans = vec![scan(FAILED, &sha('2'), state, None, at)];
        assert!(
            !unknown(&assemble(other)).contains(&("findings", "newer_scan_unsuccessful")),
            "one still {state} or older says nothing of the result"
        );
    }

    let mut never = read();
    never.latest = None;
    never.scans = vec![scan(
        FAILED,
        &sha('2'),
        "failed",
        None,
        "2026-12-20T10:00:00Z",
    )];
    let doc = assemble(never);
    assert!(unknown(&doc).is_superset(&BTreeSet::from([
        ("findings", "no_succeeded_scan"),
        ("packages", "no_succeeded_scan"),
    ])));
    assert!(
        doc.nodes
            .iter()
            .all(|node| node.kind != "finding" && node.kind != "package")
    );

    let mut unpublished = read();
    unpublished.inventory = None;
    unpublished.packages = Vec::new();
    assert!(unknown(&assemble(unpublished)).contains(&("packages", "inventory_not_published")));

    let mut cut = read();
    cut.inventory = Some(InventoryRow {
        listed: 6000,
        kept: 5000,
        published_at: "2026-12-20T09:00:00Z".to_owned(),
    });
    assert!(unknown(&assemble(cut)).contains(&("packages", "inventory_truncated")));

    let mut unasked = read();
    unasked.osv = Vec::new();
    let reasons = unknown(&assemble(unasked));
    assert!(reasons.contains(&("advisories", "not_looked_up")));
    assert!(!reasons.contains(&("advisories", "lookup_incomplete")));

    for broken in ["unknown-status", "no-answer", "incomplete"] {
        let mut partial = read();
        partial.packages.truncate(2);
        for lookup in &mut partial.osv {
            match broken {
                "unknown-status" => lookup.status = "unknown".to_owned(),
                "no-answer" => lookup.advisories = None,
                _ => lookup.incomplete = vec!["npm/lodash@4.17.20".to_owned()],
            }
        }
        assert!(
            unknown(&assemble(partial)).contains(&("advisories", "lookup_incomplete")),
            "{broken}"
        );
    }

    let mut asked = read();
    asked.packages.truncate(2);
    asked.inventory = Some(InventoryRow {
        listed: 2,
        kept: 2,
        published_at: "2026-12-20T09:00:00Z".to_owned(),
    });
    asked.scans.retain(|one| one.scan_id != FAILED);
    for latest in asked.latest.iter_mut().chain(asked.scans.iter_mut()) {
        latest.complete = Some(true);
    }
    let reasons = unknown(&assemble(asked));
    assert!(
        reasons
            .iter()
            .all(|(part, _)| *part != "advisories" && *part != "packages" && *part != "findings"),
        "all asked, all checked, the tree read whole: {reasons:?}"
    );
}

#[test]
fn an_event_joins_the_most_specific_record_held() {
    let doc = assemble(read());
    let about: Vec<(String, String)> = edges(&doc, "about")
        .iter()
        .map(|edge| (edge.source.clone(), edge.target.clone()))
        .collect();
    assert_eq!(
        about,
        [
            (
                "event:e0000000-0000-4000-8000-000000000001".to_owned(),
                finding_id("f-md5")
            ),
            (
                "event:e0000000-0000-4000-8000-000000000002".to_owned(),
                format!("scan:{LATEST}")
            ),
            (
                "event:e0000000-0000-4000-8000-000000000003".to_owned(),
                format!("repository:{ASSET}")
            ),
        ],
        "a finding, then a scan read, then the repository for a scan not read"
    );
    assert!(
        edges(&doc, "about")
            .iter()
            .all(|edge| edge.basis == Basis::Observed)
    );
}

#[test]
fn advisories_are_capped_and_a_cited_absent_finding_is_ignored() {
    let doc = assemble(read());
    assert!(
        doc.nodes.iter().all(|node| !node.id.contains("GHSA-gone")),
        "f-gone was not read"
    );
    assert!(doc.edges.iter().all(|edge| !edge.source.contains("f-gone")));
    let advisory = format!("advisory:{LATEST}/GHSA-aaaa-bbbb-cccc");
    assert_eq!(
        doc.nodes.iter().filter(|node| node.id == advisory).count(),
        1
    );
    let reached: BTreeSet<&str> = doc
        .edges
        .iter()
        .filter(|edge| edge.target == advisory)
        .map(|edge| edge.relation)
        .collect();
    assert_eq!(
        reached,
        BTreeSet::from(["cites", "matches"]),
        "one advisory, reached both ways"
    );
}

#[test]
fn the_document_holds_no_secret_or_source() {
    let mut secretive = read();
    for finding in &mut secretive.findings {
        finding.title = "Weak hash".to_owned();
    }
    let doc = assemble(secretive);
    let text = serde_json::to_string(&doc).unwrap_or_default();
    assert_ne!(text, "");
    for key in [
        "\"why\"",
        "\"fix\"",
        "\"correlation",
        "\"principal",
        "\"body\"",
        "\"token\"",
        "\"snippet\"",
    ] {
        assert!(!text.contains(key), "{key} is not in the document");
    }
    let documented: BTreeSet<&str> = [
        "provider",
        "defaultBranch",
        "private",
        "presence",
        "authority",
        "reason",
        "stage",
        "failedStage",
        "findingCount",
        "attempts",
        "finishedAt",
        "coverage",
        "commit",
        "ruleId",
        "category",
        "verdict",
        "path",
        "line",
        "disposition",
        "expiresAt",
        "lapsed",
        "ecosystem",
        "name",
        "version",
        "purl",
        "source",
        "direct",
        "dev",
        "manifest",
        "decision",
        "actor",
    ]
    .into_iter()
    .collect();
    for node in &doc.nodes {
        for key in node.facts.keys() {
            assert!(
                documented.contains(key),
                "{}: {key} is not a documented fact",
                node.id
            );
        }
    }
}
