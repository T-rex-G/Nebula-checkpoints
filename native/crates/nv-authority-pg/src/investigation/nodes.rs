//! The records of an investigation, as its nodes, and how they are joined.

use serde_json::Value;

use super::rows::{AdvisoryRow, EventRow, FindingRow, MatchRow, RepositoryRow, ScanRow};
use super::{API, Edge, FINDINGS, FOLLOWS, Graph, Node, link, node, of_asset};
use crate::advisories::Standing as Feed;
use crate::relationships::{Basis, evidence, facts, text};

pub(super) fn said(value: Option<&String>) -> Option<Value> {
    value.map(|value| text(value))
}

/// The advisory, as the feed has it now, or by its id alone.
pub(super) fn advisory(
    g: &mut Graph,
    id: &str,
    known: Option<&AdvisoryRow>,
    feed: Option<&Feed>,
) -> String {
    let own = format!("advisory:{id}");
    let state = match known {
        Some(one) if one.withdrawn.is_some() => "withdrawn",
        Some(one) if one.stated => "in_feed",
        _ => "not_in_feed",
    };
    // What another source said is not dated by this feed.
    let feed = known
        .filter(|one| one.of_feed && state != "not_in_feed")
        .and(feed);
    g.node(Node {
        state: Some(state.to_owned()),
        severity: known.and_then(|one| one.severity.clone()),
        facts: facts([
            ("summary", known.map(|one| text(&one.summary))),
            (
                "aliases",
                known
                    .filter(|one| !one.aliases.is_empty())
                    .map(|one| Value::from(one.aliases.join(", "))),
            ),
            ("modified", known.map(|one| text(&one.modified))),
            (
                "withdrawnAt",
                known.and_then(|one| said(one.withdrawn.as_ref())),
            ),
            ("feedName", feed.and_then(|one| said(one.name.as_ref()))),
            ("feedAsOf", feed.and_then(|one| said(one.as_of.as_ref()))),
        ]),
        ..node(own.clone(), "advisory", id.to_owned(), None)
    });
    own
}

/// Another advisory of the feed that goes by the id that was asked for, joined
/// to the one that is followed.
pub(super) fn goes_by(g: &mut Graph, root: &str, one: &AdvisoryRow, feed: Option<&Feed>) {
    let id = advisory(g, &one.id, Some(one), feed);
    let path = format!("{API}/investigation?advisory={}", one.id);
    let held = evidence("nv_advisories", one.id.clone(), path);
    g.edge(link("goes_by", [root, &id], held, [None, None]));
}

/// A repository, and whether its scans, findings and claims were read.
pub(super) fn repository(g: &mut Graph, one: &RepositoryRow, followed: bool) {
    g.node(Node {
        state: Some(one.presence.clone()),
        facts: facts([
            ("access", Some(Value::from(one.access))),
            (FOLLOWS, Some(Value::from(followed))),
        ]),
        ..node(
            format!("repository:{}", one.asset_id),
            "repository",
            one.full_name.clone(),
            Some(&one.asset_id),
        )
    });
    if !one.access {
        g.unknown("access", "ended", Some(&one.asset_id));
    }
}

/// A version that the advisory names or named, joined to it and to its
/// repository. Of one that is affected only maybe it is said that it may.
pub(super) fn dependency(g: &mut Graph, advisory: &str, one: &MatchRow) {
    let id = one.node();
    let ended = one.ended_at.as_deref();
    let state = if ended.is_some() { "ended" } else { &one.state };
    g.node(Node {
        state: Some(state.to_owned()),
        at: Some(one.since.clone()),
        until: one.ended_at.clone(),
        facts: facts([
            ("ecosystem", Some(text(&one.ecosystem))),
            ("name", Some(text(&one.name))),
            ("version", Some(text(&one.version))),
            ("source", Some(text(&one.source))),
            ("direct", Some(Value::from(one.direct))),
            ("dev", Some(Value::from(one.dev))),
            ("manifest", Some(text(&one.path))),
            ("match", Some(text(&one.state))),
            ("uncertain", said(one.uncertain.as_ref())),
            ("fixed", said(one.fixed.as_ref())),
            ("brought", Some(text(&one.brought))),
            ("endedReason", said(one.ended_reason.as_ref())),
        ]),
        ..node(
            id.clone(),
            "dependency",
            format!("{}@{}", one.name, one.version),
            Some(&one.asset_id),
        )
    });
    let held = || {
        evidence(
            "nv_asset_advisories",
            one.judgement_id.clone(),
            of_asset(&one.asset_id, "dependencies"),
        )
    };
    let since = Some(one.since.as_str());
    let names = if one.state == "possible" {
        "may_name"
    } else {
        "names"
    };
    g.edge(link(names, [advisory, &id], held(), [since, ended]));
    // Since when it is stated was not looked for; that it is no longer is one of the reasons to end.
    let stated = ended.filter(|_| one.ended_reason.as_deref() == Some("not_declared"));
    let repository = format!("repository:{}", one.asset_id);
    g.edge(link("states", [&repository, &id], held(), [None, stated]));
}

/// Results of a repository, each joined to it and to the commit it read; and
/// where a finding was asked about, whether each has it.
pub(super) fn scans(g: &mut Graph, asset: &str, rows: &[ScanRow], asked: bool) {
    let repository = format!("repository:{asset}");
    for one in rows {
        let id = format!("scan:{}", one.scan_id);
        let revision = format!("revision:{asset}/{}", one.commit_sha);
        g.node(node(
            revision.clone(),
            "revision",
            one.commit_sha.clone(),
            Some(asset),
        ));
        let coverage = if one.complete {
            "complete"
        } else {
            "incomplete"
        };
        g.node(Node {
            state: Some("succeeded".to_owned()),
            at: one.finished_at.clone(),
            facts: facts([
                ("commit", Some(text(&one.commit_sha))),
                ("trigger", Some(text(&one.trigger))),
                ("findingCount", one.finding_count.map(Value::from)),
                ("coverage", Some(text(coverage))),
                ("alike", one.alike.map(Value::from)),
                ("hasIt", asked.then(|| Value::from(one.has))),
            ]),
            ..node(id.clone(), "scan", one.commit_sha.clone(), Some(asset))
        });
        let held = || {
            evidence(
                "nv_code_scans",
                one.scan_id.clone(),
                format!("{API}/scans/{}", one.scan_id),
            )
        };
        let at = [one.finished_at.as_deref(), None];
        g.edge(link("scanned_by", [&repository, &id], held(), at));
        g.edge(link("read", [&id, &revision], held(), at));
    }
}

/// The findings of the latest result that name the advisory, or that are
/// about a version it names. When each came to be is of all results. That it
/// was found, and that it names the advisory, is told of this one, as of when
/// it was `done`: an earlier one may have had it without that.
pub(super) fn findings(
    g: &mut Graph,
    [asset, scan]: [&str; 2],
    done: Option<&str>,
    advisory: &str,
    matches: &[&MatchRow],
    (rows, more): &(Vec<FindingRow>, bool),
) {
    for one in rows.iter().take(FINDINGS) {
        let about: Vec<String> = matches
            .iter()
            .filter(|m| one.subject.as_deref() == Some(m.subject().as_str()))
            .map(|m| m.node())
            .collect();
        let id = format!("finding:{asset}/{}", one.finding_id);
        g.node(Node {
            state: Some(one.disposition.clone().unwrap_or_else(|| "open".to_owned())),
            severity: Some(one.severity.clone()),
            at: one.first_seen.clone(),
            facts: facts([
                ("ruleId", Some(text(&one.rule_id))),
                ("category", Some(text(&one.category))),
                ("verdict", Some(text(&one.verdict))),
                ("path", said(one.path.as_ref())),
                ("line", one.line.map(Value::from)),
            ]),
            ..node(id.clone(), "finding", one.title.clone(), Some(asset))
        });
        let held = |record| {
            evidence(
                record,
                format!("{scan}/{}", one.finding_id),
                format!("{API}/scans/{scan}"),
            )
        };
        let of = format!("scan:{scan}");
        let found = held("nv_code_scan_findings");
        g.edge(link("found", [&of, &id], found, [done, None]));
        if one.cites {
            let held = held("nv_code_scan_finding_advisories");
            g.edge(link("cites", [&id, advisory], held, [done, None]));
        }
        // What it is about is part of what it is.
        let at = [one.first_seen.as_deref(), None];
        for version in &about {
            let held = held("nv_code_scan_findings");
            g.edge(link("about", [&id, version], held, at));
        }
    }
    if rows.is_empty() {
        g.unknown("findings", "none_names_it", Some(asset));
    }
    let told = rows.len().min(FINDINGS);
    let more = *more || rows.len() > told;
    g.limit("findings", Some(asset), [told, FINDINGS], more);
}

/// The activity's records of what changed. That one is of the other is the
/// rule's word: no record names the change itself.
pub(super) fn events(g: &mut Graph, asset: &str, rows: &[EventRow], rule: &'static str) {
    for one in rows {
        let id = event(g, asset, one);
        let held = evidence(
            "nv_asset_audit",
            one.event_id.clone(),
            "/api/assets/v1/activity".to_owned(),
        );
        g.edge(Edge {
            basis: Basis::Inferred,
            rule: Some(rule),
            ..link(
                "recorded_with",
                [&id, &one.node],
                held,
                [Some(&one.at), None],
            )
        });
    }
}

/// A record of the activity, joined to the repository it is about.
pub(super) fn event(g: &mut Graph, asset: &str, one: &EventRow) -> String {
    let id = format!("event:{}", one.event_id);
    let [begun, ended, recalled, restored, changed] = one.counts;
    g.node(Node {
        state: Some(one.decision.clone()),
        at: Some(one.at.clone()),
        facts: facts([
            ("stage", Some(text(&one.stage))),
            ("reason", Some(text(&one.reason))),
            ("actor", Some(text(&one.actor))),
            ("begun", begun.map(Value::from)),
            ("ended", ended.map(Value::from)),
            ("recalled", recalled.map(Value::from)),
            ("restored", restored.map(Value::from)),
            ("changed", changed.map(Value::from)),
        ]),
        ..node(
            id.clone(),
            "event",
            format!("{}:{}", one.stage, one.reason),
            Some(asset),
        )
    });
    let held = evidence(
        "nv_asset_audit",
        one.event_id.clone(),
        "/api/assets/v1/activity".to_owned(),
    );
    let repository = format!("repository:{asset}");
    g.edge(link(
        "about",
        [&id, &repository],
        held,
        [Some(&one.at), None],
    ));
    id
}
