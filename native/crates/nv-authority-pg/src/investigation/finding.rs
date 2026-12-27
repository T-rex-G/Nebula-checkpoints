//! An investigation that starts at a finding: the results that were asked
//! about it, where it was seen in the code, what was decided of it, the
//! advisories it names, and what was claimed from those results.

use serde_json::Value;

use super::joined::records_of;
use super::nodes::{self, said};
use super::rows::{self, ScanRow};
use super::{
    API, DECIDED_WITH, DECISIONS, Graph, Investigation, Moment, Node, RESULTS, claims, link, node,
    of_asset,
};
use crate::advisories::feed_now;
use crate::assets::Refused;
use crate::assurance_view;
use crate::findings::{Decision, gone, tracked};
use crate::relationships::{evidence, facts, text};
use crate::scans::{Finding, TraceStep};

/// Where the finding stands, as its own page says it.
struct Stands {
    /// `open`, `accepted_risk` or `false_positive` while the latest result has
    /// it; else `no_longer_found`, `rules_changed` or `not_seen`.
    state: String,
    first_seen: String,
    last_seen: Option<String>,
    not_found_at: Option<String>,
    trend: Option<String>,
    occurrences: Option<i64>,
}

async fn stands(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
    id: &str,
) -> Result<Option<Stands>, sqlx::Error> {
    let now = tracked(c, workspace, Some(asset)).await?;
    if let Some(one) = now.into_iter().find(|one| one.finding.finding_id == id) {
        let decided = one.disposition.filter(|decided| !decided.lapsed);
        return Ok(Some(Stands {
            state: decided.map_or_else(|| "open".to_owned(), |decided| decided.state),
            first_seen: one.first_seen,
            last_seen: None,
            not_found_at: None,
            trend: Some(one.trend),
            occurrences: Some(one.occurrences),
        }));
    }
    let gone = gone(c, workspace, Some(asset), Some(id)).await?;
    Ok(gone
        .into_iter()
        .find(|one| one.finding_id == id)
        .map(|one| Stands {
            state: one.state,
            first_seen: one.first_seen,
            last_seen: Some(one.last_seen),
            not_found_at: one.not_found_at,
            trend: None,
            occurrences: None,
        }))
}

/// The finding, joined to each of the results that have it.
fn finding(
    g: &mut Graph,
    asset: &str,
    one: &Finding,
    stands: &Stands,
    results: &[ScanRow],
) -> String {
    let id = format!("finding:{asset}/{}", one.finding_id);
    let kept = one.evidence.as_ref();
    let reach = kept.and_then(|kept| kept.reach.as_ref());
    let standards = kept.and_then(|kept| kept.standards.as_ref());
    g.node(Node {
        state: Some(stands.state.clone()),
        severity: Some(one.severity.clone()),
        at: Some(stands.first_seen.clone()),
        until: stands.not_found_at.clone(),
        facts: facts([
            ("ruleId", Some(text(&one.rule_id))),
            ("category", Some(text(&one.category))),
            ("verdict", Some(text(&one.verdict))),
            ("path", said(one.path.as_ref())),
            ("line", one.line.map(Value::from)),
            ("why", Some(text(&one.why))),
            ("fix", Some(text(&one.fix))),
            ("trend", said(stands.trend.as_ref())),
            ("occurrences", stands.occurrences.map(Value::from)),
            ("lastSeen", said(stands.last_seen.as_ref())),
            ("evidenceKind", kept.map(|kept| text(&kept.kind))),
            ("blocker", kept.and_then(|kept| said(kept.blocker.as_ref()))),
            ("check", kept.and_then(|kept| said(kept.check.as_ref()))),
            ("cwe", standards.map(|one| text(&one.cwe))),
            (
                "entry",
                reach.map(|reach| {
                    let route = reach.route.as_deref().unwrap_or("no route named");
                    Value::from(format!("{} {route} ({})", reach.method, reach.auth))
                }),
            ),
        ]),
        ..node(id.clone(), "finding", one.title.clone(), Some(asset))
    });
    for result in results.iter().filter(|result| result.has) {
        let held = evidence(
            "nv_code_scan_findings",
            format!("{}/{}", result.scan_id, one.finding_id),
            format!("{API}/scans/{}", result.scan_id),
        );
        let from = format!("scan:{}", result.scan_id);
        let at = [result.finished_at.as_deref(), None];
        g.edge(link("found", [&from, &id], held, at));
    }
    id
}

/// Where it was seen, step by step, as the result `scan` has it: the way that
/// the engine followed, or the one line or file that it names.
fn places(g: &mut Graph, asset: &str, id: &str, scan: &ScanRow, one: &Finding) {
    let kept = one.evidence.as_ref();
    let trace = kept.iter().flat_map(|kept| &kept.trace);
    let mut steps: Vec<(&str, Option<i32>, Option<&TraceStep>)> = trace
        .map(|step| (step.path.as_str(), Some(step.line), Some(step)))
        .collect();
    let named = one.path.as_deref().filter(|_| steps.is_empty());
    steps.extend(named.map(|path| (path, one.line, None)));
    if steps.is_empty() {
        g.unknown("places", "none_named", Some(asset));
    }
    if kept.is_some_and(|kept| kept.trace_truncated) {
        g.unknown("places", "cut_when_kept", Some(asset));
    }
    let at = [scan.finished_at.as_deref(), None];
    let mut before = id.to_owned();
    for (nth, (path, line, step)) in steps.iter().enumerate() {
        let place = format!("place:{asset}/{}/{nth}", one.finding_id);
        g.node(Node {
            at: scan.finished_at.clone(),
            facts: facts([
                ("path", Some(text(path))),
                ("line", line.map(Value::from)),
                ("role", step.map(|step| text(&step.role))),
                (
                    "note",
                    step.filter(|step| !step.note.is_empty())
                        .map(|step| text(&step.note)),
                ),
                ("commit", Some(text(&scan.commit_sha))),
            ]),
            ..node(
                place.clone(),
                "place",
                line.map_or_else(|| (*path).to_owned(), |line| format!("{path}:{line}")),
                Some(asset),
            )
        });
        let held = evidence(
            "nv_code_scan_findings",
            format!("{}/{}", scan.scan_id, one.finding_id),
            format!("{API}/scans/{}", scan.scan_id),
        );
        let relation = if nth == 0 { "shown_by" } else { "then" };
        g.edge(link(relation, [&before, &place], held, at));
        before = place;
    }
}

/// What was decided of it, the latest first: each until another took its
/// place, or until its day, where that has passed.
fn decisions(g: &mut Graph, asset: &str, [id, as_of]: [&str; 2], rows: &[Decision]) -> Vec<Moment> {
    let mut newer: Option<&str> = None;
    let mut moments = Vec::new();
    for one in rows {
        let node_id = format!("decision:{}", one.decision_id);
        let lapsed = one.expires_at.as_deref().filter(|day| *day <= as_of);
        let until = [newer, lapsed].into_iter().flatten().min();
        g.node(Node {
            state: Some(one.disposition.clone()),
            at: Some(one.decided_at.clone()),
            until: until.map(str::to_owned),
            facts: facts([
                ("reason", Some(text(&one.reason))),
                ("expiresAt", said(one.expires_at.as_ref())),
                ("byYou", Some(Value::from(one.by_you))),
            ]),
            ..node(
                node_id.clone(),
                "decision",
                one.disposition.clone(),
                Some(asset),
            )
        });
        let held = evidence(
            "nv_code_finding_decisions",
            one.decision_id.clone(),
            of_asset(asset, &format!("findings/{}/decisions", one.finding_id)),
        );
        let at = [Some(one.decided_at.as_str()), until];
        g.edge(link("decided", [id, &node_id], held, at));
        // Its record says what was decided, so the next decision's is not taken for it, however soon that came.
        moments.push(Moment {
            node: node_id,
            at: one.decided_at.clone(),
            until: None,
            stage: "triage",
            said: Some(one.disposition.clone()),
        });
        newer = Some(&one.decided_at);
    }
    moments
}

pub(super) async fn from(
    c: &mut sqlx::PgConnection,
    who: [&str; 2],
    asset: &str,
    id: &str,
) -> Result<Result<Investigation, Refused>, sqlx::Error> {
    let [workspace, principal] = who;
    // A repository of another workspace is refused before anything is read of it.
    let held = rows::repositories(c, workspace, &[asset.to_owned()]).await?;
    let Some(repository) = held.get(asset) else {
        return Ok(Err(Refused::Unknown));
    };
    let Some(stands) = stands(c, [workspace, asset], id).await? else {
        return Ok(Err(Refused::Unknown));
    };
    let as_of = rows::moment(c).await?;
    let most = usize::try_from(RESULTS).unwrap_or(usize::MAX);
    let mut results = rows::results(c, [workspace, asset], id).await?;
    let more = results.len() > most;
    results.truncate(most);
    let Some(last) = results.iter().find(|one| one.has) else {
        return Ok(Err(Refused::Unknown));
    };
    let Some(one) = rows::finding(c, [workspace, &last.scan_id], id).await? else {
        return Ok(Err(Refused::Unknown));
    };

    let mut g = Graph::default();
    nodes::repository(&mut g, repository, true);
    nodes::scans(&mut g, asset, &results, true);
    g.limit("results", None, [results.len(), most], more);
    let root = finding(&mut g, asset, &one, &stands, &results);
    places(&mut g, asset, &root, last, &one);

    let most = usize::try_from(DECISIONS).unwrap_or(usize::MAX);
    let mut decided = rows::decisions(c, [workspace, principal, asset], id).await?;
    let more = decided.len() > most;
    decided.truncate(most);
    g.limit("decisions", None, [decided.len(), most], more);
    let moments = decisions(&mut g, asset, [&root, &as_of], &decided);
    let events = rows::recorded(c, [workspace, principal, asset], &moments, Some(id)).await?;
    nodes::events(&mut g, asset, &events, DECIDED_WITH);

    let feed = feed_now(c).await?;
    let mut records = Vec::new();
    if !one.advisories.is_empty() {
        let ids: Vec<&str> = one.advisories.iter().map(|one| one.id.as_str()).collect();
        (records, _) = records_of(c, workspace, &ids, Some(asset)).await?;
    }
    for (cited, (known, _)) in one.advisories.iter().zip(records) {
        let node = nodes::advisory(&mut g, &cited.id, known.as_ref(), feed.as_ref());
        let held = evidence(
            "nv_code_scan_finding_advisories",
            format!("{}/{id}", last.scan_id),
            format!("{API}/scans/{}", last.scan_id),
        );
        // An earlier result may have had the finding without it.
        let at = [last.finished_at.as_deref(), None];
        g.edge(link("cites", [&root, &node], held, at));
    }
    if !one.advisories.is_empty() {
        g.unknown("advisory", "kept_as_it_is_now", None);
    }
    if let Ok(assurance) = assurance_view::read(c, who, Some(asset)).await? {
        let of = assurance.assets.iter().flat_map(|one| &one.claims);
        let ids: Vec<&str> = of.map(|one| one.claim_id.as_str()).collect();
        let written = rows::written(c, &ids).await?;
        for of in &assurance.assets {
            claims::of_results(&mut g, of, &results, &written);
        }
    }
    g.unknown("deployed", "no_collector", None);
    Ok(Ok(g.done(root, as_of)))
}
