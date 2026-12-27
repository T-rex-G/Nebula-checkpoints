//! What was claimed of a repository, and what became of it: which earlier
//! results an advisory put in doubt, with every change of whether they stand,
//! and which it never touched.
//!
//! Whether it touched one is what the claim's own reasons say, and nothing
//! else: a claim that rests on a version which the advisory names is not said
//! to be in doubt before the service has asked about it.

use std::collections::{BTreeSet, HashMap};

use serde_json::Value;

use super::nodes::said;
use super::rows::{MatchRow, ScanRow, subject};
use super::{Advised, CLAIMS, Graph, Moment, Node, link, node, of_asset};
use crate::assurance::{Assured, Change, ClaimView, DEPENDENCIES, PACKAGES, Part};
use crate::assurance_view::MOST_CHANGES;
use crate::relationships::{Evidence, evidence, facts, text};

/// The most of what a claim rests on that is told beside it.
const RESTS_ON: usize = 12;

/// How an advisory is joined to a claim, by the claim's own reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Touch {
    /// A reason that it has now names it.
    Now,
    /// An earlier one did, or one that it had when another took its place.
    Before,
    /// It is about all of a scan's packages at once, and no reason names it.
    Unsaid,
    /// No reason ever named it.
    Never,
}

impl Touch {
    const fn code(self) -> &'static str {
        match self {
            Self::Now => "now",
            Self::Before => "before",
            Self::Unsaid => "unsaid",
            Self::Never => "never",
        }
    }
}

/// The reasons of these that name the advisory.
fn naming<'a>(because: &'a Value, advisory: &'a str) -> impl Iterator<Item = &'a Value> {
    because
        .as_array()
        .into_iter()
        .flatten()
        .filter(move |one| one.get("advisory").and_then(Value::as_str) == Some(advisory))
}

fn names(because: &Value, advisory: &str) -> bool {
    naming(because, advisory).next().is_some()
}

fn touch(claim: &ClaimView, advisory: &str) -> Touch {
    if names(&claim.because, advisory) && claim.replaced_by.is_none() {
        return Touch::Now;
    }
    let before = |one: &Change| names(&one.because, advisory);
    if names(&claim.because, advisory) || claim.changes.iter().any(before) {
        return Touch::Before;
    }
    if [DEPENDENCIES, PACKAGES].contains(&claim.key.as_str()) {
        Touch::Unsaid
    } else {
        Touch::Never
    }
}

/// Whether a claim is told of: every one that nothing took the place of, and
/// of the others those that the advisory had put in doubt.
pub(super) fn is_told(claim: &ClaimView, advisory: &str) -> bool {
    claim.replaced_by.is_none() || touch(claim, advisory) == Touch::Before
}

fn held(claim: &ClaimView, asset: &str) -> Evidence {
    evidence(
        "nv_assurance_claims",
        claim.claim_id.clone(),
        of_asset(asset, "assurance"),
    )
}

/// What it rests on, as its record names it: the version there, and in which layer.
fn rests_on(parts: &[Part]) -> Option<Value> {
    let more = parts.len().saturating_sub(RESTS_ON);
    let mut told: Vec<String> = parts
        .iter()
        .take(RESTS_ON)
        .map(|one| {
            let version = one.version.as_deref().unwrap_or("not observed");
            format!("{} {version} ({})", one.name, one.layer)
        })
        .collect();
    if more > 0 {
        told.push(format!("and {more} more"));
    }
    (!told.is_empty()).then(|| Value::from(told.join(", ")))
}

/// A claim, from when it was written on, and what it was made from; and where
/// an advisory was asked about, whether that touched it.
fn claim(
    g: &mut Graph,
    asset: &str,
    one: &ClaimView,
    touched: Option<Touch>,
    written: &HashMap<String, String>,
) {
    let id = format!("claim:{}", one.claim_id);
    let record = one.evidence.record.as_ref();
    let made = written.get(&one.claim_id).unwrap_or(&one.observed_at);
    let until = one.changes.iter().find(|one| one.state == "replaced");
    let until = until.map(|one| one.at.clone());
    let at = [Some(made.as_str()), until.as_deref()];
    g.node(Node {
        state: Some(one.state.clone().unwrap_or_else(|| "unasked".to_owned())),
        at: Some(made.clone()),
        until: until.clone(),
        facts: facts([
            ("key", Some(text(&one.key))),
            ("scope", Some(text(&one.scope))),
            ("outcome", Some(text(&one.outcome))),
            ("engine", Some(text(&one.engine))),
            ("engineVersion", said(one.engine_version.as_ref())),
            ("observedAt", Some(text(&one.observed_at))),
            ("freshUntil", Some(text(&one.fresh_until))),
            ("stated", Some(Value::from(record.is_some()))),
            ("since", said(one.since.as_ref())),
            ("restsOn", rests_on(&one.rests_on)),
            ("touched", touched.map(|touched| text(touched.code()))),
        ]),
        ..node(id.clone(), "claim", one.title.clone(), Some(asset))
    });
    let repository = format!("repository:{asset}");
    g.edge(link("claimed", [&repository, &id], held(one, asset), at));
    if let Some(scan) = &one.evidence.scan_id {
        let from = format!("scan:{scan}");
        g.edge(link("made_from", [&id, &from], held(one, asset), at));
    }
    let Some(record) = record else {
        return;
    };
    let from = format!("record:{}", record.record_id);
    let policy = format!("{} {}", record.policy_id, record.policy_version);
    g.node(Node {
        at: Some(record.submitted_at.clone()),
        facts: facts([
            ("digest", Some(text(&record.digest))),
            ("artifact", said(record.artifact.as_ref())),
            ("policy", Some(Value::from(policy))),
            ("byYou", Some(Value::from(record.by_you))),
        ]),
        ..node(from.clone(), "record", record.name.clone(), Some(asset))
    });
    let held = evidence(
        "nv_assurance_records",
        record.record_id.clone(),
        of_asset(asset, "assurance"),
    );
    g.edge(link("made_from", [&id, &from], held, at));
}

/// The part of a record that a reason is about, which the claim rests on and
/// the advisory names: from when it was first put in doubt by it until a later
/// answer does not name it.
fn part(
    g: &mut Graph,
    [asset, advisory]: [&str; 2],
    one: &ClaimView,
    reason: &Value,
    at: [Option<&str>; 2],
) {
    let of = |key: &str| reason.get(key).and_then(Value::as_str);
    let (Some(record), Some(layer), Some(kind), Some(name)) =
        (&one.evidence.record, of("layer"), of("kind"), of("name"))
    else {
        return;
    };
    let id = format!("part:{}/{layer}/{kind}/{name}", record.record_id);
    let version = of("then");
    let rests = one
        .rests_on
        .iter()
        .find(|part| [&part.layer, &part.kind, &part.name] == [layer, kind, name]);
    g.node(Node {
        at: Some(record.submitted_at.clone()),
        facts: facts([
            ("layer", Some(text(layer))),
            ("ecosystem", Some(text(kind))),
            ("name", Some(text(name))),
            ("version", version.map(text)),
            ("foundIn", rests.map(|part| text(&part.found_in))),
        ]),
        ..node(
            id.clone(),
            "part",
            version.map_or_else(|| name.to_owned(), |version| format!("{name}@{version}")),
            Some(asset),
        )
    });
    let path = || of_asset(asset, "assurance");
    let key = format!("{}/{layer}/{kind}/{name}", record.record_id);
    let of = format!("record:{}", record.record_id);
    let submitted = [Some(record.submitted_at.as_str()), None];
    let held = evidence("nv_assurance_components", key, path());
    g.edge(link("part_of", [&id, &of], held, submitted));
    let claim = format!("claim:{}", one.claim_id);
    let key = format!("{}/{layer}/{kind}/{name}", one.claim_id);
    let held = evidence("nv_assurance_needs", key, path());
    g.edge(link("rests_on", [&claim, &id], held, submitted));
    let held = evidence("nv_assurance_changes", one.claim_id.clone(), path());
    g.edge(link("names", [advisory, &id], held, at));
}

/// Every answer to whether the claim stands, the first that is kept first:
/// what was said, from when until when, why, and whether the advisory is among
/// the reasons.
fn standings(
    g: &mut Graph,
    asset: &str,
    advised: &Advised<'_>,
    one: &ClaimView,
    matches: &[&MatchRow],
) -> Vec<Moment> {
    let changes: Vec<&Change> = one.changes.iter().rev().collect();
    let claim = format!("claim:{}", one.claim_id);
    let mut before: Option<String> = None;
    let mut moments = Vec::new();
    for (nth, change) in changes.iter().enumerate() {
        let id = format!("standing:{}/{}", one.claim_id, change.seq);
        let rest = changes.get(nth.saturating_add(1)..).unwrap_or_default();
        let until = rest.first().map(|next| next.at.as_str());
        let at = [Some(change.at.as_str()), until];
        let isolated = names(&change.because, advised.id);
        let why: BTreeSet<&str> = change
            .because
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|one| one.get("why").and_then(Value::as_str))
            .collect();
        let why: Vec<&str> = why.into_iter().collect();
        g.node(Node {
            state: Some(change.state.clone()),
            at: Some(change.at.clone()),
            until: until.map(str::to_owned),
            facts: facts([
                ("claim", Some(text(&one.title))),
                ("outcome", Some(text(&one.outcome))),
                (
                    "because",
                    (!why.is_empty()).then(|| Value::from(why.join(" "))),
                ),
                ("namesIt", Some(Value::from(isolated))),
                ("seq", Some(Value::from(change.seq))),
            ]),
            ..node(id.clone(), "standing", change.state.clone(), Some(asset))
        });
        let held = || {
            evidence(
                "nv_assurance_changes",
                format!("{}/{}", one.claim_id, change.seq),
                of_asset(asset, "assurance"),
            )
        };
        let from = before.as_deref();
        let relation = from.map_or("became", |_| "followed_by");
        g.edge(link(relation, [from.unwrap_or(&claim), &id], held(), at));
        if isolated {
            g.edge(link("because", [&id, advised.node], held(), at));
            // What it is about: until the first later answer that does not name the advisory.
            let ended = rest
                .iter()
                .find(|next| !names(&next.because, advised.id))
                .map(|next| next.at.as_str());
            for reason in naming(&change.because, advised.id) {
                let at = [Some(change.at.as_str()), ended];
                part(g, [asset, advised.node], one, reason, at);
                rests_on_version(g, asset, one, reason, matches, at);
            }
        }
        moments.push(Moment {
            node: id.clone(),
            at: change.at.clone(),
            until: until.map(str::to_owned),
            stage: "assurance",
        });
        before = Some(id);
    }
    moments
}

/// A scan's claim rests on all of its packages; its reason says which of them
/// the advisory names, and that one is here already.
fn rests_on_version(
    g: &mut Graph,
    asset: &str,
    one: &ClaimView,
    reason: &Value,
    matches: &[&MatchRow],
    at: [Option<&str>; 2],
) {
    let of = |key: &str| reason.get(key).and_then(Value::as_str);
    if one.evidence.scan_id.is_none() {
        return;
    }
    let (Some(kind), Some(name), Some(version)) = (of("kind"), of("name"), of("then")) else {
        return;
    };
    let named = subject(kind, name, version);
    for version in matches.iter().filter(|one| one.subject() == named) {
        let ends = [format!("claim:{}", one.claim_id), version.node()];
        let ends = [ends[0].as_str(), ends[1].as_str()];
        g.edge(link("rests_on", ends, held(one, asset), at));
    }
}

/// What was claimed from these results of a repository.
pub(super) fn of_results(
    g: &mut Graph,
    of: &Assured,
    results: &[ScanRow],
    written: &HashMap<String, String>,
) {
    let asset = of.asset_id.as_str();
    let made: Vec<&ClaimView> = of
        .claims
        .iter()
        .filter(|one| {
            let scan = one.evidence.scan_id.as_ref();
            scan.is_some_and(|scan| results.iter().any(|result| result.scan_id == *scan))
        })
        .collect();
    for one in made.iter().take(CLAIMS) {
        claim(g, asset, one, None, written);
    }
    let told = made.len().min(CLAIMS);
    let more = made.len() > told || of.truncated;
    g.limit("claims", told, CLAIMS, more);
    if made.is_empty() {
        g.unknown("claims", "none", Some(asset));
    }
}

/// The claims of a repository, those that the advisory touched first and with
/// what became of them; and the moments at which that was written.
pub(super) fn told(
    g: &mut Graph,
    of: &Assured,
    advised: &Advised<'_>,
    matches: &[&MatchRow],
    written: &HashMap<String, String>,
) -> Vec<Moment> {
    let asset = of.asset_id.as_str();
    let mut claims: Vec<(Touch, &ClaimView)> = of
        .claims
        .iter()
        .filter(|one| is_told(one, advised.id))
        .map(|one| (touch(one, advised.id), one))
        .collect();
    claims.sort_by_key(|(touched, _)| *touched);
    let more = claims.len() > CLAIMS;
    claims.truncate(CLAIMS);
    g.limit("claims", claims.len(), CLAIMS, more || of.truncated);
    if claims.is_empty() {
        g.unknown("claims", "none", Some(asset));
    }
    if !of.asked {
        g.unknown("claims", "not_asked", Some(asset));
    }
    if of.uncompared {
        g.unknown("claims", "not_compared", Some(asset));
    }
    for (touched, one) in &claims {
        claim(g, asset, one, Some(*touched), written);
    }
    let most = usize::try_from(MOST_CHANGES).unwrap_or(usize::MAX);
    let mut moments = Vec::new();
    for (touched, one) in &claims {
        if let Some(newer) = &one.replaced_by {
            let ends = [format!("claim:{}", one.claim_id), format!("claim:{newer}")];
            let at = one.changes.iter().find(|one| one.state == "replaced");
            let at = [at.map(|one| one.at.as_str()), None];
            let ends = [ends[0].as_str(), ends[1].as_str()];
            g.edge(link("replaced_by", ends, held(one, asset), at));
        }
        if *touched <= Touch::Before {
            moments.extend(standings(g, asset, advised, one, matches));
            let earlier = one.changes.last().is_some_and(|first| first.seq > 1);
            g.limit("standings", one.changes.len(), most, earlier);
        }
    }
    moments
}
