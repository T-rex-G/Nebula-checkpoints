//! What was claimed of a repository, and what became of it: which earlier
//! results an advisory put in doubt, with every change of whether they stand,
//! and which it never touched.
//!
//! Whether it touched one is what the claim's own reasons say, and nothing
//! else: a claim that rests on a version which the advisory names is not said
//! to be in doubt before the service has asked about it.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;

use super::nodes::said;
use super::rows::{MatchRow, ScanRow, subject};
use super::{
    Advised, CLAIMS, Edge, Graph, Moment, Node, SPELLED_WITH, again, link, node, of_asset,
};
use crate::assurance::{Assured, Change, ClaimView, DEPENDENCIES, PACKAGES, Part};
use crate::assurance_view::MOST_CHANGES;
use crate::relationships::{Basis, Evidence, evidence, facts, text};

/// The most of what a claim rests on that is told beside it.
const RESTS_ON: usize = 12;
/// The reason of an advisory that may name a part and is not known to.
const MAY: &str = "advisory_may_affect";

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

/// Whether one of these reasons has the advisory name what `reason` has it name.
fn says_so(because: &Value, advisory: &str, reason: &Value) -> bool {
    let of =
        |one: &Value| ["why", "layer", "kind", "name", "then"].map(|key| one.get(key).cloned());
    naming(because, advisory).any(|one| of(one) == of(reason))
}

/// How the advisory touched a claim. `doubted` are those that any answer ever
/// put in doubt by it: only the latest answers of a claim are told, and one of
/// before those counts as well.
fn touch(claim: &ClaimView, doubted: &HashSet<String>, advisory: &str) -> Touch {
    if names(&claim.because, advisory) && claim.replaced_by.is_none() {
        return Touch::Now;
    }
    if doubted.contains(&claim.claim_id) {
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
pub(super) fn is_told(claim: &ClaimView, doubted: &HashSet<String>) -> bool {
    claim.replaced_by.is_none() || doubted.contains(&claim.claim_id)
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
    // Only while another has its place: it may have that again.
    let last = one.changes.first().filter(|one| one.state == "replaced");
    let until = last.map(|one| one.at.clone());
    let signed = record.and_then(|record| record.signature.as_ref());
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
            ("signer", signed.map(|signed| text(&signed.signer))),
            ("signature", signed.map(|signed| text(&signed.standing))),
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
            ("signer", signed.map(|signed| text(&signed.signer))),
            ("signature", signed.map(|signed| text(&signed.standing))),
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

/// A claim that no advisory is asked about.
pub(super) fn by_itself(
    g: &mut Graph,
    asset: &str,
    one: &ClaimView,
    written: &HashMap<String, String>,
) {
    claim(g, asset, one, None, written);
}

/// The advisories that the answers about a claim name among their reasons, those
/// of the latest answers first, each once; and what each has it that they name.
pub(super) fn behind(one: &ClaimView) -> (Vec<&str>, HashSet<String>) {
    let mut ids: Vec<&str> = Vec::new();
    let mut subjects = HashSet::new();
    for reason in one
        .changes
        .iter()
        .filter_map(|change| change.because.as_array())
        .flatten()
    {
        let of = |key: &str| reason.get(key).and_then(Value::as_str);
        let Some(id) = of("advisory") else {
            continue;
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
        if let (Some(kind), Some(name), Some(version)) = (of("kind"), of("name"), of("then")) {
            subjects.insert(subject(kind, name, version));
        }
    }
    (ids, subjects)
}

/// One time that an advisory was among a claim's reasons for one part: the
/// answer that said so first, when that was, and when a later one did not.
struct Period<'a> {
    reason: &'a Value,
    seq: i32,
    at: &'a str,
    until: Option<&'a str>,
}

impl Period<'_> {
    fn of(&self, key: &str) -> Option<&str> {
        self.reason.get(key).and_then(Value::as_str)
    }

    /// The answer that says so.
    fn held(&self, claim: &ClaimView, asset: &str) -> Evidence {
        evidence(
            "nv_assurance_changes",
            format!("{}/{}", claim.claim_id, self.seq),
            of_asset(asset, "assurance"),
        )
    }
}

/// The part of a record that a reason is about, which the claim rests on and
/// the advisory names, or may name, for that time.
fn part(g: &mut Graph, [asset, advisory]: [&str; 2], one: &ClaimView, period: &Period<'_>) {
    let (Some(record), Some(layer), Some(kind), Some(name)) = (
        &one.evidence.record,
        period.of("layer"),
        period.of("kind"),
        period.of("name"),
    ) else {
        return;
    };
    let id = format!("part:{}/{layer}/{kind}/{name}", record.record_id);
    let version = period.of("then");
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
    let relation = if period.of("why") == Some(MAY) {
        "may_name"
    } else {
        "names"
    };
    let at = [Some(period.at), period.until];
    let edge = link(relation, [advisory, &id], period.held(one, asset), at);
    g.edge(again(edge, period.seq));
}

/// Every answer to whether the claim stands, the first that is kept first:
/// what was said, from when until when, why, and which of these advisories are
/// among the reasons. Where one advisory is asked about, each says whether it
/// is.
pub(super) fn standings(
    g: &mut Graph,
    asset: &str,
    advised: &[Advised<'_>],
    one: &ClaimView,
    matches: &[&MatchRow],
    asked: bool,
) -> Vec<Moment> {
    let changes: Vec<&Change> = one.changes.iter().rev().collect();
    let claim = format!("claim:{}", one.claim_id);
    let mut before: Option<(String, &Change)> = None;
    let mut moments = Vec::new();
    for (nth, change) in changes.iter().enumerate() {
        let id = format!("standing:{}/{}", one.claim_id, change.seq);
        let rest = changes.get(nth.saturating_add(1)..).unwrap_or_default();
        let until = rest.first().map(|next| next.at.as_str());
        let at = [Some(change.at.as_str()), until];
        let named = |one: &&Advised<'_>| names(&change.because, one.id);
        let isolated = advised.iter().any(|one| named(&one));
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
                ("namesIt", asked.then(|| Value::from(isolated))),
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
        let from = before.as_ref().map(|(from, _)| from.as_str());
        let relation = from.map_or("became", |_| "followed_by");
        g.edge(link(relation, [from.unwrap_or(&claim), &id], held(), at));
        for by in advised.iter().filter(named) {
            g.edge(link("because", [&id, by.node], held(), at));
            for reason in naming(&change.because, by.id) {
                let says = |other: &Change| says_so(&other.because, by.id, reason);
                // Told once, by the answer that said so first, until the first later one that does not.
                if before.as_ref().is_some_and(|(_, last)| says(last)) {
                    continue;
                }
                let period = Period {
                    reason,
                    seq: change.seq,
                    at: &change.at,
                    until: rest
                        .iter()
                        .find(|next| !says(next))
                        .map(|next| next.at.as_str()),
                };
                part(g, [asset, by.node], one, &period);
                rests_on_version(g, asset, one, &period, matches);
            }
        }
        moments.push(Moment {
            node: id.clone(),
            at: change.at.clone(),
            until: until.map(str::to_owned),
            stage: "assurance",
            said: None,
        });
        before = Some((id, change));
    }
    moments
}

/// A scan's claim rests on all of its packages; its reason says which of them
/// the advisory names, and the version that it named at that time is here
/// already. The reason names no record of it: that it is this one is a rule.
fn rests_on_version(
    g: &mut Graph,
    asset: &str,
    one: &ClaimView,
    period: &Period<'_>,
    matches: &[&MatchRow],
) {
    if one.evidence.scan_id.is_none() {
        return;
    }
    let (Some(kind), Some(name), Some(version)) =
        (period.of("kind"), period.of("name"), period.of("then"))
    else {
        return;
    };
    let named = subject(kind, name, version);
    let then = |one: &&&MatchRow| {
        let ended = one.ended_at.as_deref();
        period.until.is_none_or(|until| one.since.as_str() <= until)
            && ended.is_none_or(|ended| ended >= period.at)
    };
    let of = matches.iter().filter(|one| one.subject() == named);
    for version in of.filter(then) {
        let claim = format!("claim:{}", one.claim_id);
        let at = [Some(period.at), period.until];
        let ends = [claim.as_str(), &version.node()];
        let rests = link("rests_on", ends, period.held(one, asset), at);
        g.edge(Edge {
            basis: Basis::Inferred,
            rule: Some(SPELLED_WITH),
            ..again(rests, period.seq)
        });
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
        by_itself(g, asset, one, written);
    }
    let told = made.len().min(CLAIMS);
    let more = made.len() > told || of.truncated;
    g.limit("claims", Some(asset), [told, CLAIMS], more);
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
    doubted: &HashSet<String>,
    matches: &[&MatchRow],
    written: &HashMap<String, String>,
) -> Vec<Moment> {
    let asset = of.asset_id.as_str();
    let mut claims: Vec<(Touch, &ClaimView)> = of
        .claims
        .iter()
        .filter(|one| is_told(one, doubted))
        .map(|one| (touch(one, doubted, advised.id), one))
        .collect();
    claims.sort_by_key(|(touched, _)| *touched);
    let more = claims.len() > CLAIMS || of.truncated;
    claims.truncate(CLAIMS);
    g.limit("claims", Some(asset), [claims.len(), CLAIMS], more);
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
    let mut moments = Vec::new();
    for (touched, one) in &claims {
        replaced(g, asset, one);
        if *touched <= Touch::Before {
            let advised = std::slice::from_ref(advised);
            moments.extend(standings(g, asset, advised, one, matches, true));
            answers(g, asset, one);
        }
    }
    moments
}

/// The bound of a claim's answers. Each has a first one: where that is not
/// told, no more is than what is.
pub(super) fn answers(g: &mut Graph, asset: &str, one: &ClaimView) {
    let most = usize::try_from(MOST_CHANGES).unwrap_or(usize::MAX);
    let earlier = one.changes.last().is_none_or(|first| first.seq > 1);
    let told = [one.changes.len(), most];
    g.limit("standings", Some(asset), told, earlier);
}

/// The claim that took the place of this one, where both are here.
pub(super) fn replaced(g: &mut Graph, asset: &str, one: &ClaimView) {
    let Some(newer) = &one.replaced_by else {
        return;
    };
    let ends = [format!("claim:{}", one.claim_id), format!("claim:{newer}")];
    let at = one.changes.iter().find(|one| one.state == "replaced");
    let at = [at.map(|one| one.at.as_str()), None];
    let held = evidence(
        "nv_assurance_standings",
        one.claim_id.clone(),
        of_asset(asset, "assurance"),
    );
    g.edge(link("replaced_by", [&ends[0], &ends[1]], held, at));
}
