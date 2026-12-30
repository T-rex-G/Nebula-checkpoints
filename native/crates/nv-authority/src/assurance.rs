//! Whether an earlier result still stands (NX-7, ADR-127).
//!
//! A check that passed said so of one build, on one day, by one engine, and
//! resting on things that can change: the runtime it ran on, the source it
//! read, the rules it was held to, what was known of its dependencies. This
//! decides, from facts read in one snapshot, what may be said of that result
//! now, and why. What the check came to is never changed: a pass whose runtime
//! is since known to be affected passed, and is not to be relied on.
//!
//! The answer depends on the facts alone, and not on the order in which they
//! came: the same facts give the same answer. What is not known is said to be
//! not known, and never that it holds.

/// What a check came to when it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    /// It could not say, and no reading of it since makes it a pass.
    Unknown,
}

impl Outcome {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        [Self::Pass, Self::Fail, Self::Unknown]
            .into_iter()
            .find(|one| one.code() == code)
    }
}

/// One thing a result rests on: a component at the version it was observed at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Need<'a> {
    /// The version when the check was made. None: nobody observed it.
    pub version: Option<&'a str>,
    /// The version the newest observation gives it, where there is one.
    pub since: Option<&'a str>,
    /// Whether an advisory of its kind would be heard of here.
    pub watched: bool,
    /// Whether the feed says that it holds every advisory of it. A part that is
    /// watched and not covered is one that nobody would hear of.
    pub covered: bool,
    /// The advisories that name that version, and whether each does for certain.
    pub named: &'a [bool],
}

/// What was claimed, as it was recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own
pub struct Claim<'a> {
    pub outcome: Outcome,
    /// Whether the claim is that no advisory names what it rests on. Then an
    /// advisory is what a failure of it says, and one that goes ends it.
    pub of_advisories: bool,
    /// Whether part of what it is about was not seen when it was made. That is
    /// then why it could not say, whatever an advisory said beside it.
    pub unseen: bool,
    /// Whether the feed does not say that it covers all of what the claim is
    /// about, where that is every package of an inventory. Its needs are then
    /// only those that an advisory names.
    pub left_out: bool,
    pub needs: &'a [Need<'a>],
    /// The version of the engine that made it and the digest of its rules, each
    /// where the claim names it.
    pub engine: [Option<&'a str>; 2],
    /// Whether it is by a scan that said nothing of what the repository waives.
    /// Those in force list it: its rules are others, whatever their digest.
    pub waiver_blind: bool,
    /// The commit it is of, where it is about the head of a branch.
    pub revision: Option<&'a str>,
    /// Until when it is fresh, in microseconds since the epoch.
    pub fresh_until: i64,
}

/// Where the word on advisories comes from, as it is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Nobody gave this deployment one.
    Missing,
    /// There is one, and nobody looks at it any more.
    Unread,
    /// It is read, and is older than it may be.
    Old,
    Current,
}

/// What is so now.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own
pub struct Now<'a> {
    /// In microseconds since the epoch.
    pub at: i64,
    /// Whether the workspace may still read the asset.
    pub access: bool,
    /// The version in force and the digest of its rules, each where it is known.
    pub engine: [Option<&'a str>; 2],
    /// Whether nobody goes on saying that those are in force, or ever did.
    pub unsaid: bool,
    /// Where the branch is, where it is known.
    pub head: Option<&'a str>,
    /// Where a push that nobody looked after yet says that it went since.
    pub told: Option<&'a str>,
    /// The branch that was looked at and the default one by now, where that is another.
    pub renamed: Option<[&'a str; 2]>,
    /// Whether the policy the check was made under was revoked.
    pub revoked: bool,
    /// Whether it was taken by a signature that does not count now.
    pub uncounted: bool,
    pub source: Source,
    /// Whether the same check is under way again.
    pub checking: bool,
}

/// Why a result does not stand as it is, the gravest first: the order is the
/// one they are told in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Why {
    /// The workspace's access to the asset ended: nothing can be said of it.
    AccessEnded,
    /// An advisory names a version it rests on.
    AdvisoryAffects,
    /// Something it rests on has another version since.
    ComponentChanged,
    /// The branch moved on.
    RevisionMoved,
    /// Other rules are in force.
    EngineChanged,
    /// The policy it was made under was revoked.
    PolicyRevoked,
    /// The signature that it was taken by does not count now.
    SignatureUncounted,
    /// The advisory that made it fail does not name the version any more.
    AdvisoryGone,
    /// It is older than it is fresh.
    Aged,
    /// A push says that the branch moved on, and nobody has looked yet.
    PushTold,
    /// The default branch is another one now, and nobody has looked there yet.
    BranchChanged,
    /// An advisory may name a version it rests on, and that is not known.
    AdvisoryMayAffect,
    /// Nobody observed something it rests on.
    NotObserved,
    /// Nobody says by which rules a scan is made now.
    RulesUnsaid,
    SourceMissing,
    SourceUnread,
    SourceOld,
    /// The feed does not say that it covers something it rests on.
    NotCovered,
}

impl Why {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::AccessEnded => "access_ended",
            Self::AdvisoryAffects => "advisory_affects",
            Self::ComponentChanged => "component_changed",
            Self::RevisionMoved => "revision_moved",
            Self::EngineChanged => "engine_changed",
            Self::PolicyRevoked => "policy_revoked",
            Self::SignatureUncounted => "signature_uncounted",
            Self::AdvisoryGone => "advisory_gone",
            Self::Aged => "aged",
            Self::PushTold => "push_told",
            Self::BranchChanged => "branch_changed",
            Self::AdvisoryMayAffect => "advisory_may_affect",
            Self::NotObserved => "not_observed",
            Self::RulesUnsaid => "rules_unsaid",
            Self::SourceMissing => "source_missing",
            Self::SourceUnread => "source_unread",
            Self::SourceOld => "source_old",
            Self::NotCovered => "not_covered",
        }
    }

    /// Whether something it rests on is known to have changed. Otherwise it is
    /// only not known whether anything has.
    const fn changed(self) -> bool {
        matches!(
            self,
            Self::AdvisoryAffects
                | Self::ComponentChanged
                | Self::RevisionMoved
                | Self::EngineChanged
                | Self::PolicyRevoked
                | Self::AdvisoryGone
                | Self::Aged
        )
    }
}

/// What may be said of a result now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Nothing it rests on is known to have changed: what it came to stands.
    Current,
    /// Something has: it is to be checked again before it is relied on.
    Stale,
    /// It is being checked again.
    Requalifying,
    /// Whether anything has cannot be said.
    Unknown,
}

impl State {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Stale => "stale",
            Self::Requalifying => "requalifying",
            Self::Unknown => "unknown",
        }
    }
}

/// One reason, and what it is about: the place of the need among the claim's,
/// and of the advisory among those that name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Because {
    pub why: Why,
    pub need: Option<usize>,
    pub named: Option<usize>,
}

const fn of(why: Why) -> Because {
    Because {
        why,
        need: None,
        named: None,
    }
}

/// Whether both are known, and are not the same.
#[must_use]
pub fn differs(then: Option<&str>, now: Option<&str>) -> bool {
    then.zip(now).is_some_and(|(then, now)| then != now)
}

/// What the needs of a claim say of it, and whether an advisory still says
/// what made it fail, or left it unsure.
fn by_needs(claim: &Claim<'_>) -> Vec<Because> {
    // What the check itself said of advisories is no change of it.
    let failed = claim.of_advisories && claim.outcome == Outcome::Fail;
    let unsure = claim.of_advisories && claim.outcome == Outcome::Unknown;
    let (mut because, mut certain, mut possible) = (Vec::new(), false, false);
    for (place, need) in claim.needs.iter().enumerate() {
        let mut say = |why, named| {
            because.push(Because {
                why,
                need: Some(place),
                named,
            });
        };
        if need.version.is_none() {
            say(Why::NotObserved, None);
        }
        if differs(need.version, need.since) {
            say(Why::ComponentChanged, None);
        }
        for (nth, for_certain) in need.named.iter().enumerate() {
            certain |= *for_certain;
            possible |= !*for_certain;
            if *for_certain && !failed {
                say(Why::AdvisoryAffects, Some(nth));
            } else if !*for_certain && !failed && !unsure {
                say(Why::AdvisoryMayAffect, Some(nth));
            }
        }
    }
    if (failed && !certain) || (unsure && !claim.unseen && !certain && !possible) {
        because.push(of(Why::AdvisoryGone));
    }
    because
}

/// Whether an advisory of its version would be heard of, were there a feed that covers it.
const fn watched(need: &Need<'_>) -> bool {
    need.watched && need.version.is_some()
}

/// What of a claim the feed does not say that it covers: each such need, and
/// a claim about every package of an inventory once, for all that is left out.
fn uncovered(claim: &Claim<'_>) -> impl Iterator<Item = Because> {
    let needs = claim.needs.iter().enumerate();
    needs
        .filter(|(_, need)| watched(need) && !need.covered)
        .map(|(place, _)| Because {
            need: Some(place),
            ..of(Why::NotCovered)
        })
        .chain(claim.left_out.then_some(of(Why::NotCovered)))
}

/// What may be said of `claim` now, and every reason, the gravest first.
#[must_use]
pub fn stand(claim: &Claim<'_>, now: &Now<'_>) -> (State, Vec<Because>) {
    // A pass alone rests on what no advisory says, and silence says something
    // only where somebody listens. What failed did, whoever reads the feed since.
    let listens =
        claim.outcome == Outcome::Pass && (claim.of_advisories || claim.needs.iter().any(watched));
    // So it is with rules: a pass by some rests on somebody saying that they are in force. Where others are, that is what is told.
    let mut rules = claim.engine.into_iter().zip(now.engine);
    let other_rules = claim.waiver_blind || rules.any(|(then, now)| differs(then, now));
    let by_rules = claim.outcome == Outcome::Pass && claim.engine.iter().any(Option::is_some);
    // And with whose word it is: a pass was taken because of who signed it. What failed did, whoever says so.
    let by_nobody = claim.outcome == Outcome::Pass && now.uncounted;
    let mut because = by_needs(claim);
    because.extend(
        [
            (Why::AccessEnded, !now.access),
            (Why::RevisionMoved, differs(claim.revision, now.head)),
            // A push is its sender's word and no look at the branch: it leaves open where that is.
            (Why::PushTold, differs(claim.revision, now.told)),
            (
                Why::BranchChanged,
                claim.revision.is_some() && now.renamed.is_some(),
            ),
            (Why::EngineChanged, other_rules),
            (Why::RulesUnsaid, by_rules && now.unsaid && !other_rules),
            (Why::PolicyRevoked, now.revoked),
            (Why::SignatureUncounted, by_nobody),
            (Why::Aged, now.at > claim.fresh_until),
            (Why::SourceMissing, listens && now.source == Source::Missing),
            (Why::SourceUnread, listens && now.source == Source::Unread),
            (Why::SourceOld, listens && now.source == Source::Old),
        ]
        .into_iter()
        .filter(|(_, so)| *so)
        .map(|(why, _)| of(why)),
    );
    // A feed is silent as well of what it does not hold. Where there is none, that is what is told.
    if listens && now.source != Source::Missing {
        because.extend(uncovered(claim));
    }
    because.sort_unstable();
    let state = if because.is_empty() {
        State::Current
    } else if !now.access {
        State::Unknown
    } else if now.checking {
        State::Requalifying
    } else if because.iter().any(|one| one.why.changed()) {
        State::Stale
    } else {
        State::Unknown
    };
    (state, because)
}

#[cfg(test)]
mod tests;
