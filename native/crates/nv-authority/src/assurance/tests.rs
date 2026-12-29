//! What may be said of a result, one change at a time and then in any mixture.

use proptest::prelude::*;

use super::{Because, Claim, Need, Now, Outcome, Source, State, Why, stand};

const DAY: i64 = 86_400_000_000;

/// A runtime somebody observed, whose advisories would be heard of.
const RUNTIME: Need<'static> = Need {
    version: Some("26.15.0"),
    since: Some("26.15.0"),
    watched: true,
    covered: true,
    named: &[],
};
/// A compiler nobody publishes advisories of here.
const COMPILER: Need<'static> = Need {
    version: Some("1.93.0"),
    since: Some("1.93.0"),
    watched: false,
    covered: false,
    named: &[],
};

const fn claim<'a>(outcome: Outcome, needs: &'a [Need<'a>]) -> Claim<'a> {
    Claim {
        outcome,
        of_advisories: false,
        unseen: false,
        left_out: false,
        needs,
        engine: [Some("3.0.0"), Some("e1")],
        waiver_blind: false,
        revision: Some("r1"),
        fresh_until: 30 * DAY,
    }
}

const NOW: Now<'static> = Now {
    at: DAY,
    access: true,
    engine: [Some("3.0.0"), Some("e1")],
    unsaid: false,
    head: Some("r1"),
    told: None,
    renamed: None,
    revoked: false,
    uncounted: false,
    source: Source::Current,
    checking: false,
};

fn said(claim: &Claim<'_>, now: &Now<'_>) -> (State, Vec<Why>) {
    let (state, because) = stand(claim, now);
    (state, because.into_iter().map(|one| one.why).collect())
}

#[test]
fn each_change_of_what_it_rests_on_makes_a_result_stale_or_unknown() {
    let need = |need: Need<'static>| [need];
    let affected = need(Need {
        named: &[true],
        ..RUNTIME
    });
    let possibly = need(Need {
        named: &[false],
        ..RUNTIME
    });
    let moved = need(Need {
        since: Some("26.15.1"),
        ..RUNTIME
    });
    let unseen = need(Need {
        version: None,
        since: None,
        ..RUNTIME
    });
    for (what, outcome, needs, state, why) in [
        ("nothing", Outcome::Pass, [RUNTIME], State::Current, vec![]),
        (
            "an advisory of the runtime",
            Outcome::Pass,
            affected.clone(),
            State::Stale,
            vec![Why::AdvisoryAffects],
        ),
        (
            "and a check that failed on it is no better known",
            Outcome::Fail,
            affected,
            State::Stale,
            vec![Why::AdvisoryAffects],
        ),
        (
            "one that may name it",
            Outcome::Pass,
            possibly,
            State::Unknown,
            vec![Why::AdvisoryMayAffect],
        ),
        (
            "another runtime since",
            Outcome::Pass,
            moved,
            State::Stale,
            vec![Why::ComponentChanged],
        ),
        (
            "a runtime nobody saw",
            Outcome::Pass,
            unseen,
            State::Unknown,
            vec![Why::NotObserved],
        ),
    ] {
        assert_eq!(said(&claim(outcome, &needs), &NOW), (state, why), "{what}");
    }
}

/// The digest is the same, and the scan said nothing of what the repository
/// waives: whatever it came to, and whether anybody says the rules or not.
#[test]
fn a_scan_that_said_nothing_of_what_is_waived_was_by_other_rules() {
    for outcome in [Outcome::Pass, Outcome::Fail, Outcome::Unknown] {
        let blind = Claim {
            waiver_blind: true,
            ..claim(outcome, &[])
        };
        for unsaid in [false, true] {
            let now = Now { unsaid, ..NOW };
            assert_eq!(
                said(&blind, &now),
                (State::Stale, vec![Why::EngineChanged]),
                "{outcome:?}, {unsaid}"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)] // a row for each change
fn each_change_around_a_result_makes_it_stale_or_unknown() {
    let runtime = [RUNTIME];
    let on_runtime = claim(Outcome::Pass, &runtime);
    for (what, now, state, why) in [
        (
            "other rules",
            Now {
                engine: [Some("3.0.0"), Some("e2")],
                ..NOW
            },
            State::Stale,
            vec![Why::EngineChanged],
        ),
        (
            "another engine, of whose rules nobody says which they are",
            Now {
                engine: [Some("3.0.1"), None],
                ..NOW
            },
            State::Stale,
            vec![Why::EngineChanged],
        ),
        (
            "the same rules, of which nobody says any more that they are in force",
            Now {
                unsaid: true,
                ..NOW
            },
            State::Unknown,
            vec![Why::RulesUnsaid],
        ),
        (
            "none that anybody ever said",
            Now {
                engine: [None, None],
                unsaid: true,
                ..NOW
            },
            State::Unknown,
            vec![Why::RulesUnsaid],
        ),
        (
            "other rules, and nobody since",
            Now {
                engine: [Some("3.0.0"), Some("e2")],
                unsaid: true,
                ..NOW
            },
            State::Stale,
            vec![Why::EngineChanged],
        ),
        (
            "a commit since",
            Now {
                head: Some("r2"),
                ..NOW
            },
            State::Stale,
            vec![Why::RevisionMoved],
        ),
        (
            "a push that nobody looked after yet",
            Now {
                told: Some("r2"),
                ..NOW
            },
            State::Unknown,
            vec![Why::PushTold],
        ),
        (
            "one that tells of the same commit",
            Now {
                told: Some("r1"),
                ..NOW
            },
            State::Current,
            vec![],
        ),
        (
            "another default branch, where nobody looked yet",
            Now {
                renamed: Some(["main", "develop"]),
                ..NOW
            },
            State::Unknown,
            vec![Why::BranchChanged],
        ),
        (
            "a policy revoked",
            Now {
                revoked: true,
                ..NOW
            },
            State::Stale,
            vec![Why::PolicyRevoked],
        ),
        (
            "a signature that counts no more",
            Now {
                uncounted: true,
                ..NOW
            },
            State::Unknown,
            vec![Why::SignatureUncounted],
        ),
        (
            "and a policy revoked as well, which is told first",
            Now {
                revoked: true,
                uncounted: true,
                ..NOW
            },
            State::Stale,
            vec![Why::PolicyRevoked, Why::SignatureUncounted],
        ),
        (
            "its last fresh moment",
            Now {
                at: 30 * DAY,
                ..NOW
            },
            State::Current,
            vec![],
        ),
        (
            "and the one after",
            Now {
                at: 30 * DAY + 1,
                ..NOW
            },
            State::Stale,
            vec![Why::Aged],
        ),
        (
            "a feed that is old",
            Now {
                source: Source::Old,
                ..NOW
            },
            State::Unknown,
            vec![Why::SourceOld],
        ),
        (
            "one nobody reads",
            Now {
                source: Source::Unread,
                ..NOW
            },
            State::Unknown,
            vec![Why::SourceUnread],
        ),
        (
            "none",
            Now {
                source: Source::Missing,
                ..NOW
            },
            State::Unknown,
            vec![Why::SourceMissing],
        ),
        (
            "access that ended, whatever else",
            Now {
                access: false,
                checking: true,
                revoked: true,
                ..NOW
            },
            State::Unknown,
            vec![Why::AccessEnded, Why::PolicyRevoked],
        ),
        (
            "a check under way",
            Now {
                head: Some("r2"),
                checking: true,
                ..NOW
            },
            State::Requalifying,
            vec![Why::RevisionMoved],
        ),
        (
            "one under way though nothing changed",
            Now {
                checking: true,
                ..NOW
            },
            State::Current,
            vec![],
        ),
        (
            "what is not known now is no change",
            Now {
                engine: [None, None],
                head: None,
                ..NOW
            },
            State::Current,
            vec![],
        ),
    ] {
        assert_eq!(said(&on_runtime, &now), (state, why), "{what}");
    }
    // What failed did, or could not say, by whatever rules; and what names no engine of ours is by none of them.
    let unsaid = Now {
        unsaid: true,
        ..NOW
    };
    let by_others = Claim {
        engine: [None, None],
        ..on_runtime.clone()
    };
    for claim in [
        claim(Outcome::Fail, &runtime),
        claim(Outcome::Unknown, &runtime),
        by_others,
    ] {
        assert_eq!(said(&claim, &unsaid), (State::Current, vec![]), "{claim:?}");
    }
    // Nor is what failed any better for whose word it was: only a pass needs the signature that it was taken by.
    let uncounted = Now {
        uncounted: true,
        ..NOW
    };
    for outcome in [Outcome::Fail, Outcome::Unknown] {
        assert_eq!(
            said(&claim(outcome, &runtime), &uncounted),
            (State::Current, vec![]),
            "{outcome:?}"
        );
    }
    // What no source is asked about does not wait for one.
    let old = Now {
        source: Source::Old,
        ..NOW
    };
    assert_eq!(
        said(&claim(Outcome::Pass, &[COMPILER]), &old),
        (State::Current, vec![])
    );
}

/// A claim about advisories is changed by what changes among them, and not by
/// what it said itself.
#[test]
fn a_claim_about_advisories_ends_with_what_it_said() {
    let named = |named| [Need { named, ..RUNTIME }];
    let (none, one, maybe) = (named(&[]), named(&[true]), named(&[false]));
    let about = |outcome, needs| Claim {
        of_advisories: true,
        ..claim(outcome, needs)
    };
    for (outcome, needs, state, why) in [
        (Outcome::Pass, &none, State::Current, vec![]),
        (
            Outcome::Pass,
            &one,
            State::Stale,
            vec![Why::AdvisoryAffects],
        ),
        (
            Outcome::Pass,
            &maybe,
            State::Unknown,
            vec![Why::AdvisoryMayAffect],
        ),
        (Outcome::Fail, &one, State::Current, vec![]),
        (Outcome::Fail, &none, State::Stale, vec![Why::AdvisoryGone]),
        (Outcome::Fail, &maybe, State::Stale, vec![Why::AdvisoryGone]),
        (Outcome::Unknown, &maybe, State::Current, vec![]),
        (
            Outcome::Unknown,
            &one,
            State::Stale,
            vec![Why::AdvisoryAffects],
        ),
        (
            Outcome::Unknown,
            &none,
            State::Stale,
            vec![Why::AdvisoryGone],
        ),
    ] {
        assert_eq!(
            said(&about(outcome, needs), &NOW),
            (state, why),
            "{outcome:?} {needs:?}"
        );
    }
    // Not all of it was seen: that is why it could not say, and no advisory that is not there is gone.
    for (needs, state, why) in [
        (&none, State::Current, vec![]),
        (&maybe, State::Current, vec![]),
        (&one, State::Stale, vec![Why::AdvisoryAffects]),
    ] {
        let part = Claim {
            unseen: true,
            ..about(Outcome::Unknown, needs)
        };
        assert_eq!(said(&part, &NOW), (state, why), "in part: {needs:?}");
    }
    // It rests on the source even where it names no package at all.
    let missing = Now {
        source: Source::Missing,
        ..NOW
    };
    assert_eq!(
        said(&about(Outcome::Pass, &[]), &missing),
        (State::Unknown, vec![Why::SourceMissing])
    );
    // What failed, or could not say, does not rest on silence: nobody reads the feed, and it is still so.
    for (outcome, needs) in [
        (Outcome::Fail, &one),
        (Outcome::Unknown, &maybe),
        (Outcome::Unknown, &one),
    ] {
        let stale = said(&about(outcome, needs), &NOW);
        assert_eq!(said(&about(outcome, needs), &missing), stale, "{outcome:?}");
        assert_eq!(
            said(&claim(outcome, &[RUNTIME]), &missing),
            (State::Current, vec![])
        );
    }
}

/// What an advisory said of one part is no less so because another part is
/// named by none, whichever of them is asked about first.
#[test]
fn a_failure_stands_while_any_advisory_says_it() {
    let named = Need {
        named: &[false, true],
        ..RUNTIME
    };
    for needs in [[named.clone(), RUNTIME], [RUNTIME, named]] {
        for (outcome, stands) in [
            (Outcome::Fail, (State::Current, vec![])),
            (
                Outcome::Pass,
                (
                    State::Stale,
                    vec![Why::AdvisoryAffects, Why::AdvisoryMayAffect],
                ),
            ),
        ] {
            let about = Claim {
                of_advisories: true,
                ..claim(outcome, &needs)
            };
            assert_eq!(said(&about, &NOW), stands);
        }
    }
}

/// A pass rests on silence only where the feed says that it would speak: what
/// it leaves out is not known, however well it is read. What failed did, and a
/// part that no advisory could be of rests on no feed.
#[test]
fn a_pass_does_not_rest_on_what_the_feed_leaves_out() {
    let left_out = Need {
        covered: false,
        ..RUNTIME
    };
    let unknown = (State::Unknown, vec![Why::NotCovered]);
    let current = (State::Current, vec![]);
    let needs = [COMPILER, left_out.clone(), RUNTIME];
    assert_eq!(said(&claim(Outcome::Pass, &needs), &NOW), unknown);
    let (_, because) = stand(&claim(Outcome::Pass, &needs), &NOW);
    let which: Vec<_> = because.iter().map(|one| one.need).collect();
    assert_eq!(which, [Some(1)], "and it says which part");
    for outcome in [Outcome::Fail, Outcome::Unknown] {
        assert_eq!(said(&claim(outcome, &needs), &NOW), current, "{outcome:?}");
    }
    let unseen = [Need {
        version: None,
        since: None,
        ..left_out.clone()
    }];
    let nobody_looked = (State::Unknown, vec![Why::NotObserved]);
    assert_eq!(said(&claim(Outcome::Pass, &unseen), &NOW), nobody_looked);

    // A claim about a whole inventory names what an advisory does, and nothing of what is left out.
    let about = |outcome, needs, left_out| Claim {
        of_advisories: true,
        left_out,
        ..claim(outcome, needs)
    };
    assert_eq!(said(&about(Outcome::Pass, &[], false), &NOW), current);
    assert_eq!(said(&about(Outcome::Pass, &[], true), &NOW), unknown);
    let named = [Need {
        named: &[true],
        ..RUNTIME
    }];
    assert_eq!(said(&about(Outcome::Fail, &named, true), &NOW), current);
    assert_eq!(
        said(&about(Outcome::Pass, &named, true), &NOW),
        (State::Stale, vec![Why::AdvisoryAffects, Why::NotCovered]),
        "what is known of the rest is told as well"
    );

    // Beside a feed that is old or not read, both are told; where there is none, that is the one reason.
    for (source, whys) in [
        (Source::Old, vec![Why::SourceOld, Why::NotCovered]),
        (Source::Unread, vec![Why::SourceUnread, Why::NotCovered]),
        (Source::Missing, vec![Why::SourceMissing]),
    ] {
        let now = Now { source, ..NOW };
        let says = (State::Unknown, whys);
        assert_eq!(said(&claim(Outcome::Pass, &needs), &now), says);
        assert_eq!(said(&about(Outcome::Pass, &[], true), &now), says);
    }
}

#[test]
fn a_reason_says_what_it_is_about() {
    let needs = [
        COMPILER,
        Need {
            named: &[false, true],
            ..RUNTIME
        },
    ];
    let (state, because) = stand(&claim(Outcome::Pass, &needs), &NOW);
    assert_eq!(state, State::Stale);
    let about = |why, named| Because {
        why,
        need: Some(1),
        named: Some(named),
    };
    assert_eq!(
        because,
        [
            about(Why::AdvisoryAffects, 1),
            about(Why::AdvisoryMayAffect, 0)
        ]
    );
    for code in ["pass", "fail", "unknown"] {
        assert_eq!(Outcome::from_code(code).map(Outcome::code), Some(code));
    }
    assert_eq!(Outcome::from_code("current"), None);
}

proptest! {
    /// In any mixture: a result stands exactly where nothing speaks against
    /// it, and none does while something it rests on is known to be affected,
    /// to have changed, or was never observed.
    #[test]
    fn nothing_that_speaks_against_a_result_leaves_it_standing(
        outcome in prop_oneof![Just(Outcome::Pass), Just(Outcome::Fail), Just(Outcome::Unknown)],
        (about, access, revoked, checking, renamed) in any::<(bool, bool, bool, bool, bool)>(),
        source in prop_oneof![Just(Source::Missing), Just(Source::Unread), Just(Source::Old), Just(Source::Current)],
        (engine, unsaid) in (prop::option::of("e[12]"), any::<bool>()),
        (head, told) in (prop::option::of("r[12]"), prop::option::of("r[12]")),
        at in 0..60_i64,
        (left_out, uncounted, waiver_blind) in any::<(bool, bool, bool)>(),
        needs in prop::collection::vec((prop::option::of("[12]"), prop::option::of("[12]"), any::<(bool, bool)>(), prop::collection::vec(any::<bool>(), 0..3)), 0..4),
    ) {
        let read: Vec<Need<'_>> = needs.iter()
            .map(|(version, since, (watched, covered), named)| Need { version: version.as_deref(), since: since.as_deref(), watched: *watched, covered: *covered, named })
            .collect();
        let claim = Claim { of_advisories: about, left_out: about && left_out, waiver_blind, ..claim(outcome, &read) };
        let now = Now { at: at.saturating_mul(DAY), access, engine: [Some("3.0.0"), engine.as_deref()], unsaid, head: head.as_deref(), told: told.as_deref(), renamed: renamed.then_some(["main", "develop"]), revoked, uncounted, source, checking };
        let (state, because) = stand(&claim, &now);
        prop_assert_eq!(state == State::Current, because.is_empty());
        prop_assert!(because.is_sorted());
        // The same facts in another order, the same answer.
        let turned: Vec<Vec<bool>> = needs.iter().rev().map(|(.., named)| named.iter().rev().copied().collect()).collect();
        let backwards: Vec<Need<'_>> = read.iter().rev().zip(&turned).map(|(need, named)| Need { named, ..need.clone() }).collect();
        let (whys, other) = (because.iter().map(|one| one.why).collect::<Vec<_>>(), Claim { needs: &backwards, ..claim.clone() });
        prop_assert_eq!(said(&other, &now), (state, whys));
        let changed = waiver_blind || engine.is_some_and(|e| e != "e1") || head.is_some_and(|r| r != "r1") || told.is_some_and(|r| r != "r1")
            || read.iter().any(|need| need.version.is_none() || need.since.is_some_and(|since| Some(since) != need.version));
        let named = outcome == Outcome::Pass && read.iter().any(|need| !need.named.is_empty());
        let [unsaid, uncounted] = [unsaid, uncounted].map(|so| so && outcome == Outcome::Pass);
        let unheard = outcome == Outcome::Pass && (claim.left_out || read.iter().any(|need| need.watched && need.version.is_some() && !need.covered));
        prop_assert!(state != State::Current || (access && !revoked && !renamed && at <= 30 && !changed && !named && !unsaid && !uncounted && !unheard));
        prop_assert!(state != State::Requalifying || (checking && access));
    }
}
