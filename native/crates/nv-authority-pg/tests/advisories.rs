//! An inventory judged again by advisories (NX-7, ADR-125) against PostgreSQL:
//! what a changed feed says of code that did not change, what ends a judgement
//! and what may not, and what a feed that cannot be taken leaves as it was.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use nv_authority_pg::advisories::{Feed, Found, Judged, Known, KnownCount, Taken};
use nv_authority_pg::dependencies::Quotas;
use nv_manifests::advisory::Advisory;
use serde_json::Value;

mod common;

use common::scanned::{CORRELATION, States, World, advisory, day, fail};
use common::{Account, Failure, Outcome};

const QUOTAS: Quotas = Quotas {
    osv_query: 1,
    licence: 1,
    registry: 1,
};

/// A feed of that day, which states these.
fn feed(n: u32, records: &[Value]) -> Result<Feed, Failure> {
    Ok(Feed {
        name: "Synthetic feed".to_owned(),
        as_of: day(n),
        digest: format!("{n:064x}"),
        advisories: records
            .iter()
            .map(|record| Some((Advisory::read(record)?, record.to_string())))
            .collect::<Option<_>>()
            .ok_or("every record is an advisory")?,
    })
}

const fn new(changed: usize, older: i64) -> Taken {
    Taken::New { changed, older }
}

#[allow(clippy::unnecessary_wraps)] // as a judgement that was made is answered
const fn judged(begun: usize, ended: usize) -> Option<Judged> {
    Some(Judged { begun, ended })
}

impl World {
    async fn take(&self, feed: Feed) -> Result<Taken, Failure> {
        self.store.take_feed(feed).await.map_err(fail)
    }

    async fn judge(&self, asset: &str) -> Result<Option<Judged>, Failure> {
        self.store.judge(asset, CORRELATION).await.map_err(fail)
    }

    async fn due(&self) -> Result<Vec<String>, Failure> {
        let mut due = self.store.to_judge(100).await.map_err(fail)?;
        due.sort();
        Ok(due)
    }

    /// What its owner is told of the asset.
    async fn known(&self, who: &Account, asset: &str) -> Result<Known, Failure> {
        let read = self
            .store
            .dependencies(&who.principal, &who.workspace, asset, QUOTAS)
            .await;
        let known = read.map_err(fail)?.map_err(fail)?.known;
        known.ok_or_else(|| "a scan succeeded".into())
    }
}

/// Each as the tests compare it: advisory, version, state, why not known, and what brought or ended it.
fn told(found: &[Found]) -> Vec<String> {
    found
        .iter()
        .map(|one| {
            let mut parts = vec![one.advisory_id.as_str(), &one.version, &one.state];
            parts.extend(one.uncertain.as_deref());
            parts.push(one.ended_reason.as_deref().unwrap_or(&one.brought));
            if !one.stated {
                parts.push("unread");
            }
            parts.join(" ")
        })
        .collect()
}

/// The code of a repository is read once. Its assessment changes with every
/// change of what is known of its dependencies, and each change is said, with
/// what ended it, to its owner and to no one else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_known_changes_and_the_code_does_not() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [a, b] = [&hers, &his].map(|assets| assets.first().cloned().unwrap_or_default());
    let states: [States; 3] = [
        ("lodash", "4.17.20", "lock"),
        ("left-pad", "1.0.0", "range"),
        ("minimist", "1.2.5", "pin"),
    ];
    world.scan(&alice, &a, 1, true, &states).await?;
    world
        .scan(&bob, &b, 1, true, &[("chalk", "4.1.2", "lock")])
        .await?;
    assert_eq!(world.due().await?, Vec::<String>::new(), "no feed yet");
    assert_eq!(world.known(&alice, &a).await?.feed, None);

    let lodash = advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21");
    let second = feed(2, std::slice::from_ref(&lodash))?;
    assert_eq!(world.take(second).await?, new(1, 0));
    let mut both = vec![a.clone(), b.clone()];
    both.sort();
    assert_eq!(world.due().await?, both);
    assert_eq!(world.judge(&a).await?, judged(1, 0));
    assert_eq!(world.judge(&b).await?, judged(0, 0));
    assert_eq!(world.judge(&a).await?, None, "once for each state");
    let known = world.known(&alice, &a).await?;
    assert_eq!(
        told(&known.found),
        ["GHSA-1odash 4.17.20 affected inventory"]
    );
    let first = known.found.first().ok_or("one")?;
    assert_eq!(first.fixed.as_deref(), Some("4.17.21"));
    assert_eq!(first.aliases, ["CVE-GHSA-1odash"]);
    let by = known.judged.ok_or("judged")?;
    assert_eq!(
        (by.current, by.whole, by.components, by.found, by.kept),
        (true, true, 3, 1, 1)
    );
    assert_eq!(by.as_of, day(2));

    // More becomes known: of a version that is installed, and of a range that reaches one.
    let minimist = advisory("GHSA-minimist", 3, "minimist", "0", "1.2.6");
    let padding = advisory("GHSA-1eftpad", 3, "left-pad", "1.3.0", "1.3.1");
    let third = feed(3, &[lodash.clone(), minimist.clone(), padding])?;
    assert_eq!(world.take(third).await?, new(2, 0));
    let by = world.known(&alice, &a).await?.judged.ok_or("judged")?;
    assert!(!by.current);
    assert_eq!(world.judge(&a).await?, judged(2, 0));
    assert_eq!(
        told(&world.known(&alice, &a).await?.found),
        [
            "GHSA-1odash 4.17.20 affected inventory",
            "GHSA-minimist 1.2.5 affected advisory",
            "GHSA-1eftpad 1.0.0 possible declared advisory",
        ]
    );

    // One is corrected and one withdrawn. One the feed no longer holds stands, and so does one it states as it was before.
    let corrected = advisory("GHSA-1odash", 4, "lodash", "0", "4.17.20");
    let mut withdrawn = advisory("GHSA-minimist", 4, "minimist", "0", "1.2.6");
    if let Some(record) = withdrawn.as_object_mut() {
        record.insert("withdrawn".to_owned(), day(4).into());
    }
    let fourth = feed(4, &[corrected, withdrawn])?;
    assert_eq!(world.take(fourth).await?, new(2, 0));
    assert_eq!(world.judge(&a).await?, judged(0, 2));
    let known = world.known(&alice, &a).await?;
    let padded = ["GHSA-1eftpad 1.0.0 possible declared advisory"];
    assert_eq!(told(&known.found), padded);
    let mut ended = told(&known.ended);
    ended.sort();
    assert_eq!(
        ended,
        [
            "GHSA-1odash 4.17.20 affected corrected",
            "GHSA-minimist 1.2.5 affected withdrawn",
        ]
    );
    let fifth = feed(5, &[lodash, minimist])?;
    assert_eq!(world.take(fifth).await?, new(0, 2));
    assert_eq!(world.judge(&a).await?, judged(0, 0));
    assert_eq!(told(&world.known(&alice, &a).await?.found), padded);

    // What was judged of hers is not his to read, and nothing of it is counted as his.
    assert_eq!(world.judge(&b).await?, judged(0, 0));
    let known = world.known(&bob, &b).await?;
    assert!(known.found.is_empty() && known.ended.is_empty());
    let over = world
        .store
        .dependencies(&bob.principal, &bob.workspace, &a, QUOTAS)
        .await
        .map_err(fail)?;
    assert!(over.is_err(), "nor by its id");

    // Beside the findings: how many stand of each, and none said of what no feed judged.
    let read = world
        .store
        .findings(&alice.principal, &alice.workspace, None);
    let assessed = read.await.map_err(fail)?.map_err(fail)?.assets;
    let counted: Vec<_> = assessed.iter().map(|one| one.known).collect();
    let one = KnownCount {
        affected: 0,
        possible: 1,
    };
    assert_eq!(counted, [Some(one)]);

    // Each judgement that changed something is in the activity of its workspace, and no scan was made for it.
    let activity = async |who: &Account| {
        let read = world.store.activity(&who.principal, &who.workspace).await;
        let events = read.map_err(fail)?.map_err(fail)?.events;
        Ok::<_, Failure>(
            events
                .iter()
                .filter(|event| event.stage == "advisory")
                .filter_map(|event| {
                    let counts = event.advisories?;
                    Some((event.reason.clone(), counts.begun, counts.ended))
                })
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        activity(&alice).await?,
        [
            ("advisory_changed".to_owned(), 0, 2),
            ("advisory_changed".to_owned(), 2, 0),
            ("inventory_changed".to_owned(), 1, 0),
        ]
    );
    assert_eq!(activity(&bob).await?, []);
    let scans: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_code_scans")
        .fetch_one(&mut world.owner)
        .await?;
    assert_eq!(scans, 2);
    world.end().await
}

/// A scan that read everything ends what it no longer finds declared. One
/// that did not ends nothing: what is missing from it may only not have been
/// read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_whole_inventory_says_that_a_dependency_is_gone() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let records = [
        advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21"),
        advisory("GHSA-minimist", 1, "minimist", "0", "1.2.6"),
    ];
    let (lodash, minimist): (States, States) =
        (("lodash", "4.17.20", "lock"), ("minimist", "1.2.5", "lock"));
    world.scan(&alice, &a, 1, true, &[lodash, minimist]).await?;
    assert_eq!(world.take(feed(1, &records)?).await?, new(2, 0));
    assert_eq!(world.judge(&a).await?, judged(2, 0));

    world.scan(&alice, &a, 2, false, &[lodash]).await?;
    assert_eq!(world.judge(&a).await?, judged(0, 0));
    let known = world.known(&alice, &a).await?;
    assert_eq!(
        told(&known.found),
        [
            "GHSA-1odash 4.17.20 affected inventory",
            "GHSA-minimist 1.2.5 affected inventory unread",
        ]
    );
    let by = known.judged.ok_or("judged")?;
    assert_eq!((by.current, by.whole, by.found), (true, false, 1));

    // Read whole: one is upgraded past its fix, and the other no longer declared.
    let upgraded: States = ("lodash", "4.17.21", "lock");
    world.scan(&alice, &a, 3, true, &[upgraded]).await?;
    assert_eq!(world.judge(&a).await?, judged(0, 2));
    let known = world.known(&alice, &a).await?;
    assert_eq!(told(&known.found), Vec::<String>::new());
    let gone = |one: &Found| one.ended_reason.as_deref() == Some("not_declared");
    assert!(known.ended.len() == 2 && known.ended.iter().all(gone));
    world.end().await
}

/// A feed that is older, or dated ahead, or holds too much, changes nothing
/// but what is said of it; and a repository that cannot be judged keeps what
/// stood, and holds up no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_cannot_be_taken_or_judged_leaves_what_stood() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 2).await?;
    let [a, b] = [0, 1].map(|n| assets.get(n).cloned().unwrap_or_default());
    let lodash = [advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")];
    let states: [States; 1] = [("lodash", "4.17.20", "lock")];
    for asset in [&a, &b] {
        world.scan(&alice, asset, 1, true, &states).await?;
    }
    let missing = Some("feed_missing");
    world.store.feed_checked(missing).await.map_err(fail)?;
    let before = world.known(&alice, &a).await?.feed.ok_or("looked at")?;
    assert_eq!((before.name, before.problem.as_deref()), (None, missing));
    assert_eq!(world.take(feed(10, &lodash)?).await?, new(1, 0));
    assert_eq!(world.judge(&a).await?, judged(1, 0));

    let mut later = feed(11, &[advisory("GHSA-1odash", 9, "lodash", "0", "1.0.0")])?;
    later.as_of = "2126-12-11T00:00:00Z".to_owned();
    for (refused, why) in [(feed(9, &[])?, "feed_older"), (later, "feed_ahead")] {
        assert_eq!(world.take(refused).await?, Taken::Refused(why));
        let known = world.known(&alice, &a).await?;
        let stands = known.feed.ok_or("a feed")?;
        assert_eq!(stands.problem.as_deref(), Some(why));
        assert_eq!((stands.as_of, known.found.len()), (Some(day(10)), 1));
        assert!(known.judged.ok_or("judged")?.current);
    }
    assert_eq!(world.take(feed(10, &lodash)?).await?, Taken::Same);
    let stands = world.known(&alice, &a).await?.feed.ok_or("a feed")?;
    assert_eq!((stands.problem, stands.looked_at), (None, true));
    sqlx::raw_sql("UPDATE nv_advisory_feed SET checked_at = now() - interval '6 minutes'")
        .execute(&mut world.owner)
        .await?;
    let stands = world.known(&alice, &a).await?.feed.ok_or("a feed")?;
    assert!(!stands.looked_at, "no plane has the file any more");

    // As many as may be kept are there already.
    sqlx::query(
        "INSERT INTO nv_advisories(advisory_id, revision, modified, summary, aliases, record, taken_seq)
         SELECT 'FILL-' || n, repeat('0', 64), now(), '', '{}', '{}', 1 FROM generate_series(1, 19999) AS n",
    )
    .execute(&mut world.owner)
    .await?;
    let more = [advisory("GHSA-minimist", 1, "minimist", "0", "1.2.6")];
    let refused = Taken::Refused("feed_too_large");
    assert_eq!(world.take(feed(12, &more)?).await?, refused);

    // A record this build cannot read: the one repository is not judged, and the other is.
    let broken: [States; 1] = [("broken", "1.0.0", "lock")];
    world.scan(&alice, &a, 2, true, &broken).await?;
    sqlx::raw_sql("INSERT INTO nv_advisory_packages VALUES ('npm', 'broken', 'FILL-1')")
        .execute(&mut world.owner)
        .await?;
    let mut both = vec![a.clone(), b.clone()];
    both.sort();
    assert_eq!(world.due().await?, both);
    assert!(world.judge(&a).await.is_err());
    assert_eq!(world.judge(&b).await?, judged(1, 0));
    let known = world.known(&alice, &a).await?;
    assert_eq!(
        told(&known.found),
        ["GHSA-1odash 4.17.20 affected inventory"]
    );
    assert!(!known.judged.ok_or("judged")?.current);

    // One let go of is judged no more, and what was known of it stays.
    let (p, w) = (&alice.principal, &alice.workspace);
    world
        .store
        .deselect(p, w, &a, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(world.due().await?, Vec::<String>::new());
    world.end().await
}

/// Two planes over one database judge a repository once, and take a feed one
/// after the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_planes_judge_it_once() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let states: [States; 1] = [("lodash", "4.17.20", "lock")];
    world.scan(&alice, &a, 1, true, &states).await?;
    let lodash = [advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")];
    let (one, other) = tokio::join!(world.take(feed(2, &lodash)?), world.take(feed(2, &lodash)?));
    let mut taken = [one?, other?].map(|taken| taken == Taken::Same);
    taken.sort_unstable();
    assert_eq!(taken, [false, true]);
    let (one, other) = tokio::join!(world.judge(&a), world.judge(&a));
    let begun = |one: Option<Judged>| one.map_or(0, |one| one.begun);
    assert_eq!(begun(one?).max(begun(other?)), 1);
    assert_eq!(world.known(&alice, &a).await?.found.len(), 1);
    world.end().await
}
