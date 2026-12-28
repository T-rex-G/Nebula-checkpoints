//! The operator's file of advisories as the plane follows it (ADR-125),
//! against a real PostgreSQL: a file that changes, breaks and goes, a plane
//! started again, and one repository that cannot be judged among others.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use nv_control_plane::advisory_feed::{Round, Seen, judge, look};
use serde_json::{Value, json};
use sqlx::Row;

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::scanned::{States, World, advisory, day, fail};
use common::{Outcome, unique};

fn feed(n: u32, records: &[Value]) -> String {
    json!({ "feed": "Synthetic feed", "asOf": day(n), "advisories": records }).to_string()
}

/// How reading the file goes, and the day of what was last taken of it.
async fn standing(world: &mut World) -> Result<(i64, Option<String>, Option<String>), sqlx::Error> {
    let row = sqlx::query("SELECT seq, problem, to_char(as_of AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS as_of FROM nv_advisory_feed")
        .fetch_one(&mut world.owner)
        .await?;
    Ok((
        row.try_get("seq")?,
        row.try_get("problem")?,
        row.try_get("as_of")?,
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_is_taken_once_and_what_is_wrong_with_it_is_said_until_it_is_mended() -> Outcome {
    let mut world = World::new().await?;
    let path: PathBuf = std::env::temp_dir().join(format!("nv-feed-{}.json", unique()));
    let said = |problem: &str| Some(problem.to_owned());
    let mut seen = Seen::default();
    look(&world.store, &path, &mut seen).await;
    assert_eq!(standing(&mut world).await?, (0, said("feed_missing"), None));

    let one = [advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")];
    std::fs::write(&path, feed(2, &one))?;
    // Looked at twice, and by a plane started again: it is taken once.
    look(&world.store, &path, &mut seen).await;
    look(&world.store, &path, &mut seen).await;
    look(&world.store, &path, &mut Seen::default()).await;
    assert_eq!(standing(&mut world).await?, (1, None, Some(day(2))));

    for (text, problem) in [
        ("{".to_owned(), "feed_unreadable"),
        (feed(3, &[json!({})]), "feed_unreadable"),
        (feed(1, &one), "feed_older"),
        (" ".repeat((8 << 20) + 1), "feed_too_large"),
    ] {
        std::fs::write(&path, text)?;
        for _ in 0..2 {
            look(&world.store, &path, &mut seen).await;
            assert_eq!(
                standing(&mut world).await?,
                (1, said(problem), Some(day(2))),
                "and is still so at the next look"
            );
        }
    }
    std::fs::write(&path, feed(2, &one))?;
    look(&world.store, &path, &mut seen).await;
    assert_eq!(standing(&mut world).await?, (1, None, Some(day(2))));
    std::fs::write(&path, feed(4, &one))?;
    look(&world.store, &path, &mut seen).await;
    assert_eq!(standing(&mut world).await?, (2, None, Some(day(4))));

    // One that is only ahead of its time is taken when that has come, without another change to it.
    let soon: String = sqlx::query_scalar(
        "SELECT to_char((clock_timestamp() + interval '5 minutes 3 seconds') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
    )
    .fetch_one(&mut world.owner)
    .await?;
    let ahead = json!({ "feed": "Synthetic feed", "asOf": soon, "advisories": one });
    std::fs::write(&path, ahead.to_string())?;
    look(&world.store, &path, &mut seen).await;
    let early = (2, said("feed_ahead"), Some(day(4)));
    assert_eq!(standing(&mut world).await?, early);
    tokio::time::sleep(Duration::from_secs(4)).await;
    look(&world.store, &path, &mut seen).await;
    let taken = Some(soon);
    assert_eq!(standing(&mut world).await?, (3, None, taken.clone()));

    std::fs::remove_file(&path)?;
    look(&world.store, &path, &mut seen).await;
    assert_eq!(
        standing(&mut world).await?,
        (3, said("feed_missing"), taken)
    );
    world.end().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_that_cannot_be_judged_is_left_for_a_while_and_holds_up_no_other() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 5).await?;
    let (fine, broken): (States<'_>, States<'_>) =
        (("lodash", "4.17.20", "lock"), ("broken", "1.0.0", "lock"));
    // The one that fails is asked for before every other.
    let mut ordered = assets.clone();
    ordered.sort();
    let first = ordered.first().cloned().unwrap_or_default();
    for asset in &assets {
        let states = [if *asset == first { broken } else { fine }];
        world.scan(&alice, asset, 1, true, &states).await?;
    }
    let path: PathBuf = std::env::temp_dir().join(format!("nv-feed-{}.json", unique()));
    let records = [
        advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21"),
        advisory("GHSA-broken", 1, "broken", "0", "1.0.1"),
    ];
    std::fs::write(&path, feed(2, &records))?;
    // Asked for one at a time, so that the one that fails is all there is at first.
    let minute = Duration::from_secs(60);
    let mut seen = Seen::paced(1, minute, minute);
    look(&world.store, &path, &mut seen).await;
    std::fs::remove_file(&path)?;
    let spoil = "UPDATE nv_advisories SET record = $1 WHERE advisory_id = 'GHSA-broken'";
    sqlx::query(spoil)
        .bind("{}")
        .execute(&mut world.owner)
        .await?;

    // A round whose time is up leaves the rest for after the next look at the file.
    let mut late = Seen::paced(100, minute, Duration::ZERO);
    let nothing_yet = Round {
        judged: 0,
        more: true,
    };
    assert_eq!(judge(&world.store, &mut late).await, nothing_yet);
    let mut judged = Vec::new();
    loop {
        let round = judge(&world.store, &mut seen).await;
        judged.push(round.judged);
        if !round.more {
            break;
        }
    }
    assert_eq!(
        judged,
        [0, 1, 1, 1, 1, 0],
        "one round after another, without a pause"
    );
    let [none, one] = [0, 1].map(|judged| Round {
        judged,
        more: false,
    });
    let mut soon = Seen::paced(100, Duration::ZERO, minute);
    assert_eq!(judge(&world.store, &mut soon).await, none);
    // Each time that it fails it is left for twice as long: by the second time what was wrong is over, and it still waits.
    let two = Duration::from_secs(2);
    let mut slow = Seen::paced(100, two, minute);
    assert_eq!(judge(&world.store, &mut slow).await, none);
    tokio::time::sleep(two).await;
    assert_eq!(judge(&world.store, &mut slow).await, none);
    tokio::time::sleep(two).await;
    let [_, record] = &records;
    sqlx::query(spoil)
        .bind(record.to_string())
        .execute(&mut world.owner)
        .await?;
    assert_eq!(
        judge(&world.store, &mut seen).await,
        none,
        "left for a while"
    );
    assert_eq!(
        judge(&world.store, &mut slow).await,
        none,
        "and for longer after the second time"
    );
    assert_eq!(judge(&world.store, &mut soon).await, one, "and then tried");
    let found: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nv_asset_advisories WHERE ended_at IS NULL")
            .fetch_one(&mut world.owner)
            .await?;
    assert_eq!(found, 5);
    world.end().await
}

/// One owner's repositories that cannot be judged, however many and however
/// often they are tried, keep nobody else's from being judged by a new feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_owners_many_that_cannot_be_judged_keep_no_other_waiting() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let broken: States<'_> = ("broken", "1.0.0", "lock");
    for asset in &hers {
        world.scan(&alice, asset, 1, true, &[broken]).await?;
    }
    for asset in &his {
        let lodash = ("lodash", "4.17.20", "lock");
        world.scan(&bob, asset, 1, true, &[lodash]).await?;
    }
    let path: PathBuf = std::env::temp_dir().join(format!("nv-feed-{}.json", unique()));
    let records = [
        advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21"),
        advisory("GHSA-broken", 1, "broken", "0", "1.0.1"),
    ];
    std::fs::write(&path, feed(2, &records))?;
    let minute = Duration::from_secs(60);
    let mut seen = Seen::paced(100, minute, minute);
    look(&world.store, &path, &mut seen).await;
    let spoil = "UPDATE nv_advisories SET record = '{}' WHERE advisory_id = 'GHSA-broken'";
    sqlx::query(spoil).execute(&mut world.owner).await?;
    // Hers were never judged from here on, and his was.
    let one = Round {
        judged: 1,
        more: false,
    };
    assert_eq!(judge(&world.store, &mut seen).await, one);

    // A new feed has all of them be due. Fewer are asked for at once than she has, and hers are tried again at once.
    std::fs::write(&path, feed(3, &records))?;
    let mut soon = Seen::paced(2, Duration::ZERO, minute);
    look(&world.store, &path, &mut soon).await;
    std::fs::remove_file(&path)?;
    let mut judged = 0;
    for _ in 0..3 {
        judged += judge(&world.store, &mut soon).await.judged;
    }
    assert_eq!(judged, 1, "his has its turn beside hers");

    // Hers are tried by a new feed at once, however long they were left: it may be one by which they can be judged.
    let again = judge(&world.store, &mut seen).await;
    assert_eq!(again.judged, 0, "left for a while");
    std::fs::write(&path, feed(4, &records))?;
    sqlx::query("UPDATE nv_advisories SET record = $1 WHERE advisory_id = 'GHSA-broken'")
        .bind(records.last().map(Value::to_string))
        .execute(&mut world.owner)
        .await?;
    look(&world.store, &path, &mut seen).await;
    std::fs::remove_file(&path)?;
    assert_eq!(judge(&world.store, &mut seen).await.judged, 4);
    world.end().await
}

/// The form that says where a file is from, as the plane takes it: what it was
/// made from and what it covers are kept with it, a wider one of the same
/// snapshot is a newer one, and one of the first form after it says neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_file_says_that_it_covers_is_kept_until_another_says_otherwise() -> Outcome {
    let mut world = World::new().await?;
    let path: PathBuf = std::env::temp_dir().join(format!("nv-feed-{}.json", unique()));
    let list = world.store.packages(100).await.map_err(fail)?.list;
    let of = |made: &str, packages: &[&str]| {
        let packages: HashMap<_, _> = packages.iter().map(|name| (name, 0)).collect();
        let snapshot = json!({ "ecosystem": "npm", "asOf": day(2), "sha256": "a".repeat(64), "bytes": 1, "records": 1, "leftOut": 0,
                               "index": "c".repeat(64), "complete": true, "absent": 0 });
        json!({
            "schema": "nebulavisory.advisory-feed/3", "feed": "Synthetic feed", "asOf": day(2), "madeAt": made, "list": list,
            "sources": [{ "id": "osv", "without": [], "snapshots": [snapshot], "covers": [{ "ecosystem": "npm", "packages": packages }],
                          "partly": [], "advisories": [] }],
        })
        .to_string()
    };
    let of_no_list = |text: &str| -> Result<String, serde_json::Error> {
        let mut feed: Value = serde_json::from_str(text)?;
        if let Some(own) = feed.get_mut("list") {
            *own = "00000000-0000-4000-8000-000000000000".into();
        }
        Ok(feed.to_string())
    };
    let says = "SELECT concat_ws(' ', f.source, h.snapshots #>> '{0,snapshots,0,ecosystem}', (SELECT string_agg(name, ',' ORDER BY name) FROM nv_advisory_coverage))
                  FROM nv_advisory_feed f JOIN nv_advisory_feed_history h USING (seq)";
    let mut seen = Seen::default();
    for (text, taken, problem, said) in [
        (
            of("2026-12-02T01:00:00Z", &["Lodash"]),
            1,
            None,
            "osv npm lodash",
        ),
        // Made later of the same snapshot, for more packages.
        (
            of("2026-12-02T02:00:00Z", &["minimist", "lodash"]),
            2,
            None,
            "osv npm lodash,minimist",
        ),
        (
            of("2026-12-02T01:30:00Z", &["chalk"]),
            2,
            Some("feed_older"),
            "osv npm lodash,minimist",
        ),
        (
            of("2026-12-02T02:00:00Z", &["chalk"]),
            2,
            Some("feed_same_date"),
            "osv npm lodash,minimist",
        ),
        (
            of("yesterday", &["chalk"]),
            2,
            Some("feed_unreadable"),
            "osv npm lodash,minimist",
        ),
        // Of a list that this deployment did not give out, or not to anybody who is here still.
        (
            of_no_list(&of("2026-12-02T03:00:00Z", &["chalk"]))?,
            2,
            Some("feed_unknown_list"),
            "osv npm lodash,minimist",
        ),
        (feed(3, &[]), 3, None, ""),
    ] {
        std::fs::write(&path, text)?;
        look(&world.store, &path, &mut seen).await;
        let now = standing(&mut world).await?;
        assert_eq!((now.0, now.1.as_deref()), (taken, problem));
        let kept: String = sqlx::query_scalar(says).fetch_one(&mut world.owner).await?;
        assert_eq!(kept, said);
    }
    std::fs::remove_file(&path)?;
    world.end().await
}
