//! The operator's file of advisories as the plane follows it (ADR-125),
//! against a real PostgreSQL: a file that changes, breaks and goes, a plane
//! started again, and one repository that cannot be judged among others.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::path::PathBuf;

use nv_control_plane::advisory_feed::{Seen, judge, look};
use serde_json::{Value, json};
use sqlx::Row;

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::scanned::{States, World, advisory, day};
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
    std::fs::remove_file(&path)?;
    look(&world.store, &path, &mut seen).await;
    assert_eq!(
        standing(&mut world).await?,
        (2, said("feed_missing"), Some(day(4)))
    );
    world.end().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_that_cannot_be_judged_is_left_for_a_while_and_holds_up_no_other() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 5).await?;
    let (fine, broken): (States, States) =
        (("lodash", "4.17.20", "lock"), ("broken", "1.0.0", "lock"));
    // The one that fails is asked for before the last, whichever order they come in.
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
    let mut seen = Seen::default();
    look(&world.store, &path, &mut seen).await;
    std::fs::remove_file(&path)?;
    let spoil = "UPDATE nv_advisories SET record = $1 WHERE advisory_id = 'GHSA-broken'";
    sqlx::query(spoil)
        .bind("{}")
        .execute(&mut world.owner)
        .await?;

    assert_eq!(judge(&world.store, &mut seen).await, 4);
    assert_eq!(judge(&world.store, &mut seen).await, 0);
    let [_, record] = &records;
    sqlx::query(spoil)
        .bind(record.to_string())
        .execute(&mut world.owner)
        .await?;
    assert_eq!(
        judge(&world.store, &mut seen).await,
        0,
        "not tried again at once"
    );
    // A plane started again remembers none of it.
    assert_eq!(judge(&world.store, &mut Seen::default()).await, 1);
    let found: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nv_asset_advisories WHERE ended_at IS NULL")
            .fetch_one(&mut world.owner)
            .await?;
    assert_eq!(found, 5);
    world.end().await
}
