//! The round in which the plane asks about earlier results again (ADR-127),
//! against a real PostgreSQL: one repository that cannot be asked about, among
//! others that can.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use nv_authority_pg::assurance::Record;
use nv_control_plane::advisory_feed::{Seen, look};
use nv_control_plane::assurance::{Failed, round};
use serde_json::{Value, json};

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::scanned::{World, advisory, fail};
use common::{Account, Failure, Outcome, unique};

/// A check that passed and rests on this package alone.
fn record(package: &str, observed_at: &str) -> Value {
    json!({
        "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": null,
        "observedAt": observed_at, "policy": { "id": "release-gate", "version": 1 },
        "components": [{ "layer": "installed", "kind": "npm", "name": package, "version": "1.0.0", "foundIn": "a synthetic build" }],
        "claims": [{
            "key": "tests", "title": "Synthetic: the tests pass", "scope": "All of them.", "outcome": "pass",
            "engine": { "name": "node", "version": "26.15.1", "digest": null }, "freshDays": 30,
            "restsOn": [{ "layer": "installed", "kind": "npm", "name": package }],
        }],
    })
}

/// Whether the repository was asked about with everything as it is now, and how its one claim is said to stand.
async fn said(
    world: &World,
    who: &Account,
    asset: &str,
) -> Result<(bool, Option<String>), Failure> {
    let read = world
        .store
        .assurance(&who.principal, &who.workspace, Some(asset));
    let read = read.await.map_err(fail)?.map_err(fail)?;
    let of = read.assets.into_iter().next().ok_or("one repository")?;
    let claim = of.claims.into_iter().next().ok_or("one claim")?;
    Ok((of.asked, claim.state))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_that_cannot_be_asked_about_is_left_longer_each_time_and_holds_up_no_other() -> Outcome
{
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 3).await?;
    // The one that fails is asked for before every other.
    let mut ordered = assets.clone();
    ordered.sort();
    let [broken, others @ ..] = ordered.as_slice() else {
        return Err("three repositories".into());
    };
    let observed_at: String = sqlx::query_scalar(
        "SELECT to_char((now() - interval '1 hour') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
    )
    .fetch_one(&mut world.owner)
    .await?;
    let path: PathBuf = std::env::temp_dir().join(format!("nv-assured-{}.json", unique()));
    let records = [advisory("GHSA-broken", 1, "broken", "0", "0.9.0")];
    let feed = json!({ "feed": "Synthetic feed", "asOf": observed_at, "advisories": records });
    std::fs::write(&path, feed.to_string())?;
    look(&world.store, &path, &mut Seen::default()).await;
    std::fs::remove_file(&path)?;
    let spoil = "UPDATE nv_advisories SET record = $1";
    let [record_of_it] = &records;
    sqlx::query(spoil)
        .bind("{}")
        .execute(&mut world.owner)
        .await?;
    for asset in &assets {
        let package = if asset == broken { "broken" } else { "fine" };
        let record = Record::read(&record(package, &observed_at))?;
        let (p, w) = (&alice.principal, &alice.workspace);
        let taken =
            world
                .store
                .take_record(p, w, asset, record, "00000000-0000-4000-8000-0000000000c1");
        taken.await.map_err(fail)?.map_err(fail)?;
    }

    let mut failed = Failed::new();
    let times = |failed: &Failed| failed.get(broken).map(|(_, times)| *times);
    assert!(!round(&world.store, &mut failed).await);
    assert_eq!((failed.len(), times(&failed)), (1, Some(1)));
    let current = Some("current".to_owned());
    for asset in others {
        let stands = said(&world, &alice, asset).await?;
        assert_eq!(stands.1, current, "the others were asked about");
    }
    assert_eq!(said(&world, &alice, broken).await?, (false, None));

    // Not again at once; after a minute, and then only after two.
    round(&world.store, &mut failed).await;
    assert_eq!(times(&failed), Some(1));
    let ago = |seconds: u64| {
        let then = Instant::now().checked_sub(Duration::from_secs(seconds));
        then.ok_or("a machine that has run for minutes")
    };
    failed.insert(broken.clone(), (ago(61)?, 1));
    round(&world.store, &mut failed).await;
    assert_eq!(times(&failed), Some(2));
    failed.insert(broken.clone(), (ago(61)?, 2));
    round(&world.store, &mut failed).await;
    assert_eq!(times(&failed), Some(2));

    // Mended, it is asked about when its time has come, and is no longer among them.
    sqlx::query(spoil)
        .bind(record_of_it.to_string())
        .execute(&mut world.owner)
        .await?;
    failed.insert(broken.clone(), (ago(121)?, 2));
    round(&world.store, &mut failed).await;
    assert!(failed.is_empty());
    assert_eq!(said(&world, &alice, broken).await?.1, current);
    world.end().await
}
