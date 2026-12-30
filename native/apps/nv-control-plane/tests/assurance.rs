//! The round in which the plane asks about earlier results again (ADR-127),
//! against a real PostgreSQL: one repository that cannot be asked about, among
//! others that can.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nv_authority_pg::assurance::Record;
use nv_control_plane::advisory_feed::{Seen, look};
use nv_control_plane::assurance::{Failed, attend, round};
use serde_json::{Value, json};

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::scanned::{World, advisory, fail};
use common::{ASSET_WRITES, Account, Failure, Outcome, unique};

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

/// The loop as a plane runs it: it says its own rules, and then asks about
/// what is due by them, with nobody calling for either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plane_that_runs_says_its_rules_and_asks_about_what_is_due() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let asset = assets.first().ok_or("a repository")?;
    let record = Record::read(&record("fine", "2026-12-20T10:00:00Z"))?;
    let (p, w) = (&alice.principal, &alice.workspace);
    let correlation = "00000000-0000-4000-8000-0000000000c1";
    let taken = world.store.take_record(p, w, asset, record, correlation);
    taken.await.map_err(fail)?.map_err(fail)?;
    let (store, pin) = (world.store.clone(), "e".repeat(64));
    let plane = {
        let pin = pin.clone();
        tokio::spawn(async move { attend(&store, Some(&pin)).await })
    };
    let begun = Instant::now();
    while !said(&world, &alice, asset).await?.0 {
        assert!(
            begun.elapsed() < Duration::from_secs(20),
            "nobody asked about it"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    plane.abort();
    let rules: (String, Option<String>) =
        sqlx::query_as("SELECT engine_version, ruleset_digest FROM nv_assurance_rules")
            .fetch_one(&mut world.owner)
            .await?;
    assert_eq!(rules, ("3.0.0".to_owned(), Some(pin)));
    world.end().await
}

/// The service itself, started with no worker's secret: it takes no scan, and
/// says the rules its deployment names all the same. Were it to say that any
/// are in force, what others passed by would stand again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plane_that_takes_no_workers_says_the_rules_it_was_given() -> Outcome {
    let mut world = World::new().await?;
    let sessions = world.scratch.reader().await?;
    let assets = world.scratch.role(&ASSET_WRITES).await?;
    let made = Command::new("openssl")
        .args(["genrsa", "-traditional", "2048"])
        .stderr(Stdio::null())
        .output()?;
    let folder = std::env::temp_dir().join(format!("nv-plane-{}", unique()));
    std::fs::create_dir(&folder)?;
    let file = |name: &str, holds: &[u8]| {
        let path = folder.join(name);
        std::fs::write(&path, holds)?;
        Ok::<_, Failure>(path)
    };
    let secret = file("secret", b"a synthetic secret of a test, long enough")?;
    let key = file("key", &made.stdout)?;
    let pin = "e".repeat(64);
    let nobody = "http://127.0.0.1:9";
    let mut plane = Command::new(env!("CARGO_BIN_EXE_nv-control-plane"))
        .env_clear()
        .envs([
            ("NV_NATIVE_LISTEN", "127.0.0.1:0"),
            ("NV_NATIVE_AUTHORITY_DATABASE_URL", sessions.as_str()),
            ("NV_NATIVE_ASSETS_DATABASE_URL", assets.as_str()),
            ("NV_GITHUB_APP_ID", "42"),
            ("NV_GITHUB_APP_SLUG", "nebulavisory-dev"),
            ("NV_GITHUB_CLIENT_ID", "Iv1synthetic"),
            ("NV_GITHUB_ALLOW_LOOPBACK_HTTP", "1"),
            ("NV_GITHUB_API_BASE", nobody),
            ("NV_GITHUB_WEB_BASE", nobody),
            ("NV_PUBLIC_ORIGIN", nobody),
            ("NV_SCAN_RULESET_DIGEST", pin.as_str()),
        ])
        .env("NV_GITHUB_CLIENT_SECRET_FILE", &secret)
        .env("NV_GITHUB_WEBHOOK_SECRET_FILE", &secret)
        .env("NV_GITHUB_PRIVATE_KEY_FILE", &key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let begun = Instant::now();
    let said = loop {
        let row: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT engine_version, ruleset_digest FROM nv_assurance_rules")
                .fetch_optional(&mut world.owner)
                .await?;
        if row.is_some() || begun.elapsed() > Duration::from_secs(20) {
            break row;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    plane.kill()?;
    plane.wait()?;
    std::fs::remove_file(&secret)?;
    std::fs::remove_file(&key)?;
    std::fs::remove_dir(&folder)?;
    assert_eq!(said, Some(("3.0.0".to_owned(), Some(pin))));
    world.end().await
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
    // It covers every package of npm: a result does not rest on one that says nothing of its parts.
    let snapshot = json!({ "ecosystem": "npm", "asOf": observed_at, "sha256": "a".repeat(64), "bytes": 1, "records": 1, "leftOut": 0,
                           "index": "c".repeat(64), "complete": true, "absent": 0 });
    let feed = json!({
        "schema": "nebulavisory.advisory-feed/3", "feed": "Synthetic feed", "asOf": observed_at, "madeAt": observed_at,
        "sources": [{ "id": "made", "without": [], "snapshots": [snapshot], "covers": [{ "ecosystem": "npm", "all": true }], "partly": [],
                      "advisories": records }],
    });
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
    // A round whose time is up says that there is more, for one that lists anew what is due.
    let long = Duration::from_secs(60);
    assert!(round(&world.store, &mut failed, Duration::ZERO).await);
    assert!(failed.is_empty() && !said(&world, &alice, broken).await?.0);
    assert!(!round(&world.store, &mut failed, long).await);
    assert_eq!((failed.len(), times(&failed)), (1, Some(1)));
    let current = Some("current".to_owned());
    for asset in others {
        let stands = said(&world, &alice, asset).await?;
        assert_eq!(stands.1, current, "the others were asked about");
    }
    assert_eq!(said(&world, &alice, broken).await?, (false, None));

    // Not again at once; after a minute, and then only after two.
    round(&world.store, &mut failed, long).await;
    assert_eq!(times(&failed), Some(1));
    let ago = |seconds: u64| {
        let then = Instant::now().checked_sub(Duration::from_secs(seconds));
        then.ok_or("a machine that has run for minutes")
    };
    failed.insert(broken.clone(), (ago(61)?, 1));
    round(&world.store, &mut failed, long).await;
    assert_eq!(times(&failed), Some(2));
    failed.insert(broken.clone(), (ago(61)?, 2));
    round(&world.store, &mut failed, long).await;
    assert_eq!(times(&failed), Some(2));
    // However long the rounds between took, it is known how often it failed.
    failed.insert(broken.clone(), (ago(1200)?, 2));
    round(&world.store, &mut failed, long).await;
    assert_eq!(times(&failed), Some(3));

    // Mended, it is asked about when its time has come, and is no longer among them.
    sqlx::query(spoil)
        .bind(record_of_it.to_string())
        .execute(&mut world.owner)
        .await?;
    failed.insert(broken.clone(), (ago(121)?, 2));
    round(&world.store, &mut failed, long).await;
    assert!(failed.is_empty());
    assert_eq!(said(&world, &alice, broken).await?.1, current);
    world.end().await
}
