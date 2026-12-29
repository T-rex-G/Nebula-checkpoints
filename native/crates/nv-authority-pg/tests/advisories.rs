//! An inventory judged again by advisories (NX-7, ADR-125) against PostgreSQL:
//! what a changed feed says of code that did not change, what ends a judgement
//! and what may not, and what a feed that cannot be taken leaves as it was.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use nv_authority_pg::Limits;
use nv_authority_pg::advisories::{
    Compared, Feed, Found, Judged, Known, KnownCount, MAX_KEPT, Named, Origin, Provenance,
    Snapshot, Taken,
};
use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::dependencies::{Dependencies, Quotas};
use nv_manifests::advisory::Advisory;
use serde_json::Value;
use sqlx::Connection;

mod common;

use common::scanned::{
    CORRELATION, States, World, advisory, by, day, fail, of_everything, of_these, whole_coverage,
};
use common::{ASSET_WRITES, Account, Failure, Outcome, Scratch, account};

const QUOTAS: Quotas = Quotas {
    osv_query: 1,
    licence: 1,
    registry: 1,
};

/// A feed of that day, which states these and does not say what it covers.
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
        provenance: None,
    })
}

const fn new(changed: usize, older: i64) -> Taken {
    Taken::New { changed, older }
}

/// Of so many packages.
#[allow(clippy::unnecessary_wraps)] // as a repository that was judged is counted
const fn count(affected: i64, possible: i64, current: bool, packages: i64) -> Option<KnownCount> {
    Some(KnownCount {
        affected,
        possible,
        current,
        of_latest: true,
        all: true,
        packages,
        compared: Compared::None,
    })
}

#[allow(clippy::unnecessary_wraps)] // as a judgement that was made is answered
const fn judged(begun: usize, ended: usize) -> Option<Judged> {
    Some(Judged { begun, ended })
}

impl World {
    async fn take(&self, feed: Feed) -> Result<Taken, Failure> {
        self.hand_in(feed).await
    }

    async fn judge(&self, asset: &str) -> Result<Option<Judged>, Failure> {
        self.store.judge(asset, CORRELATION).await.map_err(fail)
    }

    async fn due(&self) -> Result<Vec<String>, Failure> {
        let mut due = self.store.to_judge(Vec::new(), 100).await.map_err(fail)?;
        due.sort();
        Ok(due)
    }

    /// What is said beside the findings of each of their repositories.
    async fn counted(&self, who: &Account) -> Result<Vec<Option<KnownCount>>, Failure> {
        let read = self.store.findings(&who.principal, &who.workspace, None);
        let assets = read.await.map_err(fail)?.map_err(fail)?.assets;
        Ok(assets.iter().map(|one| one.known).collect())
    }

    /// A record that rests on these parts, each a kind and a name.
    async fn record(&mut self, who: &Account, asset: &str, parts: &[(&str, &str)]) -> Outcome {
        let (kinds, names): (Vec<&str>, Vec<&str>) = parts.iter().copied().unzip();
        sqlx::query(
            "WITH r AS (
               INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document)
               VALUES (gen_random_uuid(), $1::uuid, $2::uuid, repeat('a', 64), 'Synthetic', repeat('a', 40), 'gate', 1, now(), $3::uuid, '{}') RETURNING *)
             INSERT INTO nv_assurance_components(record_id, workspace_id, asset_id, layer, kind, name, version, found_in)
             SELECT record_id, workspace_id, asset_id, 'installed', part.kind, part.name, NULL, 'synthetic' FROM r, unnest($4::text[], $5::text[]) part(kind, name)",
        )
        .bind(&who.workspace)
        .bind(asset)
        .bind(&who.principal)
        .bind(kinds)
        .bind(names)
        .execute(&mut self.owner)
        .await?;
        Ok(())
    }

    /// How many packages each repository lists, the fewest first, and how much of it was compared.
    async fn compared(&self, who: &Account) -> Result<Vec<(i64, Compared)>, Failure> {
        let counted = self.counted(who).await?.into_iter().flatten();
        let mut all: Vec<_> = counted.map(|one| (one.packages, one.compared)).collect();
        all.sort_by_key(|(packages, _)| *packages);
        Ok(all)
    }

    async fn dependencies(&self, who: &Account, asset: &str) -> Result<Dependencies, Failure> {
        let read = self
            .store
            .dependencies(&who.principal, &who.workspace, asset, QUOTAS)
            .await;
        read.map_err(fail)?.map_err(fail)
    }

    /// What its owner is told of the asset.
    async fn known(&self, who: &Account, asset: &str) -> Result<Known, Failure> {
        let known = self.dependencies(who, asset).await?.known;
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
            if !one.stated && one.ended_at.is_none() {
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
    let states: [States<'_>; 3] = [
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
    assert_eq!(by.as_of, Some(day(2)));

    // More becomes known: of a version that is installed, and of a range that reaches one.
    let minimist = advisory("GHSA-minimist", 3, "minimist", "0", "1.2.6");
    let padding = advisory("GHSA-1eftpad", 3, "left-pad", "1.3.0", "1.3.1");
    let third = feed(3, &[lodash.clone(), minimist.clone(), padding])?;
    assert_eq!(world.take(third).await?, new(2, 0));
    let by = world.known(&alice, &a).await?.judged.ok_or("judged")?;
    assert!(!by.current);
    let counted = world.counted(&alice).await?;
    assert_eq!(counted, [count(1, 0, false, 3)], "not by the feed as it is");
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
    assert_eq!(world.counted(&alice).await?, [count(0, 1, true, 3)]);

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
    let (lodash, minimist): (States<'_>, States<'_>) =
        (("lodash", "4.17.20", "lock"), ("minimist", "1.2.5", "lock"));
    world.scan(&alice, &a, 1, true, &[lodash, minimist]).await?;
    assert_eq!(world.take(feed(1, &records)?).await?, new(2, 0));
    assert_eq!(world.judge(&a).await?, judged(2, 0));

    // Each way a scan has of saying that it did not read, or publish, every manifest; and one that does not say.
    let said = |key: &str, value: Value| {
        let mut coverage = whole_coverage();
        if let Some(fields) = coverage.as_object_mut() {
            fields.insert(key.to_owned(), value);
        }
        coverage
    };
    for (n, coverage, listed) in [
        (3, said("treeTruncated", true.into()), 1),
        (4, said("inventoryComplete", false.into()), 1),
        (5, said("inventoryComplete", Value::Null), 1),
        (6, whole_coverage(), 2),
    ] {
        world
            .scan_saying(&alice, &a, n, &coverage, Some(listed), &[lodash])
            .await?;
        assert_eq!(world.judge(&a).await?, judged(0, 0), "{coverage} {listed}");
        let known = world.known(&alice, &a).await?;
        assert_eq!(
            told(&known.found),
            [
                "GHSA-1odash 4.17.20 affected inventory",
                "GHSA-minimist 1.2.5 affected inventory unread",
            ],
            "{coverage} {listed}"
        );
        let by = known.judged.ok_or("judged")?;
        assert_eq!(
            (by.current, by.whole, by.components, by.found),
            (true, false, 1, 2)
        );
    }

    // What is not read again is judged on all the same: by what is new of it, and by what is corrected.
    let more = [
        advisory("GHSA-minimist", 2, "minimist", "0", "1.2.5"),
        advisory("GHSA-another1", 2, "minimist", "0", "1.2.7"),
    ];
    assert_eq!(world.take(feed(2, &more)?).await?, new(2, 0));
    assert_eq!(world.judge(&a).await?, judged(1, 1));
    let known = world.known(&alice, &a).await?;
    assert_eq!(
        (told(&known.found), told(&known.ended)),
        (
            vec![
                "GHSA-1odash 4.17.20 affected inventory".to_owned(),
                "GHSA-another1 1.2.5 affected advisory unread".to_owned(),
            ],
            vec!["GHSA-minimist 1.2.5 affected corrected".to_owned()]
        )
    );

    // With every manifest in it, whatever else its scan did not read: one is upgraded past its fix, and the other no
    // longer declared. That their advisories were edited meanwhile is not why.
    let upgraded: States<'_> = ("lodash", "4.17.21", "lock");
    let elsewhere = said("complete", false.into());
    world
        .scan_saying(&alice, &a, 7, &elsewhere, Some(1), &[upgraded])
        .await?;
    let edited = [
        advisory("GHSA-1odash", 3, "lodash", "0", "4.17.21"),
        advisory("GHSA-another1", 3, "minimist", "0", "1.2.7"),
    ];
    assert_eq!(world.take(feed(3, &edited)?).await?, new(2, 0));
    assert_eq!(world.judge(&a).await?, judged(0, 2));
    let known = world.known(&alice, &a).await?;
    assert_eq!(told(&known.found), Vec::<String>::new());
    let mut ended = told(&known.ended);
    ended.sort();
    assert_eq!(
        ended,
        [
            "GHSA-1odash 4.17.20 affected not_declared",
            "GHSA-another1 1.2.5 affected not_declared",
            "GHSA-minimist 1.2.5 affected corrected",
        ]
    );
    world.end().await
}

/// Where a lockfile cannot be read, the manifests still are: what one stated
/// and states no more is gone, or no fix would ever show, and what only the
/// lockfile said is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_manifest_that_was_read_says_what_it_no_longer_states() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let records = [
        advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21"),
        advisory("GHSA-minimist", 1, "minimist", "0", "1.2.6"),
        advisory("GHSA-vite1", 1, "vite", "0", "2.0.0"),
    ];
    assert_eq!(world.take(feed(1, &records)?).await?, new(3, 0));
    let before = [
        ("lodash", "4.17.20", "range"),
        ("minimist", "1.2.5", "pin"),
        ("vite", "1.0.0", "lock"),
    ];
    world.scan(&alice, &a, 1, false, &before).await?;
    assert_eq!(world.judge(&a).await?, judged(3, 0));
    // Nothing of any file: nothing is known to be gone.
    world.scan(&alice, &a, 2, false, &[]).await?;
    assert_eq!(world.judge(&a).await?, judged(0, 0));

    let after = [("lodash", "4.17.21", "range"), ("minimist", "1.2.6", "pin")];
    world.scan(&alice, &a, 3, false, &after).await?;
    assert_eq!(world.judge(&a).await?, judged(0, 2));
    let known = world.known(&alice, &a).await?;
    assert_eq!(
        told(&known.found),
        ["GHSA-vite1 1.0.0 affected inventory unread"]
    );
    let mut ended = told(&known.ended);
    ended.sort();
    assert_eq!(
        ended,
        [
            "GHSA-1odash 4.17.20 possible declared not_declared",
            "GHSA-minimist 1.2.5 affected not_declared",
        ]
    );
    world.end().await
}

/// A lockfile that comes or goes changes how a version is known, and not the
/// advisory: it is said so, and one that still names it has not gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_known_another_way_is_not_an_advisory_corrected() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    // The first names the version, and the second only one after it.
    let records = [
        advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21"),
        advisory("GHSA-later1", 1, "lodash", "4.18.0", "4.18.1"),
    ];
    assert_eq!(world.take(feed(1, &records)?).await?, new(2, 0));
    let [range, lock]: [States<'_>; 2] =
        ["range", "lock"].map(|source| ("lodash", "4.17.20", source));
    let (named, may) = ("GHSA-1odash 4.17.20", "GHSA-later1 4.17.20");
    let both = [
        format!("{named} possible declared inventory"),
        format!("{may} possible declared inventory"),
    ];
    world.scan(&alice, &a, 1, true, &[range]).await?;
    assert_eq!(world.judge(&a).await?, judged(2, 0));
    assert_eq!(told(&world.known(&alice, &a).await?.found), both);

    // The advisories are edited as well, and say the same: it is the lockfile that changed it.
    world.scan(&alice, &a, 2, true, &[lock]).await?;
    let edited = [
        advisory("GHSA-1odash", 2, "lodash", "0", "4.17.21"),
        advisory("GHSA-later1", 2, "lodash", "4.18.0", "4.18.1"),
    ];
    assert_eq!(world.take(feed(2, &edited)?).await?, new(2, 0));
    assert_eq!(world.judge(&a).await?, judged(1, 1));
    let known = world.known(&alice, &a).await?;
    let installed = [format!("{named} affected inventory")];
    assert_eq!(told(&known.found), installed);
    let mut ended = told(&known.ended);
    ended.sort();
    assert_eq!(
        ended,
        [
            format!("{named} possible declared restated"),
            format!("{may} possible declared restated"),
        ]
    );

    // A lockfile that was not read this time is not one that is gone.
    world.scan(&alice, &a, 3, false, &[range]).await?;
    assert_eq!(world.judge(&a).await?, judged(1, 0));
    let known = world.known(&alice, &a).await?;
    let [unread, declared] = [
        format!("{named} affected inventory unread"),
        format!("{may} possible declared inventory"),
    ];
    assert_eq!(told(&known.found), [unread, declared]);

    world.scan(&alice, &a, 4, true, &[range]).await?;
    assert_eq!(world.judge(&a).await?, judged(1, 0));
    assert_eq!(told(&world.known(&alice, &a).await?.found), both);

    // Installed in one place and declared in another, it is one version, and the graver answer stands.
    world.scan(&alice, &a, 5, true, &[range, lock]).await?;
    assert_eq!(world.judge(&a).await?, judged(1, 0));
    let known = world.known(&alice, &a).await?;
    let [as_installed] = installed;
    assert_eq!(
        told(&known.found),
        [as_installed, format!("{may} possible declared inventory")]
    );
    // And both ways are remembered where neither is read again.
    world.scan(&alice, &a, 6, false, &[]).await?;
    assert_eq!(world.judge(&a).await?, judged(0, 0));
    let known = world.known(&alice, &a).await?;
    assert_eq!(
        told(&known.found),
        [
            format!("{named} affected inventory unread"),
            format!("{may} possible declared inventory unread"),
        ]
    );
    // Another spelling of the name is the same package, and is shown as it is written now.
    let spelt = [
        ("Lodash", "4.17.20", "range"),
        ("LODASH", "4.17.20", "lock"),
    ];
    world.scan(&alice, &a, 7, true, &spelt).await?;
    assert_eq!(world.judge(&a).await?, judged(0, 0));
    let known = world.known(&alice, &a).await?;
    let as_written: Vec<_> = known.found.iter().map(|one| one.name.as_str()).collect();
    assert_eq!(as_written, ["LODASH", "Lodash"]);
    let restated = |one: &Found| one.ended_reason.as_deref() == Some("restated");
    assert!(known.ended.len() == 4 && known.ended.iter().all(restated));
    world.end().await
}

/// A result that published no inventory says nothing of the packages: what the
/// one before it listed is judged on, and is said to be of before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_without_an_inventory_does_not_stop_the_judging() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let states: [States<'_>; 1] = [("lodash", "4.17.20", "lock")];
    world.scan(&alice, &a, 1, true, &states).await?;
    world
        .scan_saying(&alice, &a, 2, &whole_coverage(), None, &[])
        .await?;
    let lodash = advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21");
    assert_eq!(world.take(feed(2, &[lodash])?).await?, new(1, 0));
    assert_eq!(world.judge(&a).await?, judged(1, 0));
    let known = world.known(&alice, &a).await?;
    let by = known.judged.ok_or("judged")?;
    assert_eq!((by.current, by.of_latest), (true, false));
    let before = count(1, 0, false, 1).map(|one| KnownCount {
        of_latest: false,
        ..one
    });
    let counted = world.counted(&alice).await?;
    assert_eq!(counted, [before], "not of the latest result");
    world.end().await
}

/// The gravest are kept, whether they stood before or not, and each advisory
/// is counted once however many versions it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_new_and_graver_takes_the_place_of_what_stood() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let versions: Vec<String> = (0..=MAX_KEPT).map(|n| format!("1.0.{n}")).collect();
    let mut states: Vec<States<'_>> = versions
        .iter()
        .map(|version| ("lodash", version.as_str(), "lock"))
        .collect();
    states.push(("minimist", "1.2.5", "lock"));
    world.scan(&alice, &a, 1, true, &states).await?;
    let lodash = advisory("GHSA-1odash", 1, "lodash", "0", "2.0.0");
    assert_eq!(world.take(feed(1, &[lodash])?).await?, new(1, 0));
    assert_eq!(world.judge(&a).await?, judged(MAX_KEPT, 0));
    let mut grave = advisory("GHSA-minimist", 2, "minimist", "0", "1.2.6");
    if let Some(severity) = grave.pointer_mut("/database_specific/severity") {
        *severity = "CRITICAL".into();
    }
    assert_eq!(world.take(feed(2, &[grave])?).await?, new(1, 0));
    assert_eq!(world.judge(&a).await?, judged(1, 0));
    let known = world.known(&alice, &a).await?;
    let first = known.found.first().ok_or("one")?;
    assert_eq!(first.advisory_id, "GHSA-minimist");
    assert_eq!(known.found.len(), MAX_KEPT);
    let ended: Vec<_> = known.ended.iter().map(|one| &one.ended_reason).collect();
    assert_eq!(ended, [&Some("not_kept".to_owned())]);
    let by = known.judged.ok_or("judged")?;
    assert_eq!((by.found, by.kept), (2002, 2000));
    let short = count(2, 0, true, 2002).map(|one| KnownCount { all: false, ..one });
    assert_eq!(world.counted(&alice).await?, [short], "and it says so");

    // Told of by a finding of the scan too, by another name it goes by.
    sqlx::raw_sql(
        "INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset,
                                           rule_id, category, severity, verdict, title, why, fix)
         SELECT scan_id, workspace_id, 'f-1', asset_id, commit_sha, engine_version, ruleset, 'DEP-001', 'dependencies', 'serious', 'confirmed', 't', '', ''
           FROM nv_code_scans;
         INSERT INTO nv_code_scan_finding_advisories(scan_id, workspace_id, finding_id, advisory_id, cve)
         SELECT scan_id, workspace_id, 'f-1', 'CVE-GHSA-minimist', NULL FROM nv_code_scans",
    )
    .execute(&mut world.owner)
    .await?;
    let known = world.known(&alice, &a).await?;
    let named: Vec<_> = known.found.iter().filter(|one| one.in_findings).collect();
    assert_eq!(
        told(&named.into_iter().cloned().collect::<Vec<_>>()),
        ["GHSA-minimist 1.2.5 affected advisory"]
    );

    // An answer has a bound, and past it the whole of it is refused on its way: the gravest are told of, and the
    // inventory stays. So does what the judgement counted, by which a reader knows that some are not here.
    let all = world.dependencies(&alice, &a).await?;
    let whole = serde_json::to_vec(&all)?.len();
    assert_eq!(all.clone().within(whole.saturating_add(100)), all);
    let cut = all.clone().within(whole / 2);
    assert!(serde_json::to_vec(&cut)?.len() <= whole / 2);
    assert_eq!(cut.components, all.components);
    let known = cut.known.ok_or("known")?;
    let first = known.found.first().ok_or("one")?;
    assert_eq!(first.advisory_id, "GHSA-minimist");
    assert!(known.found.len() > 1 && known.found.len() < MAX_KEPT);
    assert_eq!((known.judged, known.ended.len()), (Some(by), 1));
    let none = all.within(0).known.ok_or("known")?;
    assert_eq!((none.found.len(), none.ended.len()), (0, 0));
    world.end().await
}

/// A feed that is older, or dated ahead, or holds too much, changes nothing
/// but what is said of it; and a repository that cannot be judged keeps what
/// stood, and holds up no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_cannot_be_taken_or_judged_leaves_what_stood() -> Outcome {
    let mut world = World::new().await?;
    let (alice, mut assets) = world.owner_of(7, 2).await?;
    assets.sort();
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
    // Another file of the same date is not newer: two planes with one each would take turns.
    let mut other = feed(10, &[])?;
    other.digest = "f".repeat(64);
    for (refused, why) in [
        (feed(9, &[])?, "feed_older"),
        (other, "feed_same_date"),
        (later, "feed_ahead"),
    ] {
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
    let mut counted = world.counted(&alice).await?;
    counted.sort_by_key(Option::is_none);
    assert_eq!(counted, [count(1, 0, false, 1), None], "nor by any it has");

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
    // The one that was never judged comes first, though its id is the greater.
    let waiting = world.store.to_judge(Vec::new(), 100).await.map_err(fail)?;
    assert_eq!(waiting, [b.clone(), a.clone()]);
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
    // One feed for the whole of a judgement: while another plane takes one, it waits.
    sqlx::raw_sql("BEGIN; SELECT 1 FROM nv_advisory_feed FOR UPDATE")
        .execute(&mut world.owner)
        .await?;
    let soon = std::time::Duration::from_millis(300);
    assert!(tokio::time::timeout(soon, world.judge(&a)).await.is_err());
    sqlx::raw_sql("ROLLBACK").execute(&mut world.owner).await?;
    let (one, other) = tokio::join!(world.judge(&a), world.judge(&a));
    let begun = |one: Option<Judged>| one.map_or(0, |one| one.begun);
    assert_eq!(begun(one?).max(begun(other?)), 1);
    assert_eq!(world.known(&alice, &a).await?.found.len(), 1);
    world.end().await
}

/// The places in the inventory of what the feed left out, as its owner is told.
fn left_out(known: &Known) -> Option<Vec<i32>> {
    known
        .judged
        .as_ref()
        .and_then(|judged| judged.uncovered.clone())
}

/// A feed says what it covers, and what it leaves out of an inventory is told
/// of each package. What the one before covered is no word of this one, one
/// that does not say covers nothing that is known, and nothing of it tells an
/// owner what others here use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_feed_leaves_out_of_an_inventory_is_told_of_each_package() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 2).await?;
    let [a, bare] = assets.as_slice() else {
        return Err("two repositories".into());
    };
    // Two spellings of one package, and one of another ecosystem.
    let states: [States<'_>; 4] = [
        ("lodash", "4.17.20", "lock"),
        ("Minimist", "1.2.5", "lock"),
        ("minimist", "1.2.6", "pin"),
        ("requests", "2.0.0", "lock"),
    ];
    world.scan(&alice, a, 1, true, &states).await?;
    world.scan(&alice, bare, 1, true, &[]).await?;
    sqlx::raw_sql("UPDATE nv_code_scan_components SET ecosystem = 'pypi' WHERE name = 'requests'")
        .execute(&mut world.owner)
        .await?;
    let lodash = [advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")];
    let says = |n: u32, provenance: Option<Provenance>| -> Result<Feed, Failure> {
        Ok(Feed {
            provenance,
            ..feed(n, &lodash)?
        })
    };
    let lodash_alone = [("npm", "lodash")];
    let all_of_npm = [("npm", "*"), ("cargo", "serde")];
    let each = [("npm", "lodash"), ("npm", "minimist"), ("pypi", "requests")];
    for (n, provenance, uncovered, compared, of) in [
        // One of the first form: a match is one all the same, and no package is known to have been asked about.
        (2, None, None, Compared::None, vec![]),
        (
            3,
            of_these(&day(3), &lodash_alone),
            Some(vec![1, 2, 3]),
            Compared::Some,
            vec!["npm"],
        ),
        (
            4,
            of_these(&day(4), &all_of_npm),
            Some(vec![3]),
            Compared::Some,
            vec!["npm"],
        ),
        (
            5,
            of_these(&day(5), &each),
            Some(vec![]),
            Compared::All,
            vec!["npm", "pypi"],
        ),
        (
            6,
            of_everything(&day(6)),
            Some(vec![]),
            Compared::All,
            vec!["npm", "pypi"],
        ),
        // It covers none of them: that is not one of those that were compared in part.
        (
            7,
            of_these(&day(7), &[]),
            Some(vec![0, 1, 2, 3]),
            Compared::None,
            vec![],
        ),
        (8, None, None, Compared::None, vec![]),
    ] {
        let first = provenance.as_ref().and_then(|one| one.sources.first());
        let source = first.map(|one| one.id.clone());
        assert!(matches!(
            world.take(says(n, provenance)?).await?,
            Taken::New { .. }
        ));
        for asset in &assets {
            world.judge(asset).await?;
        }
        let known = world.known(&alice, a).await?;
        assert_eq!(left_out(&known), uncovered, "feed {n}");
        assert_eq!(told(&known.found).len(), 1, "what it names is named");
        let judged = known.judged.ok_or("judged")?;
        // What it was made from is told of its own ecosystems: that the feed holds another is not its owner's to know.
        let made_from: Vec<&str> = judged
            .sources
            .iter()
            .map(|one| one.ecosystem.as_str())
            .collect();
        assert_eq!(made_from, of, "feed {n}");
        assert!(
            judged
                .sources
                .iter()
                .all(|one| Some(&one.source) == source.as_ref() && one.complete)
        );
        assert_eq!(known.feed.ok_or("a feed")?.source, source);
        // And of each advisory whose word it is. A feed that does not speak to her of the package is not told of: then it
        // is the operator's own file, which said the same and stands beside every feed.
        let whose = source.filter(|_| !of.is_empty());
        let by: Vec<_> = known.found.iter().map(|one| &one.stated_by).collect();
        assert_eq!(by, [&whose], "feed {n}");
        assert_eq!(
            world.compared(&alice).await?,
            [(0, Compared::All), (4, compared)],
            "feed {n}: an empty list is left nothing out of"
        );
    }

    // A feed that covers all there is has not been asked about what an inventory does not hold, and it says that it is
    // not whole: neither where that lists some of its packages, nor where it lists none.
    assert!(matches!(
        world.take(says(9, of_everything(&day(9)))?).await?,
        Taken::New { .. }
    ));
    world.scan(&alice, a, 10, false, &states).await?;
    world.scan(&alice, bare, 10, false, &[]).await?;
    for asset in &assets {
        world.judge(asset).await?;
    }
    assert_eq!(left_out(&world.known(&alice, a).await?), Some(vec![]));
    assert_eq!(
        world.compared(&alice).await?,
        [(0, Compared::None), (4, Compared::Some)]
    );
    world.end().await
}

/// Which of two feeds is the later is said by their date, and of one date by
/// when each was made. One of the first form does not say, and keeps its rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_feeds_of_one_date_the_one_made_later_is_taken() -> Outcome {
    let world = World::new().await?;
    let digest = |n: u32| format!("{n:064x}");
    let made = |nth: u32, as_of: &str, made_at: Option<&str>| Feed {
        name: "Synthetic feed".to_owned(),
        as_of: as_of.to_owned(),
        digest: digest(nth),
        advisories: Vec::new(),
        provenance: made_at.and_then(|at| of_these(at, &[("npm", "lodash")])),
    };
    let (noon, evening) = ("2026-12-10T12:00:00Z", "2026-12-10T18:00:00Z");
    let [older, same, ahead] = ["feed_older", "feed_same_date", "feed_ahead"].map(Taken::Refused);
    for (nth, as_of, made_at, came) in [
        (1, day(10), None, new(0, 0)),
        (2, day(10), None, same),
        // It says when it was made, which the other did not.
        (3, day(10), Some(noon), new(0, 0)),
        (4, day(10), None, same),
        (5, day(10), Some(noon), same),
        (6, day(10), Some("2026-12-10T11:59:59.9Z"), older),
        (7, day(10), Some(evening), new(0, 0)),
        // A later file of an earlier date is of before.
        (8, day(9), Some("2026-12-11T00:00:00Z"), older),
        (9, day(9), None, older),
        (10, day(10), Some("2126-12-11T00:00:00Z"), ahead),
        (11, day(11), None, new(0, 0)),
    ] {
        let taken = world.take(made(nth, &as_of, made_at)).await?;
        assert_eq!(taken, came, "file {nth}");
    }
    world.end().await
}

/// Of a package that a feed covers its silence is an answer: an advisory of the
/// same source that it leaves out names the package no more. One from
/// elsewhere, or of a package that is not covered, stays as it was, and one
/// that comes back is heard again, though its database did not change it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_feed_leaves_out_of_what_it_covers_is_named_no_more() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let states = [("lodash", "4.17.20", "lock"), ("minimist", "1.2.5", "lock")];
    world.scan(&alice, &a, 1, true, &states).await?;
    let own = advisory("NV-0wn", 1, "lodash", "0", "9.0.0");
    let one = advisory("GHSA-1odash", 1, "lodash", "0", "9.0.0");
    let mut both = advisory("GHSA-b0th", 1, "lodash", "0", "9.0.0");
    let other = advisory("GHSA-b0th", 1, "minimist", "0", "9.0.0");
    if let (Some(all), Some(more)) = (
        both.pointer_mut("/affected").and_then(Value::as_array_mut),
        other.pointer("/affected/0"),
    ) {
        all.push(more.clone());
    }
    let [of_own, of_one, of_both, of_other] = [
        ("NV-0wn", "lodash"),
        ("GHSA-1odash", "lodash"),
        ("GHSA-b0th", "lodash"),
        ("GHSA-b0th", "minimist"),
    ];
    let npm = [("npm", "*")];
    let lodash = [("npm", "lodash")];
    let from = |source: &str, at: &str, covers: &[(&str, &str)]| {
        of_these(at, covers).map(|one| by(source, one))
    };
    for (n, records, provenance, stands, ended) in [
        (2, vec![own], None, vec![of_own], 0),
        (
            3,
            vec![one, both.clone()],
            from("osv", &day(3), &npm),
            vec![of_own, of_one, of_both, of_other],
            0,
        ),
        // Neither is there any more, and of the two packages this one covers lodash alone.
        (
            4,
            vec![],
            from("osv", &day(4), &lodash),
            vec![of_own, of_other],
            2,
        ),
        (
            5,
            vec![both.clone()],
            from("osv", &day(5), &npm),
            vec![of_own, of_both, of_other],
            2,
        ),
        // Another source has nothing of what this one said, and one that does not say what it covers is only silent.
        (
            6,
            vec![],
            from("another", &day(6), &npm),
            vec![of_own, of_both, of_other],
            2,
        ),
        // It states one of them in the same words. From then on it is its word, and no silence of a source ends that.
        (
            7,
            vec![both.clone()],
            None,
            vec![of_own, of_both, of_other],
            2,
        ),
        (
            8,
            vec![],
            from("osv", &day(8), &npm),
            vec![of_own, of_both, of_other],
            2,
        ),
        (
            9,
            vec![both],
            from("osv", &day(9), &npm),
            vec![of_own, of_both, of_other],
            2,
        ),
        (
            10,
            vec![],
            from("osv", &day(10), &npm),
            vec![of_own, of_both, of_other],
            2,
        ),
    ] {
        let feed = Feed {
            provenance,
            ..feed(n, &records)?
        };
        assert!(matches!(world.take(feed).await?, Taken::New { .. }), "{n}");
        world.judge(&a).await?;
        let known = world.known(&alice, &a).await?;
        let mut now: Vec<(&str, &str)> = known
            .found
            .iter()
            .map(|one| (one.advisory_id.as_str(), one.name.as_str()))
            .collect();
        let mut stands = stands;
        now.sort_unstable();
        stands.sort_unstable();
        assert_eq!(now, stands, "feed {n}");
        // One stands by the word of an earlier feed alone where this one does not cover its package, or is another source's.
        let is_earlier = |one: &Found| matches!(n, 4 | 6) && one.advisory_id == "GHSA-b0th";
        let told = known.found.iter().map(|one| one.of_feed);
        let apart: Vec<bool> = known.found.iter().map(|one| !is_earlier(one)).collect();
        assert_eq!(told.collect::<Vec<_>>(), apart, "feed {n}");
        // That its source is silent is all that is known of why one is over.
        assert_eq!(known.ended.len(), ended, "feed {n}");
        let silent = |one: &Found| one.ended_reason.as_deref() == Some("silent");
        assert!(known.ended.iter().all(silent), "feed {n}");
    }
    world.end().await
}

/// What is kept of a source is its word as the feed has it, be that an earlier
/// text than before: that there was a later one says that somebody here named its
/// package. Whoever was told the later one goes by it: an earlier text is no word
/// that it was corrected, and until there is another the package is not covered.
/// Where the source leaves it out, that is a word of what was changed before its
/// date. A change dated ahead of the clock is no later word.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_word_of_a_source_does_not_undo_what_was_told() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    world
        .scan(&alice, &a, 1, true, &[("lodash", "4.17.20", "lock")])
        .await?;
    let text = |changed: u32, fixed: &str| advisory("GHSA-1odash", changed, "lodash", "0", fixed);
    let mut ahead = text(1, "1.0.0");
    if let Some(at) = ahead.get_mut("modified") {
        *at = "2126-12-01T00:00:00Z".into();
    }
    // Whether a match stands, and whether her package is covered.
    for (n, records, came, stands, covered) in [
        // By this one 4.17.20 is not affected, so she is not told of it.
        (10, vec![text(9, "1.0.0")], new(1, 0), false, true),
        (11, vec![text(2, "4.17.21")], new(1, 0), true, true),
        // Part of what the feed was made from is later than its date.
        (12, vec![text(14, "1.0.0")], new(1, 0), false, true),
        (13, vec![text(2, "4.17.21")], new(1, 0), false, false),
        (15, vec![text(2, "4.17.21")], new(0, 0), false, false),
        (16, vec![ahead], new(1, 0), false, true),
        (17, vec![text(2, "4.17.21")], new(1, 0), true, true),
        // Left out: before its date it is taken back, and after it that is not said.
        (18, vec![text(20, "4.17.22")], new(1, 0), true, true),
        (19, vec![], new(0, 0), true, true),
        (21, vec![], new(0, 0), false, true),
    ] {
        let feed = Feed {
            provenance: of_these(&day(n), &[("npm", "lodash")]),
            ..feed(n, &records)?
        };
        assert_eq!(world.take(feed).await?, came, "feed {n}");
        world.judge(&a).await?;
        let known = world.known(&alice, &a).await?;
        assert_eq!(!known.found.is_empty(), stands, "feed {n}");
        assert_eq!(
            left_out(&known).is_some_and(|all| all.is_empty()),
            covered,
            "feed {n}"
        );
    }

    // From elsewhere an earlier text is no word of that source, whether or not it is said where it is from. Once that
    // source says nothing of it any more, what the operator's own file says is heard: and by it 4.17.20 is not affected.
    let ours = [text(23, "4.17.22")];
    let from =
        |source: &str, n: u32| of_these(&day(n), &[("npm", "lodash")]).map(|one| by(source, one));
    for (n, records, provenance, came, stands) in [
        (23, ours.to_vec(), from("synthetic", 23), new(1, 0), 1),
        (
            24,
            vec![text(2, "1.0.0")],
            from("another", 24),
            new(1, 0),
            1,
        ),
        (25, vec![text(2, "1.0.0")], None, new(1, 0), 1),
        (26, vec![], from("synthetic", 26), new(0, 0), 0),
    ] {
        let feed = Feed {
            provenance,
            ..feed(n, &records)?
        };
        assert_eq!(world.take(feed).await?, came, "feed {n}");
        world.judge(&a).await?;
        assert_eq!(
            world.known(&alice, &a).await?.found.len(),
            stands,
            "feed {n}: it stands by what she was told"
        );
    }
    let ended = world.known(&alice, &a).await?.ended;
    let why = ended.first().and_then(|one| one.ended_reason.clone());
    assert_eq!(why.as_deref(), Some("corrected"));
    world.end().await
}

/// What a source's copies lack says nothing of another source. That the one she
/// was told by has it no more is an answer, whatever another lacks; and what
/// another covers is covered, though the one she was told by lacks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_one_source_lacks_is_no_word_about_another() -> Outcome {
    for (lacks_it, stands) in [("another", 0), ("synthetic", 1)] {
        let mut world = World::new().await?;
        let (alice, assets) = world.owner_of(7, 1).await?;
        let a = assets.first().cloned().unwrap_or_default();
        world
            .scan(&alice, &a, 1, true, &[("lodash", "4.17.20", "lock")])
            .await?;
        let said = |n: u32| of_these(&day(n), &[("npm", "lodash")]).ok_or("a source");
        let told = Feed {
            provenance: Some(said(2)?),
            ..feed(2, &[advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")])?
        };
        assert_eq!(world.take(told).await?, new(1, 0));
        assert_eq!(world.judge(&a).await?, judged(1, 0));

        let mut both = said(3)?;
        both.sources.extend(by("another", said(3)?).sources);
        for one in both.sources.iter_mut().filter(|one| one.id == lacks_it) {
            one.lacks.insert("GHSA-1odash".to_owned(), None);
        }
        let without = Feed {
            provenance: Some(both),
            ..feed(3, &[])?
        };
        assert_eq!(world.take(without).await?, new(0, 0));
        world.judge(&a).await?;
        let known = world.known(&alice, &a).await?;
        assert_eq!(known.found.len(), stands, "{lacks_it} lacks it");
        let left = left_out(&known).map(|all| all.len());
        assert_eq!(left, Some(0), "{lacks_it} lacks it, and it is covered");
        world.end().await?;
    }
    Ok(())
}

/// A text is heard of a package only where its own source has something of that
/// package for her. That another source has is no leave: her package may be left
/// out of the first, and its text there for what else it names, which is
/// somebody else's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_text_is_heard_only_of_what_its_own_source_has() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    world
        .scan(&alice, &a, 1, true, &[("lodash", "4.17.20", "lock")])
        .await?;
    let of_both = |name: &str| {
        let mut one = advisory("GHSA-b0th", 1, name, "0", "9.0.0");
        let theirs = advisory("GHSA-b0th", 1, "left-pad", "0", "9.0.0");
        let theirs = theirs.pointer("/affected/0").cloned();
        if let Some(Value::Array(affected)) = one.get_mut("affected") {
            affected.extend(theirs);
        }
        one
    };
    for (n, others, stands) in [(2, "left-pad", vec![]), (3, "lodash", vec!["GHSA-b0th"])] {
        // The first has it where that is what it covers, and the second has her package each time.
        let mut both = of_these(&day(n), &[("npm", others)]).ok_or("a source")?;
        let second = of_these(&day(n), &[("npm", "lodash")]).ok_or("another")?;
        both.sources.extend(by("another", second).sources);
        let taken = Feed {
            provenance: Some(both),
            ..feed(n, &[of_both("lodash")])?
        };
        world.take(taken).await?;
        world.judge(&a).await?;
        let known = world.known(&alice, &a).await?;
        let found: Vec<_> = known.found.iter().map(|one| &*one.advisory_id).collect();
        assert_eq!(found, stands, "the first covers {others}");
    }
    world.end().await
}

/// What a source lost is no word of it. What else is said of the advisory is one
/// as far as it is the later: the operator's own file by a text that is no
/// earlier than the one she was told, and what the source's copies have where
/// hers was dated ahead of the clock. And a copy that has it of the second that
/// hers is of has lost nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_lost_is_weighed_against_what_else_is_said() -> Outcome {
    let text = |at: &str, fixed: &str| {
        let mut one = advisory("GHSA-1odash", 1, "lodash", "0", fixed);
        if let Some(modified) = one.get_mut("modified") {
            *modified = at.into();
        }
        one
    };
    let (fourth, ahead) = ("2026-12-04T00:00:00.700Z", "2126-12-04T00:00:00Z");
    // By 4.17.21 her 4.17.20 is affected, and by 1.0.0 it is not.
    let mended = |n: u32| Some(text(&day(n), "1.0.0"));
    let hers = Some(text(fourth, "4.17.21"));
    // When what she was told is of; the operator's own text; what the source's copies have then, and of when; and
    // whether her match stands, and her package is covered.
    for (what, at, own, there, has, is) in [
        (
            "a later one by hand",
            fourth,
            mended(5),
            None,
            None,
            (0, true),
        ),
        (
            "an earlier one by hand",
            fourth,
            mended(3),
            None,
            None,
            (1, false),
        ),
        (
            "an earlier one there",
            fourth,
            None,
            mended(3),
            Some(3),
            (1, false),
        ),
        ("hers was ahead", ahead, None, mended(3), Some(3), (0, true)),
        (
            "there as she has it",
            fourth,
            None,
            hers,
            Some(4),
            (1, true),
        ),
    ] {
        let mut world = World::new().await?;
        let (alice, assets) = world.owner_of(7, 1).await?;
        let a = assets.first().cloned().unwrap_or_default();
        world
            .scan(&alice, &a, 1, true, &[("lodash", "4.17.20", "lock")])
            .await?;
        let said = |n: u32| of_these(&day(n), &[("npm", "lodash")]).ok_or("a source");
        let told = Feed {
            provenance: Some(said(10)?),
            ..feed(10, &[text(at, "4.17.21")])?
        };
        assert_eq!(world.take(told).await?, new(1, 0), "{what}");
        assert_eq!(world.judge(&a).await?, judged(1, 0), "{what}");
        // Both are taken before anything is judged again.
        if let Some(own) = own {
            assert_eq!(world.take(feed(11, &[own])?).await?, new(1, 0), "{what}");
        }
        let mut lacking = said(12)?;
        for one in &mut lacking.sources {
            one.lacks.insert("GHSA-1odash".to_owned(), has.map(day));
        }
        let records: Vec<Value> = there.into_iter().collect();
        let then = Feed {
            provenance: Some(lacking),
            ..feed(12, &records)?
        };
        let taken = world.take(then).await?;
        assert!(matches!(taken, Taken::New { .. }), "{what}: {taken:?}");
        world.judge(&a).await?;
        let known = world.known(&alice, &a).await?;
        let covered = left_out(&known).is_some_and(|all| all.is_empty());
        assert_eq!((known.found.len(), covered), is, "{what}");
        world.end().await?;
    }
    Ok(())
}

/// Beside a source the operator's own file speaks by the later text, whatever
/// that names. By an earlier one it is heard only once the source has nothing of
/// the advisory in a copy of after what she was told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_texts_the_later_speaks_and_the_other_once_it_is_over() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    world
        .scan(&alice, &a, 1, true, &[("lodash", "4.17.20", "lock")])
        .await?;
    let text =
        |changed: u32, name: &str, fixed: &str| advisory("GHSA-1odash", changed, name, "0", fixed);
    let of_source = |n: u32| of_these(&day(n), &[("npm", "lodash")]);
    for (n, is_own, records, stands) in [
        (6, true, vec![text(5, "left-pad", "4.17.21")], 0),
        // The operator's is the later one, and is about another package.
        (7, false, vec![text(4, "lodash", "4.17.21")], 0),
        // By this one of theirs 4.17.20 is not affected. The source's is changed after the date of its copy.
        (8, true, vec![text(6, "lodash", "1.0.0")], 0),
        (12, false, vec![text(14, "lodash", "4.17.21")], 1),
        (13, false, vec![], 1),
        (15, false, vec![], 0),
    ] {
        let feed = Feed {
            provenance: if is_own { None } else { of_source(n) },
            ..feed(n, &records)?
        };
        let taken = world.take(feed).await?;
        assert!(matches!(taken, Taken::New { .. }), "feed {n}: {taken:?}");
        world.judge(&a).await?;
        let known = world.known(&alice, &a).await?;
        assert_eq!(known.found.len(), stands, "feed {n}");
    }
    world.end().await
}

/// Which packages are named here changes, and what was once stated about them
/// would add up. What a source stated goes with the feed that states it no
/// more, whoever was told of it: that is kept with them, and what stands in a
/// repository stands. So a feed that says where it is from is never refused for
/// what came before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_source_states_no_more_goes_and_what_was_told_stays() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let before = [("lodash", "4.17.20", "lock"), ("minimist", "1.2.5", "lock")];
    world.scan(&alice, &a, 1, true, &before).await?;
    let records = [
        advisory("GHSA-stands", 1, "lodash", "0", "9.0.0"),
        advisory("GHSA-ended", 1, "minimist", "0", "1.2.6"),
        advisory("GHSA-of-a-part", 1, "node", "0", "9.0.0"),
        advisory("GHSA-of-nobody", 1, "left-pad", "0", "9.0.0"),
    ];
    let saying = |n: u32, names: &[(&str, &str)], records: &[Value]| -> Result<Feed, Failure> {
        Ok(Feed {
            provenance: of_these(&day(n), names),
            ..feed(n, records)?
        })
    };
    let npm = [("npm", "*")];
    assert_eq!(world.take(saying(2, &npm, &records)?).await?, new(4, 0));
    assert_eq!(world.judge(&a).await?, judged(2, 0));
    let after = [("lodash", "4.17.20", "lock"), ("minimist", "1.2.8", "lock")];
    world.scan(&alice, &a, 3, true, &after).await?;
    assert_eq!(world.judge(&a).await?, judged(0, 1));
    world.record(&alice, &a, &[("npm", "node")]).await?;

    // As many as may be kept are there, stated by the same source once.
    let fill = "INSERT INTO nv_advisories(advisory_id, revision, modified, summary, aliases, record, taken_seq, source)
                SELECT 'FILL-' || n, repeat('0', 64), '2026-12-01', '', '{}', '{}', 1, $1 FROM generate_series(1, $2) AS n";
    let filled = async |world: &mut World, source: Option<&str>, count: i32| {
        sqlx::query(fill)
            .bind(source)
            .bind(count)
            .execute(&mut world.owner)
            .await
    };
    filled(&mut world, Some("synthetic"), 20_000).await?;
    let new_one = advisory("GHSA-n3w", 1, "another", "0", "9.0.0");
    let one = std::slice::from_ref(&new_one);
    let another = [("npm", "another")];
    assert_eq!(world.take(saying(4, &another, one)?).await?, new(1, 0));
    let kept = "SELECT a.advisory_id, EXISTS (SELECT 1 FROM nv_advisory_packages p WHERE p.advisory_id = a.advisory_id) FROM nv_advisories a ORDER BY 1";
    let kept: Vec<(String, bool)> = sqlx::query_as(kept).fetch_all(&mut world.owner).await?;
    let kept: Vec<(&str, bool)> = kept
        .iter()
        .map(|(id, names)| (id.as_str(), *names))
        .collect();
    assert_eq!(kept, [("GHSA-n3w", true)]);
    let told = "SELECT advisory_id FROM nv_workspace_advisories ORDER BY 1";
    let told: Vec<String> = sqlx::query_scalar(told).fetch_all(&mut world.owner).await?;
    assert_eq!(
        told,
        ["GHSA-ended", "GHSA-stands"],
        "and of nothing that names nothing here"
    );
    world.judge(&a).await?;
    let known = world.known(&alice, &a).await?;
    let ids =
        |all: &[Found]| -> Vec<String> { all.iter().map(|one| one.advisory_id.clone()).collect() };
    assert_eq!(
        (ids(&known.found), ids(&known.ended)),
        (
            vec!["GHSA-stands".to_owned()],
            vec!["GHSA-ended".to_owned()]
        )
    );

    // What files stated that do not say where they are from adds up, and one more is taken while there is room.
    filled(&mut world, None, 19_999).await?;
    assert_eq!(world.take(feed(5, one)?).await?, new(1, 0));
    let more = [advisory("GHSA-m0re", 1, "another", "0", "9.0.0")];
    let refused = Taken::Refused("feed_too_large");
    assert_eq!(world.take(feed(6, &more)?).await?, refused);
    // One that says where it is from is taken all the same, and takes back nothing of these.
    assert_eq!(world.take(saying(7, &another, &more)?).await?, new(1, 0));
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nv_advisories WHERE advisory_id LIKE 'FILL-%'")
            .fetch_one(&mut world.owner)
            .await?;
    assert_eq!(left, 19_999);
    world.end().await
}

/// Each state of the feed that was taken is remembered with what it was made
/// from: a thousand of them, and any other that a judgement was made by.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_judgement_is_traced_to_what_its_feed_was_made_from() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    world
        .scan(&alice, &a, 1, true, &[("lodash", "4.17.20", "lock")])
        .await?;
    let lodash = [advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")];
    let mut first = feed(2, &lodash)?;
    first.provenance = of_everything(&day(2));
    let snapshot = Snapshot {
        ecosystem: "npm".to_owned(),
        as_of: day(1),
        sha256: "a".repeat(64),
        bytes: 7,
        records: 3,
        left_out: 1,
        index: Some("c".repeat(64)),
        complete: true,
        absent: 2,
    };
    for source in first.provenance.iter_mut().flat_map(|one| &mut one.sources) {
        source.snapshots = vec![snapshot.clone()];
    }
    let digest = first.digest.clone();
    assert_eq!(world.take(first).await?, new(1, 0));
    assert_eq!(world.judge(&a).await?, judged(1, 0));
    let traced = "SELECT h.source, h.digest, h.snapshots::text, h.advisories, h.changed, h.packages FROM nv_advisory_feed_history h
                    JOIN nv_asset_advisory_judgements j USING (seq)";
    let row: (String, String, String, i32, i32, i32) =
        sqlx::query_as(traced).fetch_one(&mut world.owner).await?;
    let snapshots: Value = serde_json::from_str(&row.2)?;
    assert_eq!(
        (row.0.as_str(), row.1, row.3, row.4, row.5),
        ("synthetic", digest, 1, 1, 8)
    );
    assert_eq!(
        snapshots,
        serde_json::json!([{ "source": "synthetic", "snapshots": [{
            "ecosystem": "npm", "asOf": day(1), "sha256": "a".repeat(64), "bytes": 7, "records": 3, "leftOut": 1, "index": "c".repeat(64), "complete": true,
            "absent": 2,
        }] }])
    );

    // It is let go of, so nothing judges it by a later one, and much is taken since.
    let (p, w) = (&alice.principal, &alice.workspace);
    let ended = world.store.deselect(p, w, &a, CORRELATION).await;
    ended.map_err(fail)?.map_err(fail)?;
    sqlx::raw_sql(
        "UPDATE nv_advisory_feed SET seq = 1500;
         INSERT INTO nv_advisory_feed_history(seq, name, as_of, digest, taken_at, snapshots, advisories, changed, older)
         SELECT n, 'Synthetic feed', now(), repeat('b', 64), now(), '[]', 0, 0, 0 FROM generate_series(2, 1500) n",
    )
    .execute(&mut world.owner)
    .await?;
    assert_eq!(world.take(feed(3, &[])?).await?, new(0, 0));
    let kept: Vec<i64> =
        sqlx::query_scalar("SELECT seq FROM nv_advisory_feed_history ORDER BY seq")
            .fetch_all(&mut world.owner)
            .await?;
    assert_eq!(
        (kept.len(), kept.first(), kept.get(1)),
        (1001, Some(&1), Some(&502))
    );
    let judged = world.known(&alice, &a).await?.judged.ok_or("judged")?;
    let origin = Origin {
        source: "synthetic".to_owned(),
        ecosystem: "npm".to_owned(),
        sha256: "a".repeat(64),
        as_of: day(1),
        complete: true,
        absent: 2,
    };
    assert_eq!(judged.sources, [origin], "its owner is still told");
    assert_eq!(judged.as_of, Some(day(1)), "and of when that is");
    world.end().await
}

/// What a list has beside its id: each package with its turn, and its end.
fn listed(named: &Named) -> (Vec<(i32, &str)>, Option<i32>) {
    let packages = named.packages.iter();
    let packages = packages.map(|(turn, package)| (*turn, package.as_str()));
    (packages.collect(), named.cut)
}

/// What a feed is to cover: every package that a judged inventory or a record
/// names, and what is still known from an inventory before, once by the key of
/// its name, and nothing of whose it is. Each workspace has its turn, so that
/// one that names many leaves room for the others. A name is what somebody
/// wrote: one that no registry takes, or that means every package, is not
/// among them, since the program that reads the list would stop at it, or ask
/// for all of an ecosystem.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_packages_of_a_deployment_are_told_by_name_alone() -> Outcome {
    let mut world = World::new().await?;
    let none = world.store.packages(100).await.map_err(fail)?;
    assert_eq!(listed(&none), (vec![], None));
    let (alice, hers) = world.owner_of(7, 3).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [a, partly, gone] = hers.as_slice() else {
        return Err("three repositories".into());
    };
    let b = his.first().ok_or("one")?;
    let before: [States<'_>; 1] = [("of-an-earlier-scan", "1.0.0", "lock")];
    world.scan(&alice, a, 1, true, &before).await?;
    let hers: [States<'_>; 4] = [
        ("Lodash", "4.17.20", "lock"),
        ("lodash", "4.17.21", "pin"),
        ("@scope/one", "1.0.0", "range"),
        ("*", "1.0.0", "lock"),
    ];
    world.scan(&alice, a, 2, true, &hers).await?;
    // Its lockfile could be read once, and what it installed then is judged on.
    let read: [States<'_>; 1] = [("of-a-lockfile", "1.0.0", "lock")];
    world.scan(&alice, partly, 1, true, &read).await?;
    let known = [advisory("GHSA-kn0wn", 1, "of-a-lockfile", "0", "9.0.0")];
    world.take(feed(2, &known)?).await?;
    assert_eq!(world.judge(partly).await?, judged(1, 0));
    let declared: [States<'_>; 1] = [("declared", "1.0.0", "range")];
    world.scan(&alice, partly, 3, false, &declared).await?;

    let let_go: [States<'_>; 1] = [("let-go-of", "1.0.0", "lock")];
    world.scan(&alice, gone, 1, true, &let_go).await?;
    world
        .record(&alice, gone, &[("npm", "let-go-of-too")])
        .await?;
    let (p, w) = (&alice.principal, &alice.workspace);
    let ended = world.store.deselect(p, w, gone, CORRELATION).await;
    ended.map_err(fail)?.map_err(fail)?;
    let his: [States<'_>; 1] = [("Foo_Bar", "1.0.0", "lock")];
    world.scan(&bob, b, 1, true, &his).await?;
    sqlx::raw_sql("UPDATE nv_code_scan_components SET ecosystem = 'pypi' WHERE name = 'Foo_Bar'")
        .execute(&mut world.owner)
        .await?;
    // A record counts the letters of a name, and a registry its bytes.
    let long = "é".repeat(129);
    let parts = [
        ("npm", "node"),
        ("npm", "*"),
        ("npm", &long),
        ("toolchain", "rust"),
    ];
    world.record(&alice, a, &parts).await?;

    let every = [
        (1, "npm/@scope/one"),
        (1, "pypi/foo-bar"),
        (2, "npm/lodash"),
        (3, "npm/declared"),
        (4, "npm/of-a-lockfile"),
        (5, "npm/node"),
    ];
    let all = world.store.packages(100).await.map_err(fail)?;
    assert_eq!(listed(&all), (every.to_vec(), None));
    // Where there is no room for all: the first of each, before what more there is of hers; and of a turn all or none.
    for (most, has, cut) in [
        (3, 3, Some(3)),
        (2, 2, Some(2)),
        (1, 0, Some(1)),
        (6, 6, None),
    ] {
        let some = world.store.packages(most).await.map_err(fail)?;
        let has = every.get(..has).unwrap_or_default().to_vec();
        assert_eq!(listed(&some), (has, cut), "room for {most}");
        assert_ne!(some.list, all.list, "each is a list of its own");
    }
    // Which workspace had which, and when, stays with the service.
    let kept = "SELECT n.ecosystem || '/' || p.name FROM nv_advisory_list_names n CROSS JOIN LATERAL unnest(n.names, n.turns) AS p(name, turn)
                 WHERE n.list_id = $1::uuid AND n.workspace_id = $2::uuid ORDER BY p.turn";
    let kept = sqlx::query_scalar(kept)
        .bind(&all.list)
        .bind(&bob.workspace);
    let kept: Vec<String> = kept.fetch_all(&mut world.owner).await?;
    assert_eq!(kept, ["pypi/foo-bar"]);

    // The last lists stay known, and beside them the one that the feed was made for, however long that is ago.
    let covers = [("npm", "lodash")];
    let made_for = of_these(&day(4), &covers).map(|one| Provenance {
        list: Some(all.list.clone()),
        ..one
    });
    let says = |n: u32, provenance: Option<Provenance>| -> Result<Feed, Failure> {
        Ok(Feed {
            provenance,
            ..feed(n, &[])?
        })
    };
    assert_eq!(world.take(says(4, made_for)?).await?, new(0, 0));
    for _ in 0..25 {
        world.store.packages(100).await.map_err(fail)?;
    }
    let lists =
        "SELECT count(*), count(*) FILTER (WHERE list_id = $1::uuid) FROM nv_advisory_lists";
    let lists: (i64, i64) = sqlx::query_as(lists)
        .bind(&all.list)
        .fetch_one(&mut world.owner)
        .await?;
    assert_eq!(lists, (21, 1));
    // One that was made for a list that is not known here would speak to nobody, and is not taken.
    let unknown = of_these(&day(5), &covers).map(|one| Provenance {
        list: Some("00000000-0000-4000-8000-000000000000".to_owned()),
        ..one
    });
    let refused = Taken::Refused("feed_unknown_list");
    assert_eq!(world.take(says(5, unknown)?).await?, refused);
    world.end().await
}

/// What workspaces were told before 060 is taken over as far as it is known,
/// and no further. The text that the feed has is what one was told only where
/// something of its own was judged by that very text: where not, somebody else
/// may have brought it. Then the id is kept, and since when. A feed that names
/// no list covers nothing for anybody from there on.
#[tokio::test]
async fn what_was_told_before_is_taken_over_as_far_as_it_is_known() -> Outcome {
    const NAME: &str = "060_told_advisories";
    const FILE: &str = include_str!("../../../../db/migrations/060_told_advisories.sql");
    let scratch = Scratch::before(Some(NAME)).await?;
    let mut owner = scratch.owner().await?;
    let [alice, bob] = [account(&mut owner).await?, account(&mut owner).await?];
    let [hers, his] = [&alice.workspace, &bob.workspace];
    // Rows as the store of that day left them, without the scans and repositories that they are of.
    let [old, new] = ["1".repeat(64), "2".repeat(64)];
    let matched = |workspace: &str, id: &str, revision: &str, package: &str, day: u32| {
        let (ecosystem, name) = package.split_once('/').unwrap_or_default();
        format!(
            "INSERT INTO nv_asset_advisories(judgement_id, workspace_id, asset_id, advisory_id, revision, ecosystem, name, version, source, direct, dev, path, state, brought, scan_id, since)
             VALUES (gen_random_uuid(), '{workspace}', gen_random_uuid(), '{id}', '{revision}', '{ecosystem}', '{name}', '1.0.0', 'lock', true, false, 'package-lock.json', 'affected',
                     'inventory', gen_random_uuid(), '2026-12-{day:02}T00:00:00Z');"
        )
    };
    let recalled = |workspace: &str, id: &str, day: u32| {
        format!(
            "WITH c AS (INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, observed_at, fresh_until)
                        VALUES (gen_random_uuid(), '{workspace}', gen_random_uuid(), 'server.tests', 'Synthetic', 'All of it.', 'pass', gen_random_uuid(), repeat('a', 40), 'node',
                                '2026-12-01T00:00:00Z', '2027-12-01T00:00:00Z') RETURNING *)
             INSERT INTO nv_assurance_changes(claim_id, seq, workspace_id, asset_id, at, state, because)
             SELECT c.claim_id, n.seq, c.workspace_id, c.asset_id, n.at, n.state, n.because FROM c,
                    (VALUES (1, '2026-12-01T00:00:00Z'::timestamptz, 'current', '[]'::jsonb),
                            (2, '2026-12-{day:02}T00:00:00Z', 'stale', '[{{\"why\": \"advisory_affects\", \"advisory\": \"{id}\"}}]')) AS n(seq, at, state, because);"
        )
    };
    let rows = [
        // The feed has one as it was judged, and one in another text by now.
        format!(
            "INSERT INTO nv_advisory_feed(feed, seq, name, as_of, digest, taken_at, made_at, source)
             VALUES (true, 7, 'OSV.dev', '2026-12-20T00:00:00Z', repeat('f', 64), now(), '2026-12-20T01:00:00Z', 'osv');
             INSERT INTO nv_advisory_coverage(ecosystem, name) VALUES ('npm', 'lodash'), ('npm', '*');
             INSERT INTO nv_advisories(advisory_id, revision, modified, severity, summary, aliases, record, taken_seq, source)
             VALUES ('GHSA-same', '{old}', '2026-12-10T00:00:00Z', 'high', 'As it was judged', '{{CVE-1}}', '{{}}', 7, 'osv'),
                    ('GHSA-other', '{new}', '2026-12-19T00:00:00Z', 'critical', 'As it is for somebody else', '{{CVE-2}}', '{{}}', 7, 'osv');"
        ),
        matched(hers, "GHSA-same", &old, "npm/Lodash", 12),
        matched(hers, "GHSA-same", &old, "pypi/Zope.Interface", 14),
        matched(hers, "GHSA-other", &old, "npm/minimist", 11),
        recalled(hers, "GHSA-same", 11),
        recalled(hers, "GHSA-only-a-reason", 13),
        matched(his, "GHSA-other", &new, "npm/minimist", 19),
        // One was judged by a feed that said what it covers, for everybody at once, and one by a feed that did not.
        format!(
            "INSERT INTO nv_asset_advisory_judgements(asset_id, workspace_id, scan_id, seq, as_of, whole, components, found, kept, uncovered)
             VALUES (gen_random_uuid(), '{hers}', gen_random_uuid(), 7, '2026-12-20T00:00:00Z', true, 3, 0, 0, '{{1}}'),
                    (gen_random_uuid(), '{his}', gen_random_uuid(), 6, '2026-12-19T00:00:00Z', true, 2, 0, 0, NULL);"
        ),
    ];
    let rows = format!(
        "SET session_replication_role = replica; {} SET session_replication_role = DEFAULT;",
        rows.concat()
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(rows))
        .execute(&mut owner)
        .await?;
    let count = "SELECT (SELECT count(*) FROM nv_asset_advisories) || ' ' || (SELECT count(*) FROM nv_advisories) || ' ' || (SELECT count(*) FROM nv_assurance_changes)";
    let before: String = sqlx::query_scalar(count).fetch_one(&mut owner).await?;
    sqlx::raw_sql(FILE).execute(&mut owner).await?;
    let after: String = sqlx::query_scalar(count).fetch_one(&mut owner).await?;
    assert_eq!(after, before, "no row is removed");

    let told = "SELECT advisory_id || ', ' || COALESCE(severity, 'none') || ', ' || summary || ', ' || array_to_string(aliases, '+') || ', ' || array_to_string(about, '+')
                       || ', ' || to_char(known_since AT TIME ZONE 'UTC', 'MM-DD') || CASE WHEN revision IS NULL THEN ', the id alone' ELSE '' END
                       || CASE WHEN since IS NULL AND told_seq = 0 THEN '' ELSE ', since is known' END
                  FROM nv_workspace_advisories WHERE workspace_id = $1::uuid ORDER BY advisory_id";
    let of = |workspace: &str| sqlx::query_scalar(told).bind(workspace.to_owned());
    let of_hers: Vec<String> = of(hers).fetch_all(&mut owner).await?;
    assert_eq!(
        of_hers,
        [
            "GHSA-only-a-reason, none, , , , 12-13, the id alone",
            "GHSA-other, none, , , npm/minimist, 12-11, the id alone",
            "GHSA-same, high, As it was judged, CVE-1, npm/lodash+pypi/zope-interface, 12-11",
        ]
    );
    let of_his: Vec<String> = of(his).fetch_all(&mut owner).await?;
    assert_eq!(
        of_his,
        ["GHSA-other, critical, As it is for somebody else, CVE-2, npm/minimist, 12-19"]
    );
    let doubts = "SELECT advisory_id FROM nv_assurance_doubts WHERE workspace_id = $1::uuid ORDER BY advisory_id";
    let doubts = sqlx::query_scalar(doubts).bind(hers);
    let doubts: Vec<String> = doubts.fetch_all(&mut owner).await?;
    assert_eq!(doubts, ["GHSA-only-a-reason", "GHSA-same"]);
    let heard: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_advisory_feed f JOIN nv_advisory_list_names n ON n.list_id = f.list_id",
    )
    .fetch_one(&mut owner)
    .await?;
    // An ecosystem that the feed says it has whole is covered without a list. Nobody had compared that one with its source's own list, so it is no word of the rest.
    let covers = "SELECT DISTINCT source || CASE WHEN complete THEN ' whole' ELSE '' END FROM nv_advisory_coverage";
    let sources: Vec<String> = sqlx::query_scalar(covers).fetch_all(&mut owner).await?;
    assert_eq!((heard, sources), (0, vec!["osv".to_owned()]));
    // What was covered was so for everybody at once, and of a date that was everybody's: nothing of it stands.
    let judged = "SELECT uncovered, to_char(as_of AT TIME ZONE 'UTC', 'MM-DD') FROM nv_asset_advisory_judgements ORDER BY components DESC";
    let judged: Vec<(Option<Vec<i32>>, Option<String>)> =
        sqlx::query_as(judged).fetch_all(&mut owner).await?;
    let before = (None, Some("12-19".to_owned()));
    assert_eq!(judged, [(Some(vec![0, 1, 2]), None), before]);
    owner.close().await?;
    scratch.drop().await
}

/// A judgement is by one feed from its beginning to its end, and so is asking
/// about earlier results again: neither begins while another feed is being
/// taken, which would have it tell of the one before in the name of that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn while_a_feed_is_taken_nothing_is_judged_or_asked_about() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let lodash = [("lodash", "4.17.20", "lock")];
    world.scan(&alice, &a, 1, true, &lodash).await?;
    let known = [advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")];
    world.take(feed(2, &known)?).await?;
    let mut takes = world.scratch.owner().await?;
    for reviews in [false, true] {
        sqlx::raw_sql("BEGIN; UPDATE nv_advisory_feed SET checked_at = checked_at")
            .execute(&mut takes)
            .await?;
        let (store, asset) = (world.store.clone(), a.clone());
        let work = tokio::spawn(async move {
            if reviews {
                let reviewed = store.review(&asset, CORRELATION).await;
                reviewed.map(|one| one.is_some())
            } else {
                let judged = store.judge(&asset, CORRELATION).await;
                judged.map(|one| one.is_some())
            }
        });
        let waits = common::someone_waits(&world.scratch).await?;
        sqlx::raw_sql("COMMIT").execute(&mut takes).await?;
        assert!(waits, "reviews: {reviews}");
        assert!(work.await?.map_err(fail)?, "reviews: {reviews}");
    }
    takes.close().await?;
    world.end().await
}

/// A feed as large as one may be takes longer to be kept than an owner's page
/// may take to be read, and here one statement of it alone does. It is taken by
/// a plane with the bounds that it has: refused, it would be so each time, and
/// what is known here would grow old.
#[tokio::test]
async fn a_feed_has_longer_to_be_taken_than_a_page_to_be_read() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let lodash = [("lodash", "4.17.20", "lock")];
    world.scan(&alice, &a, 1, true, &lodash).await?;
    let slow = "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(3.5); RETURN NULL; END $$;
                CREATE TRIGGER slow AFTER INSERT ON nv_advisories FOR EACH STATEMENT EXECUTE FUNCTION slow()";
    sqlx::raw_sql(slow).execute(&mut world.owner).await?;
    let address = world.scratch.role(&ASSET_WRITES).await?;
    let plane = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT);
    world.store = plane.map_err(fail)?;
    let known = [advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")];
    assert_eq!(world.take(feed(2, &known)?).await?, new(1, 0));
    world.end().await
}

/// Whether a repository is judged does not depend on how much others name: one
/// of ordinary size is judged within the bounds that a plane has, by a feed that
/// covers tens of thousands of packages of another workspace, whatever is known
/// of the tables by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repository_is_judged_in_time_beside_one_that_names_much() -> Outcome {
    let mut world = World::new().await?;
    let (bob, his) = world.owner_of(8, 6).await?;
    for (n, asset) in his.iter().enumerate() {
        let names: Vec<String> = (0..5_000).map(|at| format!("another-{n}-{at}")).collect();
        let states = names.iter().map(|name| (name.as_str(), "1.0.0", "lock"));
        let states: Vec<States<'_>> = states.collect();
        world.scan(&bob, asset, 1, true, &states).await?;
    }
    let (alice, hers) = world.owner_of(7, 1).await?;
    let a = hers.first().cloned().unwrap_or_default();
    let names: Vec<String> = (0..2_500).map(|at| format!("package-{at}")).collect();
    let states = names.iter().map(|name| (name.as_str(), "1.0.0", "lock"));
    let states: Vec<States<'_>> = states.collect();
    world.scan(&alice, &a, 1, true, &states).await?;
    let given = world.store.packages(50_000).await.map_err(fail)?;
    let packages = given.packages.iter();
    let covers: Vec<(&str, &str)> = packages
        .filter_map(|(_, one)| one.split_once('/'))
        .collect();
    assert_eq!(covers.len(), 32_500);
    let provenance = of_these(&day(2), &covers).map(|one| Provenance {
        list: Some(given.list.clone()),
        ..one
    });
    let known = [advisory("GHSA-n4med", 1, "package-7", "0", "9.0.0")];
    let taken = Feed {
        provenance,
        ..feed(2, &known)?
    };
    assert_eq!(world.take(taken).await?, new(1, 0));
    let address = world.scratch.role(&ASSET_WRITES).await?;
    let plane = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT);
    let plane = plane.map_err(fail)?;
    for known_well in [false, true] {
        if known_well {
            sqlx::raw_sql("ANALYZE; DELETE FROM nv_asset_advisory_judgements")
                .execute(&mut world.owner)
                .await?;
        }
        let came = plane.judge(&a, CORRELATION).await.map_err(fail)?;
        assert!(came.is_some(), "with statistics: {known_well}");
    }
    let judged = world.known(&alice, &a).await?.judged.ok_or("judged")?;
    assert_eq!((judged.uncovered, judged.found), (Some(vec![]), 1));
    world.end().await
}

/// Nor does it on how much the owner names in other repositories. A long list of
/// names is left out of a table's statistics. So beside a workspace that has one
/// a planner took 30,000 for a few, and each package of this repository was
/// compared with each of them. The feed came after the statistics here, as it
/// does every day: its table has one row, and nobody counts that again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repository_of_an_owner_who_names_much_is_judged_in_time() -> Outcome {
    let mut world = World::new().await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let b = his.first().cloned().unwrap_or_default();
    let states = [("one-package", "1.0.0", "lock")];
    world.scan(&bob, &b, 1, true, &states).await?;
    let (alice, assets) = world.owner_of(7, 6).await?;
    for (n, asset) in assets.iter().enumerate() {
        let names = (0..5_000).map(|at| format!("package-{n}-{at}"));
        let names: Vec<String> = names.collect();
        let states = names.iter().map(|name| (name.as_str(), "1.0.0", "lock"));
        let states: Vec<States<'_>> = states.collect();
        world.scan(&alice, asset, 1, true, &states).await?;
    }
    let a = assets.first().cloned().unwrap_or_default();
    let given = world.store.packages(50_000).await.map_err(fail)?;
    let packages = given.packages.iter();
    let covers: Vec<(&str, &str)> = packages
        .filter_map(|(_, one)| one.split_once('/'))
        .collect();
    assert_eq!(covers.len(), 30_001);
    let provenance = of_these(&day(2), &covers).map(|one| Provenance {
        list: Some(given.list.clone()),
        ..one
    });
    let known = [advisory("GHSA-n4med", 1, "package-0-7", "0", "9.0.0")];
    let taken = Feed {
        provenance,
        ..feed(2, &known)?
    };
    sqlx::raw_sql("ANALYZE").execute(&mut world.owner).await?;
    assert_eq!(world.take(taken).await?, new(1, 0));
    let address = world.scratch.role(&ASSET_WRITES).await?;
    let plane = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT);
    let plane = plane.map_err(fail)?;
    assert_eq!(
        plane.judge(&a, CORRELATION).await.map_err(fail)?,
        judged(1, 0)
    );
    let judged = world.known(&alice, &a).await?.judged.ok_or("judged")?;
    assert_eq!((judged.uncovered, judged.found), (Some(vec![]), 1));
    world.end().await
}

/// What names a repository's packages is read by its ids, a part at a time. So
/// what is gone through for it grows with how much that is: read anew for each
/// part, one repository that much is known of was never judged in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_names_many_packages_is_gone_through_once() -> Outcome {
    let many = 1_500_i64;
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let names: Vec<String> = (0..many).map(|n| format!("package-{n}")).collect();
    let states = names.iter().map(|name| (name.as_str(), "1.0.0", "lock"));
    let states: Vec<States<'_>> = states.collect();
    world.scan(&alice, &a, 1, true, &states).await?;
    let each = names.iter().enumerate();
    let known = each.map(|(n, name)| advisory(&format!("GHSA-n-{n}"), 1, name, "0", "9.0.0"));
    let known: Vec<Value> = known.collect();
    world.take(feed(2, &known)?).await?;
    sqlx::raw_sql("VACUUM ANALYZE")
        .execute(&mut world.owner)
        .await?;
    // What a connection read is counted once it is gone, so each step has a store of its own.
    let mut read = Vec::new();
    for judges in [false, true] {
        let address = world.scratch.role(&ASSET_WRITES).await?;
        let own = AssetStore::connect_lazy_in(&address, "public", common::PATIENT);
        drop(std::mem::replace(&mut world.store, own.map_err(fail)?));
        if judges {
            assert_eq!(world.judge(&a).await?, judged(1_500, 0));
            let address = world.scratch.role(&ASSET_WRITES).await?;
            let own = AssetStore::connect_lazy_in(&address, "public", common::PATIENT);
            drop(std::mem::replace(&mut world.store, own.map_err(fail)?));
        }
        let open = "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'";
        for _ in 0..100 {
            let open: i64 = sqlx::query_scalar(open).fetch_one(&mut world.owner).await?;
            if open == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        sqlx::raw_sql("SELECT pg_stat_clear_snapshot()")
            .execute(&mut world.owner)
            .await?;
        let rows: i64 = sqlx::query_scalar(
            "SELECT (s.seq_tup_read + (SELECT COALESCE(sum(i.idx_tup_read), 0) FROM pg_stat_user_indexes i WHERE i.relid = s.relid))::int8
               FROM pg_stat_user_tables s WHERE s.relname = 'nv_advisory_packages'",
        )
        .fetch_one(&mut world.owner)
        .await?;
        read.push(rows);
    }
    let gone_through = read.iter().fold(0, |before, now| now - before);
    assert!(
        (many..=many * 2).contains(&gone_through),
        "{gone_through} entries for {many} packages"
    );
    world.end().await
}

/// A feed dates each of its sources and ecosystems by itself, and is as old as
/// the oldest. One of them that is dated ahead of the clock keeps the feed from
/// being taken: kept, it would keep every right one of it out until then.
#[tokio::test]
async fn no_part_of_a_feed_is_dated_ahead_of_the_clock() -> Outcome {
    let world = World::new().await?;
    let of = |n: u32, theirs: &str| -> Result<Feed, Failure> {
        let covers = [("npm", "*"), ("pypi", "*")];
        let mut provenance = of_these(&day(n), &covers).ok_or("it says where it is from")?;
        for source in &mut provenance.sources {
            for one in &mut source.snapshots {
                if one.ecosystem == "pypi" {
                    theirs.clone_into(&mut one.as_of);
                }
            }
        }
        Ok(Feed {
            provenance: Some(provenance),
            ..feed(n, &[])?
        })
    };
    let ahead = world.take(of(2, "2126-12-02T00:00:00Z")?).await?;
    assert_eq!(ahead, Taken::Refused("feed_ahead"));
    assert_eq!(world.take(of(3, &day(3))?).await?, new(0, 0));
    world.end().await
}

/// Whose turn it is goes from one workspace to the next: one with many that wait,
/// be it that none of them can be judged, keeps nobody else waiting for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn workspaces_take_turns_and_what_is_set_aside_is_not_asked_for() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let (bob, his) = world.owner_of(8, 2).await?;
    let lodash: [States<'_>; 1] = [("lodash", "4.17.20", "lock")];
    for (who, assets) in [(&alice, &hers), (&bob, &his)] {
        for asset in assets {
            world.scan(who, asset, 1, true, &lodash).await?;
        }
    }
    let known = [advisory("GHSA-1odash", 1, "lodash", "0", "4.17.21")];
    world.take(feed(2, &known)?).await?;
    for asset in &his {
        assert_eq!(world.judge(asset).await?, judged(1, 0));
    }
    // Hers were never judged, and his were by the feed before this one.
    world.take(feed(3, &[])?).await?;
    let due = world.store.to_judge(Vec::new(), 100).await.map_err(fail)?;
    let of_hers = due.iter().map(|one| hers.contains(one));
    assert_eq!(
        of_hers.collect::<Vec<_>>(),
        [true, false, true, false, true]
    );
    let two = world.store.to_judge(Vec::new(), 2).await.map_err(fail)?;
    assert_eq!(Some(&*two), due.get(..2));
    let aside = world.store.to_judge(hers, 100).await.map_err(fail)?;
    assert_eq!(aside, his, "the one that waits longest is first");
    world.end().await
}
