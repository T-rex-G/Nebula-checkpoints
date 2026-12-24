//! An inventory judged again by advisories (NX-7, ADR-125) against PostgreSQL:
//! what a changed feed says of code that did not change, what ends a judgement
//! and what may not, and what a feed that cannot be taken leaves as it was.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use nv_authority_pg::advisories::{Feed, Found, Judged, Known, KnownCount, MAX_KEPT, Taken};
use nv_authority_pg::dependencies::{Dependencies, Quotas};
use nv_manifests::advisory::Advisory;
use serde_json::Value;

mod common;

use common::scanned::{CORRELATION, States, World, advisory, day, fail, whole_coverage};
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

#[allow(clippy::unnecessary_wraps)] // as a repository that was judged is counted
const fn count(affected: i64, possible: i64, current: bool) -> Option<KnownCount> {
    Some(KnownCount {
        affected,
        possible,
        current,
        all: true,
    })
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

    /// What is said beside the findings of each of their repositories.
    async fn counted(&self, who: &Account) -> Result<Vec<Option<KnownCount>>, Failure> {
        let read = self.store.findings(&who.principal, &who.workspace, None);
        let assets = read.await.map_err(fail)?.map_err(fail)?.assets;
        Ok(assets.iter().map(|one| one.known).collect())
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
    assert_eq!(by.as_of, day(2));

    // More becomes known: of a version that is installed, and of a range that reaches one.
    let minimist = advisory("GHSA-minimist", 3, "minimist", "0", "1.2.6");
    let padding = advisory("GHSA-1eftpad", 3, "left-pad", "1.3.0", "1.3.1");
    let third = feed(3, &[lodash.clone(), minimist.clone(), padding])?;
    assert_eq!(world.take(third).await?, new(2, 0));
    let by = world.known(&alice, &a).await?.judged.ok_or("judged")?;
    assert!(!by.current);
    let counted = world.counted(&alice).await?;
    assert_eq!(counted, [count(1, 0, false)], "not by the feed as it is");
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
    assert_eq!(world.counted(&alice).await?, [count(0, 1, true)]);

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
    let counted = world.counted(&alice).await?;
    assert_eq!(counted, [count(1, 0, false)], "not of the latest result");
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
    let short = count(2, 0, true).map(|one| KnownCount { all: false, ..one });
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
    assert_eq!(counted, [count(1, 0, false), None], "nor by any it has");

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
    let waiting = world.store.to_judge(100).await.map_err(fail)?;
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
