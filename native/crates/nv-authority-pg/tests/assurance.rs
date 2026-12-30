//! What was claimed of a repository, asked about again when something it rests
//! on changes (NX-7, ADR-127), against PostgreSQL: which claims a change
//! recalls and which it leaves, what brings one back, what is not known and is
//! said so, and what stays as it was.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use nv_authority_pg::Limits;
use nv_authority_pg::advisories::{self, Feed, Provenance};
use nv_authority_pg::assets::{AssetStore, Refused};
use nv_authority_pg::assurance::{Assurance, Assured, ClaimView, Record, Reviewed, Taken};
use nv_authority_pg::dependencies::Quotas;
use nv_manifests::advisory::Advisory;
use serde_json::{Value, json};
use sqlx::Connection;

mod common;

use common::scanned::{
    CORRELATION, World, advisory, fail, of_everything, of_these, whole_coverage,
};
use common::{Account, Failure, Outcome};

/// The rules in force, and others.
const RULES: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHERS: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const PACKAGES: &str = "scan.packages";
const QUOTAS: Quotas = Quotas {
    osv_query: 1,
    licence: 1,
    registry: 1,
};

/// A review that was made: how many it recalled, and how many it gave back.
type Made = Option<(usize, usize)>;

#[allow(clippy::unnecessary_wraps)] // as a review that was made is answered
const fn reviewed(recalled: usize, restored: usize) -> Made {
    Some((recalled, restored))
}

/// One part of a build: its layer, kind, name and version.
fn part(layer: &str, kind: &str, name: &str, version: Option<&str>) -> Value {
    json!({ "layer": layer, "kind": kind, "name": name, "version": version, "foundIn": "a synthetic build" })
}

/// A check that came to this, resting on these parts.
fn check(key: &str, outcome: &str, rests_on: &[(&str, &str, &str)]) -> Value {
    json!({
        "key": key, "title": format!("Synthetic: {key}"), "scope": "All of it.", "outcome": outcome,
        "engine": { "name": "node", "version": "26.15.0", "digest": null }, "freshDays": 30,
        "restsOn": rests_on.iter().map(|(layer, kind, name)| json!({ "layer": layer, "kind": kind, "name": name })).collect::<Vec<_>>(),
    })
}

const NODE: (&str, &str, &str) = ("installed", "npm", "node");
const DEPLOYED: (&str, &str, &str) = ("deployed", "npm", "node");
const RUST: (&str, &str, &str) = ("installed", "toolchain", "rust");
const CORE: (&str, &str, &str) = ("resolved", "source", "native");

/// One build of a server and a native core, the version of its runtime, and what was checked of it.
fn build(observed_at: &str, node: &str, claims: &[Value]) -> Value {
    json!({
        "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": format!("sha256:{}", "b".repeat(64)),
        "observedAt": observed_at, "policy": { "id": "release-gate", "version": 1 },
        "components": [
            part("installed", "npm", "node", Some(node)), part("installed", "toolchain", "rust", Some("1.95.0")),
            part("resolved", "source", "native", Some("9f8e7d")), part("deployed", "npm", "node", None),
        ],
        "claims": claims,
    })
}

fn both() -> [Value; 3] {
    [
        check("server.tests", "pass", &[NODE]),
        check("native.tests", "pass", &[RUST, CORE]),
        check("deployed.runtime", "unknown", &[DEPLOYED]),
    ]
}

/// The same document with this put at that place, which is there or is a field to add.
fn with(mut document: Value, place: &str, value: Value) -> Value {
    if let Some(at) = document.pointer_mut(place) {
        *at = value;
    } else if let Some(fields) = document.as_object_mut() {
        fields.insert(place.trim_start_matches('/').to_owned(), value);
    }
    document
}

/// The runtime's advisory, fixed in that version.
fn runtime(modified: u32, fixed: &str) -> Value {
    advisory("GHSA-runtime0", modified, "node", "26.0.0", fixed)
}

/// A claim as the tests compare it: its key, what it came to, how it stands, and why.
fn told(claim: &ClaimView) -> String {
    let empty = Vec::new();
    let because = claim.because.as_array().unwrap_or(&empty);
    let whys = because.iter().map(|one| {
        let of = |key: &str| one.get(key).and_then(Value::as_str);
        let about = [of("advisory"), of("then"), of("now").or(of("fixed"))];
        let said: Vec<&str> = about.into_iter().flatten().collect();
        let why = of("why").unwrap_or("?");
        if said.is_empty() {
            why.to_owned()
        } else {
            format!("{why}({})", said.join(" "))
        }
    });
    let mut parts = vec![
        claim.key.clone(),
        claim.outcome.clone(),
        claim.state.clone().unwrap_or_else(|| "unasked".to_owned()),
    ];
    parts.extend(whys);
    parts.join(" ")
}

impl World {
    /// That many hours ago, by the database's clock.
    async fn ago(&mut self, hours: i32) -> Result<String, Failure> {
        let at = sqlx::query_scalar(
            "SELECT to_char((now() - $1 * interval '1 hour') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
        )
        .bind(hours)
        .fetch_one(&mut self.owner)
        .await?;
        Ok(at)
    }

    /// The `n`th feed of today, each a minute later than the one before, that states these and covers every package.
    async fn feed(&mut self, n: u32, records: &[Value]) -> Outcome {
        self.feed_saying(n, records, of_everything).await
    }

    /// The same, saying this of where it is from and what it covers.
    async fn feed_saying(
        &mut self,
        n: u32,
        records: &[Value],
        says: impl FnOnce(&str) -> Option<Provenance>,
    ) -> Outcome {
        let as_of: String = sqlx::query_scalar(
            "SELECT to_char((now() - interval '1 hour' + $1 * interval '1 minute') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
        )
        .bind(i32::try_from(n)?)
        .fetch_one(&mut self.owner)
        .await?;
        let advisories = records
            .iter()
            .map(|record| Some((Advisory::read(record)?, record.to_string())))
            .collect::<Option<_>>()
            .ok_or("every record is an advisory")?;
        let feed = Feed {
            name: "Synthetic feed".to_owned(),
            provenance: says(&as_of),
            as_of,
            digest: format!("{n:064x}"),
            advisories,
        };
        match self.hand_in(feed).await? {
            advisories::Taken::New { .. } => Ok(()),
            other => Err(format!("the feed is not taken as a new one: {other:?}").into()),
        }
    }

    async fn submit(
        &self,
        who: &Account,
        asset: &str,
        document: &Value,
    ) -> Result<Result<Taken, Refused>, Failure> {
        let record = Record::read(document)?;
        let (p, w) = (&who.principal, &who.workspace);
        let taken = self
            .store
            .take_record(p, w, asset, record, CORRELATION)
            .await;
        taken.map_err(fail)
    }

    async fn review(&self, asset: &str) -> Result<Made, Failure> {
        let made = self.review_whole(asset).await?;
        Ok(made.map(|one| (one.recalled, one.restored)))
    }

    async fn review_whole(&self, asset: &str) -> Result<Option<Reviewed>, Failure> {
        self.store.review(asset, CORRELATION).await.map_err(fail)
    }

    /// A plane starts with this engine, and holds scans to these rules where it was given any.
    async fn rules(&self, version: &str, digest: Option<&str>) -> Outcome {
        self.plane_says(1, true, version, digest).await
    }

    /// The `n`th plane says which rules it has: as it starts, or once more while it runs.
    async fn plane_says(
        &self,
        n: u32,
        starts: bool,
        version: &str,
        digest: Option<&str>,
    ) -> Outcome {
        let plane = format!("00000000-0000-4000-8000-{n:012}");
        let said = self.store.rules_in_force(&plane, starts, version, digest);
        said.await.map_err(fail)
    }

    async fn due(&self) -> Result<Vec<String>, Failure> {
        self.store.to_review(Vec::new(), 100).await.map_err(fail)
    }

    async fn read(&self, who: &Account, asset: Option<&str>) -> Result<Assurance, Failure> {
        let read = self
            .store
            .assurance(&who.principal, &who.workspace, asset)
            .await;
        read.map_err(fail)?.map_err(fail)
    }

    async fn of(&self, who: &Account, asset: &str) -> Result<Assured, Failure> {
        let read = self.read(who, Some(asset)).await?;
        read.assets
            .into_iter()
            .next()
            .ok_or_else(|| "one asset".into())
    }

    /// Whether what the dependencies' own page is told is by the latest inventory and the feed as it is now.
    async fn compared(&self, who: &Account, asset: &str) -> Result<Option<bool>, Failure> {
        let read = self
            .store
            .dependencies(&who.principal, &who.workspace, asset, QUOTAS)
            .await;
        let known = read.map_err(fail)?.map_err(fail)?.known;
        Ok(known.and_then(|one| one.judged).map(|one| one.current))
    }

    /// Every claim that nothing took the place of, by key.
    async fn every_one(&self, who: &Account, asset: &str) -> Result<Vec<String>, Failure> {
        let of = self.of(who, asset).await?;
        let mut told: Vec<String> = of
            .claims
            .iter()
            .filter(|one| one.state.as_deref() != Some("replaced"))
            .map(told)
            .collect();
        told.sort();
        Ok(told)
    }

    /// The same, but for what a scan found of its packages itself, which goes the way of what it found in the code: that has
    /// a test of its own.
    async fn stands(&self, who: &Account, asset: &str) -> Result<Vec<String>, Failure> {
        let mut told = self.every_one(who, asset).await?;
        told.retain(|one| !one.starts_with(PACKAGES));
        Ok(told)
    }

    /// A scan of the asset that finished that many hours ago, by these rules, and found this many of that severity.
    async fn scanned(
        &mut self,
        who: &Account,
        asset: &str,
        n: u32,
        hours: i32,
        coverage: &Value,
        grave: bool,
    ) -> Outcome {
        self.scan_saying(
            who,
            asset,
            n,
            coverage,
            Some(1),
            &[("lodash", "4.17.20", "lock")],
        )
        .await?;
        sqlx::query(
            "WITH s AS (
               UPDATE nv_code_scans SET requested_at = now() - $3 * interval '1 hour', started_at = now() - $3 * interval '1 hour',
                      claimed_at = now() - $3 * interval '1 hour', finished_at = now() - $3 * interval '1 hour', ruleset_digest = $4
                WHERE asset_id = $1::uuid AND commit_sha = $2 RETURNING *),
             told AS (UPDATE nv_asset_repositories SET head_checked_at = now() - $3 * interval '1 hour' WHERE asset_id = $1::uuid)
             INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict,
                                               title, why, fix, path, line)
             SELECT scan_id, workspace_id, 'synthetic', asset_id, commit_sha, engine_version, ruleset, 'synthetic', 'security', 'serious', 'proven', 'Synthetic', '', '', 'a.js', 1
               FROM s WHERE $5",
        )
        .bind(asset)
        .bind(format!("{n:040x}"))
        .bind(hours)
        .bind(RULES)
        .bind(grave)
        .execute(&mut self.owner)
        .await?;
        Ok(())
    }

    async fn run(&mut self, statement: &'static str, asset: &str) -> Outcome {
        sqlx::query(statement)
            .bind(asset)
            .execute(&mut self.owner)
            .await?;
        Ok(())
    }

    /// What the feed was made from is as old as if so many days had gone by since, though its file is looked at. What
    /// is asked about again when something grows old is due.
    async fn eight_days_go_by(&mut self) -> Outcome {
        sqlx::raw_sql(
            "UPDATE nv_advisory_feed SET read_at = now(), as_of = now() - interval '8 days';
             UPDATE nv_advisory_snapshots SET as_of = now() - interval '8 days';
             UPDATE nv_asset_advisory_judgements SET as_of = now() - interval '8 days';
             UPDATE nv_assurance_reviews SET aged_at = now() - interval '1 second'",
        )
        .execute(&mut self.owner)
        .await?;
        Ok(())
    }

    /// From here on the store has no more time than a plane gives it.
    async fn held_as_the_plane(&mut self) -> Outcome {
        let address = self.scratch.role(&common::ASSET_WRITES).await?;
        self.store =
            AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT).map_err(fail)?;
        self.store.verify_role().await.map_err(fail)
    }

    async fn text(&mut self, query: &'static str) -> Result<String, Failure> {
        Ok(sqlx::query_scalar(query).fetch_one(&mut self.owner).await?)
    }
}

/// Beside what a record says stands the one thing that this service knows of
/// it by itself: whether a scan of its own was of the commit that it names. A
/// scan of another repository, of another workspace or of another commit is
/// none, nor is one that ended without a result; one that comes after the
/// record is. What the record says came out is as stated all along.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_commit_of_a_record_is_told_as_scanned_here_or_not() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let ([a, other], [b]) = (hers.as_slice(), his.as_slice()) else {
        return Err("two of hers, and one of his".into());
    };
    let whole = whole_coverage();
    let named = |n: u32| json!(format!("{n:040x}"));
    let made = build(&world.ago(72).await?, "26.15.1", &both());
    let record = with(made.clone(), "/revision", named(3));
    for (who, asset) in [(&alice, a), (&bob, b)] {
        world.submit(who, asset, &record).await?.map_err(fail)?;
    }
    // A second record of the same repository, of a commit that was scanned before it came.
    world.scanned(&alice, a, 4, 9, &whole, false).await?;
    let second = with(
        with(made, "/observedAt", json!(world.ago(80).await?)),
        "/revision",
        named(4),
    );
    world.submit(&alice, a, &second).await?.map_err(fail)?;

    world.scanned(&alice, other, 3, 8, &whole, false).await?;
    world.scanned(&alice, a, 5, 7, &whole, false).await?;
    world.scanned(&alice, a, 3, 6, &whole, false).await?;
    world
        .run("UPDATE nv_code_scans SET state = 'failed', reason = 'worker_lost', coverage = NULL, finding_count = NULL WHERE asset_id = $1::uuid AND commit_sha = lpad('3', 40, '0')", a)
        .await?;
    let told = |assured: &Assured| {
        let mut of: Vec<String> = assured
            .claims
            .iter()
            .filter_map(|one| {
                let record = one.evidence.record.as_ref()?;
                let commit = one.revision.trim_start_matches('0');
                Some(format!(
                    "{} {commit} {} {}",
                    one.key, one.outcome, record.revision_scanned
                ))
            })
            .collect();
        of.sort();
        of
    };
    let of = |third: bool, both: bool| {
        let mut all = Vec::new();
        for (key, outcome) in [
            ("deployed.runtime", "unknown"),
            ("native.tests", "pass"),
            ("server.tests", "pass"),
        ] {
            all.push(format!("{key} 3 {outcome} {third}"));
            if both {
                all.push(format!("{key} 4 {outcome} true"));
            }
        }
        all
    };
    assert_eq!(told(&world.of(&alice, a).await?), of(false, true));
    assert_eq!(told(&world.of(&bob, b).await?), of(false, false));

    // The scan that follows the record is of the same commit all the same, and in both answers.
    world
        .run("UPDATE nv_code_scans SET state = 'succeeded', coverage = '{}', finding_count = 0 WHERE asset_id = $1::uuid AND commit_sha = lpad('3', 40, '0')", a)
        .await?;
    assert_eq!(told(&world.of(&alice, a).await?), of(true, true));
    let every = world.read(&alice, None).await?;
    let shown = every.assets.iter().find(|one| one.asset_id == *a);
    assert_eq!(shown.map(told), Some(of(true, false)), "the newest of each");
    assert_eq!(told(&world.of(&bob, b).await?), of(false, false), "his own");
    world.end().await
}

/// The incident this began with: a runtime that a build was qualified on is
/// named by an advisory. What was checked on it is recalled, what was not is
/// left, and what nobody saw deployed is said to be not known. The patched
/// build brings it back, and what was said before is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_advisory_recalls_what_rests_on_it_and_nothing_else() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    world.feed(1, &[]).await?;
    let qualified = build(&world.ago(72).await?, "26.15.0", &both());
    let first = world.submit(&alice, &a, &qualified).await?.map_err(fail)?;
    assert_eq!(world.due().await?, std::slice::from_ref(&a));
    assert_eq!(world.review(&a).await?, reviewed(0, 0));
    let unseen = "deployed.runtime unknown unknown not_observed";
    let standing = [
        unseen,
        "native.tests pass current",
        "server.tests pass current",
    ];
    assert_eq!(world.stands(&alice, &a).await?, standing);
    assert_eq!(world.review(&a).await?, None, "once for each state");

    world.feed(2, &[runtime(2, "26.15.1")]).await?;
    assert_eq!(world.due().await?, std::slice::from_ref(&a));
    assert_eq!(world.review(&a).await?, reviewed(1, 0));
    let recalled = [
        unseen,
        "native.tests pass current",
        "server.tests pass stale advisory_affects(GHSA-runtime0 26.15.0 26.15.1)",
    ];
    assert_eq!(world.stands(&alice, &a).await?, recalled);
    let read = world.read(&alice, Some(&a)).await?;
    let named: Vec<&str> = read.advisories.iter().map(|one| one.id.as_str()).collect();
    assert_eq!(named, ["GHSA-runtime0"], "what the reason names is told of");
    let of = |assured: &Assured, key: &str| {
        let mut claims = assured.claims.iter().filter(|one| one.key == key).cloned();
        claims.next().ok_or("a claim of that key")
    };
    let assured = read.assets.first().ok_or("one asset")?;
    assert_eq!(of(assured, "native.tests")?.changes.len(), 1, "untouched");
    assert_eq!(of(assured, "server.tests")?.changes.len(), 2);
    assert_eq!(of(assured, "server.tests")?.outcome, "pass", "it did pass");

    // The patched build: only the server was checked again, and the core's own result is still what it was.
    let patched = build(
        &world.ago(2).await?,
        "26.15.1",
        &[check("server.tests", "pass", &[NODE])],
    );
    let second = world.submit(&alice, &a, &patched).await?.map_err(fail)?;
    assert_eq!(world.review(&a).await?, reviewed(0, 1));
    assert_eq!(world.stands(&alice, &a).await?, standing);
    let after = world.of(&alice, &a).await?;
    let servers: Vec<&ClaimView> = after
        .claims
        .iter()
        .filter(|one| one.key == "server.tests")
        .collect();
    let [now, then] = servers.as_slice() else {
        return Err("both are kept".into());
    };
    let record = |claim: &ClaimView| {
        claim
            .evidence
            .record
            .as_ref()
            .map(|one| one.record_id.clone())
    };
    assert_eq!(record(now), Some(second.record_id));
    assert_eq!(record(then), Some(first.record_id));
    assert_eq!(then.replaced_by.as_ref(), Some(&now.claim_id));
    assert_eq!(
        told(then),
        "server.tests pass replaced advisory_affects(GHSA-runtime0 26.15.0 26.15.1)"
    );
    let history: Vec<&str> = then.changes.iter().map(|one| one.state.as_str()).collect();
    assert_eq!(history, ["replaced", "stale", "current"]);
    // The newest version seen of each part, and the one nobody saw.
    let parts: Vec<(&str, Option<&str>)> = after
        .parts
        .iter()
        .filter(|one| one.name == "node")
        .map(|one| (one.layer.as_str(), one.version.as_deref()))
        .collect();
    assert_eq!(parts, [("deployed", None), ("installed", Some("26.15.1"))]);

    let events = world
        .store
        .activity(&alice.principal, &alice.workspace)
        .await;
    let counted: Vec<(i32, i32)> = events
        .map_err(fail)?
        .map_err(fail)?
        .events
        .iter()
        .filter_map(|event| event.claims.map(|one| (one.recalled, one.restored)))
        .collect();
    assert_eq!(counted, [(0, 1), (1, 0)]);
    world.end().await
}

/// An advisory that is corrected, or withdrawn, gives back what it took. A
/// source that is missing, old or read no more says nothing, and a pass that
/// rests on its silence is then not known to hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_correction_gives_back_and_silence_is_no_answer() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let claims = [
        check("server.tests", "pass", &[NODE]),
        check("native.tests", "pass", &[RUST, CORE]),
    ];
    let record = build(&world.ago(72).await?, "26.15.0", &claims);
    world.submit(&alice, &a, &record).await?.map_err(fail)?;
    let core = "native.tests pass current";
    assert_eq!(world.review(&a).await?, reviewed(0, 0));
    assert_eq!(
        world.stands(&alice, &a).await?,
        [core, "server.tests pass unknown source_missing"]
    );

    world.feed(1, &[]).await?;
    assert_eq!(world.review(&a).await?, reviewed(0, 1));
    let affected = "server.tests pass stale advisory_affects(GHSA-runtime0 26.15.0 26.15.1)";
    let steps: [(Value, Made, &str); 6] = [
        (runtime(2, "26.15.1"), reviewed(1, 0), affected),
        // What was published is corrected: the version it is fixed in is the one that was checked.
        (
            runtime(3, "26.15.0"),
            reviewed(0, 1),
            "server.tests pass current",
        ),
        (runtime(4, "26.15.1"), reviewed(1, 0), affected),
        (
            with(
                runtime(5, "26.15.1"),
                "/withdrawn",
                "2026-12-05T00:00:00Z".into(),
            ),
            reviewed(0, 1),
            "server.tests pass current",
        ),
        // The source has an earlier text again. It is no word that the withdrawal was a mistake, nor that it stands.
        (
            runtime(2, "26.15.1"),
            reviewed(1, 0),
            "server.tests pass unknown not_covered(26.15.0)",
        ),
        (runtime(6, "26.15.1"), reviewed(0, 0), affected),
    ];
    for (n, (record, changed, says)) in (2_u32..).zip(steps) {
        world.feed(n, std::slice::from_ref(&record)).await?;
        assert_eq!(world.review(&a).await?, changed, "{n}");
        assert_eq!(world.stands(&alice, &a).await?, [core, says], "{n}");
    }

    // Nobody reads the feed any more, and then it is read and old. What an advisory said still holds.
    world
        .run(
            "UPDATE nv_advisory_feed SET read_at = now() - interval '6 minutes' WHERE $1 <> ''",
            &a,
        )
        .await?;
    assert_eq!(world.review(&a).await?, reviewed(0, 0));
    let and = |why: &str| format!("{affected} {why}");
    assert_eq!(
        world.stands(&alice, &a).await?,
        [core.to_owned(), and("source_unread")]
    );
    world.eight_days_go_by().await?;
    world.review(&a).await?;
    assert_eq!(
        world.stands(&alice, &a).await?,
        [core.to_owned(), and("source_old")]
    );
    world.end().await
}

/// What a result rests on grows old by itself, by the date of the source that
/// covers it, and of no other that the feed has: that one is of what others
/// use. Then it is asked about again, though nothing was written since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_grows_old_with_the_source_of_what_it_rests_on() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    let claims = [check("server.tests", "pass", &[NODE])];
    let record = build(&world.ago(72).await?, "26.15.1", &claims);
    world.submit(&alice, &a, &record).await?.map_err(fail)?;
    world.feed(1, &[]).await?;
    world
        .run(
            "WITH other AS (UPDATE nv_advisory_snapshots SET as_of = now() - interval '30 days' WHERE ecosystem = 'pypi')
             UPDATE nv_advisory_snapshots SET as_of = now() - interval '7 days' + interval '3 seconds' WHERE ecosystem = 'npm' AND $1 <> ''",
            &a,
        )
        .await?;
    world.review(&a).await?;
    assert_eq!(
        world.stands(&alice, &a).await?,
        ["server.tests pass current"]
    );
    assert_eq!(world.review(&a).await?, None, "nothing is another by now");
    tokio::time::sleep(std::time::Duration::from_millis(3_200)).await;
    let due = world.store.to_review(Vec::new(), 10).await;
    assert_eq!(due.map_err(fail)?, [a.as_str()]);
    let waits = "server.tests pass unasked";
    assert_eq!(world.stands(&alice, &a).await?, [waits]);
    assert_eq!(world.review(&a).await?, reviewed(1, 0));
    let old = "server.tests pass unknown source_old";
    assert_eq!(world.stands(&alice, &a).await?, [old]);
    world.end().await
}

/// A build is what was seen of it last. One that is seen elsewhere at another
/// version recalls what rests on that part alone, and an inventory that claims
/// nothing is enough to say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_version_seen_later_recalls_what_rests_on_that_part() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    world.feed(1, &[]).await?;
    let seen = build(
        &world.ago(48).await?,
        "26.15.1",
        &[
            check("server.tests", "pass", &[NODE]),
            check("native.tests", "pass", &[RUST, CORE]),
            check("deployed.runtime", "pass", &[DEPLOYED]),
        ],
    );
    let seen = with(seen, "/components/3/version", "26.15.1".into());
    world.submit(&alice, &a, &seen).await?.map_err(fail)?;
    assert_eq!(world.review(&a).await?, reviewed(0, 0));

    // What is deployed is not what was built.
    let running = |version| json!([part("deployed", "npm", "node", version)]);
    let inventory = with(
        build(&world.ago(3).await?, "26.15.1", &[]),
        "/components",
        running(Some("26.15.0")),
    );
    world.submit(&alice, &a, &inventory).await?.map_err(fail)?;
    assert_eq!(world.review(&a).await?, reviewed(1, 0));
    assert_eq!(
        world.stands(&alice, &a).await?,
        [
            "deployed.runtime pass stale component_changed(26.15.1 26.15.0)",
            "native.tests pass current",
            "server.tests pass current",
        ]
    );
    // One that did not look says nothing of what it did not see.
    let inventory = with(
        with(inventory, "/components", running(None)),
        "/observedAt",
        world.ago(2).await?.into(),
    );
    world.submit(&alice, &a, &inventory).await?.map_err(fail)?;
    assert_eq!(world.review(&a).await?, reviewed(0, 0));
    assert_eq!(
        world.stands(&alice, &a).await?.first().map(String::as_str),
        Some("deployed.runtime pass stale component_changed(26.15.1 26.15.0)")
    );
    world.end().await
}

/// A policy taken back recalls what was made under that version, in every
/// repository of the workspace, and nothing made under another. A check older
/// than it said it would be fresh is asked about again by the clock alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_taken_back_and_time_recall_too() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 2).await?;
    let [a, b] = assets.as_slice() else {
        return Err("two repositories".into());
    };
    let claims = [check("native.tests", "pass", &[CORE])];
    let made = build(&world.ago(48).await?, "26.15.1", &claims);
    let other = with(made.clone(), "/policy/version", 2.into());
    world.submit(&alice, a, &made).await?.map_err(fail)?;
    world.submit(&alice, b, &other).await?.map_err(fail)?;
    for asset in [a, b] {
        assert_eq!(world.review(asset).await?, reviewed(0, 0));
    }
    let revoke = async |policy: (&str, i32)| {
        let (p, w) = (&alice.principal, &alice.workspace);
        world
            .store
            .revoke_qualification_policy(p, w, policy, "It let a runtime by.", CORRELATION)
            .await
            .map_err(fail)
    };
    assert_eq!(revoke(("release-gate", 3)).await?, Err(Refused::Unknown));
    assert_eq!(revoke(("release-gate", 1)).await?, Ok(true));
    assert_eq!(revoke(("release-gate", 1)).await?, Ok(false), "once");
    let mut due = world.due().await?;
    due.sort();
    let mut all = assets.clone();
    all.sort();
    assert_eq!(due, all);
    assert_eq!(world.review(a).await?, reviewed(1, 0));
    assert_eq!(world.review(b).await?, reviewed(0, 0));
    assert_eq!(
        world.stands(&alice, a).await?,
        ["native.tests pass stale policy_revoked(release-gate 1)"]
    );
    assert_eq!(
        world.stands(&alice, b).await?,
        ["native.tests pass current"]
    );

    // It is fresh for a day, and that day ends in two seconds.
    let nearly: String = sqlx::query_scalar(
        "SELECT to_char((now() - interval '1 day' + interval '2 seconds') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')",
    )
    .fetch_one(&mut world.owner)
    .await?;
    let brief = with(
        check("native.tests", "pass", &[CORE]),
        "/freshDays",
        1.into(),
    );
    let aging = with(
        build(&nearly, "26.15.1", &[brief]),
        "/policy/version",
        2.into(),
    );
    world.submit(&alice, b, &aging).await?.map_err(fail)?;
    assert_eq!(world.review(b).await?, reviewed(0, 0));
    assert_eq!(
        world.stands(&alice, b).await?,
        ["native.tests pass current"]
    );
    tokio::time::sleep(std::time::Duration::from_millis(2_200)).await;
    assert_eq!(world.due().await?, std::slice::from_ref(b));
    assert_eq!(world.review(b).await?, reviewed(1, 0));
    assert_eq!(
        world.stands(&alice, b).await?,
        ["native.tests pass stale aged"]
    );
    assert_eq!(world.due().await?, Vec::<String>::new(), "and once");
    world.end().await
}

/// A scan whose inventory is not whole could not say, and that is why: no
/// advisory is gone that never was. One that comes is said, and once it is
/// withdrawn the claim is again what it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_of_an_inventory_says_nothing_of_an_advisory_that_never_was() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let asset = assets.first().ok_or("a repository")?;
    world.feed(1, &[]).await?;
    let part = with(whole_coverage(), "/inventoryComplete", false.into());
    world.scanned(&alice, asset, 1, 5, &part, false).await?;
    let lodash = |modified| advisory("GHSA-1odash", modified, "lodash", "0", "4.17.21");
    let withdrawn = with(lodash(3), "/withdrawn", "2026-12-03T00:00:00Z".into());
    let unknown = "scan.dependencies unknown current";
    for (n, stated, says, changed) in [
        (2, vec![], unknown, reviewed(0, 0)),
        (
            3,
            vec![lodash(2)],
            "scan.dependencies unknown stale advisory_affects(GHSA-1odash 4.17.20 4.17.21)",
            reviewed(1, 0),
        ),
        // It stands again, and is no check that holds again: it never passed.
        (4, vec![withdrawn], unknown, reviewed(0, 0)),
    ] {
        world.feed(n, &stated).await?;
        world.store.judge(asset, CORRELATION).await.map_err(fail)?;
        assert_eq!(world.review(asset).await?, changed, "feed {n}");
        assert_eq!(
            world
                .stands(&alice, asset)
                .await?
                .last()
                .map(String::as_str),
            Some(says),
            "feed {n}"
        );
    }
    world.end().await
}

/// What this service checked itself is claimed too: what a scan came to, of
/// which commit and by which rules. It is asked about again when the branch
/// moves, when other rules are in force and when a scan is under way, and says
/// nothing once the access is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_is_claimed_and_asked_about_as_a_record_is() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 3).await?;
    let [a, b, c] = assets.as_slice() else {
        return Err("three repositories".into());
    };
    world.feed(1, &[]).await?;
    world.rules("3.0.0", Some(RULES)).await?;
    let part_read = with(whole_coverage(), "/complete", false.into());
    world
        .scanned(&alice, a, 1, 5, &whole_coverage(), false)
        .await?;
    world.scanned(&alice, b, 2, 5, &part_read, false).await?;
    world
        .scanned(&alice, c, 3, 5, &whole_coverage(), true)
        .await?;
    for asset in &assets {
        // Before its inventory was judged there is nothing to say of its dependencies.
        world.review(asset).await?;
        assert_eq!(world.stands(&alice, asset).await?.len(), 1);
        world.store.judge(asset, CORRELATION).await.map_err(fail)?;
        assert_eq!(world.review(asset).await?, reviewed(0, 0));
    }
    let known = "scan.dependencies pass current";
    for (asset, code) in [
        (a, "scan.code pass current"),
        (b, "scan.code unknown current"),
        (c, "scan.code fail current"),
    ] {
        assert_eq!(world.stands(&alice, asset).await?, [code, known]);
    }

    // An advisory changes what is said of the dependencies, and nothing of the code.
    let lodash = advisory("GHSA-1odash", 2, "lodash", "0", "4.17.21");
    world.feed(2, std::slice::from_ref(&lodash)).await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    assert_eq!(world.review(a).await?, reviewed(1, 0));
    assert_eq!(
        world.stands(&alice, a).await?,
        [
            "scan.code pass current",
            "scan.dependencies pass stale advisory_affects(GHSA-1odash 4.17.20 4.17.21)",
        ]
    );
    // The next scan finds it: a failure that stands, until its reason is gone. It is not a check that holds again.
    world
        .scanned(&alice, a, 4, 3, &whole_coverage(), false)
        .await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    assert_eq!(world.review(a).await?, reviewed(0, 0));
    assert_eq!(
        world.stands(&alice, a).await?,
        ["scan.code pass current", "scan.dependencies fail current"]
    );
    let corrected = advisory("GHSA-1odash", 3, "lodash", "0", "4.17.20");
    world.feed(3, std::slice::from_ref(&corrected)).await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    assert_eq!(
        world.stands(&alice, a).await?,
        [
            "scan.code pass current",
            "scan.dependencies fail stale advisory_gone",
        ]
    );
    // Nobody judged by the last feed: not for seconds, in which it is being asked about, and then for minutes. A feed
    // that is taken anew meanwhile does not begin the wait anew.
    let asked = "scan.dependencies pass unasked";
    let minutes = "UPDATE nv_assurance_reviews SET waits_since = waits_since - interval '2 minutes' WHERE asset_id = $1::uuid";
    for n in 4..7 {
        world.feed(n, &[]).await?;
        world.review(b).await?;
        assert_eq!(
            world.stands(&alice, b).await?.last().map(String::as_str),
            Some(asked)
        );
        world.run(minutes, b).await?;
    }
    world.feed(7, &[]).await?;
    assert_eq!(world.review(b).await?, reviewed(1, 0));
    assert_eq!(
        world.stands(&alice, b).await?,
        [
            "scan.code unknown current",
            "scan.dependencies pass unknown source_unread",
        ]
    );

    // The branch is elsewhere: of what stood, what was found in the code and of the packages falls.
    world.review(a).await?;
    let is = "UPDATE nv_asset_repositories SET head_sha = repeat('9', 40), head_checked_at = now() WHERE asset_id = $1::uuid";
    world.run(is, a).await?;
    assert_eq!(world.review(a).await?, reviewed(2, 0));
    let moved = format!("{:040x} {}", 4, "9".repeat(40));
    let first = async |world: &World, asset: &str| {
        let stands = world.stands(&alice, asset).await?;
        Ok::<_, Failure>(stands.first().cloned().unwrap_or_default())
    };
    assert_eq!(
        first(&world, a).await?,
        format!("scan.code pass stale revision_moved({moved})")
    );
    // It is being checked again, and then that came to nothing.
    let live = "INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine,
                       engine_version, ruleset, state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at)
                SELECT gen_random_uuid(), workspace_id, asset_id, authority_id, authority_epoch, requested_by, 'live-scan-of-a-test', repeat('9', 40), engine, engine_version, ruleset,
                       'queued', 'admitted', 'queued', 0, 3, 10, 1000, 60, now() FROM nv_code_scans WHERE asset_id = $1::uuid LIMIT 1";
    world.run(live, a).await?;
    world.review(a).await?;
    assert_eq!(
        first(&world, a).await?,
        format!("scan.code pass requalifying revision_moved({moved})")
    );
    world
        .run(
            "UPDATE nv_code_scans SET state = 'cancelled', reason = 'cancelled', stage = 'finished', finished_at = now() WHERE asset_id = $1::uuid AND state = 'queued'",
            a,
        )
        .await?;
    world.review(a).await?;
    assert_eq!(
        first(&world, a).await?,
        format!("scan.code pass stale revision_moved({moved})")
    );

    // Other rules are in force: what these read is read again, and what a record says is not theirs.
    let record = build(
        &world.ago(48).await?,
        "26.15.1",
        &[check("native.tests", "pass", &[CORE])],
    );
    world.submit(&alice, c, &record).await?.map_err(fail)?;
    world.store.judge(c, CORRELATION).await.map_err(fail)?;
    world.review(c).await?;
    let recalled = |rules: &str| {
        [
            "native.tests pass current".to_owned(),
            format!("scan.code fail stale engine_changed({rules})"),
            format!("scan.dependencies pass stale engine_changed({rules})"),
        ]
    };
    world.rules("3.0.0", Some(OTHERS)).await?;
    assert_eq!(world.review(c).await?, reviewed(3, 0));
    let others = recalled(&format!("{RULES} {OTHERS}"));
    assert_eq!(world.stands(&alice, c).await?, others);
    // A plane that was given none takes a scan by any: no rules are others than those in force.
    world.rules("3.0.0", None).await?;
    assert_eq!(world.review(c).await?, reviewed(0, 2));
    // Another engine is, though nobody says which rules it has.
    world.rules("3.0.1", None).await?;
    assert_eq!(world.review(c).await?, reviewed(3, 0));
    assert_eq!(world.stands(&alice, c).await?, recalled("3.0.0 3.0.1"));
    // The ones that read these are in force again. Two of the three had passed.
    world.rules("3.0.0", Some(RULES)).await?;
    assert_eq!(world.review(c).await?, reviewed(0, 2));

    // The access has to be proven again, and is; then it ends. What was checked is kept, and nothing is said to hold.
    let expires = "UPDATE nv_asset_grants SET proof_verified_at = now() - interval '31 days', issued_at = now() - interval '31 days', expires_at = now()
                    WHERE asset_id = $1::uuid AND state = 'verified'";
    let proven = "UPDATE nv_asset_grants SET expires_at = now() + interval '30 days' WHERE asset_id = $1::uuid AND state = 'verified'";
    let silent = async |world: &World| {
        let of = world.of(&alice, c).await?;
        let ended = |one: &ClaimView| {
            one.state.as_deref() == Some("unknown") && told(one).contains("access_ended")
        };
        Ok::<_, Failure>((of.access, of.claims.iter().filter(|one| ended(one)).count()))
    };
    world.run(expires, c).await?;
    assert_eq!(world.review(c).await?, reviewed(4, 0));
    assert_eq!(silent(&world).await?, (false, 4));
    world.run(proven, c).await?;
    assert_eq!(world.review(c).await?, reviewed(0, 3));
    assert_eq!(silent(&world).await?, (true, 0));
    let ended = world
        .store
        .deselect(&alice.principal, &alice.workspace, c, CORRELATION)
        .await;
    ended.map_err(fail)?.map_err(fail)?;
    assert_eq!(world.review(c).await?, reviewed(4, 0));
    assert_eq!(silent(&world).await?, (false, 4));
    world.end().await
}

/// What a scan itself found of its packages is a claim of its own: grave, it is
/// in no other, whether or not there is a feed and whatever that says; and a
/// scan that did not list them all could not say.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_scan_finds_of_its_packages_is_claimed_apart() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    let whole = whole_coverage();
    let of_packages = "INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict,
                                                         title, why, fix, path, line)
                       SELECT scan_id, workspace_id, 'of-' || category, asset_id, commit_sha, engine_version, ruleset, 'DEP-003', category, 'critical', 'proven', 'Synthetic', '', '', 'package.json', 1
                         FROM (SELECT * FROM nv_code_scans WHERE asset_id = $1::uuid ORDER BY requested_at DESC LIMIT 1) s, unnest(ARRAY['dependencies', 'licences']) AS category";
    world.rules("3.0.0", Some(RULES)).await?;
    world.scanned(&alice, a, 1, 9, &whole, false).await?;
    world.run(of_packages, a).await?;
    world.review(a).await?;
    let (code, failed) = ("scan.code pass current", "scan.packages fail current");
    assert_eq!(world.every_one(&alice, a).await?, [code, failed]);

    // A feed that names none of them says so, and takes nothing from what the scan found.
    world.feed(1, &[]).await?;
    world.scanned(&alice, a, 2, 7, &whole, false).await?;
    world.run(of_packages, a).await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    let known = "scan.dependencies pass current";
    assert_eq!(world.every_one(&alice, a).await?, [code, known, failed]);

    let unasked = json!(["dependency_advisories_not_checked"]);
    for (n, coverage, says, scope) in [
        (
            3,
            whole.clone(),
            "scan.packages pass current",
            "What the scan itself found of its packages and their licences. An advisory published since is no part of it.",
        ),
        (
            4,
            with(whole.clone(), "/limits", unasked),
            "scan.packages pass current",
            "What the scan itself found of its packages and their licences. It asked nobody which advisories name them.",
        ),
        (
            5,
            with(whole.clone(), "/inventoryComplete", false.into()),
            "scan.packages unknown current",
            "Part of its packages: the scan says what was left out. An advisory published since is no part of it.",
        ),
    ] {
        let hours = i32::try_from(8_u32.saturating_sub(n))?;
        world.scanned(&alice, a, n, hours, &coverage, false).await?;
        world.review(a).await?;
        let of = world.of(&alice, a).await?;
        let newest =
            |one: &&ClaimView| one.key == PACKAGES && one.state.as_deref() != Some("replaced");
        let one = of.claims.iter().find(newest).ok_or("a claim")?;
        assert_eq!(
            (told(one).as_str(), one.scope.as_str()),
            (says, scope),
            "{n}"
        );
    }
    world.end().await
}

/// A scan that has finished says where the branch is, before anything else is
/// known of it: what the one before claimed is not said to hold again while its
/// own inventory was not judged, nor where it has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_newest_scan_says_where_the_branch_is_before_it_is_judged() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    let whole = whole_coverage();
    world.rules("3.0.0", Some(RULES)).await?;
    world.feed(1, &[]).await?;
    world.scanned(&alice, a, 1, 9, &whole, false).await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    let code = "scan.code pass current";
    let known = "scan.dependencies pass current";
    assert_eq!(world.stands(&alice, a).await?, [code, known]);

    // The branch is seen elsewhere, and is scanned there.
    let seen = "UPDATE nv_asset_repositories SET head_branch = default_branch, head_sha = lpad('2', 40, '0'), head_checked_at = now() - interval '8 hours'
                 WHERE asset_id = $1::uuid";
    world.run(seen, a).await?;
    assert_eq!(world.review(a).await?, reviewed(3, 0));
    world.scanned(&alice, a, 2, 7, &whole, false).await?;
    assert_eq!(
        world.review(a).await?,
        reviewed(0, 2),
        "what it found itself"
    );
    // Its packages are still to be compared, and that is not mended by one more scan: so the older one is not said to need one.
    let waits = "scan.dependencies pass unasked";
    assert_eq!(world.stands(&alice, a).await?, [code, waits]);
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    assert_eq!(world.review(a).await?, reviewed(0, 1));
    assert_eq!(world.stands(&alice, a).await?, [code, known]);

    // The next publishes no list of packages. The feed is read all the same, and minutes later too.
    world.scan_saying(&alice, a, 3, &whole, None, &[]).await?;
    let late = "WITH s AS (UPDATE nv_code_scans SET requested_at = now() - interval '6 hours', started_at = now() - interval '6 hours', claimed_at = now() - interval '6 hours',
                                 finished_at = now() - interval '6 hours', ruleset_digest = repeat('1', 64) WHERE asset_id = $1::uuid AND commit_sha = lpad('3', 40, '0'))
                UPDATE nv_advisory_feed SET taken_at = now() - interval '6 minutes'";
    world.run(late, a).await?;
    world.review(a).await?;
    let moved = format!(
        "scan.dependencies pass stale revision_moved({:040x} {:040x})",
        2, 3
    );
    assert_eq!(world.stands(&alice, a).await?, [code, &moved]);
    world.end().await
}

/// A feed whose file cannot be read says nothing of now, though what was taken
/// of it is of today. One older than what was taken is refused, and no outage.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_cannot_be_read_is_heard_as_silence() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    world.feed(1, &[]).await?;
    let record = build(&world.ago(72).await?, "26.15.1", &both());
    world.submit(&alice, a, &record).await?.map_err(fail)?;
    world.review(a).await?;
    let server = async |world: &World| {
        let stands = world.stands(&alice, a).await?;
        Ok::<_, Failure>(stands.last().cloned().unwrap_or_default())
    };
    let holds = "server.tests pass current";
    assert_eq!(server(&world).await?, holds);
    // Two planes, of which one has no file: that one alone finds nothing is no silence, and changes nothing.
    for problem in [None, Some("feed_missing"), Some("feed_older"), None] {
        world.store.feed_checked(problem).await.map_err(fail)?;
        assert_eq!(world.review(a).await?, None, "{problem:?}");
    }
    // Nobody finds it as it should be for minutes, whatever keeps it from being read.
    let later =
        "UPDATE nv_advisory_feed SET read_at = read_at - interval '6 minutes' WHERE $1 <> ''";
    world.run(later, a).await?;
    for (problem, changed, says) in [
        (
            Some("feed_unreadable"),
            reviewed(1, 0),
            "server.tests pass unknown source_unread",
        ),
        (
            Some("feed_missing"),
            None,
            "server.tests pass unknown source_unread",
        ),
        (Some("feed_older"), reviewed(0, 1), holds),
    ] {
        world.store.feed_checked(problem).await.map_err(fail)?;
        assert_eq!(world.review(a).await?, changed, "{problem:?}");
        assert_eq!(server(&world).await?, says, "{problem:?}");
    }

    // Another file of the same date is taken by nobody, and is not what was read.
    let as_of = world.text("SELECT to_char(as_of AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM nv_advisory_feed").await?;
    let said = Feed {
        name: "Synthetic feed".to_owned(),
        provenance: of_everything(&as_of),
        as_of,
        digest: "e".repeat(64),
        advisories: Vec::new(),
    };
    let refused = advisories::Taken::Refused("feed_same_date");
    let taken = world.store.take_feed(said.clone()).await.map_err(fail)?;
    assert_eq!(taken, refused);
    assert_eq!(world.review(a).await?, None, "it was read a moment ago");
    world.run(later, a).await?;
    let taken = world.store.take_feed(said).await.map_err(fail)?;
    assert_eq!(taken, refused);
    assert_eq!(world.review(a).await?, reviewed(1, 0));
    world.end().await
}

/// Whoever runs last says which rules are in force, and goes on saying it. One
/// that ran before takes its place only once it is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rules_are_those_of_a_plane_that_runs() -> Outcome {
    let mut world = World::new().await?;
    let force = "SELECT ruleset_digest FROM nv_assurance_rules";
    let (one, other) = (Some(RULES), Some(OTHERS));
    world.plane_says(1, true, "3.0.0", one).await?;
    world.plane_says(2, true, "3.0.0", other).await?;
    world.plane_says(1, false, "3.0.0", one).await?;
    assert_eq!(world.text(force).await?, OTHERS);
    // One of before is started once more, and then it is gone.
    world.plane_says(1, true, "3.0.0", one).await?;
    world.plane_says(2, false, "3.0.0", other).await?;
    assert_eq!(world.text(force).await?, RULES);
    // A turn or two that were missed are no silence.
    let late =
        "UPDATE nv_assurance_rules SET said_at = now() - interval '2 minutes' WHERE $1 <> ''";
    world.run(late, "it").await?;
    world.plane_says(2, false, "3.0.0", other).await?;
    assert_eq!(world.text(force).await?, RULES);
    let gone =
        "UPDATE nv_assurance_rules SET said_at = now() - interval '6 minutes' WHERE $1 <> ''";
    world.run(gone, "it").await?;
    world.plane_says(2, false, "3.0.0", other).await?;
    assert_eq!(world.text(force).await?, OTHERS);
    world.end().await
}

/// A plane that runs on speaks for the one that is gone before what that said
/// last counts as said by nobody. It tries once a minute: so a minute before
/// that, it is let to, and no pass is recalled and given back in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plane_that_runs_on_speaks_before_the_rules_are_unsaid() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    world
        .scanned(&alice, a, 1, 5, &whole_coverage(), false)
        .await?;
    world.plane_says(2, true, "3.0.0", Some(RULES)).await?;
    world.plane_says(1, true, "3.0.0", Some(RULES)).await?;
    world.review(a).await?;
    let stands = ["scan.code pass current"];
    assert_eq!(world.stands(&alice, a).await?, stands);

    let gone =
        "UPDATE nv_assurance_rules SET said_at = now() - interval '4 minutes' WHERE $1 <> ''";
    world.run(gone, "it").await?;
    world.plane_says(2, false, "3.0.0", Some(RULES)).await?;
    let now = "SELECT (said_at > now() - interval '1 minute')::text FROM nv_assurance_rules";
    assert_eq!(
        world.text(now).await?,
        "true",
        "the one that runs on says it"
    );
    assert_eq!(world.review(a).await?, None, "nothing changed");
    assert_eq!(world.stands(&alice, a).await?, stands);
    world.end().await
}

/// A scan stands by the rules in force, which a plane that runs goes on
/// saying. Where none has for minutes, or ever, nobody knows which they are: a
/// pass by the ones said last is not told to stand, whether it is asked about
/// again or only read. What failed did, and a record is by no rules of ours.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_does_not_stand_by_rules_that_nobody_goes_on_saying() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 2).await?;
    let [a, b] = assets.as_slice() else {
        return Err("two repositories".into());
    };
    let checked = [check("native.tests", "pass", &[CORE])];
    let record = build(&world.ago(48).await?, "26.15.1", &checked);
    for (asset, n, grave) in [(a, 1, false), (b, 2, true)] {
        world
            .scanned(&alice, asset, n, 5, &whole_coverage(), grave)
            .await?;
        world.submit(&alice, asset, &record).await?.map_err(fail)?;
    }
    let tests = "native.tests pass current";
    let unsaid = [tests, "scan.code pass unknown rules_unsaid"];
    let stands = [tests, "scan.code pass current"];
    let failed = [tests, "scan.code fail current"];
    assert_eq!(world.review(a).await?, reviewed(0, 0));
    assert_eq!(world.stands(&alice, a).await?, unsaid, "none ever did");

    world.rules("3.0.0", Some(RULES)).await?;
    assert_eq!(world.review(a).await?, reviewed(0, 2));
    world.review(b).await?;
    assert_eq!(world.stands(&alice, a).await?, stands);
    assert_eq!(world.stands(&alice, b).await?, failed);

    // The plane is gone, or can write nothing down. Whoever reads is not told that anything stands by it.
    let silent =
        "UPDATE nv_assurance_rules SET said_at = now() - interval '6 minutes' WHERE $1 <> ''";
    world.run(silent, "it").await?;
    assert!(!world.of(&alice, a).await?.asked);
    let unasked = ["native.tests pass unasked", "scan.code pass unasked"];
    assert_eq!(world.stands(&alice, a).await?, unasked);
    assert_eq!(world.review(a).await?, reviewed(2, 0));
    assert_eq!(world.stands(&alice, a).await?, unsaid);
    // Of the other, its packages alone had passed.
    assert_eq!(world.review(b).await?, reviewed(1, 0));
    assert_eq!(world.stands(&alice, b).await?, failed);

    // It says so again, and nothing had changed.
    world.plane_says(1, false, "3.0.0", Some(RULES)).await?;
    assert_eq!(world.review(a).await?, reviewed(0, 2));
    assert_eq!(world.stands(&alice, a).await?, stands);
    // What others recalled stays recalled by them, whoever is silent since.
    world.rules("3.0.0", Some(OTHERS)).await?;
    assert_eq!(world.review(a).await?, reviewed(2, 0));
    world.run(silent, "it").await?;
    assert_eq!(world.review(a).await?, reviewed(0, 0));
    let others = format!("scan.code pass stale engine_changed({RULES} {OTHERS})");
    assert_eq!(world.stands(&alice, a).await?, [tests, others.as_str()]);
    world.end().await
}

/// Up to NX-9 a scan left out what the repository waives, without a word and
/// under the digest that is still in force. After the upgrade what it claimed is
/// asked about once more, though nothing else changed, and stands no longer: the
/// next scan may list what it left out. One since then stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_that_said_nothing_of_what_is_waived_is_by_other_rules() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    world.rules("3.0.0", Some(RULES)).await?;
    world
        .scanned(&alice, a, 1, 5, &whole_coverage(), false)
        .await?;
    world.review(a).await?;
    let stands = ["scan.code pass current"];
    assert_eq!(world.stands(&alice, a).await?, stands);
    assert_eq!(world.review(a).await?, None, "nothing changed");

    // As the release before left both: a result that says nothing of it, and a review by a plane that knew of no such thing.
    for before in [
        "UPDATE nv_code_scans SET coverage = coverage - 'waived' WHERE asset_id = $1::uuid",
        "UPDATE nv_assurance_reviews SET facts = replace(facts, ' waivers', '') WHERE asset_id = $1::uuid",
    ] {
        world.run(before, a).await?;
    }
    // What it found in the code, and what it found of its packages.
    assert_eq!(world.review(a).await?, reviewed(2, 0));
    assert_eq!(
        world.stands(&alice, a).await?,
        ["scan.code pass stale engine_changed"]
    );
    assert_eq!(world.review(a).await?, None, "it is asked about once");

    world
        .scanned(&alice, a, 2, 4, &whole_coverage(), false)
        .await?;
    world.review(a).await?;
    assert_eq!(world.stands(&alice, a).await?, stands);
    world.end().await
}

/// A feed that was taken says something of a repository's packages only once it
/// was compared with them. Until then the pass by the feed before is told as
/// being asked about, from the first second and as the dependencies are told
/// beside it, and is neither kept as one that stands nor recalled for seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_does_not_stand_while_a_newer_feed_is_still_to_be_compared() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 2).await?;
    let [a, b] = assets.as_slice() else {
        return Err("two repositories".into());
    };
    let lodash = |modified, fixed| advisory("GHSA-1odash", modified, "lodash", "0", fixed);
    world.rules("3.0.0", Some(RULES)).await?;
    world.feed(1, &[]).await?;
    for (asset, n) in [(a, 1), (b, 2)] {
        world
            .scanned(&alice, asset, n, 5, &whole_coverage(), false)
            .await?;
        world.store.judge(asset, CORRELATION).await.map_err(fail)?;
    }
    world.review(a).await?;
    let code = "scan.code pass current";
    let stands = [code, "scan.dependencies pass current"];
    let waits = [code, "scan.dependencies pass unasked"];
    assert_eq!(world.stands(&alice, a).await?, stands);
    assert_eq!(world.compared(&alice, a).await?, Some(true));

    // The feed names what it lists. Nobody has compared the two, and both pages say so.
    world.feed(2, &[lodash(2, "4.17.21")]).await?;
    assert_eq!(world.review(a).await?, reviewed(0, 0));
    assert_eq!(world.compared(&alice, a).await?, Some(false));
    assert_eq!(world.stands(&alice, a).await?, waits);
    // Nor does a pass begin to stand meanwhile that nobody was told of before.
    world.review(b).await?;
    assert_eq!(world.stands(&alice, b).await?, waits);
    let kept = "SELECT count(*)::text FROM nv_assurance_standings JOIN nv_assurance_claims USING (claim_id) WHERE key = 'scan.dependencies' AND state = 'current'";
    assert_eq!(world.text(kept).await?, "1", "the one of before");

    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    assert_eq!(world.review(a).await?, reviewed(1, 0));
    let named = "scan.dependencies pass stale advisory_affects(GHSA-1odash 4.17.20 4.17.21)";
    assert_eq!(world.stands(&alice, a).await?, [code, named]);
    assert_eq!(world.compared(&alice, a).await?, Some(true));

    // One that changes nothing of it leaves no trace among what became of it.
    world.feed(3, &[lodash(3, "4.17.20")]).await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    assert_eq!(world.review(a).await?, reviewed(0, 1));
    let became = async |world: &World| {
        let of = world.of(&alice, a).await?;
        let one = of.claims.iter().find(|one| one.key == "scan.dependencies");
        Ok::<_, Failure>(one.map(|one| one.changes.len()))
    };
    let before = became(&world).await?;
    world.feed(4, &[]).await?;
    assert_eq!(world.review(a).await?, reviewed(0, 0));
    assert_eq!(world.stands(&alice, a).await?, waits);
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    assert_eq!(world.review(a).await?, reviewed(0, 0));
    assert_eq!(world.stands(&alice, a).await?, stands);
    assert_eq!(became(&world).await?, before);
    world.end().await
}

/// While the packages wait for the feed that came last, nothing that was said of
/// them before is told as what is so: neither a failure that a newer scan took
/// the place of, nor a reason that is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_said_before_is_told_while_a_newer_feed_is_still_to_be_compared() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    let lodash = |modified, fixed| advisory("GHSA-1odash", modified, "lodash", "0", fixed);
    let code = "scan.code pass current";
    let stands = [code, "scan.dependencies pass current"];
    world.rules("3.0.0", Some(RULES)).await?;
    world.feed(1, &[lodash(1, "4.17.21")]).await?;
    world
        .scanned(&alice, a, 1, 5, &whole_coverage(), false)
        .await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    let failed = [code, "scan.dependencies fail current"];
    assert_eq!(world.stands(&alice, a).await?, failed);

    // That no advisory names it any more is the word of one feed, and the next may name it again. What failed and stands is told.
    world.feed(2, &[lodash(2, "4.17.20")]).await?;
    world.review(a).await?;
    assert_eq!(world.stands(&alice, a).await?, failed);
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    let gone = [code, "scan.dependencies fail stale advisory_gone"];
    assert_eq!(world.stands(&alice, a).await?, gone);
    world.feed(3, &[lodash(3, "4.17.21")]).await?;
    world.review(a).await?;
    let asked = [code, "scan.dependencies fail unasked"];
    assert_eq!(world.stands(&alice, a).await?, asked);
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    assert_eq!(world.stands(&alice, a).await?, failed);

    // The next scan passes by a corrected feed, and before anybody asks there is a newer one.
    world.feed(4, &[lodash(4, "4.17.20")]).await?;
    world
        .scanned(&alice, a, 2, 3, &whole_coverage(), false)
        .await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.feed(5, &[]).await?;
    world.review(a).await?;
    let waits = [
        code,
        "scan.dependencies fail unasked",
        "scan.dependencies pass unasked",
    ];
    assert_eq!(world.stands(&alice, a).await?, waits);
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    assert_eq!(world.stands(&alice, a).await?, stands);

    // The feed grows old, and then a new one is there: that it is old is over.
    world.eight_days_go_by().await?;
    world.review(a).await?;
    let aged = [code, "scan.dependencies pass unknown source_old"];
    assert_eq!(world.stands(&alice, a).await?, aged);
    world.feed(6, &[]).await?;
    world.review(a).await?;
    let asked = [code, "scan.dependencies pass unasked"];
    assert_eq!(world.stands(&alice, a).await?, asked);
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    assert_eq!(world.review(a).await?, reviewed(0, 1));
    assert_eq!(world.stands(&alice, a).await?, stands);
    world.end().await
}

/// Where the packages of a repository were never compared with the feed, there
/// is no result to say so: the repository itself does, for as long as it is
/// so. A list with nothing in it needs no comparing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packages_that_were_never_compared_are_told_of_the_repository() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 2).await?;
    let [a, bare] = assets.as_slice() else {
        return Err("two repositories".into());
    };
    let uncompared = async |world: &World, asset: &str| {
        let of = serde_json::to_value(world.of(&alice, asset).await?)?;
        Ok::<_, Failure>(of.get("uncompared").and_then(Value::as_bool))
    };
    world.rules("3.0.0", Some(RULES)).await?;
    world
        .scanned(&alice, a, 1, 5, &whole_coverage(), false)
        .await?;
    world.review(a).await?;
    let code = "scan.code pass current";
    assert_eq!(world.stands(&alice, a).await?, [code]);
    assert_eq!(uncompared(&world, a).await?, Some(false), "with no feed");

    world.feed(1, &[]).await?;
    world.review(a).await?;
    assert_eq!(world.stands(&alice, a).await?, [code]);
    assert_eq!(uncompared(&world, a).await?, Some(true));
    // For minutes, and whoever reads all repositories at once is told the same.
    let minutes = "UPDATE nv_assurance_reviews SET waits_since = waits_since - interval '6 minutes' WHERE asset_id = $1::uuid";
    world.run(minutes, a).await?;
    world.review(a).await?;
    let all = serde_json::to_value(world.read(&alice, None).await?)?;
    assert_eq!(all.pointer("/assets/0/uncompared"), Some(&json!(true)));
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    let stands = [code, "scan.dependencies pass current"];
    assert_eq!(world.stands(&alice, a).await?, stands);
    assert_eq!(uncompared(&world, a).await?, Some(false));

    world
        .scan_saying(&alice, bare, 2, &whole_coverage(), Some(0), &[])
        .await?;
    let lately = "UPDATE nv_code_scans SET finished_at = now() - interval '1 hour' WHERE asset_id = $1::uuid";
    world.run(lately, bare).await?;
    world.store.judge(bare, CORRELATION).await.map_err(fail)?;
    world.review(bare).await?;
    let nothing = "scan.dependencies pass current";
    let last = async |world: &World| Ok::<_, Failure>(world.stands(&alice, bare).await?.pop());
    assert_eq!(last(&world).await?.as_deref(), Some(nothing));
    world.feed(2, &[]).await?;
    for _ in 0..2 {
        world.review(bare).await?;
        assert_eq!(last(&world).await?.as_deref(), Some(nothing));
        assert_eq!(uncompared(&world, bare).await?, Some(false));
        world.run(minutes, bare).await?;
    }

    // The same commit is scanned again, and that finds packages: the empty list says nothing of them, now or in minutes.
    world.store.judge(bare, CORRELATION).await.map_err(fail)?;
    world
        .scan_saying(
            &alice,
            bare,
            3,
            &whole_coverage(),
            Some(1),
            &[("lodash", "4.17.20", "lock")],
        )
        .await?;
    let same = "WITH s AS (UPDATE nv_code_scans SET commit_sha = lpad('2', 40, '0'), finished_at = now() - interval '6 minutes'
                                 WHERE asset_id = $1::uuid AND commit_sha = lpad('3', 40, '0')),
                     f AS (UPDATE nv_advisory_feed SET taken_at = now() - interval '1 hour')
                UPDATE nv_asset_repositories SET head_sha = lpad('2', 40, '0') WHERE asset_id = $1::uuid";
    world.run(same, bare).await?;
    world.review(bare).await?;
    let unread = "scan.dependencies pass unknown source_unread";
    assert_eq!(last(&world).await?.as_deref(), Some(unread));
    let lately =
        "UPDATE nv_code_scans SET finished_at = clock_timestamp() WHERE asset_id = $1::uuid";
    let again = "UPDATE nv_assurance_reviews SET judged = '', facts = '' WHERE asset_id = $1::uuid";
    world.run(lately, bare).await?;
    world.run(again, bare).await?;
    world.review(bare).await?;
    let waits = "scan.dependencies pass unasked";
    assert_eq!(last(&world).await?.as_deref(), Some(waits));
    assert_eq!(uncompared(&world, bare).await?, Some(true));
    world.end().await
}

/// What was read of a lockfile is what it was resolved to, and what a manifest
/// requires is declared, at that version or from it on. Nobody saw either
/// installed, and neither is said to be.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_is_said_of_the_place_it_was_read_in() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    let states = [
        ("a-lock", "1.0.0", "lock"),
        ("a-pin", "1.0.0", "pin"),
        ("a-range", "1.0.0", "range"),
    ];
    let named: Vec<Value> = states
        .iter()
        .map(|(name, _, _)| advisory(&format!("GHSA-{name}"), 2, name, "0", "2.0.0"))
        .collect();
    world.rules("3.0.0", None).await?;
    world.feed(1, &[]).await?;
    world
        .scan_saying(&alice, a, 1, &whole_coverage(), Some(3), &states)
        .await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    world.feed(2, &named).await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    let of = world.of(&alice, a).await?;
    let mut layers: Vec<String> = of
        .claims
        .iter()
        .filter_map(|one| one.because.as_array())
        .flatten()
        .filter_map(|one| {
            let of = |key: &str| one.get(key).and_then(Value::as_str);
            let from = one.get("ranged").map_or("", |_| " from there on");
            Some(format!("{} {}{from}", of("name")?, of("layer")?))
        })
        .collect();
    layers.sort();
    let read = [
        "a-lock resolved",
        "a-pin declared",
        "a-range declared from there on",
    ];
    assert_eq!(layers, read);
    world.end().await
}

/// What this service knows of the branch and of its access is known whatever
/// came of the scan or the connection: a pass of the commit before is not said
/// to stand while either is another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_that_ended_early_and_a_connection_that_is_suspended_end_a_pass() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    world.rules("3.0.0", Some(RULES)).await?;
    world
        .scanned(&alice, a, 1, 5, &whole_coverage(), false)
        .await?;
    assert_eq!(world.review(a).await?, reviewed(0, 0));
    let holds = "scan.code pass current";
    assert_eq!(world.stands(&alice, a).await?, [holds]);

    // The owner asks for a scan, which finds the branch elsewhere and comes to nothing. Nobody looked at the branch else.
    let live = "WITH told AS (UPDATE nv_asset_repositories SET head_sha = repeat('9', 40), head_checked_at = now() WHERE asset_id = $1::uuid)
                INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine,
                       engine_version, ruleset, state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at)
                SELECT gen_random_uuid(), workspace_id, asset_id, authority_id, authority_epoch, requested_by, 'live-scan-of-a-test', repeat('9', 40), engine, engine_version, ruleset,
                       'queued', 'admitted', 'queued', 0, 3, 10, 1000, 60, now() FROM nv_code_scans WHERE asset_id = $1::uuid LIMIT 1";
    let ended = "UPDATE nv_code_scans SET state = 'failed', reason = 'engine_error', stage = 'finished', failed_stage = 'queued', finished_at = now()
                  WHERE asset_id = $1::uuid AND state = 'queued'";
    let moved = format!("revision_moved({:040x} {})", 1, "9".repeat(40));
    for (happens, changed, says) in [
        (
            live,
            reviewed(2, 0),
            format!("scan.code pass requalifying {moved}"),
        ),
        (
            ended,
            reviewed(0, 0),
            format!("scan.code pass stale {moved}"),
        ),
    ] {
        world.run(happens, a).await?;
        assert_eq!(world.review(a).await?, changed);
        assert_eq!(world.stands(&alice, a).await?, [says]);
    }

    // The connection is suspended, and then is not.
    let record = build(
        &world.ago(48).await?,
        "26.15.1",
        &[check("native.tests", "pass", &[CORE])],
    );
    world.submit(&alice, a, &record).await?.map_err(fail)?;
    world.review(a).await?;
    for (state, changed, access) in [
        ("stale", reviewed(1, 0), false),
        ("verified", reviewed(0, 1), true),
    ] {
        sqlx::query("UPDATE nv_asset_connections SET state = $1 WHERE connection_id = (SELECT connection_id FROM nv_asset_repositories WHERE asset_id = $2::uuid)")
            .bind(state)
            .bind(a)
            .execute(&mut world.owner)
            .await?;
        assert_eq!(world.review(a).await?, changed, "{state}");
        assert_eq!(world.of(&alice, a).await?.access, access);
        let ended = world
            .stands(&alice, a)
            .await?
            .iter()
            .filter(|one| one.contains("access_ended"))
            .count();
        assert_eq!(ended, if access { 0 } else { 2 });
    }
    world.end().await
}

/// Each change of what is said is told in the workspace's activity, whether or
/// not anything stood before it: an open page hears of it so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_change_of_what_is_said_is_told() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    let record = build(&world.ago(72).await?, "26.15.0", &both());
    world.submit(&alice, a, &record).await?.map_err(fail)?;
    let counts = |recalled, restored, changed| {
        Some(Reviewed {
            recalled,
            restored,
            changed,
            more: false,
        })
    };
    // The first time that anything is said is no change of it.
    assert_eq!(world.review_whole(a).await?, counts(0, 0, 0));
    // What was not known is known to be affected: nothing that stood falls, and yet it is told.
    world.feed(1, &[runtime(1, "26.0.1")]).await?;
    assert_eq!(world.review_whole(a).await?, counts(0, 1, 1));
    world
        .run(
            "UPDATE nv_advisory_feed SET read_at = now() - interval '6 minutes' WHERE $1 <> ''",
            a,
        )
        .await?;
    assert_eq!(world.review_whole(a).await?, counts(1, 0, 1));
    world.feed(2, &[runtime(2, "26.15.1")]).await?;
    assert_eq!(world.review_whole(a).await?, counts(0, 0, 1));
    assert_eq!(world.review_whole(a).await?, None);
    let told = world
        .store
        .activity(&alice.principal, &alice.workspace)
        .await;
    let told: Vec<(i32, i32, i32)> = told
        .map_err(fail)?
        .map_err(fail)?
        .events
        .iter()
        .filter_map(|event| {
            event
                .claims
                .map(|one| (one.recalled, one.restored, one.changed))
        })
        .collect();
    assert_eq!(told, [(0, 0, 1), (1, 0, 1), (0, 1, 1)]);
    world.end().await
}

/// Nothing is said to stand that was not asked about with everything as it is:
/// not for the seconds until it is asked again, and not for as long as it
/// cannot be, which holds up no other workspace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_could_not_be_asked_again_is_not_said_to_stand() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [a, rest @ ..] = hers.as_slice() else {
        return Err("three repositories".into());
    };
    let b = his.first().ok_or("one")?;
    world.feed(1, &[runtime(1, "26.0.1")]).await?;
    let record = build(&world.ago(72).await?, "26.15.1", &both());
    for (who, asset) in [(&alice, a), (&bob, b)] {
        world.submit(who, asset, &record).await?.map_err(fail)?;
        world.review(asset).await?;
    }
    for asset in rest {
        world.submit(&alice, asset, &record).await?.map_err(fail)?;
    }
    let unseen = "deployed.runtime unknown unknown not_observed";
    let stood = [
        unseen,
        "native.tests pass current",
        "server.tests pass current",
    ];
    assert_eq!(world.stands(&alice, a).await?, stood);
    assert!(world.of(&alice, a).await?.asked);

    // Its policy is taken back, and one advisory it rests on cannot be read any more.
    let policy = ("release-gate", 1);
    let revoked = world.store.revoke_qualification_policy(
        &alice.principal,
        &alice.workspace,
        policy,
        "Theirs.",
        CORRELATION,
    );
    assert_eq!(revoked.await.map_err(fail)?, Ok(true));
    world
        .run("UPDATE nv_advisories SET record = '{}' WHERE $1 <> ''", a)
        .await?;
    assert!(world.review(a).await.is_err());
    let unasked = [
        unseen,
        "native.tests pass unasked",
        "server.tests pass unasked",
    ];
    assert_eq!(world.stands(&alice, a).await?, unasked);
    let of = world.of(&alice, a).await?;
    assert!(!of.asked && of.reviewed_at.is_some());
    assert!(
        of.claims
            .iter()
            .all(|one| one.state.is_some() == one.since.is_some())
    );

    // One of each workspace in turn, and none that is set aside.
    world.feed(2, &[]).await?;
    let due = world.due().await?;
    assert_eq!(due.len(), 4);
    let of_hers = |asset: Option<&String>| asset.is_some_and(|one| hers.contains(one));
    assert_ne!(of_hers(due.first()), of_hers(due.get(1)), "{due:?}");
    let aside = world.store.to_review(hers.clone(), 100).await;
    assert_eq!(aside.map_err(fail)?, std::slice::from_ref(b));
    world.end().await
}

/// One part is one, however two records spell it or its version; and of two
/// that were observed at one moment neither is the later, whichever came last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_is_known_by_any_of_its_spellings_and_a_moment_has_no_order() -> Outcome {
    const YAML: (&str, &str, &str) = ("installed", "pypi", "Py_YAML");
    const NET: (&str, &str, &str) = ("installed", "go", "golang.org/x/net");
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 3).await?;
    let [a, b, c] = assets.as_slice() else {
        return Err("three repositories".into());
    };
    world.feed(1, &[]).await?;
    let made = async |world: &mut World, hours, parts: &[Value], claims: &[Value]| {
        let of = build(&world.ago(hours).await?, "26.15.1", claims);
        Ok::<_, Failure>(with(of, "/components", parts.into()))
    };
    let of = |yaml: (&str, &str), net: &str| {
        [
            part("installed", "pypi", yaml.0, Some(yaml.1)),
            part("installed", "go", NET.2, Some(net)),
        ]
    };
    let claims = [check("net", "pass", &[NET]), check("yaml", "pass", &[YAML])];
    let first = made(
        &mut world,
        72,
        &of(("Py_YAML", "5.3.1"), "v0.33.0"),
        &claims,
    )
    .await?;
    world.submit(&alice, a, &first).await?.map_err(fail)?;
    // What declares a part writes it one way, and what installed it another.
    let mut seen = of(("pyyaml", "6.0.2"), "0.33.0").to_vec();
    seen.push(part("declared", "pypi", "Py.YAML", Some("6.0.1")));
    let later = made(&mut world, 24, &seen, &[]).await?;
    // Another tool spells both otherwise. One of them has another version.
    world
        .submit(
            &alice,
            a,
            &with(later.clone(), "/components/0/name", "py-yaml".into()),
        )
        .await?
        .map_err(fail)?;
    world.review(a).await?;
    assert_eq!(
        world.stands(&alice, a).await?,
        [
            "net pass current",
            "yaml pass stale component_changed(5.3.1 6.0.2)"
        ]
    );
    let read = world.of(&alice, a).await?;
    let parts: Vec<(&str, &str, Option<&str>)> = read
        .parts
        .iter()
        .map(|one| (one.part.as_str(), one.name.as_str(), one.version.as_deref()))
        .collect();
    assert_eq!(
        parts,
        [
            (NET.2, NET.2, Some("0.33.0")),
            ("py-yaml", "Py.YAML", Some("6.0.1")),
            ("py-yaml", "py-yaml", Some("6.0.2")),
        ]
    );

    // A pass and a failure of one moment, and a part seen at two versions in it: the same is said in either order.
    let at = world.ago(48).await?;
    let one = build(
        &at,
        "26.15.0",
        &[
            check("server.tests", "pass", &[NODE]),
            check("web.pages", "pass", &[NODE]),
        ],
    );
    let other = build(&at, "26.15.1", &[check("server.tests", "fail", &[NODE])]);
    for (asset, order) in [(b, [&one, &other]), (c, [&other, &one])] {
        for document in order {
            world.submit(&alice, asset, document).await?.map_err(fail)?;
            world.review(asset).await?;
        }
        assert_eq!(
            world.stands(&alice, asset).await?,
            [
                "server.tests fail stale component_changed(26.15.1 26.15.0)",
                "web.pages pass stale component_changed(26.15.0 26.15.1)",
            ]
        );
    }
    world.end().await
}

/// The same documents and the same facts say the same, in whatever order they
/// came; one that arrives late takes the place of none that is newer, and one
/// that arrives twice is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_order_and_the_number_of_arrivals_change_nothing() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 6).await?;
    world.feed(1, &[runtime(1, "26.15.1")]).await?;
    let old = build(&world.ago(72).await?, "26.15.0", &both());
    let newer = build(&world.ago(48).await?, "26.15.1", &both());
    let newest = build(
        &world.ago(24).await?,
        "26.15.0",
        &[check("native.tests", "fail", &[RUST, CORE])],
    );
    let documents = [&old, &newer, &newest];
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut ends = Vec::new();
    for (asset, order) in assets.iter().zip(orders) {
        for place in order {
            let document = documents.get(place).ok_or("a document")?;
            let first = world.submit(&alice, asset, document).await?.map_err(fail)?;
            assert!(!first.again);
            let again = world.submit(&alice, asset, document).await?.map_err(fail)?;
            assert_eq!(
                (again.record_id, again.again),
                (first.record_id, true),
                "the same document is one record"
            );
            world.review(asset).await?;
        }
        assert_eq!(world.review(asset).await?, None);
        ends.push(world.stands(&alice, asset).await?);
        // Each claim that another took the place of names the newest of its key, or one that itself names it.
        let of = world.of(&alice, asset).await?;
        assert_eq!(of.claims.len(), 7);
        let heads: Vec<&str> = of
            .claims
            .iter()
            .filter(|one| one.state.as_deref() != Some("replaced"))
            .map(|one| one.key.as_str())
            .collect();
        assert_eq!(heads.len(), 3, "one of each key");
        assert!(
            of.claims
                .iter()
                .all(|one| (one.state.as_deref() == Some("replaced")) == one.replaced_by.is_some())
        );
    }
    let expected = [
        "deployed.runtime unknown unknown not_observed",
        "native.tests fail current",
        // The newest build has the runtime that is affected again.
        "server.tests pass stale component_changed(26.15.1 26.15.0)",
    ];
    for end in ends {
        assert_eq!(end, expected);
    }
    // Read by another process, it is the same.
    let first = assets.first().ok_or("one")?;
    let service = world.scratch.role(&common::ASSET_WRITES).await?;
    let again = AssetStore::connect_lazy_in(&service, "public", common::PATIENT).map_err(fail)?;
    assert_eq!(
        again
            .assurance(&alice.principal, &alice.workspace, Some(first))
            .await
            .map_err(fail)?
            .map_err(fail)?,
        world.read(&alice, Some(first)).await?
    );
    world.end().await
}

/// A workspace hands in, reads and takes back its own, and nothing of another:
/// not by an asset's id, not by the same policy's name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn workspaces_are_kept_apart() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [a, b] = [&hers, &his].map(|assets| assets.first().cloned().unwrap_or_default());
    let record = build(
        &world.ago(48).await?,
        "26.15.1",
        &[check("native.tests", "pass", &[CORE])],
    );
    assert_eq!(
        world.submit(&bob, &a, &record).await?,
        Err(Refused::Unknown)
    );
    for (who, asset) in [(&alice, &a), (&bob, &b)] {
        let taken = world.submit(who, asset, &record).await?.map_err(fail)?;
        assert!(!taken.again, "the same document of another is not theirs");
        world.review(asset).await?;
    }
    let revoked = world
        .store
        .revoke_qualification_policy(
            &bob.principal,
            &bob.workspace,
            ("release-gate", 1),
            "Mine.",
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert_eq!(revoked, Ok(true));
    assert_eq!(world.due().await?, std::slice::from_ref(&b));
    world.review(&b).await?;
    assert_eq!(
        world.stands(&alice, &a).await?,
        ["native.tests pass current"]
    );
    assert_eq!(
        world.stands(&bob, &b).await?,
        ["native.tests pass stale policy_revoked(release-gate 1)"]
    );
    let over = world
        .store
        .assurance(&bob.principal, &bob.workspace, Some(&a))
        .await
        .map_err(fail)?;
    assert_eq!(over.map(|_| ()), Err(Refused::Unknown));
    for (who, asset) in [(&alice, &a), (&bob, &b)] {
        let all = world.read(who, None).await?;
        let ids: Vec<&str> = all.assets.iter().map(|one| one.asset_id.as_str()).collect();
        assert_eq!(ids, [asset.as_str()]);
        assert!(all.assets.iter().all(|one| one.claims.len() == 1));
    }

    // Someone who no longer owns the workspace is refused, and nothing of theirs is kept.
    sqlx::query(
        "UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid",
    )
    .bind(&bob.principal)
    .execute(&mut world.owner)
    .await?;
    let another = with(record.clone(), "/name", "Another".into());
    assert_eq!(
        world.submit(&bob, &b, &another).await?,
        Err(Refused::NotOwner)
    );
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_assurance_records")
        .fetch_one(&mut world.owner)
        .await?;
    assert_eq!(kept, 2);
    world.end().await
}

/// What cannot be so is refused, and what was written is not rewritten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_kept_is_bounded_and_never_rewritten() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 2).await?;
    let b = assets.last().ok_or("another")?;
    let a = assets.first().cloned().unwrap_or_default();
    let claims = [check("native.tests", "pass", &[CORE])];
    let ahead = build(&world.ago(-1).await?, "26.15.1", &claims);
    assert_eq!(
        world.submit(&alice, &a, &ahead).await?,
        Err(Refused::RecordAhead)
    );
    let record = build(&world.ago(48).await?, "26.15.1", &claims);
    world.submit(&alice, &a, &record).await?.map_err(fail)?;
    world.review(&a).await?;
    sqlx::query(
        "INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document)
         SELECT gen_random_uuid(), workspace_id, asset_id, lpad(to_hex(n), 64, '0'), name, revision, policy_id, policy_version, observed_at, submitted_by, '{}'
           FROM nv_assurance_records, generate_series(1, 249) n",
    )
    .execute(&mut world.owner)
    .await?;
    let another = build(&world.ago(47).await?, "26.15.1", &claims);
    assert_eq!(
        world.submit(&alice, &a, &another).await?,
        Err(Refused::RecordsFull)
    );
    let again = world.submit(&alice, &a, &record).await?.map_err(fail)?;
    assert!(again.again, "what is kept is still answered");

    // As many different checks as its records may claim, each resting on what one may rest on at the most: all are
    // asked about again within the time a transaction has. One more is refused, and one that is there is not. Half of
    // them are of records that came signed, which have a room of their own.
    let many: Vec<Value> = (0..50)
        .map(|n| part("installed", "npm", &format!("p{n}"), Some("1.0.0")))
        .collect();
    let names: Vec<String> = (0..50).map(|n| format!("p{n}")).collect();
    let rests: Vec<(&str, &str, &str)> = names
        .iter()
        .map(|name| ("installed", "npm", name.as_str()))
        .collect();
    let mut full = Vec::new();
    for n in 0..40 {
        let five: Vec<Value> = (0..5)
            .map(|k| check(&format!("c{n}-{k}"), "pass", &rests))
            .collect();
        let of = build(&world.ago(40).await?, "26.15.1", &five);
        full.push(with(of, "/components", many.clone().into()));
    }
    let (signed, stated) = full.split_at(20);
    for document in signed {
        world.submit(&alice, b, document).await?.map_err(fail)?;
    }
    for came_signed in [
        "UPDATE nv_assurance_records SET envelope = '{}' WHERE asset_id = $1::uuid",
        "UPDATE nv_assurance_claims SET signed = true WHERE asset_id = $1::uuid",
    ] {
        world.run(came_signed, b).await?;
    }
    for document in stated {
        world.submit(&alice, b, document).await?.map_err(fail)?;
    }
    let of = build(&world.ago(39).await?, "26.15.1", &claims);
    assert_eq!(
        world.submit(&alice, b, &of).await?,
        Err(Refused::ChecksFull)
    );
    let known: Vec<Value> = names
        .iter()
        .map(|name| advisory(&format!("GHSA-{name}"), 1, name, "0", "2.0.0"))
        .collect();
    world.feed(1, &[]).await?;
    world.held_as_the_plane().await?;
    assert_eq!(world.review(b).await?, reviewed(0, 0));
    world.feed(2, &known).await?;
    assert_eq!(world.review(b).await?, reviewed(200, 0));
    let read = world.of(&alice, b).await?;
    assert_eq!((read.claims.len(), read.truncated), (200, false));
    let last = stated.first().ok_or("one")?;
    let newer = with(last.clone(), "/observedAt", world.ago(1).await?.into());
    world.submit(&alice, b, &newer).await?.map_err(fail)?;

    // The store's own role cannot change what was claimed, what it rested on, or what became of it.
    let role = world.scratch.role(&common::ASSET_WRITES).await?;
    let mut service = sqlx::postgres::PgConnection::connect(&role).await?;
    for statement in [
        "UPDATE nv_assurance_records SET name = 'x'",
        "UPDATE nv_assurance_claims SET outcome = 'pass'",
        "UPDATE nv_assurance_components SET version = 'x'",
        "UPDATE nv_assurance_needs SET name = 'x'",
        "UPDATE nv_assurance_changes SET state = 'current'",
        "UPDATE nv_assurance_revocations SET reason = 'x'",
        "DELETE FROM nv_assurance_changes",
        "DELETE FROM nv_assurance_claims",
        "DELETE FROM nv_assurance_standings",
    ] {
        let refused = sqlx::raw_sql(statement).execute(&mut service).await;
        let code = refused
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .and_then(sqlx::error::DatabaseError::code);
        assert_eq!(code.as_deref(), Some("42501"), "{statement}");
    }
    service.close().await?;
    world.end().await
}

/// A repository that keeps as much as it may, none of it asked about so far:
/// one review reads a part of it, and is over within the time that a plane
/// gives it. Nothing is said to stand until all of it was asked about, and then
/// it is read within that time as well, one repository or all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backlog_is_asked_about_in_parts_that_fit_the_time_there_is() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 2).await?;
    let (a, b) = (
        assets.first().ok_or("a repository")?,
        assets.last().ok_or("another")?,
    );
    let parts: Vec<Value> = (0..200)
        .map(|n| part("installed", "npm", &format!("a-part-{n}"), Some("1.0.0")))
        .collect();
    let checks: Vec<Value> = (0..50)
        .map(|n| {
            check(
                &format!("check-{n}"),
                "pass",
                &[("installed", "npm", &format!("a-part-{n}"))],
            )
        })
        .collect();
    let of = build(&world.ago(600).await?, "26.15.1", &checks);
    let first = with(of, "/components", parts.into());
    world.feed(1, &[]).await?;
    world.submit(&alice, a, &first).await?.map_err(fail)?;
    let small = build(
        &world.ago(48).await?,
        "26.15.1",
        &[check("native.tests", "pass", &[CORE])],
    );
    world.submit(&alice, b, &small).await?.map_err(fail)?;
    world.review(b).await?;
    world.review(a).await?;
    // The same build once more an hour, 499 times, and at the last of them one of its checks failed.
    for more in [
        "INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document)
         SELECT gen_random_uuid(), workspace_id, asset_id, lpad(to_hex(n), 64, '0'), name, revision, policy_id, policy_version, observed_at + n * interval '1 hour', submitted_by, '{}'
           FROM nv_assurance_records, generate_series(1, 499) n WHERE asset_id = $1::uuid",
        "INSERT INTO nv_assurance_components(record_id, workspace_id, asset_id, layer, kind, name, version, found_in)
         SELECT p.record_id, p.workspace_id, p.asset_id, o.layer, o.kind, o.name, o.version, o.found_in FROM nv_assurance_records p, nv_assurance_components o
          WHERE p.asset_id = $1::uuid AND o.asset_id = $1::uuid AND p.record_id <> o.record_id",
        "INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, observed_at, fresh_until)
         SELECT gen_random_uuid(), p.workspace_id, p.asset_id, o.key, o.title, o.scope, CASE WHEN o.key = 'check-0' AND p.digest = lpad(to_hex(499), 64, '0') THEN 'fail' ELSE o.outcome END,
                p.record_id, o.revision, o.engine, p.observed_at, p.observed_at + interval '30 days'
           FROM nv_assurance_records p, nv_assurance_claims o WHERE p.asset_id = $1::uuid AND o.asset_id = $1::uuid AND p.record_id <> o.record_id",
        "INSERT INTO nv_assurance_needs(claim_id, workspace_id, record_id, layer, kind, name)
         SELECT o.claim_id, o.workspace_id, o.record_id, 'installed', 'npm', replace(o.key, 'check', 'a-part') FROM nv_assurance_claims o
          WHERE o.asset_id = $1::uuid AND NOT EXISTS (SELECT 1 FROM nv_assurance_needs n WHERE n.claim_id = o.claim_id)",
    ] {
        world.run(more, a).await?;
    }
    sqlx::raw_sql("ANALYZE").execute(&mut world.owner).await?;
    world.held_as_the_plane().await?;

    let mut parts = 0;
    while let Some(one) = world.review_whole(a).await? {
        parts += 1;
        // The newest of each check is in the first part, and what it changed is told then, and once.
        let changed = usize::from(parts == 1);
        assert_eq!((one.recalled, one.restored, one.changed), (0, 0, changed));
        assert_eq!(world.of(&alice, a).await?.asked, !one.more, "{parts}");
        if !one.more {
            break;
        }
    }
    assert_eq!(
        parts, 27,
        "25,000 claims, a thousand at a time with the newest of each check among them"
    );
    assert_eq!(world.review(a).await?, None);
    let whole = world.of(&alice, a).await?;
    let stand = |of: &Assured| {
        of.claims
            .iter()
            .filter(|one| one.state.as_deref() == Some("current"))
            .count()
    };
    assert_eq!(
        (
            stand(&whole),
            whole.truncated,
            whole.parts.len(),
            whole.parts_truncated
        ),
        (50, true, 200, false)
    );

    // Of all repositories their newest claims alone, without what they rest on: that is asked of one.
    let all = world.read(&alice, None).await?;
    let told: Vec<([usize; 4], [bool; 2])> = all
        .assets
        .iter()
        .map(|one| {
            let rests = one.claims.iter().map(|claim| claim.rests_on.len()).sum();
            (
                [stand(one), one.claims.len(), one.parts.len(), rests],
                [one.recorded, one.truncated],
            )
        })
        .collect();
    assert_eq!(
        (told, all.truncated),
        (
            vec![
                ([50, 50, 0, 0], [true, false]),
                ([1, 1, 0, 0], [true, false])
            ],
            false
        )
    );
    world.end().await
}

/// Where there are more parts than are told, the last is told with all of its
/// layers or not at all: one left out would read as one that no record states.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_is_told_with_all_of_its_layers_or_not_at_all() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    let layers = ["declared", "resolved", "installed", "deployed"];
    let four: Vec<Value> = (0..50)
        .flat_map(|n| {
            layers.map(|layer| part(layer, "npm", &format!("b-part-{n:02}"), Some("1.0.0")))
        })
        .collect();
    let one = vec![part("installed", "npm", "a-part", Some("1.0.0"))];
    for (hours, parts, name) in [(48, four, "b-part-00"), (24, one, "a-part")] {
        let rests = [check("native.tests", "pass", &[("installed", "npm", name)])];
        let of = build(&world.ago(hours).await?, "26.15.1", &rests);
        let record = with(of, "/components", parts.into());
        world.submit(&alice, a, &record).await?.map_err(fail)?;
    }
    world.review(a).await?;
    let of = world.of(&alice, a).await?;
    let last = of.parts.last().map(|one| one.part.as_str());
    assert_eq!(
        (of.parts.len(), of.parts_truncated, last),
        (1 + 49 * 4, true, Some("b-part-48"))
    );
    world.end().await
}

/// Before this version a request for a scan kept in the scan alone where it
/// found the branch. The migration takes it from there, but not over a later
/// answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_migration_takes_where_a_branch_was_from_the_last_scan() -> Outcome {
    const FILE: &str = include_str!("../../../../db/migrations/058_assurance.sql");
    let taken = FILE
        .split_once("UPDATE nv_asset_repositories r")
        .and_then(|(_, rest)| rest.split_once(';'))
        .map(|(statement, _)| format!("UPDATE nv_asset_repositories r{statement}"))
        .ok_or("the statement")?;
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 3).await?;
    let [never, before, since] = assets.as_slice() else {
        return Err("three repositories".into());
    };
    let whole = whole_coverage();
    for (n, asset) in (1..).zip(&assets) {
        world.scanned(&alice, asset, n, 9, &whole, false).await?;
        world
            .scanned(&alice, asset, n + 3, 5, &whole, false)
            .await?;
    }
    let unasked = "UPDATE nv_asset_repositories SET head_branch = NULL, head_sha = NULL, head_checked_at = NULL WHERE asset_id = $1::uuid";
    world.run(unasked, never).await?;
    for (asset, hours) in [(before, 7), (since, 1)] {
        sqlx::query("UPDATE nv_asset_repositories SET head_sha = repeat('9', 40), head_checked_at = now() - $2 * interval '1 hour' WHERE asset_id = $1::uuid")
            .bind(asset)
            .bind(hours)
            .execute(&mut world.owner)
            .await?;
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(taken))
        .execute(&mut world.owner)
        .await?;
    for (asset, sha) in [
        (never, format!("{:040x}", 4)),
        (before, format!("{:040x}", 5)),
        (since, "9".repeat(40)),
    ] {
        let kept: (String, String) = sqlx::query_as(
            "SELECT head_branch, head_sha FROM nv_asset_repositories WHERE asset_id = $1::uuid",
        )
        .bind(asset)
        .fetch_one(&mut world.owner)
        .await?;
        assert_eq!(kept, ("main".to_owned(), sha));
    }
    world.end().await
}

/// Two reviews at once make one, and one beside a record that arrives misses
/// nothing: what came meanwhile is due.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reviews_at_once_make_one_change() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    world.feed(1, &[]).await?;
    for n in 0..8 {
        let hours = 100_i32.saturating_sub(n);
        let record = build(&world.ago(hours).await?, "26.15.1", &both());
        let (submitted, one, other, last) = tokio::join!(
            world.submit(&alice, &a, &record),
            world.review(&a),
            world.review(&a),
            world.review(&a)
        );
        submitted?.map_err(fail)?;
        for review in [one, other, last] {
            review?;
        }
        if world.due().await? == std::slice::from_ref(&a) {
            world.review(&a).await?;
        }
        assert_eq!(world.due().await?, Vec::<String>::new());
        let of = world.of(&alice, &a).await?;
        let made = usize::try_from(n)?.saturating_add(1).saturating_mul(3);
        assert_eq!(of.claims.len(), made);
        assert_eq!(world.stands(&alice, &a).await?.len(), 3);
        // Every claim was said once to stand, or to have been replaced at once, and never twice the same.
        for claim in &of.claims {
            let states: Vec<&str> = claim.changes.iter().map(|one| one.state.as_str()).collect();
            assert!(
                states
                    .iter()
                    .zip(states.iter().skip(1))
                    .all(|(a, b)| a != b),
                "{states:?}"
            );
        }
    }
    world.end().await
}

/// What the feed covers of these packages, and nothing else.
fn of(covers: &'static [(&'static str, &'static str)]) -> impl FnOnce(&str) -> Option<Provenance> {
    move |made_at| of_these(made_at, covers)
}

/// The newest claim of what the feed says of the inventory, with its counts where it has any.
fn compared(of: &Assured) -> Option<(String, String, Value)> {
    let one = of
        .claims
        .iter()
        .find(|one| one.key == "scan.dependencies" && one.state.as_deref() != Some("replaced"))?;
    let state = one.state.clone().unwrap_or_else(|| "unasked".to_owned());
    Some((one.claim_id.clone(), state, one.because.clone()))
}

/// An empty feed, or one of another ecosystem, is no good news: a scan passes
/// by a feed only once that covers every package it lists. What a later feed
/// covers is asked about without another scan, a narrower one takes the pass
/// away again, and each of it stays readable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scan_passes_only_by_a_feed_that_covers_every_package_it_lists() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    let states = [
        ("lodash", "4.17.20", "lock"),
        ("minimist", "1.2.5", "lock"),
        ("requests", "2.0.0", "lock"),
    ];
    world.rules("3.0.0", Some(RULES)).await?;
    world
        .scan_saying(&alice, a, 1, &whole_coverage(), Some(3), &states)
        .await?;
    world
        .run("UPDATE nv_code_scans SET finished_at = now() - interval '2 hours', ruleset_digest = repeat('1', 64) WHERE asset_id = $1::uuid", a)
        .await?;
    world
        .run("UPDATE nv_code_scan_components SET ecosystem = 'pypi' WHERE name = 'requests' AND $1 <> ''", a)
        .await?;
    let scans = "SELECT count(*)::text FROM nv_code_scans";
    let npm: &[_] = &[("npm", "*")];
    let some: &[_] = &[("npm", "lodash"), ("pypi", "flask")];
    let each: &[_] = &[("npm", "lodash"), ("npm", "minimist"), ("pypi", "requests")];
    let left_out = |covered: Option<i32>| {
        let mut one = json!({ "why": "not_covered", "of": 3 });
        if let (Some(covered), Some(fields)) = (covered, one.as_object_mut()) {
            fields.insert("covered".to_owned(), covered.into());
        }
        json!([one])
    };
    let nothing = json!([]);
    let mut claim = None;
    for (n, covers, state, because, changed) in [
        (1, Some(npm), "unknown", left_out(Some(2)), reviewed(0, 0)),
        (2, Some(some), "unknown", left_out(Some(1)), reviewed(0, 0)),
        // All of it is covered: it holds, by the same claim and with nothing scanned.
        (3, Some(each), "current", nothing.clone(), reviewed(0, 1)),
        (4, Some(npm), "unknown", left_out(Some(2)), reviewed(1, 0)),
        (5, Some(each), "current", nothing.clone(), reviewed(0, 1)),
        // One that does not say what it covers is no better than one that covers nothing.
        (6, None, "unknown", left_out(None), reviewed(1, 0)),
        (
            7,
            Some(&[][..]),
            "unknown",
            left_out(Some(0)),
            reviewed(0, 0),
        ),
    ] {
        let before = compared(&world.of(&alice, a).await?);
        world
            .feed_saying(n, &[], |at| covers.and_then(|covers| of_these(at, covers)))
            .await?;
        // Before the two are compared nothing passes, nor is what the feed before left out told as what is left out.
        world.review(a).await?;
        if before.is_some() {
            let waits = compared(&world.of(&alice, a).await?).ok_or("a claim")?;
            assert_eq!(
                (waits.1.as_str(), waits.2),
                ("unasked", nothing.clone()),
                "feed {n}"
            );
        }
        world.store.judge(a, CORRELATION).await.map_err(fail)?;
        assert_eq!(world.review(a).await?, changed, "feed {n}");
        let (id, stands, why) = compared(&world.of(&alice, a).await?).ok_or("a claim")?;
        assert_eq!((stands.as_str(), &why), (state, &because), "feed {n}");
        assert_eq!(
            *claim.get_or_insert(id.clone()),
            id,
            "one claim for one scan"
        );
    }
    assert_eq!(world.text(scans).await?, "1");
    let whole = world.of(&alice, a).await?;
    let one = whole
        .claims
        .iter()
        .find(|one| one.key == "scan.dependencies")
        .ok_or("a claim")?;
    let became: Vec<&str> = one.changes.iter().map(|one| one.state.as_str()).collect();
    assert_eq!(
        became,
        [
            "unknown", "unknown", "current", "unknown", "current", "unknown", "unknown"
        ],
        "what was said by each feed, the latest first"
    );
    assert!(
        !one.scope.contains("2026-"),
        "no date of a feed that others followed: {}",
        one.scope
    );

    // An advisory of what is covered is heard, whatever is left out beside it, and the code of it is no part of this.
    let lodash = advisory("GHSA-1odash", 2, "lodash", "0", "4.17.21");
    world
        .feed_saying(8, &[lodash], of(&[("npm", "lodash")]))
        .await?;
    world.store.judge(a, CORRELATION).await.map_err(fail)?;
    world.review(a).await?;
    let told = world.stands(&alice, a).await?;
    assert_eq!(
        told,
        [
            "scan.code pass current",
            "scan.dependencies pass stale advisory_affects(GHSA-1odash 4.17.20 4.17.21) not_covered",
        ]
    );
    world.end().await
}

/// What a record rests on is heard of only where the feed covers that very
/// package: one of npm says nothing of a package of `PyPI`, nor of another of
/// npm. A part of a kind that no advisory is of rests on no feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_holds_only_where_the_feed_covers_what_it_rests_on() -> Outcome {
    const YAML: (&str, &str, &str) = ("installed", "pypi", "Py_YAML");
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().ok_or("a repository")?;
    let claims = [
        check("core", "pass", &[RUST, CORE]),
        check("server", "pass", &[NODE]),
        check("yaml", "pass", &[NODE, YAML]),
        check("yaml.failed", "fail", &[YAML]),
    ];
    let made = build(&world.ago(48).await?, "26.15.1", &claims);
    let parts = json!([
        part("installed", "npm", "node", Some("26.15.1")),
        part("installed", "toolchain", "rust", Some("1.95.0")),
        part("resolved", "source", "native", Some("9f8e7d")),
        part("installed", "pypi", "Py_YAML", Some("5.3.1")),
    ]);
    let record = with(made, "/components", parts);
    world.submit(&alice, a, &record).await?.map_err(fail)?;
    let core = "core pass current";
    let failed = "yaml.failed fail current";
    for (n, covers, server, yaml) in [
        (
            1,
            Some(&[("npm", "*")][..]),
            "server pass current",
            "yaml pass unknown not_covered(5.3.1)",
        ),
        // By any spelling of its name.
        (
            2,
            Some(&[("npm", "node"), ("pypi", "py-yaml")][..]),
            "server pass current",
            "yaml pass current",
        ),
        (
            3,
            Some(&[("npm", "lodash"), ("pypi", "*")][..]),
            "server pass unknown not_covered(26.15.1)",
            "yaml pass unknown not_covered(26.15.1)",
        ),
        (
            4,
            None,
            "server pass unknown not_covered(26.15.1)",
            "yaml pass unknown not_covered(26.15.1) not_covered(5.3.1)",
        ),
    ] {
        world
            .feed_saying(n, &[], |at| covers.and_then(|covers| of_these(at, covers)))
            .await?;
        world.review(a).await?;
        assert_eq!(
            world.stands(&alice, a).await?,
            [core, server, yaml, failed],
            "feed {n}"
        );
    }
    let of = world.of(&alice, a).await?;
    let one = of
        .claims
        .iter()
        .find(|one| one.key == "server")
        .ok_or("a claim")?;
    assert_eq!(
        one.because,
        json!([{ "why": "not_covered", "layer": "installed", "kind": "npm", "name": "node", "then": "26.15.1" }]),
        "it says which part, and where it was seen"
    );
    world.end().await
}

/// What the feed holds is made of what every workspace here names. No read of
/// an owner's can see any of it, whichever statement asks: what it covers and
/// states, what it was made from, and the lists that it was made for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_owner_reads_what_others_have_the_feed_cover() -> Outcome {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, 1).await?;
    let a = assets.first().cloned().unwrap_or_default();
    // Hers too is in the list: it is not told by reading there, but as what she was told.
    let states = [("of-another", "1.0.0", "lock")];
    world.scan(&alice, &a, 1, true, &states).await?;
    let record = advisory("GHSA-0f-another", 1, "of-another", "0", "9.0.0");
    let says = |made_at: &str| {
        let mut from = of(&[("npm", "of-another")])(made_at)?;
        for one in &mut from.sources {
            one.lacks.insert("GHSA-1acked".to_owned(), None);
        }
        Some(from)
    };
    world.feed_saying(1, &[record], says).await?;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace AND relname LIKE 'nv\\_advisor%'
            AND relname <> 'nv_advisory_feed' ORDER BY relname",
    )
    .fetch_all(&mut world.owner)
    .await?;
    assert_eq!(tables.len(), 8, "{tables:?}");
    let role = world.scratch.role(&common::ASSET_WRITES).await?;
    let mut service = sqlx::postgres::PgConnection::connect(&role).await?;
    for (setting, value, seen) in [
        ("nv.request_principal", alice.principal.as_str(), false),
        ("nv.request_principal", "", false),
        ("nv.asset_scope", "system", true),
    ] {
        sqlx::raw_sql("BEGIN").execute(&mut service).await?;
        sqlx::query("SELECT set_config($1, $2, true)")
            .bind(setting)
            .bind(value)
            .execute(&mut service)
            .await?;
        for table in &tables {
            let read = format!("SELECT count(*) FROM {table}");
            let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(read))
                .fetch_one(&mut service)
                .await?;
            assert_eq!(count > 0, seen, "{table} {setting} {value}");
        }
        let forged = "INSERT INTO nv_advisory_coverage(ecosystem, name, source) VALUES ('npm', 'forged', 'synthetic')";
        let written = sqlx::raw_sql(forged).execute(&mut service).await;
        assert_eq!(written.is_ok(), seen, "{setting} {value}");
        sqlx::raw_sql("ROLLBACK").execute(&mut service).await?;
    }
    service.close().await?;
    world.end().await
}
