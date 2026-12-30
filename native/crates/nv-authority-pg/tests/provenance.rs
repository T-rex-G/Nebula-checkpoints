//! Whose signature counts on a record of a build, and for how long (NX-9,
//! ADR-127), against PostgreSQL: what a key that is taken back takes with it and
//! what it leaves, what nobody signed beside what somebody did, one text that
//! comes many times, and what is of whom.
//!
//! That a signature is one is not asked here: the plane does that before it
//! hands anything in, and its own tests over HTTP do (`nv-control-plane`,
//! `tests/provenance.rs`).

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines, clippy::arithmetic_side_effects)]

use std::borrow::Cow;
use std::fmt::Write;
use std::time::Instant;

use nv_authority::provenance::{Term, Worth};
use nv_authority_pg::Limits;
use nv_authority_pg::advisories::{self, Feed};
use nv_authority_pg::assets::{AssetStore, Refused};
use nv_authority_pg::assurance::{
    CHECKS_PER_ASSET, ClaimView, RECORDS_PER_ASSET, Record, Reviewed, SignatureView, Taken,
};
use nv_authority_pg::investigation::Start;
use nv_authority_pg::provenance::{Signature, Signed, Signer, Trust, Trusted};
use nv_manifests::advisory::Advisory;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{AssertSqlSafe, Connection};

mod common;

use common::scanned::{CORRELATION, World, advisory, fail, of_everything};
use common::{ASSET_WRITES, Account, Failure, Outcome};

const HOUR: i64 = 3_600_000_000;
const DAY: i64 = 24 * HOUR;

fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::new();
    for byte in digest {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The key of the `n`th builder, which signs nothing here.
fn key(n: u8) -> Vec<u8> {
    let of = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    [&of[..], &[n; 32]].concat()
}

fn name(n: u8) -> String {
    format!("Builder {n}")
}

/// A record of one build, observed then, on this runtime, and what these checks of it came to.
fn build(observed_at: &str, node: &str, checks: &[(&str, &str)]) -> Value {
    let claims = checks.iter().map(|(key, outcome)| {
        json!({
            "key": key, "title": format!("Synthetic: {key}"), "scope": "All of it.", "outcome": outcome,
            "engine": { "name": "node", "version": "26.15.1", "digest": null }, "freshDays": 30,
            "restsOn": [{ "layer": "installed", "kind": "npm", "name": "node" }],
        })
    });
    json!({
        "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": format!("sha256:{}", "b".repeat(64)),
        "observedAt": observed_at, "policy": { "id": "release-gate", "version": 1 },
        "components": [{ "layer": "installed", "kind": "npm", "name": "node", "version": node, "foundIn": "a synthetic build" }],
        "claims": claims.collect::<Vec<_>>(),
    })
}

/// A claim as the tests compare it: its key, what it came to, how it stands and
/// why, and who signed it with what that is worth, or that nobody did.
fn told(claim: &ClaimView) -> String {
    let because = claim.because.as_array().into_iter().flatten().map(|one| {
        let of = |key: &str| one.get(key).and_then(Value::as_str).unwrap_or("-");
        format!(" {}({}, {})", of("why"), of("then"), of("now"))
    });
    let record = claim.evidence.record.as_ref();
    let by = match record.and_then(|record| record.signature.as_ref()) {
        Some(signature) => format!("{} {}", signature.signer, signature.standing),
        None => "nobody".to_owned(),
    };
    let state = claim.state.as_deref().unwrap_or("unasked");
    let because: String = because.collect();
    format!("{} {} {state}{because} by {by}", claim.key, claim.outcome)
}

/// A builder in the operator's file: which, for which repositories, and since when it is taken back.
#[derive(Clone)]
struct Named {
    n: u8,
    repositories: Vec<i64>,
    term: Term,
}

fn nth<T>(of: &[T], n: usize) -> Result<&T, Failure> {
    of.get(n).ok_or_else(|| format!("there is no {n}").into())
}

/// The key of the `n`th of them is taken back as of its first moment, or is as it was.
fn take_back(named: &mut [Named], n: usize, is: bool) -> Outcome {
    let one = named.get_mut(n).ok_or("a builder")?;
    one.term.revoked_since = is.then_some(one.term.from);
    Ok(())
}

impl World {
    async fn clock(&mut self) -> Result<i64, Failure> {
        let now = "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::int8";
        Ok(sqlx::query_scalar(now).fetch_one(&mut self.owner).await?)
    }

    /// That many hours ago, as a record says it.
    async fn ago(&mut self, hours: i32) -> Result<String, Failure> {
        let at = "SELECT to_char((now() - $1 * interval '1 hour') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";
        let at = sqlx::query_scalar(at).bind(hours);
        Ok(at.fetch_one(&mut self.owner).await?)
    }

    /// GitHub's number of a repository.
    async fn number(&mut self, asset: &str) -> Result<i64, Failure> {
        let of =
            "SELECT provider_repository_id FROM nv_asset_repositories WHERE asset_id = $1::uuid";
        let of = sqlx::query_scalar(of).bind(asset);
        Ok(of.fetch_one(&mut self.owner).await?)
    }

    /// These builders for one repository, each from a month ago until in a month.
    async fn named(&mut self, asset: &str, builders: &[u8]) -> Result<Vec<Named>, Failure> {
        let (now, number) = (self.clock().await?, self.number(asset).await?);
        let one = |n: &u8| Named {
            n: *n,
            repositories: vec![number],
            term: Term {
                from: now - 30 * DAY,
                until: now + 30 * DAY,
                revoked_since: None,
            },
        };
        Ok(builders.iter().map(one).collect())
    }

    /// The operator's file names these from now on, and says whether that is another than before.
    async fn trust(&self, named: &[Named]) -> Result<bool, Failure> {
        let stolen = named.iter().map(|one| (one.clone(), "Stolen".to_owned()));
        self.trust_as(&stolen.collect::<Vec<_>>()).await
    }

    /// The same, each with why it is taken back, where it is.
    async fn trust_as(&self, named: &[(Named, String)]) -> Result<bool, Failure> {
        let signers = named.iter().map(|(one, why)| {
            let key = key(one.n);
            let signer = Signer {
                key_id: sha256(&key),
                name: name(one.n),
                key,
                term: one.term,
                revoked_why: one.term.revoked_since.map(|_| why.clone()),
            };
            (signer, one.repositories.clone())
        });
        let trust = Trust {
            signers: signers.collect(),
            digest: String::new(),
        };
        let digest = sha256(format!("{trust:?}").as_bytes());
        let taken = self.store.take_trust(Trust { digest, ..trust });
        Ok(taken.await.map_err(fail)?.new)
    }

    async fn trusted(
        &self,
        who: &Account,
        asset: &str,
    ) -> Result<Result<Option<Trusted>, Refused>, Failure> {
        let trusted = self.store.trusted(&who.principal, &who.workspace, asset);
        trusted.await.map_err(fail)
    }

    /// Hands a record in as the plane does with one that these builders are found to have signed.
    async fn signed(
        &self,
        who: &Account,
        asset: &str,
        record: &Value,
        by: &[u8],
    ) -> Result<Result<Taken, Refused>, Failure> {
        let trusted = self.trusted(who, asset).await?.map_err(fail)?;
        self.judged(who, asset, record, by, &trusted.ok_or("nobody is trusted")?)
            .await
    }

    /// The same of what was judged by the signers of then.
    async fn judged(
        &self,
        who: &Account,
        asset: &str,
        record: &Value,
        by: &[u8],
        trusted: &Trusted,
    ) -> Result<Result<Taken, Refused>, Failure> {
        let mut read = Record::read(record)?;
        read.digest = sha256(format!("a statement about {record}").as_bytes());
        let signature = |n: &u8| Signature {
            key_id: sha256(&key(*n)),
            signer: name(*n),
            sig: format!("c2ln{n:04}"),
        };
        let signed = Signed {
            envelope: json!({ "by": by }).to_string(),
            seq: trusted.seq,
            received_at: trusted.at,
            signatures: by.iter().map(signature).collect(),
        };
        let (p, w) = (&who.principal, &who.workspace);
        let taken = self
            .store
            .take_signed(p, w, asset, read, signed, CORRELATION);
        taken.await.map_err(fail)
    }

    /// Hands a record in that nobody signed.
    async fn stated(
        &self,
        who: &Account,
        asset: &str,
        record: &Value,
    ) -> Result<Result<Taken, Refused>, Failure> {
        let (p, w, record) = (&who.principal, &who.workspace, Record::read(record)?);
        let taken = self.store.take_record(p, w, asset, record, CORRELATION);
        taken.await.map_err(fail)
    }

    /// The one or the other, and it is taken.
    async fn handed_in(
        &self,
        who: &Account,
        asset: &str,
        by: Option<u8>,
        record: &Value,
    ) -> Outcome {
        let taken = match by {
            Some(n) => self.signed(who, asset, record, &[n]).await?,
            None => self.stated(who, asset, record).await?,
        };
        taken.map(|_| ()).map_err(fail)
    }

    async fn review(&self, asset: &str) -> Result<Option<Reviewed>, Failure> {
        self.store.review(asset, CORRELATION).await.map_err(fail)
    }

    async fn due(&self) -> Result<Vec<String>, Failure> {
        self.store.to_review(Vec::new(), 100).await.map_err(fail)
    }

    async fn claims(&self, who: &Account, asset: &str) -> Result<Vec<ClaimView>, Failure> {
        let (p, w) = (&who.principal, &who.workspace);
        let read = self.store.assurance(p, w, Some(asset)).await;
        let read = read.map_err(fail)?.map_err(fail)?;
        Ok(read.assets.into_iter().flat_map(|one| one.claims).collect())
    }

    /// Every claim that nothing took the place of, as it is told by now.
    async fn said(&self, who: &Account, asset: &str) -> Result<Vec<String>, Failure> {
        let claims = self.claims(who, asset).await?;
        let first = claims.iter();
        let first = first.filter(|one| one.state.as_deref() != Some("replaced"));
        let mut told: Vec<String> = first.map(told).collect();
        told.sort();
        Ok(told)
    }

    /// The same once everything that is due was asked about.
    async fn stands(&self, who: &Account, asset: &str) -> Result<Vec<String>, Failure> {
        self.review(asset).await?;
        assert!(!self.due().await?.contains(&asset.to_owned()));
        self.said(who, asset).await
    }

    async fn count(&mut self, of: &str) -> Result<i64, Failure> {
        let count = AssertSqlSafe(format!("SELECT count(*) FROM {of}"));
        Ok(sqlx::query_scalar(count).fetch_one(&mut self.owner).await?)
    }

    /// A feed of so many hours ago that covers every package, so that nothing is in doubt for want of one.
    async fn feed(&mut self, hours: i32, advisories: &[Value]) -> Outcome {
        let as_of = self.ago(hours).await?;
        let read = advisories.iter().map(|record| {
            let one = Advisory::read(record)?;
            Some((one, record.to_string()))
        });
        let feed = Feed {
            name: "Synthetic feed".to_owned(),
            provenance: of_everything(&as_of),
            digest: sha256(as_of.as_bytes()),
            as_of,
            advisories: read.collect::<Option<_>>().ok_or("advisories")?,
        };
        let taken = self.hand_in(feed).await?;
        assert!(matches!(taken, advisories::Taken::New { .. }), "{taken:?}");
        Ok(())
    }
}

/// A world with one owner and so many repositories, and a feed.
async fn begun(repositories: u64) -> Result<(World, Account, Vec<String>), Failure> {
    let mut world = World::new().await?;
    let (alice, assets) = world.owner_of(7, repositories).await?;
    world.feed(2, &[]).await?;
    Ok((world, alice, assets))
}

/// The same, with three builders that are trusted for every one of them.
async fn with_three(
    repositories: u64,
) -> Result<(World, Account, Vec<String>, Vec<Named>), Failure> {
    let (mut world, alice, assets) = begun(repositories).await?;
    let mut numbers = Vec::new();
    for asset in &assets {
        numbers.push(world.number(asset).await?);
    }
    let mut builders = world.named(one(&assets)?, &[1, 2, 3]).await?;
    for one in &mut builders {
        one.repositories.clone_from(&numbers);
    }
    world.trust(&builders).await?;
    Ok((world, alice, assets, builders))
}

fn one(assets: &[String]) -> Result<&String, Failure> {
    assets.first().ok_or_else(|| "a repository".into())
}

/// The day a key is found to be stolen. What came before it was, as it was
/// received here, stays; what came since does not count, whatever its date. A
/// pass is then not known to hold, and is not told as if somebody had only
/// stated it. A failure is no better for whose word it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_ends_with_its_signature_and_a_failure_does_not() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let mut named = world.named(a, &[1]).await?;
    assert!(world.trust(&named).await?);
    assert!(
        !world.trust(&named).await?,
        "the same file again is no other"
    );
    let checks = [
        ("server.tests", "pass"),
        ("native.tests", "fail"),
        ("web.pages", "unknown"),
    ];
    let record = build(&world.ago(5).await?, "26.15.1", &checks);
    let taken = world.signed(&alice, a, &record, &[1]).await?;
    assert!(!taken.map_err(fail)?.again);
    let holds = [
        "native.tests fail current by Builder 1 trusted",
        "server.tests pass current by Builder 1 trusted",
        "web.pages unknown current by Builder 1 trusted",
    ];
    assert_eq!(world.stands(&alice, a).await?, holds);

    let received =
        "SELECT (extract(epoch FROM received_at) * 1000000)::int8 FROM nv_assurance_signatures";
    let received: i64 = sqlx::query_scalar(received)
        .fetch_one(&mut world.owner)
        .await?;

    // The file names it no more, and names it again as it was.
    world.trust(&[]).await?;
    let unlisted = world.stands(&alice, a).await?;
    assert_eq!(
        nth(&unlisted, 1)?,
        "server.tests pass unknown signature_uncounted(Builder 1, unlisted) by Builder 1 unlisted"
    );
    world.trust(&named).await?;
    let reviewed = world.review(a).await?.ok_or("a review")?;
    assert_eq!((reviewed.recalled, reviewed.restored), (0, 1));
    assert_eq!(world.said(&alice, a).await?, holds);
    // For another repository, or for another time than that at which it came, it is as if it were not there.
    let first = nth(&named, 0)?;
    for (repositories, from) in [
        (vec![1], first.term.from),
        (first.repositories.clone(), received + 1),
    ] {
        let other = Named {
            repositories,
            term: Term { from, ..first.term },
            ..first.clone()
        };
        world.trust(&[other]).await?;
        assert_eq!(world.stands(&alice, a).await?, unlisted);
    }
    world.trust(&named).await?;
    assert_eq!(world.stands(&alice, a).await?, holds);

    let mut since = async |world: &World, at: Option<i64>| {
        for one in &mut named {
            one.term.revoked_since = at;
        }
        world.trust(&named).await
    };
    // Stolen the moment after it was received here: it was the builder's own.
    since(&world, Some(received + 1)).await?;
    assert_eq!(
        world.due().await?,
        std::slice::from_ref(a),
        "it is asked about all the same"
    );
    assert_eq!(world.stands(&alice, a).await?, holds);
    // Stolen at that very moment, and nobody can say whose it is. Until it is asked about, no pass is told.
    since(&world, Some(received)).await?;
    let waits = world.said(&alice, a).await?;
    assert_eq!(
        nth(&waits, 1)?,
        "server.tests pass unasked by Builder 1 trusted"
    );
    let reviewed = world.review(a).await?.ok_or("a review")?;
    assert_eq!((reviewed.recalled, reviewed.changed), (1, 1));
    let taken_back = [
        "native.tests fail current by Builder 1 revoked",
        "server.tests pass unknown signature_uncounted(Builder 1, revoked) by Builder 1 revoked",
        "web.pages unknown current by Builder 1 revoked",
    ];
    assert_eq!(world.said(&alice, a).await?, taken_back);
    let claims = world.claims(&alice, a).await?;
    let record = claims.first().and_then(|one| one.evidence.record.as_ref());
    let told = record.and_then(|one| one.signature.as_ref());
    let SignatureView {
        key_id,
        revoked_since,
        revoked_why,
        ..
    } = told.ok_or("a signature")?;
    assert_eq!(*key_id, sha256(&key(1)));
    assert!(
        revoked_since.is_some(),
        "since when it is taken back is told"
    );
    assert_eq!(revoked_why.as_deref(), Some("Stolen"));

    // All that was said of it is kept.
    let claims = world.claims(&alice, a).await?;
    let pass = claims
        .iter()
        .find(|one| one.key == "server.tests")
        .ok_or("the pass")?;
    let states: Vec<&str> = pass.changes.iter().rev().map(|one| &*one.state).collect();
    assert_eq!(
        states,
        [
            "current", "unknown", "current", "unknown", "current", "unknown"
        ]
    );
    world.end().await
}

/// Nobody reads the file any more: the operator took the setting away, or it
/// cannot be read, and for minutes nobody can say who is trusted. Then no
/// signature counts, and everything that rests on none is as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn where_nobody_reads_the_file_no_signature_counts() -> Outcome {
    let (mut world, alice, assets) = begun(2).await?;
    let [a, b] = assets.as_slice() else {
        return Err("two repositories".into());
    };
    assert_eq!(
        world.trusted(&alice, a).await?,
        Ok(None),
        "none was ever named"
    );
    // One that was looked for and never found names nobody.
    world
        .store
        .trust_checked(Some("trust_missing"))
        .await
        .map_err(fail)?;
    assert_eq!(world.trusted(&alice, a).await?, Ok(None));
    let named = world.named(a, &[1]).await?;
    world.trust(&named).await?;
    let record = build(&world.ago(5).await?, "26.15.1", &[("server.tests", "pass")]);
    world
        .signed(&alice, a, &record, &[1])
        .await?
        .map_err(fail)?;
    world.stated(&alice, b, &record).await?.map_err(fail)?;
    for asset in [a, b] {
        world.review(asset).await?;
    }
    let (signed, stated) = (
        ["server.tests pass current by Builder 1 trusted"],
        ["server.tests pass current by nobody"],
    );
    assert_eq!(world.said(&alice, a).await?, signed);

    // Four minutes without a word are no silence yet, and neither is a look that failed.
    let ago =
        "UPDATE nv_provenance_trust SET read_at = clock_timestamp() - $1 * interval '1 minute'";
    sqlx::query(ago).bind(4).execute(&mut world.owner).await?;
    world
        .store
        .trust_checked(Some("trust_unreadable"))
        .await
        .map_err(fail)?;
    assert_eq!(world.due().await?, Vec::<String>::new());
    sqlx::query(ago).bind(6).execute(&mut world.owner).await?;
    assert_eq!(
        world.due().await?,
        std::slice::from_ref(a),
        "of whom a signature is, and no other"
    );
    let waits = world.said(&alice, a).await?;
    assert_eq!(waits, ["server.tests pass unasked by Builder 1 unsaid"]);
    // Nor is a part of the build told as one that somebody signed for, in either place that has it.
    let is_signed = async |world: &World| -> Result<Vec<bool>, Failure> {
        let (p, w) = (&alice.principal, &alice.workspace);
        let read = world.store.assurance(p, w, Some(a)).await;
        let read = read.map_err(fail)?.map_err(fail)?;
        let one = read.assets.into_iter().next().ok_or("the repository")?;
        let of = one.claims.iter().flat_map(|one| &one.rests_on);
        Ok(of.chain(&one.parts).map(|one| one.signed).collect())
    };
    assert_eq!(is_signed(&world).await?, [false, false]);
    let unsaid =
        "server.tests pass unknown signature_uncounted(Builder 1, unsaid) by Builder 1 unsaid";
    assert_eq!(world.stands(&alice, a).await?, [unsaid]);
    assert_eq!(world.said(&alice, b).await?, stated);
    assert_eq!(
        world.trusted(&alice, a).await?,
        Ok(None),
        "and nothing is judged by it"
    );
    // What nobody signed does not take its place meanwhile: that it does not count is not known either.
    let newer = build(&world.ago(1).await?, "26.15.1", &[("server.tests", "pass")]);
    assert_eq!(
        world.stated(&alice, a, &newer).await?,
        Err(Refused::ClaimedSigned)
    );

    world.store.trust_checked(None).await.map_err(fail)?;
    assert_eq!(world.stands(&alice, a).await?, signed);
    assert_eq!(is_signed(&world).await?, [true, true]);
    world.end().await
}

/// Somebody who may hand in a record, and has nobody's key, wants a failure of
/// the builder's to be forgotten: before it comes, or after it came.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_nobody_signed_takes_no_place_of_what_somebody_did() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let named = world.named(a, &[1]).await?;
    world.trust(&named).await?;
    let old = world.ago(9).await?;
    let failed = build(
        &old,
        "26.15.1",
        &[("server.tests", "fail"), ("native.tests", "fail")],
    );
    let passed = build(&world.ago(1).await?, "26.15.1", &[("server.tests", "pass")]);
    // Stated before the failure comes, and of a later moment than that.
    let first = world.stated(&alice, a, &passed).await?.map_err(fail)?;
    assert_eq!(
        world.stands(&alice, a).await?,
        ["server.tests pass current by nobody"]
    );
    world
        .signed(&alice, a, &failed, &[1])
        .await?
        .map_err(fail)?;
    let fails = [
        "native.tests fail current by Builder 1 trusted",
        "server.tests fail current by Builder 1 trusted",
    ];
    assert_eq!(world.stands(&alice, a).await?, fails);

    // Stated after it, with a check that nobody signed beside the one that somebody did: nothing of it is kept.
    let both = [("server.tests", "pass"), ("web.pages", "pass")];
    let again = build(&world.ago(0).await?, "26.15.1", &both);
    let before = world.count("nv_assurance_claims").await?;
    let refused = world.stated(&alice, a, &again).await?;
    assert_eq!(refused, Err(Refused::ClaimedSigned));
    assert_eq!(world.count("nv_assurance_claims").await?, before);
    // The first of them is there already, and is so still.
    let same = world.stated(&alice, a, &passed).await?.map_err(fail)?;
    assert_eq!((same.again, same.record_id), (true, first.record_id));
    let other = build(&world.ago(0).await?, "26.15.1", &[("web.pages", "pass")]);
    world.stated(&alice, a, &other).await?.map_err(fail)?;
    let beside = "web.pages pass current by nobody".to_owned();
    let mut all = fails.map(str::to_owned).to_vec();
    all.push(beside.clone());
    assert_eq!(world.stands(&alice, a).await?, all);

    // The file names its key no more. It is no signed word any more, and what is newer goes before it.
    world.trust(&[]).await?;
    let without = vec![
        "native.tests fail current by Builder 1 unlisted".to_owned(),
        "server.tests pass current by nobody".to_owned(),
        beside,
    ];
    assert_eq!(world.stands(&alice, a).await?, without);
    let newest = build(&world.ago(0).await?, "26.15.1", &[("native.tests", "pass")]);
    world.stated(&alice, a, &newest).await?.map_err(fail)?;
    let stated = world.stands(&alice, a).await?;
    assert_eq!(nth(&stated, 0)?, "native.tests pass current by nobody");
    // And it names it again.
    world.trust(&named).await?;
    assert_eq!(world.stands(&alice, a).await?, all);
    world.end().await
}

/// A thief signs a pass after the failure that the builder's other key signed,
/// and has its place until the stolen key is taken back. In whatever order the
/// three come, it ends in one way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_another_key_signed_has_its_place_again_when_a_later_is_taken_back() -> Outcome {
    let (mut world, alice, assets) = begun(6).await?;
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut named = Vec::new();
    for asset in &assets {
        named.push(world.number(asset).await?);
    }
    let mut builders = world.named(one(&assets)?, &[1, 2]).await?;
    for builder in &mut builders {
        builder.repositories.clone_from(&named);
    }
    world.trust(&builders).await?;
    let of = |at: &str, outcome| build(at, "26.15.1", &[("server.tests", outcome)]);
    let records = [
        (of(&world.ago(9).await?, "pass"), 1),
        (of(&world.ago(8).await?, "fail"), 1),
        (of(&world.ago(7).await?, "pass"), 2),
    ];
    for (asset, order) in assets.iter().zip(orders) {
        for n in order {
            let (record, by) = nth(&records, n)?;
            world
                .signed(&alice, asset, record, &[*by])
                .await?
                .map_err(fail)?;
            // Asked about in between, so that something is written of each.
            world.review(asset).await?;
        }
    }
    let (thief, builder) = (
        ["server.tests pass current by Builder 2 trusted"],
        ["server.tests fail current by Builder 1 trusted"],
    );
    for asset in &assets {
        assert_eq!(world.said(&alice, asset).await?, thief);
    }
    // The thief's key is named no more, and is once more.
    world.trust(builders.get(..1).ok_or("the builder")?).await?;
    for (names_the_thief, head) in [(false, builder), (true, thief)] {
        if names_the_thief {
            world.trust(&builders).await?;
        }
        for asset in &assets {
            assert_eq!(world.stands(&alice, asset).await?, head);
        }
    }
    take_back(&mut builders, 1, true)?;
    world.trust(&builders).await?;
    // Until it is asked about, nobody is told that either stands.
    let read = world
        .store
        .posture(&alice.principal, &alice.workspace, None, 30);
    let read = read.await.map_err(fail)?.map_err(fail)?;
    let figures: Vec<_> = read
        .assurance
        .iter()
        .map(|one| (one.holds, one.failed, one.unasked))
        .collect();
    assert_eq!(figures, [(0, 0, 1); 6]);
    for asset in &assets {
        let waits = ["server.tests pass unasked by Builder 2 trusted"];
        assert_eq!(world.said(&alice, asset).await?, waits);
        let reviewed = world.review(asset).await?.ok_or("a review")?;
        assert_eq!((reviewed.restored, reviewed.changed), (0, 1));
        assert_eq!(world.said(&alice, asset).await?, builder);
    }
    // What was said of each while it had its place, and while it had not, is kept.
    let claims = world.claims(&alice, one(&assets)?).await?;
    let fails = claims
        .iter()
        .find(|one| one.outcome == "fail")
        .ok_or("the failure")?;
    let states: Vec<&str> = fails.changes.iter().rev().map(|one| &*one.state).collect();
    assert_eq!(
        states,
        ["current", "replaced", "current", "replaced", "current"]
    );
    world.end().await
}

/// What a builder signed gave way to a newer word when their key was named no
/// more. Signed again by the key that came after it, the same text has its place
/// again: nobody has asked about it yet, and it is not said that another has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_text_that_is_signed_again_is_not_told_as_one_that_gave_way() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let named = world.named(a, &[1, 2]).await?;
    let [first, second] = named.as_slice() else {
        return Err("two builders".into());
    };
    world.trust(std::slice::from_ref(first)).await?;
    let of = |at: &str| build(at, "26.15.1", &[("server.tests", "pass")]);
    let signed = of(&world.ago(9).await?);
    world
        .signed(&alice, a, &signed, &[1])
        .await?
        .map_err(fail)?;
    world.trust(&[]).await?;
    world.review(a).await?;
    let stated = of(&world.ago(5).await?);
    world.stated(&alice, a, &stated).await?.map_err(fail)?;
    let newer = ["server.tests pass current by nobody"];
    assert_eq!(world.stands(&alice, a).await?, newer);
    world.trust(std::slice::from_ref(second)).await?;
    assert_eq!(world.stands(&alice, a).await?, newer);

    world
        .signed(&alice, a, &signed, &[2])
        .await?
        .map_err(fail)?;
    // Where the workspace's repositories stand beside each other, each check with the one that speaks for it.
    let (p, w) = (&alice.principal, &alice.workspace);
    let read = world.store.assurance(p, w, None).await;
    let read = read.map_err(fail)?.map_err(fail)?;
    let all: Vec<String> = read
        .assets
        .iter()
        .flat_map(|one| &one.claims)
        .map(told)
        .collect();
    assert_eq!(all, ["server.tests pass unasked by Builder 2 trusted"]);
    let holds = ["server.tests pass current by Builder 2 trusted"];
    assert_eq!(world.stands(&alice, a).await?, holds);
    world.end().await
}

/// Whoever has an envelope of the builder's hands it in again and again, as it
/// was or wrapped otherwise, and an old one after a newer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_text_is_one_record_however_often_it_comes() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let mut named = world.named(a, &[1, 2]).await?;
    world.trust(&named).await?;
    let fail_of = build(&world.ago(3).await?, "26.15.1", &[("server.tests", "fail")]);
    let old = build(&world.ago(9).await?, "26.15.1", &[("server.tests", "pass")]);
    let first = world
        .signed(&alice, a, &fail_of, &[1])
        .await?
        .map_err(fail)?;
    for _ in 0..3 {
        let again = world
            .signed(&alice, a, &fail_of, &[1])
            .await?
            .map_err(fail)?;
        assert_eq!((again.again, &again.record_id), (true, &first.record_id));
    }
    world.signed(&alice, a, &old, &[1]).await?.map_err(fail)?;
    let fails = ["server.tests fail current by Builder 1 trusted"];
    assert_eq!(
        world.stands(&alice, a).await?,
        fails,
        "an older one takes no place of a newer"
    );
    // Of two that say that they are of one moment, the worse is asked about, whichever came first.
    let at = world.ago(2).await?;
    for (outcome, scope) in [
        ("pass", "/claims/0/title"),
        ("fail", "/claims/0/scope"),
        ("pass", "/claims/0/scope"),
    ] {
        let mut one = build(&at, "26.15.1", &[("server.tests", outcome)]);
        *one.pointer_mut(scope).ok_or("a place")? = json!("Another text");
        world.signed(&alice, a, &one, &[1]).await?.map_err(fail)?;
    }
    assert_eq!(world.stands(&alice, a).await?, fails);
    let records = world.count("nv_assurance_records").await?;
    assert_eq!(records, 5);

    // The other key signs the same text. It is the same record, which has two signatures now, and another envelope is not kept.
    let too = world
        .signed(&alice, a, &fail_of, &[2, 1])
        .await?
        .map_err(fail)?;
    assert_eq!((too.again, &too.record_id), (false, &first.record_id));
    let too = world
        .signed(&alice, a, &fail_of, &[1, 2])
        .await?
        .map_err(fail)?;
    assert!(too.again);
    assert_eq!(world.count("nv_assurance_records").await?, records);
    let kept = "SELECT envelope FROM nv_assurance_records WHERE record_id = $1::uuid";
    let kept: String = sqlx::query_scalar(kept)
        .bind(&first.record_id)
        .fetch_one(&mut world.owner)
        .await?;
    assert_eq!(kept, r#"{"by":[1]}"#);
    let audited = "nv_asset_audit WHERE stage = 'assurance' AND reason = 'record_signed'";
    assert_eq!(
        world.count(audited).await?,
        6,
        "each that brought something, once"
    );
    // It counts for as long as either does.
    let pass = build(&world.ago(1).await?, "26.15.1", &[("native.tests", "pass")]);
    world
        .signed(&alice, a, &pass, &[1, 2])
        .await?
        .map_err(fail)?;
    take_back(&mut named, 0, true)?;
    world.trust(&named).await?;
    let stands = world.stands(&alice, a).await?;
    assert_eq!(
        nth(&stands, 0)?,
        "native.tests pass current by Builder 2 trusted"
    );
    take_back(&mut named, 1, true)?;
    world.trust(&named).await?;
    let stands = world.stands(&alice, a).await?;
    assert_eq!(
        nth(&stands, 0)?,
        "native.tests pass unknown signature_uncounted(Builder 1, revoked) by Builder 1 revoked"
    );
    world.end().await
}

/// The operator takes a key back while an envelope of it is being judged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_kept_by_the_word_of_a_file_that_is_another_by_then() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let mut named = world.named(a, &[1]).await?;
    world.trust(&named).await?;
    let record = build(&world.ago(3).await?, "26.15.1", &[("server.tests", "pass")]);
    let judged = world
        .trusted(&alice, a)
        .await?
        .map_err(fail)?
        .ok_or("it is trusted")?;
    assert_eq!(judged.signers.len(), 1);
    take_back(&mut named, 0, true)?;
    world.trust(&named).await?;
    let taken = world.judged(&alice, a, &record, &[1], &judged).await?;
    assert_eq!(taken, Err(Refused::TrustChanged));
    for table in ["nv_assurance_records", "nv_assurance_signatures"] {
        assert_eq!(world.count(table).await?, 0, "{table}");
    }
    // One that is taken back is named still, so that it can be told that it was.
    let now = world
        .trusted(&alice, a)
        .await?
        .map_err(fail)?
        .ok_or("a file")?;
    let told: Vec<_> = now
        .signers
        .iter()
        .map(|one| (one.revoked_why.as_deref(), one.term))
        .collect();
    assert_eq!(told, [(Some("Stolen"), nth(&named, 0)?.term)]);
    assert_eq!(
        (now.seq, now.repository),
        (judged.seq + 1, world.number(a).await?)
    );
    world.end().await
}

/// A signed record saw that the build has another runtime. Somebody states
/// afterwards that it has the old one again, so that a pass which was signed on
/// that would stand once more. And stating that it is another is enough for a
/// doubt, whoever says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_that_somebody_signed_for_is_not_put_back_by_who_did_not() -> Outcome {
    let (mut world, alice, assets) = begun(3).await?;
    let mut builders = world.named(one(&assets)?, &[1]).await?;
    let mut numbers = Vec::new();
    for asset in &assets {
        numbers.push(world.number(asset).await?);
    }
    builders.first_mut().ok_or("a builder")?.repositories = numbers;
    world.trust(&builders).await?;
    let [a, b, c] = assets.as_slice() else {
        return Err("three repositories".into());
    };
    let pass = build(&world.ago(9).await?, "26.15.1", &[("server.tests", "pass")]);
    let [moved, back] = [
        build(&world.ago(8).await?, "26.15.2", &[]),
        build(&world.ago(7).await?, "26.15.1", &[]),
    ];
    let stale =
        ["server.tests pass stale component_changed(26.15.1, 26.15.2) by Builder 1 trusted"];
    let holds = ["server.tests pass current by Builder 1 trusted"];
    for asset in [a, b] {
        world
            .signed(&alice, asset, &pass, &[1])
            .await?
            .map_err(fail)?;
    }
    world.signed(&alice, a, &moved, &[1]).await?.map_err(fail)?;
    world.stated(&alice, a, &back).await?.map_err(fail)?;
    assert_eq!(world.stands(&alice, a).await?, stale);
    // The builder's own word brings it back.
    let own = build(&world.ago(6).await?, "26.15.1", &[]);
    world.signed(&alice, a, &own, &[1]).await?.map_err(fail)?;
    assert_eq!(world.stands(&alice, a).await?, holds);

    world.stated(&alice, b, &moved).await?.map_err(fail)?;
    assert_eq!(world.stands(&alice, b).await?, stale);
    world.stated(&alice, b, &back).await?.map_err(fail)?;
    assert_eq!(world.stands(&alice, b).await?, holds);
    // What nobody signed goes by what was seen last, by whomever.
    world.stated(&alice, c, &pass).await?.map_err(fail)?;
    world.signed(&alice, c, &moved, &[1]).await?.map_err(fail)?;
    let stated = world.stands(&alice, c).await?;
    assert_eq!(
        stated,
        ["server.tests pass stale component_changed(26.15.1, 26.15.2) by nobody"]
    );
    world.stated(&alice, c, &back).await?.map_err(fail)?;
    assert_eq!(
        world.stands(&alice, c).await?,
        ["server.tests pass current by nobody"]
    );
    // And who saw the version that a build is told to have is told with it.
    let read = world
        .store
        .assurance(&alice.principal, &alice.workspace, Some(b));
    let read = read.await.map_err(fail)?.map_err(fail)?;
    let of = read.assets.first().ok_or("a repository")?;
    let parts: Vec<_> = of
        .parts
        .iter()
        .map(|one| (one.version.as_deref(), one.signed))
        .collect();
    assert_eq!(parts, [(Some("26.15.1"), false)]);
    let rests: Vec<_> = of
        .claims
        .iter()
        .flat_map(|one| &one.rests_on)
        .map(|one| one.signed)
        .collect();
    assert_eq!(rests, [true]);
    world.end().await
}

/// A thief signs, last of all, which version of a part they saw, and claims no
/// check. Once the key is taken back that is nobody's word: a pass that was in
/// doubt is in doubt, what failed has failed, and which parts there are, and
/// at which version, is told as if the thief had never been there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_key_saw_that_is_taken_back_is_nobodys_word() -> Outcome {
    let (mut world, alice, assets, mut builders) = with_three(8).await?;
    let (first, then, last) = (
        world.ago(9).await?,
        world.ago(8).await?,
        world.ago(7).await?,
    );
    let (old, new) = ("26.15.1", "26.15.2");
    let moved = "server.tests pass stale component_changed(26.15.1, 26.15.2) by";
    // Who signed the check, or nobody, and what it came to; who saw another version since; which one the thief saw; and
    // what is told once their key is taken back and the second builder is named no more.
    let stories = [
        (
            Some(1),
            "pass",
            Some(None),
            old,
            format!("{moved} Builder 1 trusted"),
            (new, false),
        ),
        (
            None,
            "pass",
            Some(Some(1)),
            old,
            format!("{moved} nobody"),
            (new, true),
        ),
        (
            Some(2),
            "fail",
            None,
            new,
            "server.tests fail current by Builder 2 unlisted".to_owned(),
            (old, false),
        ),
        (
            None,
            "fail",
            None,
            new,
            "server.tests fail current by nobody".to_owned(),
            (old, false),
        ),
    ];
    let both = assets.as_chunks::<2>().0;
    for ((who, came, doubt, saw, ..), pair) in stories.iter().zip(both) {
        for (asset, is_robbed) in pair.iter().zip([false, true]) {
            let mut records = vec![(*who, build(&first, old, &[("server.tests", came)]))];
            records.extend(doubt.map(|who| (who, build(&then, new, &[]))));
            // More parts than a page has room for, and all of them before the one that there is.
            for nth in 0..if is_robbed { 2 } else { 0 } {
                let mut record = build(&last, saw, &[]);
                let parts = record.get_mut("components").and_then(Value::as_array_mut);
                parts.ok_or("parts")?.extend((0..199).map(|n| json!({
                    "layer": "installed", "kind": "npm", "name": format!("a-made-part-{nth}-{n}"), "version": "1.0.0", "foundIn": "a stolen build",
                })));
                records.push((Some(3), record));
            }
            for (who, record) in &records {
                world.handed_in(&alice, asset, *who, record).await?;
            }
            world.review(asset).await?;
        }
    }
    take_back(&mut builders, 2, true)?;
    builders.remove(1);
    world.trust(&builders).await?;
    for ((.., told, (version, signed)), pair) in stories.iter().zip(both) {
        for (asset, is_robbed) in pair.iter().zip([false, true]) {
            let what = format!("{told}, robbed: {is_robbed}");
            let said = world.stands(&alice, asset).await?;
            assert_eq!(said, std::slice::from_ref(told), "{what}");
            let read = world
                .store
                .assurance(&alice.principal, &alice.workspace, Some(asset));
            let read = read.await.map_err(fail)?.map_err(fail)?;
            assert!(!read.assets.iter().any(|one| one.parts_truncated), "{what}");
            let parts = read.assets.iter().flat_map(|one| &one.parts);
            let parts: Vec<_> = parts
                .map(|one| (&*one.name, one.version.as_deref(), one.signed))
                .collect();
            assert_eq!(parts, [("node", Some(*version), *signed)], "{what}");
        }
    }
    world.end().await
}

/// Nor does what a thief says failed hide what did. Theirs is the last of its
/// check, and is of another version of the part, or good for a day alone: told
/// in the place of one that stands, it would read as one to be asked about
/// again, and the first page would count no failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_by_a_key_that_is_taken_back_hides_no_other() -> Outcome {
    let (mut world, alice, assets, mut builders) = with_three(6).await?;
    let (first, then, last) = (
        world.ago(72).await?,
        world.ago(48).await?,
        world.ago(5).await?,
    );
    let failed = |at: &str, node: &str| build(at, node, &[("server.tests", "fail")]);
    let mut short = failed(&then, "26.15.1");
    *short.pointer_mut("/claims/0/freshDays").ok_or("a term")? = json!(1);
    let stories = [
        (None, failed(&last, "26.15.2"), "nobody"),
        (Some(2), failed(&last, "26.15.2"), "Builder 2 unlisted"),
        (None, short, "nobody"),
    ];
    let both = assets.as_chunks::<2>().0;
    for ((who, thiefs, _), pair) in stories.iter().zip(both) {
        for (asset, is_robbed) in pair.iter().zip([false, true]) {
            let own = failed(&first, "26.15.1");
            world.handed_in(&alice, asset, *who, &own).await?;
            if is_robbed {
                world.handed_in(&alice, asset, Some(3), thiefs).await?;
            }
            world.review(asset).await?;
        }
    }
    take_back(&mut builders, 2, true)?;
    builders.remove(1);
    world.trust(&builders).await?;
    for (n, ((.., by), pair)) in stories.iter().zip(both).enumerate() {
        for (asset, is_robbed) in pair.iter().zip([false, true]) {
            let what = format!("story {n}, robbed: {is_robbed}");
            let said = world.stands(&alice, asset).await?;
            assert_eq!(
                said,
                [format!("server.tests fail current by {by}")],
                "{what}"
            );
            let (p, w) = (&alice.principal, &alice.workspace);
            let page = world.store.posture(p, w, Some(asset), 30).await;
            let page = page.map_err(fail)?.map_err(fail)?;
            let figures: Vec<_> = page
                .assurance
                .iter()
                .map(|one| (one.failed, one.again))
                .collect();
            assert_eq!(figures, [(1, 0)], "{what}");
        }
    }
    world.end().await
}

/// Two databases have one weakness, and each record goes by the other's id. The
/// one is about a package that this repository has, and the other about one that
/// only a thief says it has. Which of them a question follows is not theirs to
/// choose: the package that is affected would be missing from the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn which_advisory_is_followed_is_not_a_thiefs_to_choose() -> Outcome {
    let mut roots = Vec::new();
    for is_robbed in [false, true] {
        let (mut world, alice, assets, mut builders) = with_three(1).await?;
        let a = one(&assets)?;
        world
            .scan(&alice, a, 1, true, &[("lodash", "4.17.20", "lock")])
            .await?;
        if is_robbed {
            let mut record = build(&world.ago(5).await?, "1.0.0", &[("server.tests", "pass")]);
            for at in ["/components/0/name", "/claims/0/restsOn/0/name"] {
                *record.pointer_mut(at).ok_or("a part")? = json!("left-pad");
            }
            world.handed_in(&alice, a, Some(3), &record).await?;
        }
        let other = |id: &str, name: &str, fixed: &str, alias: &str| {
            let mut one = advisory(id, 1, name, "0", fixed);
            if let Some(fields) = one.as_object_mut() {
                fields.insert("aliases".to_owned(), json!([alias]));
            }
            one
        };
        let both = [
            other("GHSA-xxxx-0001", "left-pad", "9.0.0", "GHSA-yyyy-0001"),
            other("GHSA-yyyy-0001", "lodash", "4.17.21", "GHSA-xxxx-0001"),
        ];
        world.feed(1, &both).await?;
        world.store.judge(a, CORRELATION).await.map_err(fail)?;
        world.review(a).await?;
        take_back(&mut builders, 2, true)?;
        world.trust(&builders).await?;
        world.review(a).await?;
        for asset in [None, Some(a.as_str())] {
            let start = Start::Advisory {
                id: "GHSA-xxxx-0001",
                asset,
            };
            let (p, w) = (&alice.principal, &alice.workspace);
            let told = world.store.investigation(p, w, start).await;
            roots.push(told.map_err(fail)?.map_err(fail)?.root);
        }
        world.end().await?;
    }
    assert_eq!(
        roots, ["advisory:GHSA-yyyy-0001"; 4],
        "without a thief, and with one"
    );
    Ok(())
}

/// Whom an operator trusts, and for which repositories, is of other workspaces
/// as well. The plane's own role reads it for the service's own work alone, an
/// owner is judged by the keys of the one repository, and what was received is
/// rewritten by nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whom_the_operator_trusts_is_told_to_no_owner() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let (a, b) = (one(&assets)?, one(&his)?);
    let named = [world.named(a, &[1]).await?, world.named(b, &[2]).await?].concat();
    world.trust(&named).await?;
    let by = |trusted: Option<Trusted>| -> Vec<String> {
        let signers = trusted.into_iter().flat_map(|one| one.signers);
        signers.map(|one| one.name).collect()
    };
    assert_eq!(
        by(world.trusted(&alice, a).await?.map_err(fail)?),
        ["Builder 1"]
    );
    assert_eq!(
        by(world.trusted(&bob, b).await?.map_err(fail)?),
        ["Builder 2"]
    );
    assert_eq!(world.trusted(&bob, a).await?, Err(Refused::Unknown));
    let record = build(&world.ago(3).await?, "26.15.1", &[("server.tests", "pass")]);
    let theirs = world.signed(&bob, a, &record, &[1]).await;
    assert!(theirs.is_err(), "it is no repository of his");
    world
        .signed(&alice, a, &record, &[1])
        .await?
        .map_err(fail)?;

    let address = world.scratch.role(&ASSET_WRITES).await?;
    let mut plane = sqlx::PgConnection::connect(&address).await?;
    let scope = |principal: &str| {
        format!("SELECT set_config('nv.request_principal', '{principal}', false)")
    };
    let mut count = async |scope: String, table: &str| -> Result<i64, Failure> {
        sqlx::raw_sql(AssertSqlSafe(scope))
            .execute(&mut plane)
            .await?;
        let count = AssertSqlSafe(format!("SELECT count(*) FROM {table}"));
        Ok(sqlx::query_scalar(count).fetch_one(&mut plane).await?)
    };
    for (who, sees) in [(&alice, 1), (&bob, 0)] {
        assert_eq!(
            count(scope(&who.principal), "nv_provenance_signers").await?,
            0
        );
        for table in [
            "nv_assurance_signatures",
            "nv_assurance_signature_standings",
        ] {
            assert_eq!(count(scope(&who.principal), table).await?, sees, "{table}");
        }
    }
    let system = "SELECT set_config('nv.asset_scope', 'system', false)".to_owned();
    assert_eq!(count(system, "nv_provenance_signers").await?, 2);
    for refused in [
        "UPDATE nv_assurance_signatures SET received_at = now()",
        "DELETE FROM nv_assurance_signatures",
        "UPDATE nv_assurance_records SET envelope = NULL",
        "UPDATE nv_provenance_signers SET revoked_since = NULL, revoked_why = NULL",
        "DELETE FROM nv_assurance_signature_standings",
    ] {
        let done = sqlx::raw_sql(refused).execute(&mut plane).await;
        let code = done
            .err()
            .and_then(|error| error.as_database_error()?.code().map(Cow::into_owned));
        assert_eq!(code.as_deref(), Some("42501"), "{refused}");
    }
    plane.close().await?;
    world.end().await
}

/// What of the figures is somebody's signed word is counted apart from what is
/// only stated and from what was checked here; and where an advisory is
/// followed, whose word a result was is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_figures_and_the_investigation_say_whose_word_it_is() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let named = world.named(a, &[1]).await?;
    world.trust(&named).await?;
    let checks = [("server.tests", "pass"), ("native.tests", "fail")];
    let signed = build(&world.ago(3).await?, "26.15.1", &checks);
    world
        .signed(&alice, a, &signed, &[1])
        .await?
        .map_err(fail)?;
    let stated = build(&world.ago(3).await?, "26.15.1", &[("web.pages", "pass")]);
    world.stated(&alice, a, &stated).await?.map_err(fail)?;
    world.review(a).await?;
    let (p, w) = (&alice.principal, &alice.workspace);
    let figures = async |world: &World| -> Result<_, Failure> {
        let read = world.store.posture(p, w, None, 30).await;
        let read = read.map_err(fail)?.map_err(fail)?;
        let one = read.assurance.first().ok_or("a repository")?;
        Ok((one.holds, one.signed, one.stated, one.failed, one.unknown))
    };
    assert_eq!(figures(&world).await?, (2, 1, 1, 1, 0));
    world.trust(&[]).await?;
    world.review(a).await?;
    assert_eq!(figures(&world).await?, (1, 0, 1, 1, 1));
    world.trust(&named).await?;

    // An advisory of the runtime: each result that rests on it is told with whose word it was.
    let id = "GHSA-runtime0";
    let of_the_runtime = advisory(id, 24, "node", "26.0.0", "26.15.2");
    world.feed(1, &[of_the_runtime]).await?;
    world.review(a).await?;
    let start = Start::Advisory { id, asset: None };
    let read = world.store.investigation(p, w, start).await.map_err(fail)?;
    let read = serde_json::to_value(read.map_err(fail)?)?;
    let nodes = read
        .pointer("/nodes")
        .and_then(Value::as_array)
        .ok_or("a graph")?;
    let mut whose: Vec<String> = nodes
        .iter()
        .filter(|one| one["kind"] == "claim")
        .map(|one| {
            let facts = &one["facts"];
            format!(
                "{} {} {} {}",
                facts["key"], facts["stated"], facts["signer"], facts["signature"]
            )
        })
        .collect();
    whose.sort();
    let signed = r#"true "Builder 1" "trusted""#;
    assert_eq!(
        whose,
        [
            format!(r#""native.tests" {signed}"#),
            format!(r#""server.tests" {signed}"#),
            r#""web.pages" true null null"#.to_owned(),
        ]
    );
    world.end().await
}

/// What nobody signed can only make it worse. For every two outcomes, for every
/// order of the moments they are of, and whichever comes first: a result that is
/// only stated is asked about in the place of one that somebody signed where it
/// is of a later moment and says worse, and in no other case. One that would not
/// be is refused, where the other is there already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_nobody_signed_can_only_make_it_worse() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let named = world.named(a, &[1, 2]).await?;
    world.trust(&named).await?;
    let outcomes = ["fail", "unknown", "pass"];
    let signed_at = world.ago(9).await?;
    let moments = [
        ("later", world.ago(8).await?),
        ("then", signed_at.clone()),
        ("before", world.ago(10).await?),
    ];
    let (mut expected, mut worst) = (Vec::new(), 0);
    for (signed, says) in outcomes.iter().enumerate() {
        for (stated, word) in outcomes.iter().enumerate() {
            for (when, at) in &moments {
                for signed_first in [true, false] {
                    let key = format!(
                        "{says}-{word}-{when}-{}",
                        if signed_first { "after" } else { "first" }
                    );
                    let of = build(&signed_at, "26.15.1", &[(&key, says)]);
                    let by_nobody = build(at, "26.15.1", &[(&key, word)]);
                    let is_worse = *when == "later" && stated < signed;
                    if !signed_first {
                        world.stated(&alice, a, &by_nobody).await?.map_err(fail)?;
                    }
                    world.signed(&alice, a, &of, &[1]).await?.map_err(fail)?;
                    if signed_first {
                        let taken = world.stated(&alice, a, &by_nobody).await?;
                        let taken = taken.map(|taken| taken.again);
                        assert_eq!(
                            taken,
                            if is_worse {
                                Ok(false)
                            } else {
                                Err(Refused::ClaimedSigned)
                            },
                            "{key}"
                        );
                    }
                    worst += usize::from(is_worse);
                    let head = if is_worse {
                        format!("{word} current by nobody")
                    } else {
                        format!("{says} current by Builder 1 trusted")
                    };
                    expected.push(format!("{key} {head}"));
                }
            }
        }
    }
    expected.sort();
    assert_eq!((expected.len(), worst), (54, 6));
    assert_eq!(world.stands(&alice, a).await?, expected);
    // The first page counts the same ones.
    let of = |what: &str| i64::try_from(expected.iter().filter(|one| one.contains(what)).count());
    let read = world
        .store
        .posture(&alice.principal, &alice.workspace, None, 30)
        .await;
    let read = read.map_err(fail)?.map_err(fail)?;
    let one = read.assurance.first().ok_or("a repository")?;
    assert_eq!(
        (one.failed, one.signed, one.stated),
        (of(" fail current")?, of(" pass current by Builder 1")?, 0)
    );

    // A later pass that nobody signed does not cover what was stated: that somebody signs one does.
    let key = "pass-fail-later-after";
    let better = build(&world.ago(2).await?, "26.15.1", &[(key, "pass")]);
    assert_eq!(
        world.stated(&alice, a, &better).await?,
        Err(Refused::ClaimedSigned)
    );
    let told = async |world: &World| -> Result<Vec<String>, Failure> {
        let said = world.stands(&alice, a).await?;
        Ok(said
            .into_iter()
            .filter(|one| one.starts_with(key))
            .collect())
    };
    assert_eq!(
        told(&world).await?,
        [format!("{key} fail current by nobody")]
    );
    world
        .signed(&alice, a, &better, &[2])
        .await?
        .map_err(fail)?;
    assert_eq!(
        told(&world).await?,
        [format!("{key} pass current by Builder 2 trusted")]
    );
    // Where that key is taken back, what was stated goes before what was signed earlier, as it did.
    let mut named = named;
    take_back(&mut named, 1, true)?;
    world.trust(&named).await?;
    assert_eq!(
        told(&world).await?,
        [format!("{key} fail current by nobody")]
    );
    world.end().await
}

/// Whoever may hand in a record for some seconds fills all the room there is with
/// what nobody signed. What the builder signs is taken all the same, and the
/// other way round. A text that was stated first and is signed later is two
/// records, each in the room of its own kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_nobody_signed_uses_up_no_room_of_what_somebody_did() -> Outcome {
    let (mut world, alice, assets) = begun(3).await?;
    let [a, b, c] = assets.as_slice() else {
        return Err("three repositories".into());
    };
    let mut numbers = Vec::new();
    for asset in &assets {
        numbers.push(world.number(asset).await?);
    }
    let mut named = world.named(a, &[1]).await?;
    named.first_mut().ok_or("a builder")?.repositories = numbers;
    world.trust(&named).await?;
    let same = build(
        &world.ago(30).await?,
        "26.15.1",
        &[("server.tests", "pass")],
    );
    let copies = "INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document, envelope)
         SELECT gen_random_uuid(), workspace_id, asset_id, lpad(to_hex(n), 64, '0'), name, revision, policy_id, policy_version, observed_at, submitted_by, '{}', envelope
           FROM nv_assurance_records, generate_series(2, $2::int8) n WHERE asset_id = $1::uuid";
    let later = build(
        &world.ago(29).await?,
        "26.15.1",
        &[("server.tests", "fail")],
    );
    for (asset, stated_first) in [(a, true), (b, false)] {
        let first = if stated_first {
            world.stated(&alice, asset, &same).await?
        } else {
            world.signed(&alice, asset, &same, &[1]).await?
        };
        let first = first.map_err(fail)?;
        sqlx::query(copies)
            .bind(asset)
            .bind(RECORDS_PER_ASSET)
            .execute(&mut world.owner)
            .await?;
        let [stated, signed] = [
            world.stated(&alice, asset, &later).await?,
            world.signed(&alice, asset, &later, &[1]).await?,
        ];
        let (full, taken) = if stated_first {
            (stated, signed)
        } else {
            (signed, stated)
        };
        assert_eq!(full, Err(Refused::RecordsFull));
        taken.map_err(fail)?;
        // The same text, as the other kind.
        let too = if stated_first {
            world.signed(&alice, asset, &same, &[1]).await?
        } else {
            world.stated(&alice, asset, &same).await?
        };
        if stated_first {
            let too = too.map_err(fail)?;
            assert_eq!(
                (too.again, too.record_id == first.record_id),
                (false, false)
            );
        } else {
            assert_eq!(too, Err(Refused::ClaimedSigned), "it says no worse");
        }
    }

    // And so with the checks that they may claim.
    for by_nobody in [true, false] {
        let mut made = 0;
        while made < CHECKS_PER_ASSET {
            let more = i64::min(50, CHECKS_PER_ASSET - made);
            let keys: Vec<String> = (made..made + more)
                .map(|n| format!("made-up-{by_nobody}-{n}"))
                .collect();
            let checks: Vec<(&str, &str)> = keys.iter().map(|key| (key.as_str(), "pass")).collect();
            let of = build(&world.ago(20).await?, "26.15.1", &checks);
            let taken = if by_nobody {
                world.stated(&alice, c, &of).await?
            } else {
                world.signed(&alice, c, &of, &[1]).await?
            };
            taken.map_err(fail)?;
            made += more;
        }
        let another = build(&world.ago(19).await?, "26.15.1", &[("another", "fail")]);
        let taken = if by_nobody {
            world.stated(&alice, c, &another).await?
        } else {
            world.signed(&alice, c, &another, &[1]).await?
        };
        assert_eq!(taken, Err(Refused::ChecksFull));
    }
    let told = world.stands(&alice, c).await?;
    assert_eq!(
        i64::try_from(told.len())?,
        2 * CHECKS_PER_ASSET,
        "and every one of them is told"
    );
    world.end().await
}

/// Somebody who may hand in a record states that a part which a signed failure
/// rests on is at another version since, in a record without any check, so that
/// the failure reads as one to check again. A failure, or what a check could not
/// say, is put in doubt by what somebody signed alone. A pass is by whoever says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_that_somebody_signed_is_put_in_doubt_by_nobody_else() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let named = world.named(a, &[1]).await?;
    world.trust(&named).await?;
    let checks = [
        ("a.failure", "fail"),
        ("b.unsure", "unknown"),
        ("c.pass", "pass"),
    ];
    let of = build(&world.ago(9).await?, "26.15.1", &checks);
    world.signed(&alice, a, &of, &[1]).await?.map_err(fail)?;
    world.review(a).await?;
    let moved = build(&world.ago(8).await?, "26.15.2", &[]);
    world.stated(&alice, a, &moved).await?.map_err(fail)?;
    let changed = "stale component_changed(26.15.1, 26.15.2) by Builder 1 trusted";
    let by_nobody = [
        "a.failure fail current by Builder 1 trusted".to_owned(),
        "b.unsure unknown current by Builder 1 trusted".to_owned(),
        format!("c.pass pass {changed}"),
    ];
    assert_eq!(world.stands(&alice, a).await?, by_nobody);
    world.signed(&alice, a, &moved, &[1]).await?.map_err(fail)?;
    let by_somebody = [
        format!("a.failure fail {changed}"),
        format!("b.unsure unknown {changed}"),
        format!("c.pass pass {changed}"),
    ];
    assert_eq!(world.stands(&alice, a).await?, by_somebody);
    world.end().await
}

/// A key that some file took back stays taken back, from the earliest moment that
/// any file gave: by a file that names it as good again, as one of before does, by
/// one with a later moment, and by one that names it no more and then does again.
/// What else such a file says is so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_that_was_taken_back_stays_so_whatever_a_later_file_says() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let named = world.named(a, &[1, 2]).await?;
    let owned = nth(&named, 0)?;
    let first = owned.term;
    let with = |since: Option<i64>, why: &str, too: &[Named]| -> Vec<(Named, String)> {
        let one = Named {
            term: Term {
                revoked_since: since,
                ..first
            },
            ..owned.clone()
        };
        [(one, why.to_owned())]
            .into_iter()
            .chain(too.iter().map(|one| (one.clone(), String::new())))
            .collect()
    };
    let now = world.clock().await?;
    let second = std::slice::from_ref(nth(&named, 1)?);
    world.trust(&named).await?;
    let record = build(&world.ago(3).await?, "26.15.1", &[("server.tests", "pass")]);
    world
        .signed(&alice, a, &record, &[1])
        .await?
        .map_err(fail)?;
    assert_eq!(
        world.stands(&alice, a).await?,
        ["server.tests pass current by Builder 1 trusted"]
    );
    let gone =
        "server.tests pass unknown signature_uncounted(Builder 1, revoked) by Builder 1 revoked";
    let (early, late) = (now - 2 * HOUR, now - HOUR);
    for (file, since, why) in [
        (
            with(Some(late), "Stolen", second),
            Some((late, "Stolen")),
            "it is taken back",
        ),
        (
            with(None, "", second),
            Some((late, "Stolen")),
            "the file of before",
        ),
        (
            with(Some(now + DAY), "Not yet", second),
            Some((late, "Stolen")),
            "a later moment",
        ),
        (
            with(Some(early), "Stolen before", &[]),
            Some((early, "Stolen before")),
            "an earlier one",
        ),
        (
            Vec::new(),
            Some((early, "Stolen before")),
            "it is named no more",
        ),
        (
            with(None, "", second),
            Some((early, "Stolen before")),
            "and is once more",
        ),
        (
            with(Some(early), "Said better", second),
            Some((early, "Said better")),
            "the same moment in other words",
        ),
    ] {
        let names_the_second = file.iter().any(|(one, _)| one.n == 2);
        world.trust_as(&file).await?;
        let trusted = world
            .trusted(&alice, a)
            .await?
            .map_err(fail)?
            .ok_or("a file")?;
        let of = |n: u8| trusted.signers.iter().find(move |one| one.name == name(n));
        let taken = of(1).and_then(|one| one.term.revoked_since.zip(one.revoked_why.as_deref()));
        assert_eq!(taken, since, "{why}");
        assert_eq!(
            of(2).is_some(),
            names_the_second,
            "{why}: the rest of the file is taken"
        );
        assert_eq!(world.stands(&alice, a).await?, [gone], "{why}");
        // And the page says why, in the words that hold.
        let claims = world.claims(&alice, a).await?;
        let record = claims.first().and_then(|one| one.evidence.record.as_ref());
        let told = record.and_then(|one| one.signature.as_ref());
        let told = told.and_then(|one| one.revoked_why.as_deref());
        assert_eq!(told, since.map(|(_, words)| words), "{why}");
    }
    world.end().await
}

/// A key was taken back, as of now or as of a moment that was still to come, and
/// a later file does not name it. It speaks at no time then: a thief gets
/// nothing by it, what it signed before counts no more, and the owner may state
/// the check again. A file of before gives it to nobody again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_that_is_named_no_more_speaks_at_no_time() -> Outcome {
    for ahead in [0, HOUR] {
        let (mut world, alice, assets) = begun(1).await?;
        let a = one(&assets)?;
        let mut named = world.named(a, &[1]).await?;
        let good = named.clone();
        world.trust(&named).await?;
        let record = build(&world.ago(3).await?, "26.15.1", &[("server.tests", "pass")]);
        world
            .signed(&alice, a, &record, &[1])
            .await?
            .map_err(fail)?;
        let holds = ["server.tests pass current by Builder 1 trusted"];
        assert_eq!(world.stands(&alice, a).await?, holds);
        let since = world.clock().await? + ahead;
        for one in &mut named {
            one.term.revoked_since = Some(since);
        }
        world.trust(&named).await?;
        assert_eq!(world.stands(&alice, a).await?, holds, "it came before that");
        for file in [&[][..], &world.named(a, &[2]).await?, &[]] {
            world.trust(file).await?;
            let trusted = world.trusted(&alice, a).await?.map_err(fail)?;
            let trusted = trusted.ok_or("a file")?;
            let of = trusted.signers.iter().filter(|one| one.name == name(1));
            for one in of {
                assert_ne!(one.term.at(trusted.at), Worth::Counts, "{ahead}");
                assert_ne!(one.term.of(trusted.at, since - 1), Worth::Counts, "{ahead}");
            }
            let over = "server.tests pass unknown signature_uncounted(Builder 1, unlisted) by Builder 1 unlisted";
            assert_eq!(world.stands(&alice, a).await?, [over], "{ahead}");
        }
        let again = build(&world.ago(1).await?, "26.15.1", &[("server.tests", "pass")]);
        world.stated(&alice, a, &again).await?.map_err(fail)?;
        let stated = ["server.tests pass current by nobody"];
        assert_eq!(world.stands(&alice, a).await?, stated);
        // The file of before, in which it was good.
        world.trust(&good).await?;
        let trusted = world.trusted(&alice, a).await?.map_err(fail)?;
        let trusted = trusted.ok_or("a file")?;
        let term = trusted.signers.first().ok_or("the builder")?.term;
        assert_eq!(term.revoked_since, Some(since), "{ahead}");
        world.end().await?;
    }
    Ok(())
}

/// Keys that were taken back stay, and may be more than are tried of one
/// repository. None of them keeps out one that is good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_that_were_taken_back_keep_no_good_one_out() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let mut builders: Vec<u8> = (1..=21).collect();
    // The good one is the last of them in the order of their keys.
    builders.sort_by_key(|n| sha256(&key(*n)));
    let good = builders.pop().ok_or("a builder")?;
    let mut old = world.named(a, &builders).await?;
    for n in 0..old.len() {
        take_back(&mut old, n, true)?;
    }
    world.trust(&old).await?;
    let good_one = world.named(a, &[good]).await?;
    world.trust(&good_one).await?;
    let trusted = world.trusted(&alice, a).await?.map_err(fail)?;
    let trusted = trusted.ok_or("a file")?;
    assert_eq!(trusted.signers.len(), 20);
    let of = trusted.signers.iter().find(|one| one.name == name(good));
    let worth = of.map(|one| one.term.at(trusted.at));
    assert_eq!(worth, Some(Worth::Counts));
    world.end().await
}

/// One builder signs that a check passed, and another, later, that it failed.
/// The file then names the second no more: what it said is its author's word
/// still, and no older signature hides a failure. Taken back it is a thief's for
/// all that anybody knows, and is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failure_is_heard_also_when_its_signer_is_named_no_more() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let mut named = world.named(a, &[1, 2]).await?;
    world.trust(&named).await?;
    for (hours, outcomes, by) in [(9, ["pass", "fail"], 1), (5, ["fail", "pass"], 2)] {
        let [server, web] = outcomes;
        let checks = [("server.tests", server), ("web.pages", web)];
        let record = build(&world.ago(hours).await?, "26.15.1", &checks);
        world
            .signed(&alice, a, &record, &[by])
            .await?
            .map_err(fail)?;
    }
    let both = [
        "server.tests fail current by Builder 2 trusted",
        "web.pages pass current by Builder 2 trusted",
    ];
    assert_eq!(world.stands(&alice, a).await?, both);
    let first = named.get(..1).ok_or("the first")?.to_vec();
    world.trust(&first).await?;
    let unlisted = [
        "server.tests fail current by Builder 2 unlisted",
        "web.pages fail current by Builder 1 trusted",
    ];
    assert_eq!(world.stands(&alice, a).await?, unlisted);
    let read = world
        .store
        .posture(&alice.principal, &alice.workspace, None, 30);
    let read = read.await.map_err(fail)?.map_err(fail)?;
    let figures = read.assurance.iter().map(|one| (one.holds, one.failed));
    assert_eq!(figures.collect::<Vec<_>>(), [(0, 2)]);
    take_back(&mut named, 1, true)?;
    world.trust(&named).await?;
    let taken_back = [
        "server.tests pass current by Builder 1 trusted",
        "web.pages fail current by Builder 1 trusted",
    ];
    assert_eq!(world.stands(&alice, a).await?, taken_back);
    world.end().await
}

/// A failure that a builder signed is their word still when a thief has signed
/// the same text too, and the thief's key is taken back: whichever of the two
/// signed first, or in one envelope. It is told as the builder's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_signs_a_failure_too_does_not_silence_it() -> Outcome {
    for (good, envelopes) in [
        (2_u8, [&[2_u8][..], &[3]]),
        (2, [&[3], &[2]]),
        (2, [&[2, 3], &[3]]),
        (3, [&[2, 3], &[3]]),
    ] {
        let when = format!("{good}, by {envelopes:?}");
        let (mut world, alice, assets) = begun(1).await?;
        let a = one(&assets)?;
        let mut named = world.named(a, &[1, 2, 3]).await?;
        world.trust(&named).await?;
        let of = |at: &str, outcome| build(at, "26.15.1", &[("server.tests", outcome)]);
        let passed = of(&world.ago(9).await?, "pass");
        let failed = of(&world.ago(5).await?, "fail");
        let [first, second] = envelopes;
        for (record, by) in [(&passed, &[1_u8][..]), (&failed, first), (&failed, second)] {
            world.signed(&alice, a, record, by).await?.map_err(fail)?;
        }
        let stands = world.stands(&alice, a).await?;
        assert!(nth(&stands, 0)?.starts_with("server.tests fail current"));
        // The file names the good one no more, and takes the thief's key back.
        named.retain(|one| one.n != good);
        take_back(&mut named, 1, true)?;
        world.trust(&named).await?;
        let fails = format!("server.tests fail current by Builder {good} unlisted");
        assert_eq!(world.stands(&alice, a).await?, [fails], "{when}");
        world.end().await?;
    }
    Ok(())
}

/// What a key that is taken back signed is nobody's word, wherever that was:
/// also in a repository that the file does not name it for by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_is_taken_back_wherever_it_signed() -> Outcome {
    let (mut world, alice, assets) = begun(2).await?;
    let [a, b] = assets.as_slice() else {
        return Err("two repositories".into());
    };
    let mut named = [world.named(a, &[1]).await?, world.named(b, &[2]).await?].concat();
    let (first, second) = (world.number(a).await?, world.number(b).await?);
    let of = |at: &str, outcome| build(at, "26.15.1", &[("server.tests", outcome)]);
    let passed = of(&world.ago(9).await?, "pass");
    let failed = of(&world.ago(5).await?, "fail");
    // The thief's failure, by a key that was for both.
    let thief = |named: &mut Vec<Named>, repositories: &[i64]| -> Outcome {
        named.get_mut(0).ok_or("it")?.repositories = repositories.to_vec();
        Ok(())
    };
    thief(&mut named, &[first, second])?;
    world.trust(&named).await?;
    for (record, by) in [(&passed, 2), (&failed, 1)] {
        world
            .signed(&alice, b, record, &[by])
            .await?
            .map_err(fail)?;
    }
    thief(&mut named, &[first])?;
    world.trust(&named).await?;
    let heard = ["server.tests fail current by Builder 1 unlisted"];
    assert_eq!(world.stands(&alice, b).await?, heard);
    take_back(&mut named, 0, true)?;
    world.trust(&named).await?;
    assert_eq!(world.due().await?, std::slice::from_ref(b));
    let good = ["server.tests pass current by Builder 2 trusted"];
    assert_eq!(world.stands(&alice, b).await?, good);
    for repositories in [&[first, second][..], &[first]] {
        thief(&mut named, repositories)?;
        world.trust(&named).await?;
        assert_eq!(world.stands(&alice, b).await?, good);
    }
    world.end().await
}

/// An owner stated that a check failed, and a thief signs after it that it
/// passed, or that nobody knows. Once the key is taken back the failure is heard
/// again, and so is one that is stated only then, though it is of before the
/// thief's word. A pass by a key that is only named no more hides none either,
/// and an unknown by one is its author's word as any other. Nothing but a
/// failure comes back so: what was stated as passed is as old as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_does_not_count_hides_no_failure() -> Outcome {
    for (word, is_taken_back) in [
        ("pass", true),
        ("pass", false),
        ("unknown", true),
        ("unknown", false),
    ] {
        let when = format!("{word}, taken back: {is_taken_back}");
        let (mut world, alice, assets) = begun(1).await?;
        let a = one(&assets)?;
        let mut named = world.named(a, &[1, 2]).await?;
        world.trust(&named).await?;
        let first = [("native.tests", "pass"), ("server.tests", "fail")];
        let first = build(&world.ago(9).await?, "26.15.1", &first);
        world.stated(&alice, a, &first).await?.map_err(fail)?;
        let theirs = build(&world.ago(8).await?, "26.15.1", &[("e2e.tests", "fail")]);
        let keys = ["e2e.tests", "native.tests", "server.tests", "web.pages"];
        let thief = build(
            &world.ago(5).await?,
            "26.15.1",
            &keys.map(|key| (key, word)),
        );
        for (record, by) in [(&theirs, 2), (&thief, 1)] {
            world
                .signed(&alice, a, record, &[by])
                .await?
                .map_err(fail)?;
        }
        let of = keys.map(|key| format!("{key} {word} current by Builder 1 trusted"));
        assert_eq!(world.stands(&alice, a).await?, of, "{when}");
        for n in [0, 1] {
            take_back(&mut named, n, is_taken_back)?;
        }
        let gone = if is_taken_back { "revoked" } else { "unlisted" };
        let file = if is_taken_back { &named[..] } else { &[] };
        world.trust(file).await?;
        let of_the_thief = |key: &str| match word {
            "pass" => format!(
                "{key} pass unknown signature_uncounted(Builder 1, {gone}) by Builder 1 {gone}"
            ),
            _ => format!("{key} unknown current by Builder 1 {gone}"),
        };
        let is_heard = word == "pass" || is_taken_back;
        let failed = |key: &str, by: &str| {
            if is_heard {
                format!("{key} fail current by {by}")
            } else {
                of_the_thief(key)
            }
        };
        let mut told = vec![
            failed("e2e.tests", &format!("Builder 2 {gone}")),
            of_the_thief("native.tests"),
            failed("server.tests", "nobody"),
            of_the_thief("web.pages"),
        ];
        assert_eq!(world.stands(&alice, a).await?, told, "{when}");
        let late = build(&world.ago(7).await?, "26.15.1", &[("web.pages", "fail")]);
        world.stated(&alice, a, &late).await?.map_err(fail)?;
        told.pop();
        told.push(failed("web.pages", "nobody"));
        assert_eq!(world.stands(&alice, a).await?, told, "{when}, stated late");
        world.end().await?;
    }
    Ok(())
}

/// One file of signers for the whole of a review: while another is being taken,
/// it waits. It would else tell a pass by a key that the file does not name, and
/// nobody would ask again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_review_waits_for_the_file_that_is_being_taken() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let named = world.named(a, &[1]).await?;
    world.trust(&named).await?;
    let record = build(&world.ago(3).await?, "26.15.1", &[("server.tests", "pass")]);
    world
        .signed(&alice, a, &record, &[1])
        .await?
        .map_err(fail)?;
    sqlx::raw_sql("BEGIN; SELECT 1 FROM nv_provenance_trust FOR UPDATE")
        .execute(&mut world.owner)
        .await?;
    let soon = std::time::Duration::from_millis(400);
    assert!(tokio::time::timeout(soon, world.review(a)).await.is_err());
    sqlx::raw_sql("ROLLBACK").execute(&mut world.owner).await?;
    let holds = ["server.tests pass current by Builder 1 trusted"];
    assert_eq!(world.stands(&alice, a).await?, holds);
    world.end().await
}

/// A file that differs in what it says of one repository has nobody ask again
/// about another, and one that says the same in another way has nobody ask at all,
/// nor does it stop what is being judged. Two planes with two files would else have
/// everything asked again at every look.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_is_asked_about_again_is_whose_signers_are_others() -> Outcome {
    let (mut world, alice, assets) = begun(3).await?;
    let [a, b, c] = assets.as_slice() else {
        return Err("three repositories".into());
    };
    let mut named = [world.named(a, &[1]).await?, world.named(b, &[2]).await?].concat();
    world.trust(&named).await?;
    let record = build(&world.ago(3).await?, "26.15.1", &[("server.tests", "pass")]);
    world
        .signed(&alice, a, &record, &[1])
        .await?
        .map_err(fail)?;
    world
        .signed(&alice, b, &record, &[2])
        .await?
        .map_err(fail)?;
    world.stated(&alice, c, &record).await?.map_err(fail)?;
    for asset in &assets {
        world.review(asset).await?;
    }
    assert_eq!(world.due().await?, Vec::<String>::new());
    let judged = world
        .trusted(&alice, a)
        .await?
        .map_err(fail)?
        .ok_or("a file")?;

    // Another file, in which nothing of what counts is another.
    named.reverse();
    assert!(world.trust(&named).await?);
    assert_eq!(world.due().await?, Vec::<String>::new());
    let later = build(&world.ago(2).await?, "26.15.1", &[("server.tests", "pass")]);
    world
        .judged(&alice, a, &later, &[1], &judged)
        .await?
        .map_err(fail)?;
    world.review(a).await?;

    // The builder of the second is taken back. The first is not asked about again, however often either file comes.
    let other = named.clone();
    take_back(&mut named, 0, true)?;
    assert!(world.trust(&named).await?);
    assert_eq!(world.due().await?, std::slice::from_ref(b));
    let gone =
        ["server.tests pass unknown signature_uncounted(Builder 2, revoked) by Builder 2 revoked"];
    assert_eq!(world.stands(&alice, b).await?, gone);
    for file in [&other, &named, &other] {
        assert!(world.trust(file).await?);
        assert_eq!(world.due().await?, Vec::<String>::new());
    }
    assert_eq!(world.said(&alice, b).await?, gone);
    // A key that is named for the first alone.
    let mut more = named.clone();
    more.extend(world.named(a, &[3]).await?);
    assert!(world.trust(&more).await?);
    assert_eq!(world.due().await?, std::slice::from_ref(a));
    world.review(a).await?;

    // The builder of the first is given the repository of somebody else, and has it taken from them again: that is
    // nothing to the first. Given the second's, which it signed nothing for, it is something to that one alone.
    let theirs = more.iter().position(|one| one.n == 1).ok_or("it")?;
    let second = world.number(b).await?;
    for (with, whose) in [(Some(999), vec![]), (None, vec![]), (Some(second), vec![b])] {
        let mut file = more.clone();
        let one = file.get_mut(theirs).ok_or("it")?;
        one.repositories.extend(with);
        assert!(world.trust(&file).await?);
        let due = world.due().await?;
        assert_eq!(due.iter().collect::<Vec<_>>(), whose, "{with:?}");
    }
    world.end().await
}

/// As many records as a repository may ever have, half of them signed and each of
/// those as often as an envelope may be, and each with as many claims as a record
/// may make: they are weighed and asked about again in the time that a plane gives
/// a statement. What is only stated is all of a later time here and says no worse,
/// so that every one is looked at to find that out. And where no signature counts
/// any more, every signed one is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn as_many_signatures_as_there_may_be_are_weighed_in_time() -> Outcome {
    let (mut world, alice, assets) = begun(1).await?;
    let a = one(&assets)?;
    let builders = [1, 2, 3, 4, 5];
    let mut named = world.named(a, &builders).await?;
    world.trust(&named).await?;
    let trusted = world
        .trusted(&alice, a)
        .await?
        .map_err(fail)?
        .ok_or("they are trusted")?;
    let checks: Vec<String> = (0..50).map(|n| format!("check-{n}")).collect();
    let checks: Vec<(&str, &str)> = checks.iter().map(|key| (key.as_str(), "pass")).collect();
    let first = build(&world.ago(600).await?, "26.15.1", &checks);
    world
        .judged(&alice, a, &first, &builders, &trusted)
        .await?
        .map_err(fail)?;
    // The same build once more an hour, 499 times, the later half of them signed by nobody.
    for more in [
        "INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document, envelope)
         SELECT gen_random_uuid(), workspace_id, asset_id, lpad(to_hex(n), 64, '0'), name, revision, policy_id, policy_version, observed_at + n * interval '1 hour', submitted_by, document,
                CASE WHEN n < 250 THEN envelope END
           FROM nv_assurance_records, generate_series(1, 499) n WHERE asset_id = $1::uuid",
        "INSERT INTO nv_assurance_components(record_id, workspace_id, asset_id, layer, kind, name, version, found_in)
         SELECT p.record_id, p.workspace_id, p.asset_id, o.layer, o.kind, o.name, o.version, o.found_in FROM nv_assurance_records p, nv_assurance_components o
          WHERE p.asset_id = $1::uuid AND o.asset_id = $1::uuid AND p.record_id <> o.record_id",
        "INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, observed_at, fresh_until, signed)
         SELECT gen_random_uuid(), p.workspace_id, p.asset_id, o.key, o.title, o.scope, o.outcome, p.record_id, o.revision, o.engine, p.observed_at, p.observed_at + interval '30 days', p.envelope IS NOT NULL
           FROM nv_assurance_records p, nv_assurance_claims o WHERE p.asset_id = $1::uuid AND o.asset_id = $1::uuid AND p.record_id <> o.record_id",
        "INSERT INTO nv_assurance_needs(claim_id, workspace_id, record_id, layer, kind, name)
         SELECT o.claim_id, o.workspace_id, o.record_id, 'installed', 'npm', 'node' FROM nv_assurance_claims o
          WHERE o.asset_id = $1::uuid AND NOT EXISTS (SELECT 1 FROM nv_assurance_needs n WHERE n.claim_id = o.claim_id)",
        "INSERT INTO nv_assurance_signatures(record_id, key_id, workspace_id, asset_id, signer, sig, received_at)
         SELECT p.record_id, g.key_id, g.workspace_id, g.asset_id, g.signer, g.sig, g.received_at FROM nv_assurance_records p, nv_assurance_signatures g
          WHERE p.asset_id = $1::uuid AND g.asset_id = $1::uuid AND p.record_id <> g.record_id AND p.envelope IS NOT NULL",
        "INSERT INTO nv_assurance_signature_standings(record_id, key_id, workspace_id, standing, since)
         SELECT g.record_id, g.key_id, g.workspace_id, 'trusted', g.received_at FROM nv_assurance_signatures g WHERE g.asset_id = $1::uuid ON CONFLICT DO NOTHING",
    ] {
        sqlx::query(more).bind(a).execute(&mut world.owner).await?;
    }
    let one_more = build(&world.ago(0).await?, "26.15.1", &[("check-1", "pass")]);
    for full in [
        world.signed(&alice, a, &one_more, &[1]).await?,
        world.stated(&alice, a, &one_more).await?,
    ] {
        assert_eq!(full, Err(Refused::RecordsFull));
    }
    sqlx::raw_sql("ANALYZE").execute(&mut world.owner).await?;
    let address = world.scratch.role(&ASSET_WRITES).await?;
    world.store = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT).map_err(fail)?;
    // A thousand at a time, the newest of each check in the first of them.
    let mut rounds = 0;
    while !world.due().await?.is_empty() {
        world.review(a).await?;
        rounds += 1;
        assert!(rounds < 30, "it comes to an end");
    }
    let held = world.said(&alice, a).await?;
    let standing = held
        .iter()
        .filter(|one| one.contains("pass current by Builder") && one.ends_with("trusted"));
    assert_eq!((held.len(), standing.count()), (50, 50));

    for builder in &mut named {
        builder.term.revoked_since = Some(builder.term.from);
    }
    let begun = Instant::now();
    world.trust(&named).await?;
    let mut rounds = 0;
    while !world.due().await?.is_empty() {
        world.review(a).await?;
        rounds += 1;
        assert!(rounds < 5, "it comes to an end");
    }
    let took = begun.elapsed();
    assert!(
        took < std::time::Duration::from_secs(20),
        "it took {took:?}"
    );
    let told = world.said(&alice, a).await?;
    let stated = told
        .iter()
        .filter(|one| one.ends_with("pass current by nobody"));
    assert_eq!((told.len(), stated.count()), (50, 50));
    world.end().await
}
