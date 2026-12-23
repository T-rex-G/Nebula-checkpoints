//! Site assets against a real PostgreSQL (16 and 17), mission §6 and 048:
//! a domain is registered once per workspace by its owner and nobody else
//! reads it; a challenge proves control once, for its exact target; a
//! monitoring policy is approved only on a verified site and admits only the
//! observations it names, at its interval and within its budget; a
//! revocation, an expired proof or a removal stops admission, and a result
//! still in flight is refused as stale. Every row is synthetic.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use nv_authority::site::{
    Answer, Class, Denial, Evidence, Instructions, MAX_CHALLENGE_READS, MAX_DAILY_CHANGES,
    MAX_DAILY_OBSERVATIONS, MAX_HOURLY_READS_OF_ANY_NAME, MAX_LIVE_SITES, Method, Policy, Refusal,
    SiteKind, TargetRefusal, Terms, Verdict, token_digest,
};
use nv_authority_pg::Limits;
use nv_authority_pg::activity::Cursor;
use nv_authority_pg::assets::{AssetStore, Outcome as Stored, Refused};
use nv_authority_pg::site_findings::rfc3339_micros;
use nv_authority_pg::sites::{
    AttemptView, CheckView, Due, History, Issued, Look, Observed, OpenChallenge, Reservation,
    SiteView, Ticket,
};
use sqlx::Connection;

mod common;

use common::{Account, Failure, Outcome, Scratch, account};

use common::ASSET_WRITES as WRITES;

const CORRELATION: &str = "test:site";
const DOMAIN: &str = "example.com";
/// The challenge's DNS name for `DOMAIN` (site.rs `location`).
const CHALLENGE_NAME: &str = "_nebulavisory-challenge.example.com";

async fn writer(scratch: &mut Scratch) -> Result<AssetStore, Failure> {
    let address = scratch.role(&WRITES).await?;
    let store = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    store.verify_role().await.map_err(|e| format!("{e:?}"))?;
    store.verify_schema().await.map_err(|e| format!("{e:?}"))?;
    Ok(store)
}

/// A token of the one shape the store accepts: 43 base64url characters.
fn token(seed: char) -> String {
    std::iter::repeat_n(seed, 43).collect()
}

fn fail<E: std::fmt::Debug>(error: E) -> Failure {
    format!("{error:?}").into()
}

async fn register(
    store: &AssetStore,
    who: &Account,
    workspace: &str,
    target: &str,
    policy: Policy,
) -> Stored<SiteView> {
    store
        .register_site(
            &who.principal,
            workspace,
            SiteKind::Domain,
            target,
            policy,
            CORRELATION,
        )
        .await
}

async fn issue(
    store: &AssetStore,
    who: &Account,
    asset: &str,
    seed: char,
    method: Method,
) -> Stored<Issued> {
    store
        .issue_challenge(
            &who.principal,
            &who.workspace,
            asset,
            method,
            &token(seed),
            CORRELATION,
        )
        .await
}

async fn admit(
    store: &AssetStore,
    who: &Account,
    asset: &str,
    class: Class,
    target: &str,
    seed: char,
) -> Stored<Ticket> {
    store
        .admit_observation(
            &who.principal,
            &who.workspace,
            asset,
            class,
            target,
            &token(seed),
            CORRELATION,
        )
        .await
}

async fn reserve(store: &AssetStore, who: &Account, asset: &str) -> Stored<Reservation> {
    store
        .reserve_verification(&who.principal, &who.workspace, asset, CORRELATION)
        .await
}

/// The read reserved for `who`, which must be one.
async fn reserved(
    store: &AssetStore,
    who: &Account,
    asset: &str,
) -> Result<OpenChallenge, Failure> {
    match reserve(store, who, asset)
        .await
        .map_err(fail)?
        .map_err(fail)?
    {
        Reservation::Read(open) => Ok(open),
        other => Err(format!("a read, not {other:?}").into()),
    }
}

/// One whole verification, as the plane makes it: a read reserved, then
/// settled with what it found.
async fn verify(
    store: &AssetStore,
    who: &Account,
    asset: &str,
    answer: Answer,
) -> Result<Verdict, Failure> {
    let open = reserved(store, who, asset).await?;
    store
        .verify_site(&open.challenge_id, open.read, &dns(answer), CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)
}

async fn record(store: &AssetStore, seed: char, observed: Observed) -> Stored<()> {
    store
        .record_observation(&token(seed), &observed, CORRELATION)
        .await
}

fn dns(answer: Answer) -> Evidence {
    Evidence {
        method: Method::DnsTxt,
        location: CHALLENGE_NAME.to_owned(),
        answer,
    }
}

/// The value a DNS challenge asks for.
fn value_of(issued: &Issued) -> Result<String, Failure> {
    match &issued.instructions {
        Instructions::DnsTxt { value, .. } => Ok(value.clone()),
        other @ Instructions::HttpsWellKnown { .. } => {
            Err(format!("a DNS challenge, not {other:?}").into())
        }
    }
}

/// The site audit of a workspace: decision and reason, in order.
async fn audit(
    owner: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<Vec<(String, String)>, Failure> {
    Ok(sqlx::query_as(
        "SELECT decision, reason FROM nv_asset_audit WHERE workspace_id = $1::uuid AND stage = 'site' ORDER BY at, audit_id",
    )
    .bind(workspace)
    .fetch_all(&mut *owner)
    .await?)
}

/// Registers `DOMAIN` for `who` and proves it by DNS: the site's asset id.
async fn verified(store: &AssetStore, who: &Account, seed: char) -> Result<String, Failure> {
    let site = register(store, who, &who.workspace, DOMAIN, Policy::Customer)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let issued = issue(store, who, &site.asset_id, seed, Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let value = value_of(&issued)?.into_bytes();
    assert_eq!(
        verify(store, who, &site.asset_id, Answer::Found(vec![value])).await?,
        Verdict::Verified
    );
    Ok(site.asset_id)
}

/// Monitoring terms: certificates and headers, hourly, twice a day, for a day.
const TERMS: Terms<'static> = Terms {
    classes: &[Class::TlsCertificate, Class::SecurityHeaders],
    interval_seconds: 3600,
    daily_budget: 2,
    lifetime_seconds: 86_400,
    scheduled: false,
};

/// An id no challenge was issued under.
const NEVER_ISSUED: &str = "00000000-0000-4000-8000-000000000048";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_is_registered_once_per_workspace_and_read_only_by_its_owners() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let b = account(&mut owner).await?;

    assert_eq!(
        register(&store, &a, &a.workspace, "127.0.0.1", Policy::Customer)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Target(TargetRefusal::IpLiteral))),
        "an address is no site"
    );
    assert_eq!(
        register(&store, &a, &a.workspace, "site.test", Policy::Customer)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Target(TargetRefusal::LabOnly))),
        "a test name only in the local lab"
    );
    let site = register(&store, &a, &a.workspace, "Example.COM", Policy::Customer)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        (site.target.as_str(), site.state.as_str(), site.epoch),
        (DOMAIN, "pending", 1),
        "lowered, pending, first epoch"
    );
    assert_eq!(
        register(&store, &a, &a.workspace, DOMAIN, Policy::Customer)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Exists)),
        "one live site per target in a workspace"
    );
    assert!(
        register(&store, &b, &b.workspace, DOMAIN, Policy::Customer)
            .await
            .map_err(fail)?
            .is_ok(),
        "another workspace may hold the same name"
    );
    assert_eq!(
        register(
            &store,
            &b,
            &a.workspace,
            "other.example.org",
            Policy::Customer
        )
        .await
        .map_err(fail)?
        .err(),
        Some(Refused::NotOwner),
        "nobody registers in a workspace they do not own"
    );

    // Another workspace never reads or changes it, and a non-member is refused as such.
    assert_eq!(
        store
            .site(&b.principal, &b.workspace, &site.asset_id)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Unknown)
    );
    assert_eq!(
        store
            .site(&b.principal, &a.workspace, &site.asset_id)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::NotOwner)
    );
    let foreign = issue(&store, &b, &site.asset_id, 'Q', Method::DnsTxt)
        .await
        .map_err(fail)?;
    assert_eq!(foreign.err(), Some(Refused::Unknown));
    assert_eq!(
        store
            .remove_site(&b.principal, &b.workspace, &site.asset_id, CORRELATION)
            .await
            .map_err(fail)?,
        Err(Refused::Unknown)
    );
    let listed = store
        .sites(&b.principal, &b.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(
        listed.iter().all(|one| one.asset_id != site.asset_id),
        "another workspace's list never holds it"
    );
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nv_asset_sites WHERE workspace_id = $1::uuid")
            .bind(&a.workspace)
            .fetch_one(&mut owner)
            .await?;
    assert_eq!(rows, 1, "the refusals wrote nothing");
    assert_eq!(
        audit(&mut owner, &a.workspace).await?,
        vec![("record".to_owned(), "site_registered".to_owned())]
    );

    // A workspace full but for one place: two at once, and one has it.
    sqlx::query(
        "INSERT INTO nv_asset_sites(asset_id, workspace_id, kind, target, state, registered_by)
         SELECT gen_random_uuid(), $1::uuid, 'domain', 'n' || n || '.example.org', 'pending', $2::uuid
           FROM generate_series(1, $3::int8) n",
    )
    .bind(&a.workspace)
    .bind(&a.principal)
    .bind(MAX_LIVE_SITES - 2)
    .execute(&mut owner)
    .await?;
    let (one, two) = tokio::join!(
        register(
            &store,
            &a,
            &a.workspace,
            "last.example.org",
            Policy::Customer
        ),
        register(
            &store,
            &a,
            &a.workspace,
            "late.example.org",
            Policy::Customer
        )
    );
    let (one, two) = (one.map_err(fail)?, two.map_err(fail)?);
    assert_eq!(
        [&one, &two].iter().filter(|answer| answer.is_ok()).count(),
        1
    );
    let full = Some(Refused::Site(Refusal::Limit));
    assert!(one.as_ref().err() == full.as_ref() || two.as_ref().err() == full.as_ref());
    assert_eq!(
        register(&store, &a, &a.workspace, DOMAIN, Policy::Customer)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Exists)),
        "a name it has is said to be there, full or not"
    );
    store
        .remove_site(&a.principal, &a.workspace, &site.asset_id, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(
        register(&store, &a, &a.workspace, DOMAIN, Policy::Customer)
            .await
            .map_err(fail)?
            .is_ok(),
        "a removed site gives its place back"
    );

    owner.close().await?;
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_challenge_proves_control_once_for_its_exact_target() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let site = register(&store, &a, &a.workspace, DOMAIN, Policy::Customer)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let asset = site.asset_id.as_str();

    assert_eq!(
        issue(&store, &a, asset, 'A', Method::HttpsWellKnown)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::MethodUnfit)),
        "a file on one host never proves a domain"
    );
    let first = issue(&store, &a, asset, 'B', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let Instructions::DnsTxt { name, value } = &first.instructions else {
        return Err("a DNS challenge".into());
    };
    assert_eq!(name, CHALLENGE_NAME);
    assert_eq!(value, &format!("nv1={}.{}", first.challenge_id, token('B')));
    let (kept, purpose): (String, String) = sqlx::query_as(
        "SELECT token_digest, purpose FROM nv_asset_site_challenges WHERE challenge_id = $1::uuid",
    )
    .bind(&first.challenge_id)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!(
        (kept, purpose.as_str()),
        (token_digest(token('B').as_bytes()), "control"),
        "only the token's digest is kept"
    );

    // A read that proves nothing leaves the challenge open, and the site as it was:
    // not there yet, a resolver that did not answer, another token in the record.
    let forged = format!("nv1={}.{}", first.challenge_id, token('Z'));
    for (answer, verdict) in [
        (Answer::Absent, Verdict::Absent),
        (Answer::Unavailable, Verdict::Unavailable),
        (Answer::Found(vec![forged.into_bytes()]), Verdict::Mismatch),
    ] {
        assert_eq!(verify(&store, &a, asset, answer).await?, verdict);
        let still = store
            .site(&a.principal, &a.workspace, asset)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(
            (still.state.as_str(), still.epoch, still.challenge.is_some()),
            ("pending", 1, true),
            "{verdict:?}"
        );
    }

    // A newer challenge supersedes an open one, even while it is being read:
    // the right record found for the old one proves nothing.
    let under_way = reserved(&store, &a, asset).await?;
    assert_eq!(
        (under_way.challenge_id.as_str(), under_way.read),
        (first.challenge_id.as_str(), 4)
    );
    let second = issue(&store, &a, asset, 'C', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .verify_site(
                &first.challenge_id,
                under_way.read,
                &dns(Answer::Found(vec![value.clone().into_bytes()])),
                CORRELATION
            )
            .await
            .map_err(fail)?,
        Ok(Verdict::Consumed)
    );

    // The last read a challenge has uses it up, whatever it shows.
    sqlx::query(
        "UPDATE nv_asset_site_challenges SET reads = $2, answered_reads = $2 WHERE challenge_id = $1::uuid",
    )
    .bind(&second.challenge_id)
    .bind(MAX_CHALLENGE_READS - 1)
    .execute(&mut owner)
    .await?;
    assert_eq!(
        verify(&store, &a, asset, Answer::Absent).await?,
        Verdict::Absent
    );
    let spent = store
        .site(&a.principal, &a.workspace, asset)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(spent.challenge, None);
    for read in [MAX_CHALLENGE_READS, MAX_CHALLENGE_READS + 1] {
        assert_eq!(
            store
                .verify_site(
                    &second.challenge_id,
                    read,
                    &dns(Answer::Found(vec![value_of(&second)?.into_bytes()])),
                    CORRELATION
                )
                .await
                .map_err(fail)?,
            Ok(Verdict::Consumed),
            "the right record after the last read, or for one never reserved, proves nothing"
        );
    }
    let ended: Vec<(i32, Option<String>)> = sqlx::query_as(
        "SELECT reads, outcome FROM nv_asset_site_challenges WHERE asset_id = $1::uuid ORDER BY issued_at",
    )
    .bind(asset)
    .fetch_all(&mut owner)
    .await?;
    assert_eq!(
        ended,
        [
            (4, Some("superseded".to_owned())),
            (MAX_CHALLENGE_READS, Some("absent".to_owned()))
        ]
    );

    // An expired challenge is not read again.
    let fifth = issue(&store, &a, asset, 'F', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    sqlx::query(
        "UPDATE nv_asset_site_challenges SET issued_at = now() - interval '73 hours', expires_at = now() - interval '1 hour' WHERE challenge_id = $1::uuid",
    )
    .bind(&fifth.challenge_id)
    .execute(&mut owner)
    .await?;
    let lapsed = store
        .site(&a.principal, &a.workspace, asset)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(lapsed.challenge, None, "an expired challenge is not open");
    assert_eq!(
        reserve(&store, &a, asset).await.map_err(fail)?,
        Ok(Reservation::Ended(Verdict::Expired))
    );
    assert_eq!(
        reserve(&store, &a, asset).await.map_err(fail)?,
        Ok(Reservation::NoChallenge),
        "it was ended"
    );

    // The right record, beside others, for an open challenge: verified for seven days.
    let sixth = issue(&store, &a, asset, 'G', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let records = vec![b"v=spf1 -all".to_vec(), value_of(&sixth)?.into_bytes()];
    assert_eq!(
        verify(&store, &a, asset, Answer::Found(records)).await?,
        Verdict::Verified
    );
    let view = store
        .site(&a.principal, &a.workspace, asset)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        (
            view.state.as_str(),
            view.epoch,
            view.verified_method.as_deref()
        ),
        ("verified", 2, Some("dns_txt"))
    );
    assert_eq!(
        store
            .verify_site(
                &sixth.challenge_id,
                1,
                &dns(Answer::Found(vec![value_of(&sixth)?.into_bytes()])),
                CORRELATION
            )
            .await
            .map_err(fail)?,
        Ok(Verdict::Consumed),
        "a proof is used once: the same record again is a replay"
    );
    let actors: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT DISTINCT actor_principal_id::text FROM nv_asset_audit WHERE asset_id = $1::uuid AND stage = 'site'",
    )
    .bind(asset)
    .fetch_all(&mut owner)
    .await?;
    assert_eq!(
        actors,
        [Some(a.principal.clone())],
        "every verdict names who asked for the challenge"
    );
    let lasts: bool = sqlx::query_scalar("SELECT verified_until - verified_at = interval '7 days' FROM nv_asset_sites WHERE asset_id = $1::uuid")
        .bind(asset)
        .fetch_one(&mut owner)
        .await?;
    assert!(lasts, "a proof is good for seven days");
    assert_eq!(
        store
            .verify_site(NEVER_ISSUED, 1, &dns(Answer::Absent), CORRELATION)
            .await
            .map_err(fail)?,
        Err(Refused::Unknown)
    );
    let reasons: Vec<String> = audit(&mut owner, &a.workspace)
        .await?
        .into_iter()
        .map(|(_, reason)| reason)
        .collect();
    assert!(
        reasons.contains(&"site_verified".to_owned()),
        "the verification is audited: {reasons:?}"
    );

    owner.close().await?;
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_admits_only_what_it_names_at_its_pace() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let w = a.workspace.as_str();
    let pending = register(&store, &a, w, "pending.example.org", Policy::Customer)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .approve_policy(&a.principal, w, &pending.asset_id, &TERMS, CORRELATION)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::NotVerified)),
        "no monitoring of a site whose control is not proven"
    );
    let site = verified(&store, &a, 'B').await?;
    let fast = Terms {
        interval_seconds: 60,
        ..TERMS
    };
    assert_eq!(
        store
            .approve_policy(&a.principal, w, &site, &fast, CORRELATION)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Terms)),
        "an interval under an hour is refused"
    );
    let view = store
        .approve_policy(&a.principal, w, &site, &TERMS, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let policy = view.policy.ok_or("a live policy")?;
    assert_eq!(policy.classes, ["tls_certificate", "security_headers"]);

    assert_eq!(
        admit(
            &store,
            &a,
            &site,
            Class::TlsCertificate,
            "www.example.com",
            'F'
        )
        .await
        .map_err(fail)?
        .err(),
        Some(Refused::Site(Refusal::Denied(Denial::ScopeExpansion))),
        "a domain's policy never reaches another host"
    );
    assert_eq!(
        admit(&store, &a, &site, Class::DnsEmailPolicy, DOMAIN, 'F')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::ClassNotAllowed)))
    );
    let ticket = admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'F')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!((ticket.epoch, ticket.target.as_str()), (2, DOMAIN));
    assert_eq!(
        admit(&store, &a, &site, Class::SecurityHeaders, DOMAIN, 'F')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::TicketUsed)),
        "a ticket is used once"
    );
    assert_eq!(
        admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'G')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::TooSoon))),
        "the same class again within the interval"
    );
    assert!(
        admit(&store, &a, &site, Class::SecurityHeaders, DOMAIN, 'H')
            .await
            .map_err(fail)?
            .is_ok(),
        "another class is its own interval"
    );

    // A result is recorded once, as a bounded object, while its observation is in flight.
    assert_eq!(
        record(&store, 'F', Observed::Recorded(serde_json::json!([1])))
            .await
            .map_err(fail)?,
        Err(Refused::OutOfRange),
        "a result is an object"
    );
    assert_eq!(
        record(
            &store,
            'F',
            Observed::Recorded(serde_json::json!({ "notAfter": "2027-01-01" }))
        )
        .await
        .map_err(fail)?,
        Ok(())
    );
    assert_eq!(
        record(&store, 'F', Observed::Unavailable)
            .await
            .map_err(fail)?,
        Err(Refused::Site(Refusal::TicketUsed))
    );
    assert_eq!(
        record(&store, 'Z', Observed::Unavailable)
            .await
            .map_err(fail)?,
        Err(Refused::Unknown),
        "a ticket never admitted"
    );

    // Two hours on: the interval has passed, the day's budget has not. H was never recorded:
    // the next admission ends it as abandoned, and it still counts against the day.
    sqlx::query("UPDATE nv_asset_site_observations SET admitted_at = now() - interval '2 hours' WHERE asset_id = $1::uuid")
        .bind(&site)
        .execute(&mut owner)
        .await?;
    assert_eq!(
        admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'I')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::BudgetSpent))),
        "two a day, whatever the classes"
    );
    let states: Vec<String> = sqlx::query_scalar(
        "SELECT state FROM nv_asset_site_observations WHERE asset_id = $1::uuid ORDER BY admitted_at, observation_id",
    )
    .bind(&site)
    .fetch_all(&mut owner)
    .await?;
    let mut sorted = states.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        ["recorded", "unavailable"],
        "F recorded, H abandoned: {states:?}"
    );
    let abandoned = audit(&mut owner, w)
        .await?
        .into_iter()
        .filter(|(_, reason)| reason == "site_observation_abandoned")
        .collect::<Vec<_>>();
    assert_eq!(
        abandoned,
        [("record".to_owned(), "site_observation_abandoned".to_owned())]
    );

    owner.close().await?;
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_an_expired_proof_or_a_removal_stops_monitoring() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let w = a.workspace.as_str();
    let site = verified(&store, &a, 'B').await?;
    store
        .approve_policy(&a.principal, w, &site, &TERMS, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'H')
        .await
        .map_err(fail)?
        .map_err(fail)?;

    // Revoked while the observation is in flight: its result is refused as stale, and kept as such.
    let revoked = store
        .revoke_policy(&a.principal, w, &site, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(revoked.policy.is_none());
    assert_eq!(revoked.epoch, 3, "a revocation moves the epoch");
    assert_eq!(
        record(&store, 'H', Observed::Unavailable)
            .await
            .map_err(fail)?,
        Err(Refused::Site(Refusal::Stale))
    );
    let state: String =
        sqlx::query_scalar("SELECT state FROM nv_asset_site_observations WHERE ticket_digest = $1")
            .bind(token_digest(token('H').as_bytes()))
            .fetch_one(&mut owner)
            .await?;
    assert_eq!(state, "stale");
    sqlx::query("UPDATE nv_asset_site_observations SET admitted_at = now() - interval '2 days' WHERE asset_id = $1::uuid")
        .bind(&site)
        .execute(&mut owner)
        .await?;
    assert_eq!(
        admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'J')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::NoPolicy))),
        "no policy, no admission"
    );
    let again = store
        .revoke_policy(&a.principal, w, &site, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        (again.policy, again.epoch),
        (None, 3),
        "nothing left to revoke: the site as it stands, its epoch unmoved"
    );
    let revocations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_asset_audit WHERE asset_id = $1::uuid AND reason = 'site_policy_revoked'",
    )
    .bind(&site)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!(revocations, 1, "one revocation, one row");

    // A proof past its seven days stops admission and reads as expired.
    store
        .approve_policy(&a.principal, w, &site, &TERMS, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    sqlx::query(
        "UPDATE nv_asset_sites SET proven_at = now() - interval '8 days', verified_at = now() - interval '8 days', verified_until = now() - interval '1 day' WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .execute(&mut owner)
    .await?;
    assert_eq!(
        admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'K')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::ProofExpired)))
    );
    let listed = store
        .sites(&a.principal, w)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        listed
            .iter()
            .map(|one| one.state.as_str())
            .collect::<Vec<_>>(),
        ["expired"]
    );

    // Removed: nothing is admitted, the policy is gone, and the name may be registered again.
    assert_eq!(
        store
            .remove_site(&a.principal, w, &site, CORRELATION)
            .await
            .map_err(fail)?,
        Ok(())
    );
    let view = store
        .site(&a.principal, w, &site)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(view.state, "removed");
    assert!(view.policy.is_none());
    assert_eq!(
        admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'L')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::Removed)))
    );
    assert!(
        register(&store, &a, w, DOMAIN, Policy::Customer)
            .await
            .map_err(fail)?
            .is_ok()
    );
    let reasons: Vec<String> = audit(&mut owner, w)
        .await?
        .into_iter()
        .map(|(_, reason)| reason)
        .collect();
    for expected in [
        "site_policy_revoked",
        "site_observation_stale",
        "site_removed",
    ] {
        assert!(
            reasons.iter().any(|reason| reason == expected),
            "{expected} is audited: {reasons:?}"
        );
    }

    owner.close().await?;
    scratch.drop().await
}

/// The rows of the audit, all stages.
async fn audit_rows(owner: &mut sqlx::PgConnection) -> Result<i64, Failure> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM nv_asset_audit")
        .fetch_one(&mut *owner)
        .await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_is_reserved_for_the_owner_who_asked_and_counted_first() -> Outcome {
    const HOST: &str = "www.example.com";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let b = account(&mut owner).await?;
    let site = store
        .register_site(
            &a.principal,
            &a.workspace,
            SiteKind::Host,
            HOST,
            Policy::Customer,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let asset = site.asset_id.as_str();
    let under_way = Err(Refused::Site(Refusal::VerificationUnderWay));

    let before = audit_rows(&mut owner).await?;
    assert_eq!(
        reserve(&store, &a, asset).await.map_err(fail)?,
        Ok(Reservation::NoChallenge),
        "none issued"
    );
    assert_eq!(audit_rows(&mut owner).await?, before, "nothing to audit");
    let file = issue(&store, &a, asset, 'F', Method::HttpsWellKnown)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let first = reserved(&store, &a, asset).await?;
    assert_eq!(
        first,
        OpenChallenge {
            challenge_id: file.challenge_id.clone(),
            method: Method::HttpsWellKnown,
            target: HOST.to_owned(),
            read: 1,
        }
    );
    let counted: (i32, i32) = sqlx::query_as(
        "SELECT reads, answered_reads FROM nv_asset_site_challenges WHERE challenge_id = $1::uuid",
    )
    .bind(&file.challenge_id)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!(counted, (1, 0), "counted before anything is read");
    let before = audit_rows(&mut owner).await?;
    assert_eq!(
        reserve(&store, &a, asset).await.map_err(fail)?,
        under_way,
        "one read of a name at a time"
    );
    assert_eq!(audit_rows(&mut owner).await?, before);

    // A new challenge supersedes the open one, and waits for the name's read
    // under way like any other: only the newest is read next.
    let record = issue(&store, &a, asset, 'G', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_ne!(record.challenge_id, file.challenge_id);
    assert_eq!(reserve(&store, &a, asset).await.map_err(fail)?, under_way);
    let absent = Evidence {
        method: Method::DnsTxt,
        location: format!("_nebulavisory-challenge.{HOST}"),
        answer: Answer::Absent,
    };
    assert_eq!(
        store
            .verify_site(&file.challenge_id, first.read, &absent, CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Verdict::Consumed)
    );
    let second = reserved(&store, &a, asset).await?;
    assert_eq!(
        second,
        OpenChallenge {
            challenge_id: record.challenge_id.clone(),
            method: Method::DnsTxt,
            target: HOST.to_owned(),
            read: 1,
        }
    );

    // Read and not there yet, it is still open, for its next read.
    assert_eq!(
        store
            .verify_site(&record.challenge_id, second.read, &absent, CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Verdict::Absent)
    );
    assert_eq!(reserved(&store, &a, asset).await?.read, 2);
    // That one is never answered: past the bound it no longer holds the name,
    // and it stays counted. Its answer, come late, settles nothing.
    sqlx::query(
        "UPDATE nv_asset_site_challenges SET last_read_at = last_read_at - interval '31 seconds' WHERE challenge_id = $1::uuid",
    )
    .bind(&record.challenge_id)
    .execute(&mut owner)
    .await?;
    let third = reserved(&store, &a, asset).await?;
    assert_eq!(third.read, 3);
    assert_eq!(
        store
            .verify_site(&record.challenge_id, 2, &absent, CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Verdict::Consumed)
    );
    assert_eq!(
        store
            .verify_site(&record.challenge_id, third.read, &absent, CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Verdict::Absent)
    );

    // One that another principal asked for is theirs to complete, not this one's.
    sqlx::query(
        "UPDATE nv_asset_site_challenges SET issued_by = $2::uuid WHERE challenge_id = $1::uuid",
    )
    .bind(&record.challenge_id)
    .bind(&b.principal)
    .execute(&mut owner)
    .await?;
    assert_eq!(
        reserve(&store, &a, asset).await.map_err(fail)?,
        Ok(Reservation::NoChallenge),
        "bound to who asked"
    );

    // Another workspace's owner learns nothing of it; one who is not this
    // workspace's owner is refused, and that is audited with who asked.
    issue(&store, &a, asset, 'H', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        reserve(&store, &b, asset).await.map_err(fail)?,
        Err(Refused::Unknown)
    );
    let outsider = Account {
        workspace: a.workspace.clone(),
        ..b.clone()
    };
    assert_eq!(
        reserve(&store, &outsider, asset).await.map_err(fail)?,
        Err(Refused::NotOwner)
    );
    let denied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_asset_audit WHERE asset_id = $1::uuid AND actor_principal_id = $2::uuid
            AND decision = 'deny' AND reason = 'site_verification_not_owner'",
    )
    .bind(asset)
    .bind(&b.principal)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!(denied, 1);
    assert_eq!(
        reserve(&store, &a, NEVER_ISSUED).await.map_err(fail)?,
        Err(Refused::Unknown),
        "no such site"
    );

    // A removed site has no open challenge to read.
    assert!(
        store
            .remove_site(&a.principal, &a.workspace, asset, CORRELATION)
            .await
            .map_err(fail)?
            .is_ok()
    );
    assert_eq!(
        reserve(&store, &a, asset).await.map_err(fail)?,
        Err(Refused::Unknown)
    );

    owner.close().await?;
    scratch.drop().await
}

/// Monitoring of every class, hourly, up to the day's most.
const ALL: Terms<'static> = Terms {
    classes: &[
        Class::TlsCertificate,
        Class::DnsEmailPolicy,
        Class::SecurityHeaders,
    ],
    interval_seconds: 3600,
    daily_budget: 24,
    lifetime_seconds: 86_400,
    scheduled: false,
};

/// The state of the observation admitted under `seed`'s ticket.
async fn state_of(owner: &mut sqlx::PgConnection, seed: char) -> Result<String, Failure> {
    Ok(
        sqlx::query_scalar("SELECT state FROM nv_asset_site_observations WHERE ticket_digest = $1")
            .bind(token_digest(token(seed).as_bytes()))
            .fetch_one(&mut *owner)
            .await?,
    )
}

/// Moves the observation admitted under `seed`'s ticket `interval` into the past.
async fn age(owner: &mut sqlx::PgConnection, seed: char, interval: &str) -> Outcome {
    sqlx::query(
        "UPDATE nv_asset_site_observations SET admitted_at = admitted_at - $2::interval,
                observed_at = observed_at - $2::interval WHERE ticket_digest = $1",
    )
    .bind(token_digest(token(seed).as_bytes()))
    .bind(interval)
    .execute(&mut *owner)
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_shows_its_latest_observation_of_each_class_and_what_it_shows() -> Outcome {
    use nv_authority_pg::site_findings::Severity;
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let w = a.workspace.as_str();
    let site = verified(&store, &a, 'B').await?;
    store
        .approve_policy(&a.principal, w, &site, &ALL, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;

    // An expired certificate naming the site, read two hours ago; then one that does not name it, read now.
    let older = serde_json::json!({ "notAfter": "2000-01-01T00:00:00Z", "names": [DOMAIN] });
    let latest =
        serde_json::json!({ "notAfter": "2099-01-01T00:00:00Z", "names": ["other.example"] });
    let blank = serde_json::json!({ "status": 200, "headers": {} });
    admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'F')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        record(&store, 'F', Observed::Recorded(older))
            .await
            .map_err(fail)?,
        Ok(())
    );
    age(&mut owner, 'F', "2 hours").await?;
    for (seed, class, observed) in [
        (
            'G',
            Class::TlsCertificate,
            Observed::Recorded(latest.clone()),
        ),
        (
            'H',
            Class::SecurityHeaders,
            Observed::Recorded(blank.clone()),
        ),
        ('I', Class::DnsEmailPolicy, Observed::Unavailable),
    ] {
        admit(&store, &a, &site, class, DOMAIN, seed)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(
            record(&store, seed, observed).await.map_err(fail)?,
            Ok(()),
            "{seed}"
        );
    }

    let view = store
        .site(&a.principal, w, &site)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        view.observations
            .iter()
            .map(|seen| (seen.class.as_str(), &seen.result))
            .collect::<Vec<_>>(),
        [("security_headers", &blank), ("tls_certificate", &latest)],
        "the latest recorded of each class; nothing for one that could not be read"
    );
    assert!(
        view.observations
            .iter()
            .all(|seen| seen.observed_at.len() == 20
                && seen.observed_at.ends_with('Z')
                && seen.observed_at.get(10..11) == Some("T"))
    );
    assert_eq!(
        view.findings
            .iter()
            .map(|finding| (finding.rule, finding.class, finding.severity))
            .collect::<Vec<_>>(),
        [
            (
                "certificate_name_mismatch",
                "tls_certificate",
                Severity::High
            ),
            ("hsts_missing", "security_headers", Severity::Medium),
            ("csp_missing", "security_headers", Severity::Low),
            ("framing_unrestricted", "security_headers", Severity::Low),
            ("nosniff_missing", "security_headers", Severity::Low),
        ],
        "the older certificate's expiry is not judged: only the latest is"
    );
    for finding in &view.findings {
        let observed = view
            .observations
            .iter()
            .find(|seen| seen.class == finding.class)
            .map(|seen| seen.observed_at.as_str());
        assert_eq!(
            observed,
            Some(finding.observed_at.as_str()),
            "{}",
            finding.rule
        );
    }
    assert_eq!(
        store
            .sites(&a.principal, w)
            .await
            .map_err(fail)?
            .map_err(fail)?,
        vec![view.clone()],
        "the list carries the same site"
    );
    let json = serde_json::to_value(&view)?;
    let keys = |value: Option<&serde_json::Value>| -> Vec<String> {
        let mut keys: Vec<String> = value
            .and_then(serde_json::Value::as_object)
            .map_or_else(Vec::new, |object| object.keys().cloned().collect());
        keys.sort();
        keys
    };
    assert_eq!(
        keys(json.get("findings").and_then(|all| all.get(0))),
        [
            "class",
            "evidence",
            "findingId",
            "observationId",
            "observedAt",
            "rule",
            "rulesVersion",
            "severity"
        ]
    );
    assert_eq!(
        keys(json.get("observations").and_then(|all| all.get(0))),
        [
            "class",
            "epoch",
            "observationId",
            "observedAt",
            "policyId",
            "result"
        ]
    );
    assert_eq!(
        keys(json.get("checks").and_then(|all| all.get(0))),
        [
            "class",
            "current",
            "due",
            "lastAttempt",
            "nextDue",
            "reason"
        ]
    );
    let fresh = register(&store, &a, w, "fresh.example.org", Policy::Customer)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(fresh.observations.is_empty() && fresh.findings.is_empty());

    owner.close().await?;
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_observation_never_recorded_is_ended_as_abandoned_by_the_next_admission() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let w = a.workspace.as_str();
    let site = verified(&store, &a, 'B').await?;
    store
        .approve_policy(&a.principal, w, &site, &TERMS, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let abandoned = |audit: Vec<(String, String)>| {
        audit
            .into_iter()
            .filter(|row| *row == ("record".to_owned(), "site_observation_abandoned".to_owned()))
            .count()
    };

    // F is admitted and never recorded: past the bound, the next admission ends it.
    admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'F')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    age(&mut owner, 'F', "121 seconds").await?;
    admit(&store, &a, &site, Class::SecurityHeaders, DOMAIN, 'G')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(state_of(&mut owner, 'F').await?, "unavailable");
    let ended: bool = sqlx::query_scalar(
        "SELECT observed_at IS NOT NULL AND result IS NULL FROM nv_asset_site_observations WHERE ticket_digest = $1",
    )
    .bind(token_digest(token('F').as_bytes()))
    .fetch_one(&mut owner)
    .await?;
    assert!(ended, "ended, with nothing kept");
    assert_eq!(state_of(&mut owner, 'G').await?, "admitted");
    assert_eq!(abandoned(audit(&mut owner, w).await?), 1);
    assert_eq!(
        record(
            &store,
            'F',
            Observed::Recorded(serde_json::json!({ "subject": "CN=x" }))
        )
        .await
        .map_err(fail)?,
        Err(Refused::Site(Refusal::TicketUsed)),
        "nothing records it later"
    );

    // One still within the bound is left alone; the abandoned one still counts for its class's interval.
    age(&mut owner, 'G', "60 seconds").await?;
    assert_eq!(
        admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'H')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::TooSoon)))
    );
    assert_eq!(state_of(&mut owner, 'G').await?, "admitted");
    assert_eq!(abandoned(audit(&mut owner, w).await?), 1);

    // Two hours on: both still count against the day's two, and the denied admission still ends G.
    sqlx::query(
        "UPDATE nv_asset_site_observations SET admitted_at = admitted_at - interval '2 hours',
                observed_at = observed_at - interval '2 hours' WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .execute(&mut owner)
    .await?;
    assert_eq!(
        admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'I')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::BudgetSpent))),
        "an abandoned observation is not refunded"
    );
    assert_eq!(state_of(&mut owner, 'G').await?, "unavailable");
    assert_eq!(abandoned(audit(&mut owner, w).await?), 2);
    assert_eq!(
        record(&store, 'G', Observed::Unavailable)
            .await
            .map_err(fail)?,
        Err(Refused::Site(Refusal::TicketUsed))
    );
    let view = store
        .site(&a.principal, w, &site)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(
        view.observations.is_empty() && view.findings.is_empty(),
        "nothing was recorded"
    );
    assert_eq!(
        view.checks
            .iter()
            .map(|check| (check.reason, last(check).map(|tried| tried.state.as_str())))
            .collect::<Vec<_>>(),
        [
            (Some("never_read"), Some("abandoned")),
            (Some("never_read"), Some("abandoned"))
        ],
        "read back as abandoned, not as a site that could not be read"
    );
    assert!(
        view.checks
            .iter()
            .all(|check| last(check).is_some_and(|tried| tried.ended_at.is_none())),
        "no answer came back"
    );

    owner.close().await?;
    scratch.drop().await
}

fn last(check: &CheckView) -> Option<&AttemptView> {
    check.last_attempt.as_ref()
}

async fn view(store: &AssetStore, who: &Account, asset: &str) -> Result<SiteView, Failure> {
    store
        .site(&who.principal, &who.workspace, asset)
        .await
        .map_err(fail)?
        .map_err(fail)
}

/// The check of `class` as the site's view says it.
async fn check(
    store: &AssetStore,
    who: &Account,
    asset: &str,
    class: &str,
) -> Result<CheckView, Failure> {
    view(store, who, asset)
        .await?
        .checks
        .into_iter()
        .find(|check| check.class == class)
        .ok_or_else(|| format!("no check of {class}").into())
}

/// The seconds between two of a view's times.
fn seconds(from: &str, until: Option<&str>) -> Option<i64> {
    rfc3339_micros(until?)?
        .checked_sub(rfc3339_micros(from)?)?
        .checked_div(1_000_000)
}

/// What a class shows now is told from what it showed once, with why; the
/// latest attempt from the latest success; and when the next read is due.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_says_whether_it_is_current_and_when_it_is_next_due() -> Outcome {
    const TLS: &str = "tls_certificate";
    const PAGE: &str = "security_headers";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let w = a.workspace.as_str();
    let site = verified(&store, &a, 'B').await?;
    let unapproved = view(&store, &a, &site).await?;
    assert_eq!(unapproved.checks, [], "nothing allowed, nothing tried");
    let approve = async || {
        store
            .approve_policy(&a.principal, w, &site, &TERMS, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)
    };
    let fresh = approve().await?;
    let said = |check: &CheckView| (check.current, check.reason, check.due);
    assert_eq!(
        fresh
            .checks
            .iter()
            .map(|check| (check.class.as_str(), said(check), check.next_due.as_deref()))
            .collect::<Vec<_>>(),
        [
            (TLS, (false, Some("never_read"), true), None),
            (PAGE, (false, Some("never_read"), true), None)
        ],
        "the classes the policy allows, both due"
    );

    admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'F')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let reading = check(&store, &a, &site, TLS).await?;
    assert_eq!(said(&reading), (false, Some("never_read"), false));
    let tried = last(&reading).ok_or("an attempt")?;
    assert_eq!(
        (tried.state.as_str(), tried.ended_at.as_deref()),
        ("under_way", None)
    );
    // `next_due` rounds a part of a second up, a view's times down.
    assert!(
        matches!(
            seconds(&tried.admitted_at, reading.next_due.as_deref()),
            Some(3600..=3601)
        ),
        "due an hour after the last: {reading:?}"
    );
    let kept = Observed::Recorded(serde_json::json!({ "subject": "CN=x" }));
    assert_eq!(record(&store, 'F', kept).await.map_err(fail)?, Ok(()));
    let read = check(&store, &a, &site, TLS).await?;
    assert_eq!(said(&read), (true, None, false));
    let recorded = last(&read).ok_or("an attempt")?;
    assert_eq!(recorded.state, "recorded");
    assert!(recorded.ended_at.is_some());

    // A later read fails: the last success is history, still shown and named.
    age(&mut owner, 'F', "2 hours").await?;
    admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'G')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        said(&check(&store, &a, &site, TLS).await?),
        (true, None, false),
        "still what it shows while the next is read"
    );
    assert_eq!(
        record(&store, 'G', Observed::Unavailable)
            .await
            .map_err(fail)?,
        Ok(())
    );
    let failed = view(&store, &a, &site).await?;
    let [tls, page] = failed.checks.as_slice() else {
        return Err(format!("two checks: {:?}", failed.checks).into());
    };
    assert_eq!(said(tls), (false, Some("last_read_failed"), false));
    let [shown] = failed.observations.as_slice() else {
        return Err("one success".into());
    };
    let failure = last(tls).ok_or("an attempt")?;
    assert_eq!(failure.state, "unavailable");
    assert_ne!(shown.observation_id, failure.observation_id);
    assert_eq!(
        Some(shown.policy_id.as_str()),
        failed
            .policy
            .as_ref()
            .map(|policy| policy.policy_id.as_str())
    );
    // Both of the day's reads are spent: the other class waits for the older
    // to leave the day, two hours sooner than the newer.
    assert_eq!(said(page), (false, Some("never_read"), false));
    let waits = seconds(&failure.admitted_at, page.next_due.as_deref());
    assert!(
        waits.is_some_and(|waits| (79_190..=79_210).contains(&waits)),
        "22 hours after the newer: {waits:?}"
    );

    // Another policy, then none: neither shows what an older one read.
    approve().await?;
    let replaced = check(&store, &a, &site, TLS).await?;
    assert_eq!(said(&replaced), (false, Some("policy_replaced"), false));
    store
        .revoke_policy(&a.principal, w, &site, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let revoked = view(&store, &a, &site).await?;
    assert_eq!(
        revoked
            .checks
            .iter()
            .map(|check| (check.class.as_str(), said(check), check.next_due.as_deref()))
            .collect::<Vec<_>>(),
        [(TLS, (false, Some("no_policy"), false), None)],
        "what was tried, never due"
    );
    sqlx::query("UPDATE nv_asset_sites SET verified_until = now() WHERE asset_id = $1::uuid")
        .bind(&site)
        .execute(&mut owner)
        .await?;
    assert_eq!(
        check(&store, &a, &site, TLS).await?.reason,
        Some("proof_ended")
    );
    store
        .remove_site(&a.principal, w, &site, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let removed = view(&store, &a, &site).await?;
    assert!(removed.checks.is_empty() && removed.observations.is_empty());

    // The same name registered again starts nothing over: its day is spent.
    let again = verified(&store, &a, 'C').await?;
    store
        .approve_policy(&a.principal, w, &again, &TERMS, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        admit(&store, &a, &again, Class::SecurityHeaders, DOMAIN, 'H')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::BudgetSpent)))
    );

    owner.close().await?;
    scratch.drop().await
}

/// What was tried stays readable, a page at a time, for its owner only; past
/// ninety days what a later success replaced is deleted, and a removed site
/// with all it kept. The audit of both stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sites_history_is_paged_and_kept_ninety_days() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let b = account(&mut owner).await?;
    let w = a.workspace.as_str();
    let site = verified(&store, &a, 'B').await?;
    store
        .approve_policy(&a.principal, w, &site, &ALL, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    // Each is read now, then moved into the past: the oldest first.
    let expiring = serde_json::json!({ "notAfter": "2099-01-01T00:00:00Z", "names": [DOMAIN] });
    for (seed, observed, days) in [
        ('F', Observed::Recorded(expiring.clone()), "100 days"),
        ('G', Observed::Unavailable, "95 days"),
        ('H', Observed::Recorded(expiring.clone()), "91 days"),
        ('I', Observed::Unavailable, "90 days 1 hour"),
        ('J', Observed::Unavailable, "2 hours"),
    ] {
        admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, seed)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(record(&store, seed, observed).await.map_err(fail)?, Ok(()));
        age(&mut owner, seed, days).await?;
    }
    sqlx::query(
        "UPDATE nv_asset_site_challenges SET issued_at = issued_at - interval '91 days', expires_at = expires_at - interval '91 days'
          WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .execute(&mut owner)
    .await?;
    admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'K')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT ticket_digest FROM nv_asset_site_observations WHERE asset_id = $1::uuid ORDER BY admitted_at",
    )
    .bind(&site)
    .fetch_all(&mut owner)
    .await?;
    let digests: Vec<String> = ['H', 'I', 'J', 'K']
        .map(|seed| token_digest(token(seed).as_bytes()))
        .into();
    assert_eq!(
        kept, digests,
        "the last success and all tried since stay, however old"
    );
    let left: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM nv_asset_site_challenges WHERE asset_id = $1::uuid),
                (SELECT count(*) FROM nv_asset_audit WHERE asset_id = $1::uuid AND reason = 'site_history_deleted')",
    )
    .bind(&site)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!(
        left,
        (0, 2),
        "a used challenge goes too, and each deletion is said"
    );
    // Its owner reads each of those events with the site's name, as a repository's are.
    let events = store
        .activity(&a.principal, w)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .events;
    assert!(
        events.len() > 4
            && events
                .iter()
                .all(|event| event.full_name.as_deref() == Some(DOMAIN)),
        "every event names its site"
    );

    let page = async |who: &Account, before: Option<String>| {
        let before = before.as_deref().and_then(Cursor::parse);
        store
            .site_history(
                &who.principal,
                &who.workspace,
                &site,
                Class::TlsCertificate,
                before,
                Some(3),
            )
            .await
            .map_err(fail)
    };
    let first = page(&a, None).await?.map_err(fail)?;
    let states = |history: &History| -> Vec<String> {
        history
            .observations
            .iter()
            .map(|one| one.attempt.state.clone())
            .collect()
    };
    assert_eq!(
        states(&first),
        ["under_way", "unavailable", "unavailable"],
        "newest first"
    );
    let second = page(&a, first.next_cursor).await?.map_err(fail)?;
    assert_eq!(states(&second), ["recorded"]);
    assert_eq!(second.next_cursor, None);
    let [oldest] = second.observations.as_slice() else {
        return Err("one".into());
    };
    assert_eq!(oldest.result.as_ref(), Some(&expiring));
    assert_eq!(
        oldest
            .unjudged
            .iter()
            .map(|one| one.reason)
            .collect::<Vec<_>>(),
        ["certificate_start"]
    );
    assert_eq!(page(&b, None).await?.err(), Some(Refused::Unknown));
    let outsider = Account {
        workspace: a.workspace.clone(),
        ..b.clone()
    };
    assert_eq!(page(&outsider, None).await?.err(), Some(Refused::NotOwner));

    // Removed, it is still read; ninety days on, the next registration deletes it.
    store
        .remove_site(&a.principal, w, &site, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(page(&a, None).await?.map_err(fail)?.observations.len(), 3);
    let audited = audit_rows(&mut owner).await?;
    sqlx::query("UPDATE nv_asset_sites SET removed_at = removed_at - interval '91 days' WHERE asset_id = $1::uuid")
        .bind(&site)
        .execute(&mut owner)
        .await?;
    register(&store, &a, w, DOMAIN, Policy::Customer)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(page(&a, None).await?.err(), Some(Refused::Unknown));
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!(left, 0, "all it kept goes with it");
    assert_eq!(
        audit_rows(&mut owner).await?,
        audited + 2,
        "its audit stays; the deletion and the registration are said"
    );

    owner.close().await?;
    scratch.drop().await
}

/// Certificates and headers, read on their own every hour, for ninety days.
const ON_ITS_OWN: Terms<'static> = Terms {
    daily_budget: 6,
    lifetime_seconds: 7_776_000,
    scheduled: true,
    ..TERMS
};

async fn approve(store: &AssetStore, who: &Account, asset: &str, terms: &Terms<'_>) -> Outcome {
    store
        .approve_policy(&who.principal, &who.workspace, asset, terms, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    Ok(())
}

async fn due(store: &AssetStore) -> Result<Vec<Due>, Failure> {
    store
        .due_observations(10, None)
        .await
        .map_err(fail)?
        .map_err(fail)
}

async fn admit_due(store: &AssetStore, due: &Due, seed: char) -> Result<Option<Refused>, Failure> {
    let admitted = store.admit_due(due, &token(seed), CORRELATION).await;
    Ok(admitted.map_err(fail)?.err())
}

/// Runs `statement` on the site as the tables' owner: time passing, or an operator.
async fn on_site(owner: &mut sqlx::PgConnection, statement: &str, asset: &str) -> Outcome {
    sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
        .bind(asset)
        .execute(&mut *owner)
        .await?;
    Ok(())
}

/// A policy whose owner said so is read on its own: each class once when its
/// interval has passed, whoever else asks, in the owner's name and as the
/// service's act; and a revocation leaves nothing to run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_schedule_reads_what_is_due_once_and_nothing_after_a_revocation() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let (a, b) = (account(&mut owner).await?, account(&mut owner).await?);
    let site = verified(&store, &a, 'B').await?;
    let by_hand = verified(&store, &b, 'C').await?;
    approve(&store, &a, &site, &ON_ITS_OWN).await?;
    approve(&store, &b, &by_hand, &TERMS).await?;

    let owed = due(&store).await?;
    let said: Vec<(&str, &str, Class, &str)> = owed
        .iter()
        .map(|one| {
            (
                one.asset_id.as_str(),
                one.target.as_str(),
                one.class,
                one.approved_by.as_str(),
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            (
                site.as_str(),
                DOMAIN,
                Class::SecurityHeaders,
                a.principal.as_str()
            ),
            (
                site.as_str(),
                DOMAIN,
                Class::TlsCertificate,
                a.principal.as_str()
            ),
        ],
        "every class of the policy that says so, and nothing of the one that does not"
    );
    let [headers, certificate] = owed.as_slice() else {
        return Err("two are owed".into());
    };
    // Eight planes that listed the same check at the same moment: one makes it.
    let mut planes = tokio::task::JoinSet::new();
    for seed in 'D'..='K' {
        let (store, one) = (store.clone(), headers.clone());
        planes.spawn(async move { store.admit_due(&one, &token(seed), CORRELATION).await });
    }
    let (mut made, mut later) = (0, 0);
    for ended in planes.join_all().await {
        match ended.map_err(fail)? {
            Ok(_) => made += 1,
            Err(Refused::Site(Refusal::Denied(Denial::TooSoon))) => later += 1,
            Err(other) => return Err(fail(other)),
        }
    }
    assert_eq!((made, later), (1, 7));
    let (seed, by, scheduled): (String, String, bool) = sqlx::query_as(
        "SELECT ticket_digest, requested_by::text, scheduled FROM nv_asset_site_observations WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!((by.as_str(), scheduled), (a.principal.as_str(), true));
    let seed = ('D'..='K')
        .find(|one| token_digest(token(*one).as_bytes()) == seed)
        .ok_or("its ticket")?;
    let blank = serde_json::json!({ "status": 200, "headers": {} });
    assert_eq!(
        record(&store, seed, Observed::Recorded(blank))
            .await
            .map_err(fail)?,
        Ok(())
    );
    let mine = view(&store, &a, &site).await?;
    let read = check(&store, &a, &site, "security_headers").await?;
    assert_eq!(
        (
            mine.policy.map(|policy| policy.scheduled),
            last(&read).map(|one| one.scheduled)
        ),
        (Some(true), Some(true))
    );
    let service: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_asset_audit WHERE asset_id = $1::uuid AND observation_id IS NOT NULL AND actor_principal_id IS NULL",
    )
    .bind(&site)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!(
        service, 2,
        "admitted and recorded, by the service and no person"
    );

    // One that could not be read waits its interval like any other.
    assert_eq!(admit_due(&store, certificate, 'L').await?, None);
    assert_eq!(
        record(&store, 'L', Observed::Unavailable)
            .await
            .map_err(fail)?,
        Ok(())
    );
    assert_eq!(due(&store).await?, []);
    // Five intervals missed are one read owed, and the day's budget still counts them all.
    age(&mut owner, seed, "5 hours").await?;
    assert_eq!(due(&store).await?, std::slice::from_ref(headers));
    assert_eq!(admit_due(&store, headers, 'M').await?, None);
    assert_eq!(due(&store).await?, []);
    age(&mut owner, 'M', "2 hours").await?;

    // Listed, and revoked before it was asked for: refused, and nobody's decision.
    assert_eq!(due(&store).await?, std::slice::from_ref(headers));
    store
        .revoke_policy(&a.principal, &a.workspace, &site, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let decided = audit_rows(&mut owner).await?;
    assert_eq!(
        admit_due(&store, headers, 'N').await?,
        Some(Refused::Site(Refusal::Denied(Denial::NoPolicy)))
    );
    // Approved again by hand only: what was listed under the other policy is not read.
    let by_hand = Terms {
        scheduled: false,
        ..ON_ITS_OWN
    };
    approve(&store, &a, &site, &by_hand).await?;
    assert_eq!(
        admit_due(&store, headers, 'O').await?,
        Some(Refused::Site(Refusal::Denied(Denial::NoPolicy)))
    );
    assert_eq!(due(&store).await?, []);
    assert_eq!(
        audit_rows(&mut owner).await?,
        decided + 1,
        "the approval alone"
    );
    assert_eq!(
        record(&store, 'M', Observed::Unavailable)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Stale)),
        "one sent before the revocation is not kept"
    );

    owner.close().await?;
    scratch.drop().await
}

/// A schedule stands on its approver's standing: when that ends, so does it,
/// once and said, and the policy is left to be used by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_schedule_ends_with_its_approvers_standing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let site = verified(&store, &a, 'B').await?;
    approve(&store, &a, &site, &ON_ITS_OWN).await?;
    let owed = due(&store).await?;
    let first = owed.first().ok_or("one is owed")?;
    sqlx::query(
        "UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid",
    )
    .bind(&a.principal)
    .execute(&mut owner)
    .await?;
    assert_eq!(
        admit_due(&store, first, 'C').await?,
        Some(Refused::NotOwner)
    );
    assert_eq!(due(&store).await?, [], "it does not come back");
    let ended = audit(&mut owner, &a.workspace).await?;
    let ended: Vec<&str> = ended.iter().map(|(_, reason)| reason.as_str()).collect();
    assert_eq!(
        ended
            .iter()
            .filter(|reason| **reason == "site_schedule_ended")
            .count(),
        1
    );
    assert!(!ended.contains(&"site_observation_not_owner"));
    let (scheduled, revoked): (bool, bool) = sqlx::query_as(
        "SELECT scheduled, revoked_at IS NOT NULL FROM nv_asset_site_policies WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!((scheduled, revoked), (false, false));

    owner.close().await?;
    scratch.drop().await
}

/// A scheduled site's proof goes on while its own record stays published, for
/// ninety days at most, and ends by itself once the record is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proof_still_published_is_renewed_and_one_taken_down_ends() -> Outcome {
    const ENDING: &str = "UPDATE nv_asset_sites SET proven_at = now() - interval '6 days', verified_at = now() - interval '6 days',
            verified_until = now() + interval '1 day', renewal_tried_at = NULL WHERE asset_id = $1::uuid";
    const RETRIED: &str = "UPDATE nv_asset_sites SET renewal_tried_at = now() - interval '7 hours' WHERE asset_id = $1::uuid";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let site = verified(&store, &a, 'B').await?;
    let listed = async || {
        let ending = store.renewals_due(10, None).await.map_err(fail)?;
        ending.map_err(fail)
    };
    approve(&store, &a, &site, &TERMS).await?;
    on_site(&mut owner, ENDING, &site).await?;
    assert_eq!(
        listed().await?,
        [],
        "not read on its own, so not renewed on its own"
    );
    approve(&store, &a, &site, &ON_ITS_OWN).await?;
    let ending = listed().await?;
    let [renewal] = ending.as_slice() else {
        return Err(format!("one proof ends soon: {ending:?}").into());
    };
    let published = format!("nv1={}.{}", renewal.challenge_id, token('B')).into_bytes();
    let reserve = async || {
        store
            .reserve_renewal(renewal, CORRELATION)
            .await
            .map_err(fail)
    };
    let settle = async |look: Result<Look, Refused>, evidence: Evidence| {
        let settled = store
            .settle_renewal(look.map_err(fail)?, &evidence, CORRELATION)
            .await;
        settled.map_err(fail)
    };
    let until = view(&store, &a, &site).await?.verified_until;

    assert!(reserve().await?.is_ok());
    assert_eq!(
        reserve().await?.err(),
        Some(Refused::Site(Refusal::NotVerified)),
        "one look, then hours"
    );
    assert_eq!(listed().await?, []);
    let elsewhere = Evidence {
        location: "_nebulavisory-challenge.other.org".to_owned(),
        ..dns(Answer::Found(vec![published.clone()]))
    };
    for evidence in [
        dns(Answer::Absent),
        dns(Answer::Unavailable),
        dns(Answer::Found(vec![token('C').into_bytes()])),
        elsewhere,
    ] {
        on_site(&mut owner, RETRIED, &site).await?;
        assert_eq!(settle(reserve().await?, evidence).await?, Ok(false));
    }
    assert_eq!(
        view(&store, &a, &site).await?.verified_until,
        until,
        "the proof ends on its own date"
    );

    // Still there, hours later; and a read under way is not made stale by it.
    on_site(&mut owner, RETRIED, &site).await?;
    admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'D')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(listed().await?.len(), 1);
    let look = reserve().await?;
    assert_eq!(
        settle(look, dns(Answer::Found(vec![published.clone()]))).await?,
        Ok(true)
    );
    assert_eq!(
        record(&store, 'D', Observed::Unavailable)
            .await
            .map_err(fail)?,
        Ok(())
    );
    let days: i64 = sqlx::query_scalar(
        "SELECT round(extract(epoch FROM verified_until - now()) / 86400)::int8 FROM nv_asset_sites WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .fetch_one(&mut owner)
    .await?;
    assert_eq!(days, 7);
    assert_eq!(listed().await?, [], "nothing ends soon any more");

    // Revoked between the look and its answer: the site's epoch moved, so nothing is renewed.
    on_site(&mut owner, ENDING, &site).await?;
    let look = reserve().await?;
    store
        .revoke_policy(&a.principal, &a.workspace, &site, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        settle(look, dns(Answer::Found(vec![published.clone()]))).await?,
        Ok(false)
    );

    // Suspended after it was listed, it is not looked for.
    approve(&store, &a, &site, &ON_ITS_OWN).await?;
    on_site(&mut owner, ENDING, &site).await?;
    let ending = listed().await?;
    let last = ending.first().ok_or("it ends soon again")?;
    on_site(
        &mut owner,
        "INSERT INTO nv_asset_site_suspensions(target, reason) SELECT target, 'x' FROM nv_asset_sites WHERE asset_id = $1::uuid",
        &site,
    )
    .await?;
    assert_eq!(listed().await?, []);
    let look = store.reserve_renewal(last, CORRELATION).await;
    assert_eq!(
        look.map_err(fail)?.err(),
        Some(Refused::Site(Refusal::Suspended))
    );
    sqlx::query("UPDATE nv_asset_site_suspensions SET lifted_at = now()")
        .execute(&mut owner)
        .await?;

    // One answer keeps a site proven for ninety days and no longer: the last
    // renewal ends with them, and after it the owner answers a new challenge.
    on_site(
        &mut owner,
        "UPDATE nv_asset_sites SET proven_at = now() - interval '88 days' WHERE asset_id = $1::uuid",
        &site,
    )
    .await?;
    let look = store.reserve_renewal(last, CORRELATION).await;
    let evidence = dns(Answer::Found(vec![published]));
    assert_eq!(settle(look.map_err(fail)?, evidence).await?, Ok(true));
    on_site(
        &mut owner,
        "UPDATE nv_asset_sites SET renewal_tried_at = now() - interval '7 hours' WHERE asset_id = $1::uuid",
        &site,
    )
    .await?;
    let whole: bool = sqlx::query_scalar(
        "SELECT verified_until = proven_at + interval '90 days' FROM nv_asset_sites WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .fetch_one(&mut owner)
    .await?;
    assert!(whole, "to the moment");
    assert_eq!(listed().await?, [], "nothing is left to gain");
    let beyond = on_site(
        &mut owner,
        "UPDATE nv_asset_sites SET verified_until = verified_until + interval '1 second' WHERE asset_id = $1::uuid",
        &site,
    );
    assert!(beyond.await.is_err(), "055 allows no more");
    let shown = view(&store, &a, &site).await?;
    assert!(
        shown.proven_at < shown.verified_at,
        "the owner's own answer is told from the last look"
    );

    owner.close().await?;
    scratch.drop().await
}

/// An operator's suspension stops the next read of what it covers, however it
/// is asked for, until it is lifted; and the store may not write one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_stops_every_read_it_covers_until_it_is_lifted() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let address = scratch.role(&WRITES).await?;
    let store = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT).map_err(fail)?;
    let mut owner = scratch.owner().await?;
    let (a, b) = (account(&mut owner).await?, account(&mut owner).await?);
    let site = verified(&store, &a, 'B').await?;
    let other = verified(&store, &b, 'C').await?;
    approve(&store, &a, &site, &ON_ITS_OWN).await?;
    approve(&store, &b, &other, &ON_ITS_OWN).await?;
    issue(&store, &a, &site, 'D', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let stopped = Some(Refused::Site(Refusal::Suspended));
    for (workspace, target, stops_b) in [
        (Some(a.workspace.as_str()), None, false),
        (Some(a.workspace.as_str()), Some(DOMAIN), false),
        (None, Some(DOMAIN), true),
        (None, None, true),
    ] {
        let id: String = sqlx::query_scalar(
            "INSERT INTO nv_asset_site_suspensions(workspace_id, target, reason) VALUES ($1::uuid, $2, 'a report of abuse')
             RETURNING suspension_id::text",
        )
        .bind(workspace)
        .bind(target)
        .fetch_one(&mut owner)
        .await?;
        let covers = format!("{workspace:?} {target:?}");
        let asked = admit(&store, &a, &site, Class::SecurityHeaders, DOMAIN, 'E').await;
        assert_eq!(asked.map_err(fail)?.err(), stopped, "{covers}");
        assert_eq!(
            reserve(&store, &a, &site).await.map_err(fail)?.err(),
            stopped,
            "{covers}"
        );
        let issued = issue(&store, &a, &site, 'F', Method::DnsTxt).await;
        assert_eq!(issued.map_err(fail)?.err(), stopped, "{covers}");
        let owed = due(&store).await?;
        let of = |who: &Account| owed.iter().any(|one| one.workspace_id == who.workspace);
        assert_eq!((of(&a), of(&b)), (false, !stops_b), "{covers}");
        let shown = view(&store, &a, &site).await?;
        assert!(
            shown.suspended
                && shown
                    .checks
                    .iter()
                    .all(|check| !check.due && check.next_due.is_none())
        );
        assert_eq!(
            view(&store, &b, &other).await?.suspended,
            stops_b,
            "{covers}"
        );
        sqlx::query(
            "UPDATE nv_asset_site_suspensions SET lifted_at = now() WHERE suspension_id = $1::uuid",
        )
        .bind(&id)
        .execute(&mut owner)
        .await?;
        assert!(!view(&store, &a, &site).await?.suspended, "{covers}");
    }
    assert_eq!(due(&store).await?.len(), 4);
    let read = admit(&store, &a, &site, Class::SecurityHeaders, DOMAIN, 'G').await;
    assert!(read.map_err(fail)?.is_ok(), "lifted, it is read again");
    let mut role = sqlx::PgConnection::connect(&address).await?;
    for refused in [
        "INSERT INTO nv_asset_site_suspensions(reason) VALUES ('x')",
        "UPDATE nv_asset_site_suspensions SET lifted_at = now()",
    ] {
        assert!(
            sqlx::query(refused).execute(&mut role).await.is_err(),
            "{refused}"
        );
    }
    role.close().await?;

    owner.close().await?;
    scratch.drop().await
}

/// A look for a proof renews nothing once what allowed it has ended, though the site's epoch never moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_look_renews_nothing_once_its_permission_ended() -> Outcome {
    const ENDING: &str = "UPDATE nv_asset_sites SET proven_at = now() - interval '6 days', verified_at = now() - interval '6 days',
            verified_until = now() + interval '1 day', renewal_tried_at = NULL WHERE asset_id = $1::uuid";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let site = verified(&store, &a, 'B').await?;
    let mut kept = Vec::new();
    for (what, meanwhile) in [
        ("nothing", "SELECT $1::uuid"),
        (
            "a later look was made",
            "UPDATE nv_asset_sites SET renewal_tried_at = now() + interval '1 second' WHERE asset_id = $1::uuid",
        ),
        (
            "its owner is suspended",
            "UPDATE nv_identity_principals SET status = 'suspended'
              WHERE principal_id = (SELECT approved_by FROM nv_asset_site_policies WHERE asset_id = $1::uuid AND revoked_at IS NULL)",
        ),
        (
            "the policy expired",
            "UPDATE nv_asset_site_policies SET approved_at = now() - interval '2 days', expires_at = now() - interval '1 second'
              WHERE asset_id = $1::uuid AND revoked_at IS NULL",
        ),
        (
            "the schedule ended, and its owner is one again",
            "UPDATE nv_asset_site_policies SET scheduled = false WHERE asset_id = $1::uuid AND revoked_at IS NULL",
        ),
        (
            "an operator suspended the name",
            "INSERT INTO nv_asset_site_suspensions(target, reason) SELECT target, 'x' FROM nv_asset_sites WHERE asset_id = $1::uuid",
        ),
    ] {
        approve(&store, &a, &site, &ON_ITS_OWN).await?;
        on_site(&mut owner, ENDING, &site).await?;
        let ending = store.renewals_due(10, None).await;
        let ending = ending.map_err(fail)?.map_err(fail)?;
        let renewal = ending.first().ok_or("it ends soon")?;
        let look = store.reserve_renewal(renewal, CORRELATION).await;
        let look = look.map_err(fail)?.map_err(fail)?;
        on_site(&mut owner, meanwhile, &site).await?;
        let published = format!("nv1={}.{}", renewal.challenge_id, token('B')).into_bytes();
        let settled = store
            .settle_renewal(look, &dns(Answer::Found(vec![published])), CORRELATION)
            .await;
        kept.push((what, settled.map_err(fail)?));
        sqlx::query("UPDATE nv_identity_principals SET status = 'active'")
            .execute(&mut owner)
            .await?;
    }
    assert_eq!(
        kept,
        [
            ("nothing", Ok(true)),
            ("a later look was made", Ok(false)),
            ("its owner is suspended", Ok(false)),
            ("the policy expired", Ok(false)),
            ("the schedule ended, and its owner is one again", Ok(false)),
            ("an operator suspended the name", Ok(false)),
        ]
    );
    owner.close().await?;
    scratch.drop().await
}

/// So many checks of `asset` made `ago`, as if its owner had asked for them.
async fn reads(owner: &mut sqlx::PgConnection, asset: &str, count: i64, ago: &str) -> Outcome {
    sqlx::query(
        "INSERT INTO nv_asset_site_observations(observation_id, workspace_id, asset_id, policy_id, class, epoch, ticket_digest,
                                               state, admitted_at, observed_at)
         SELECT gen_random_uuid(), p.workspace_id, p.asset_id, p.policy_id, 'tls_certificate', 1,
                encode(sha256(convert_to($1 || n::text, 'UTF8')), 'hex'), 'unavailable', now() - $3::interval, now()
           FROM nv_asset_site_policies p, generate_series(1, $2::int4) n WHERE p.asset_id = $1::uuid AND p.revoked_at IS NULL",
    )
    .bind(asset)
    .bind(i32::try_from(count)?)
    .bind(ago)
    .execute(owner)
    .await?;
    Ok(())
}

/// A read is admitted only if all it costs still fits, of a deployment's day and of a name's hour: an email policy is two
/// reads. A look for a proof costs the one it sends, though it is counted as all its day can hold once it is made: a proof
/// whose record stands is not let go for reads that nobody makes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_is_admitted_only_if_all_of_it_fits() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let site = verified(&store, &a, 'B').await?;
    let every = Terms {
        classes: ALL.classes,
        ..ON_ITS_OWN
    };
    approve(&store, &a, &site, &every).await?;
    let limit = Some(Refused::Site(Refusal::ReadLimit));
    // Of five reads in a day three are for checks: two are made, and two more are one too many.
    let five = store.clone().reading_at_most(5);
    for (seed, class) in [('E', Class::TlsCertificate), ('F', Class::SecurityHeaders)] {
        let asked = admit(&five, &a, &site, class, DOMAIN, seed).await;
        assert!(asked.map_err(fail)?.is_ok());
        let made = record(&store, seed, Observed::Unavailable).await;
        assert_eq!(made.map_err(fail)?, Ok(()));
    }
    let asked = admit(&five, &a, &site, Class::DnsEmailPolicy, DOMAIN, 'G').await;
    assert_eq!(asked.map_err(fail)?.err(), limit, "three, and not four");
    // Two are made, so a look is over the two of three and within the three of five.
    on_site(
        &mut owner,
        "UPDATE nv_asset_sites SET proven_at = now() - interval '6 days', verified_at = now() - interval '6 days',
                verified_until = now() + interval '1 day', renewal_tried_at = NULL WHERE asset_id = $1::uuid",
        &site,
    )
    .await?;
    let ending = store
        .renewals_due(10, None)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let renewal = ending.first().ok_or("it ends soon")?;
    let three = store.clone().reading_at_most(3);
    let look = three.reserve_renewal(renewal, CORRELATION).await;
    assert_eq!(look.map_err(fail)?.err(), limit, "the day of three is over");
    let look = five.reserve_renewal(renewal, CORRELATION).await;
    assert!(
        look.map_err(fail)?.is_ok(),
        "one read is left of the day, and it is the look"
    );
    // The name's hour: three are made here and 56 by who else proved it, so two more are one too many.
    let b = account(&mut owner).await?;
    let other = verified(&store, &b, 'C').await?;
    approve(&store, &b, &other, &TERMS).await?;
    reads(
        &mut owner,
        &other,
        MAX_HOURLY_READS_OF_ANY_NAME - 4,
        "30 minutes",
    )
    .await?;
    let asked = admit(&store, &a, &site, Class::DnsEmailPolicy, DOMAIN, 'H').await;
    assert_eq!(asked.map_err(fail)?.err(), limit, "sixty, and not 61");
    on_site(
        &mut owner,
        "UPDATE nv_asset_site_observations SET admitted_at = admitted_at - interval '1 hour'
          WHERE observation_id = (SELECT observation_id FROM nv_asset_site_observations WHERE asset_id = $1::uuid LIMIT 1)",
        &other,
    )
    .await?;
    let asked = admit(&store, &a, &site, Class::DnsEmailPolicy, DOMAIN, 'I').await;
    assert!(asked.map_err(fail)?.is_ok(), "and both of the last two");
    owner.close().await?;
    scratch.drop().await
}

/// A name is read so often an hour for everyone together, a workspace's sites
/// so often a day, and a deployment's so often a day; and what is read for
/// proofs, which anyone may ask for, never uses up what is read of the names
/// that were proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_everyone_reads_and_a_workspace_are_bounded_together() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let (a, b) = (account(&mut owner).await?, account(&mut owner).await?);
    let site = verified(&store, &a, 'B').await?;
    let other = verified(&store, &b, 'C').await?;
    approve(&store, &a, &site, &ON_ITS_OWN).await?;
    approve(&store, &b, &other, &TERMS).await?;
    issue(&store, &a, &site, 'D', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let limit = Some(Refused::Site(Refusal::ReadLimit));
    // Somebody who proved nothing spends the hour's proofs of the name: its
    // owner's checks are read as before, and a proof of it waits.
    let c = account(&mut owner).await?;
    let claimed = register(&store, &c, &c.workspace, DOMAIN, Policy::Customer).await;
    let claimed = claimed.map_err(fail)?.map_err(fail)?.asset_id;
    for seed in ['1', '2', '3'] {
        let issued = issue(&store, &c, &claimed, seed, Method::DnsTxt).await;
        issued.map_err(fail)?.map_err(fail)?;
        on_site(
            &mut owner,
            "UPDATE nv_asset_site_challenges SET reads = 20, answered_reads = 20, last_read_at = now()
              WHERE asset_id = $1::uuid AND consumed_at IS NULL",
            &claimed,
        )
        .await?;
    }
    assert_eq!(reserve(&store, &a, &site).await.map_err(fail)?.err(), limit);
    let asked = admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'I').await;
    assert!(asked.map_err(fail)?.is_ok(), "monitoring is counted apart");
    assert_eq!(
        record(&store, 'I', Observed::Unavailable)
            .await
            .map_err(fail)?,
        Ok(())
    );

    // Another workspace that proved it makes up the hour's checks.
    reads(
        &mut owner,
        &other,
        MAX_HOURLY_READS_OF_ANY_NAME - 1,
        "59 minutes",
    )
    .await?;
    let asked = admit(&store, &a, &site, Class::SecurityHeaders, DOMAIN, 'E').await;
    assert_eq!(asked.map_err(fail)?.err(), limit);
    let owed = due(&store).await?;
    assert_eq!(
        admit_due(&store, owed.first().ok_or("one is owed")?, 'F').await?,
        limit
    );
    on_site(
        &mut owner,
        "UPDATE nv_asset_site_observations SET admitted_at = admitted_at - interval '2 minutes' WHERE asset_id = $1::uuid",
        &other,
    )
    .await?;
    let asked = admit(&store, &a, &site, Class::SecurityHeaders, DOMAIN, 'G').await;
    assert!(
        asked.map_err(fail)?.is_ok(),
        "an hour on, it may be read again"
    );

    // The workspace's own day, spent on another of its sites.
    let spare = register(&store, &a, &a.workspace, "spare.org", Policy::Customer).await;
    let spare = spare.map_err(fail)?.map_err(fail)?.asset_id;
    on_site(
        &mut owner,
        "UPDATE nv_asset_sites SET state = 'verified', verified_method = 'dns_txt', verified_at = now(), proven_at = now(),
                verified_until = now() + interval '7 days' WHERE asset_id = $1::uuid",
        &spare,
    )
    .await?;
    approve(&store, &a, &spare, &TERMS).await?;
    let before = due(&store).await?.len();
    reads(&mut owner, &spare, MAX_DAILY_OBSERVATIONS - 2, "3 hours").await?;
    age(&mut owner, 'I', "2 hours").await?;
    let asked = admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'H').await;
    assert_eq!(asked.map_err(fail)?.err(), limit);
    assert_eq!(
        (before, due(&store).await?.len()),
        (0, 0),
        "a workspace whose day is over is owed nothing"
    );

    owner.close().await?;
    scratch.drop().await
}

/// A deployment under an approval of so many reads a day makes no more, three
/// in ten of them for proofs; and what may not be read is not listed, so it
/// takes no other's place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approvals_day_and_names_hold_before_anything_is_read() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let (a, b) = (account(&mut owner).await?, account(&mut owner).await?);
    let site = verified(&store, &a, 'B').await?;
    let other = verified(&store, &b, 'C').await?;
    let every = Terms {
        classes: ALL.classes,
        ..ON_ITS_OWN
    };
    approve(&store, &a, &site, &every).await?;
    approve(&store, &b, &other, &every).await?;
    assert!(
        audit(&mut owner, &a.workspace)
            .await?
            .contains(&("allow".to_owned(), "site_schedule_approved".to_owned()))
    );

    // Two proofs were made: of ten reads a day a third is left, and seven checks.
    let ten = store.clone().reading_at_most(10);
    let five = store.clone().reading_at_most(5);
    issue(&store, &a, &site, 'D', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let limit = Err(Refused::Site(Refusal::ReadLimit));
    assert_eq!(reserve(&five, &a, &site).await.map_err(fail)?, limit);
    assert!(reserve(&ten, &a, &site).await.map_err(fail)?.is_ok());
    // An email policy is two reads: of five in a day three are for checks.
    let asked = admit(&five, &a, &site, Class::DnsEmailPolicy, DOMAIN, 'E').await;
    assert!(asked.map_err(fail)?.is_ok());
    let asked = admit(&five, &a, &site, Class::TlsCertificate, DOMAIN, 'F').await;
    assert!(asked.map_err(fail)?.is_ok());
    let asked = admit(&five, &b, &other, Class::TlsCertificate, DOMAIN, 'G').await;
    assert_eq!(asked.map_err(fail)?.err(), limit.clone().err());
    // A look for a proof is counted as all a day can hold: three and four are the seven of ten.
    on_site(
        &mut owner,
        "UPDATE nv_asset_sites SET renewal_tried_at = now() - interval '2 hours' WHERE asset_id = $1::uuid",
        &other,
    )
    .await?;
    let asked = admit(&ten, &b, &other, Class::TlsCertificate, DOMAIN, 'H').await;
    assert_eq!(asked.map_err(fail)?.err(), limit.err());

    // The workspace read least comes first; and only what may be read is listed.
    let owed = due(&store).await?;
    assert_eq!(
        owed.iter()
            .map(|one| one.workspace_id == b.workspace)
            .collect::<Vec<_>>(),
        [true, true, true, false]
    );
    let only = [(DOMAIN.to_owned(), Class::SecurityHeaders)];
    let listed = store.due_observations(1, Some(&only)).await;
    let listed = listed.map_err(fail)?.map_err(fail)?;
    assert_eq!(
        listed.first().map(|one| one.class),
        Some(Class::SecurityHeaders)
    );
    let elsewhere = [("other.org".to_owned(), Class::SecurityHeaders)];
    for none in [&elsewhere[..], &[]] {
        let listed = store.due_observations(10, Some(none)).await;
        assert_eq!(listed.map_err(fail)?, Ok(vec![]));
    }
    on_site(
        &mut owner,
        "UPDATE nv_asset_sites SET verified_until = now() + interval '1 day', renewal_tried_at = NULL WHERE asset_id = $1::uuid",
        &site,
    )
    .await?;
    for (names, count) in [(vec![DOMAIN.to_owned()], 1), (vec![], 0)] {
        let listed = store.renewals_due(10, Some(&names)).await;
        assert_eq!(listed.map_err(fail)?.map_err(fail)?.len(), count);
    }

    owner.close().await?;
    scratch.drop().await
}

/// A workspace's reads under way are bounded together, for proofs and under
/// policies alike, and so are its changes of a day; neither bound ever keeps
/// it from revoking or removing.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workspaces_reads_and_changes_are_bounded() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let a = account(&mut owner).await?;
    let b = account(&mut owner).await?;
    let w = a.workspace.as_str();
    let site = verified(&store, &a, 'B').await?;
    approve(&store, &a, &site, &ON_ITS_OWN).await?;
    let mut names = Vec::new();
    for (name, seed) in [("one.org", 'C'), ("two.org", 'D'), ("three.org", 'E')] {
        let added = register(&store, &a, w, name, Policy::Customer)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        issue(&store, &a, &added.asset_id, seed, Method::DnsTxt)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        names.push(added.asset_id);
    }
    let [one, two, three] = names.as_slice() else {
        return Err("three names".into());
    };
    reserved(&store, &a, one).await?;
    reserved(&store, &a, two).await?;
    admit(&store, &a, &site, Class::TlsCertificate, DOMAIN, 'F')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let full = Refused::Site(Refusal::ReadsUnderWay);
    assert_eq!(reserve(&store, &a, three).await.map_err(fail)?, Err(full));
    assert_eq!(
        admit(&store, &a, &site, Class::SecurityHeaders, DOMAIN, 'G')
            .await
            .map_err(fail)?
            .err(),
        Some(full)
    );
    // A look for a proof waits its turn too, though nobody asked for it.
    on_site(
        &mut owner,
        "UPDATE nv_asset_sites SET proven_at = now() - interval '6 days', verified_at = now() - interval '6 days',
                verified_until = now() + interval '1 day' WHERE asset_id = $1::uuid",
        &site,
    )
    .await?;
    let ending = store.renewals_due(10, None).await;
    let ending = ending.map_err(fail)?.map_err(fail)?;
    let look = store
        .reserve_renewal(ending.first().ok_or("it ends soon")?, CORRELATION)
        .await;
    assert_eq!(look.map_err(fail)?.err(), Some(full));
    let elsewhere = verified(&store, &b, 'H').await?;
    assert!(!elsewhere.is_empty(), "another workspace has its own");
    record(&store, 'F', Observed::Unavailable)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(reserved(&store, &a, three).await?.read, 1, "one ended");

    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, actor_principal_id)
         SELECT gen_random_uuid(), $1::uuid, now() - interval '1 hour', 'site', 'record', 'site_registered', 'test:day', $2::uuid
           FROM generate_series(1, $3)",
    )
    .bind(w)
    .bind(&a.principal)
    .bind(MAX_DAILY_CHANGES)
    .execute(&mut owner)
    .await?;
    let spent = Some(Refused::Site(Refusal::DailyLimit));
    assert_eq!(
        register(&store, &a, w, "four.org", Policy::Customer)
            .await
            .map_err(fail)?
            .err(),
        spent
    );
    assert_eq!(
        issue(&store, &a, one, 'I', Method::DnsTxt)
            .await
            .map_err(fail)?
            .err(),
        spent
    );
    assert_eq!(
        store
            .approve_policy(&a.principal, w, &site, &TERMS, CORRELATION)
            .await
            .map_err(fail)?
            .err(),
        spent
    );
    assert!(
        view(&store, &a, &site).await?.policy.is_some(),
        "the policy it would have replaced stands"
    );
    store
        .revoke_policy(&a.principal, w, &site, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    store
        .remove_site(&a.principal, w, one, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;

    owner.close().await?;
    scratch.drop().await
}
