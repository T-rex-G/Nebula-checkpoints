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
    Answer, Class, Denial, Evidence, Instructions, Method, Policy, Refusal, SiteKind,
    TargetRefusal, Terms, Verdict, token_digest,
};
use nv_authority_pg::Limits;
use nv_authority_pg::assets::{AssetStore, Outcome as Stored, Refused};
use nv_authority_pg::sites::{Issued, Observed, OpenChallenge, SiteView, Ticket};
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
    workspace: &str,
    asset: &str,
    class: Class,
    target: &str,
    seed: char,
) -> Stored<Ticket> {
    store
        .admit_observation(workspace, asset, class, target, &token(seed), CORRELATION)
        .await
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
    let value = value_of(&issued)?;
    let verdict = store
        .verify_site(
            &issued.challenge_id,
            &dns(Answer::Found(vec![value.into_bytes()])),
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert_eq!(verdict, Ok(Verdict::Verified));
    Ok(site.asset_id)
}

/// Monitoring terms: certificates and headers, hourly, twice a day, for a day.
const TERMS: Terms<'static> = Terms {
    classes: &[Class::TlsCertificate, Class::SecurityHeaders],
    interval_seconds: 3600,
    daily_budget: 2,
    lifetime_seconds: 86_400,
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

    assert_eq!(
        store
            .verify_site(&first.challenge_id, &dns(Answer::Absent), CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Verdict::Absent)
    );
    assert_eq!(
        store
            .verify_site(
                &first.challenge_id,
                &dns(Answer::Found(vec![value.clone().into_bytes()])),
                CORRELATION
            )
            .await
            .map_err(fail)?,
        Ok(Verdict::Consumed),
        "a challenge answers once: the right record after it is a replay"
    );

    // A newer challenge supersedes an open one.
    let second = issue(&store, &a, asset, 'C', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let third = issue(&store, &a, asset, 'D', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .verify_site(
                &second.challenge_id,
                &dns(Answer::Found(vec![value_of(&second)?.into_bytes()])),
                CORRELATION
            )
            .await
            .map_err(fail)?,
        Ok(Verdict::Consumed)
    );
    assert_eq!(
        store
            .verify_site(&third.challenge_id, &dns(Answer::Unavailable), CORRELATION)
            .await
            .map_err(fail)?,
        Ok(Verdict::Unavailable),
        "an unanswered lookup never verifies"
    );
    let pending = store
        .site(&a.principal, &a.workspace, asset)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!((pending.state.as_str(), pending.epoch), ("pending", 1));

    // Another token in the record is a mismatch.
    let fourth = issue(&store, &a, asset, 'E', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let forged = format!("nv1={}.{}", fourth.challenge_id, token('Z'));
    assert_eq!(
        store
            .verify_site(
                &fourth.challenge_id,
                &dns(Answer::Found(vec![forged.into_bytes()])),
                CORRELATION
            )
            .await
            .map_err(fail)?,
        Ok(Verdict::Mismatch)
    );

    // An expired challenge proves nothing, even with the right record.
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
    assert_eq!(
        store
            .verify_site(
                &fifth.challenge_id,
                &dns(Answer::Found(vec![value_of(&fifth)?.into_bytes()])),
                CORRELATION
            )
            .await
            .map_err(fail)?,
        Ok(Verdict::Expired)
    );

    // The right record, beside others, for an open challenge: verified for seven days.
    let sixth = issue(&store, &a, asset, 'G', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let records = vec![b"v=spf1 -all".to_vec(), value_of(&sixth)?.into_bytes()];
    assert_eq!(
        store
            .verify_site(
                &sixth.challenge_id,
                &dns(Answer::Found(records)),
                CORRELATION
            )
            .await
            .map_err(fail)?,
        Ok(Verdict::Verified)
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
    let lasts: bool = sqlx::query_scalar("SELECT verified_until - verified_at = interval '7 days' FROM nv_asset_sites WHERE asset_id = $1::uuid")
        .bind(asset)
        .fetch_one(&mut owner)
        .await?;
    assert!(lasts, "a proof is good for seven days");
    assert_eq!(
        store
            .verify_site(NEVER_ISSUED, &dns(Answer::Absent), CORRELATION)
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
            w,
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
        admit(&store, w, &site, Class::DnsEmailPolicy, DOMAIN, 'F')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::ClassNotAllowed)))
    );
    let ticket = admit(&store, w, &site, Class::TlsCertificate, DOMAIN, 'F')
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!((ticket.epoch, ticket.target.as_str()), (2, DOMAIN));
    assert_eq!(
        admit(&store, w, &site, Class::SecurityHeaders, DOMAIN, 'F')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::TicketUsed)),
        "a ticket is used once"
    );
    assert_eq!(
        admit(&store, w, &site, Class::TlsCertificate, DOMAIN, 'G')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::TooSoon))),
        "the same class again within the interval"
    );
    assert!(
        admit(&store, w, &site, Class::SecurityHeaders, DOMAIN, 'H')
            .await
            .map_err(fail)?
            .is_ok(),
        "another class is its own interval"
    );
    sqlx::query("UPDATE nv_asset_site_observations SET admitted_at = now() - interval '2 hours' WHERE asset_id = $1::uuid")
        .bind(&site)
        .execute(&mut owner)
        .await?;
    assert_eq!(
        admit(&store, w, &site, Class::TlsCertificate, DOMAIN, 'I')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::BudgetSpent))),
        "two a day, whatever the classes"
    );

    // A result is recorded once, as a bounded object.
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
    admit(&store, w, &site, Class::TlsCertificate, DOMAIN, 'H')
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
        admit(&store, w, &site, Class::TlsCertificate, DOMAIN, 'J')
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Site(Refusal::Denied(Denial::NoPolicy))),
        "no policy, no admission"
    );
    assert_eq!(
        store
            .revoke_policy(&a.principal, w, &site, CORRELATION)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::Unknown),
        "nothing left to revoke"
    );

    // A proof past its seven days stops admission and reads as expired.
    store
        .approve_policy(&a.principal, w, &site, &TERMS, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    sqlx::query(
        "UPDATE nv_asset_sites SET verified_at = now() - interval '8 days', verified_until = now() - interval '1 day' WHERE asset_id = $1::uuid",
    )
    .bind(&site)
    .execute(&mut owner)
    .await?;
    assert_eq!(
        admit(&store, w, &site, Class::TlsCertificate, DOMAIN, 'K')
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
        admit(&store, w, &site, Class::TlsCertificate, DOMAIN, 'L')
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
async fn the_open_challenge_is_named_to_the_owner_only() -> Outcome {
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
    let open = |principal: &str, workspace: &str, asset: &str| {
        let (principal, workspace, asset) =
            (principal.to_owned(), workspace.to_owned(), asset.to_owned());
        let store = store.clone();
        async move { store.open_challenge(&principal, &workspace, &asset).await }
    };

    assert_eq!(
        open(&a.principal, &a.workspace, asset)
            .await
            .map_err(fail)?,
        Ok(None),
        "none issued"
    );
    let file = issue(&store, &a, asset, 'F', Method::HttpsWellKnown)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let before = audit_rows(&mut owner).await?;
    assert_eq!(
        open(&a.principal, &a.workspace, asset)
            .await
            .map_err(fail)?,
        Ok(Some(OpenChallenge {
            challenge_id: file.challenge_id.clone(),
            method: Method::HttpsWellKnown,
            target: HOST.to_owned(),
        }))
    );
    assert_eq!(
        audit_rows(&mut owner).await?,
        before,
        "reading it audits nothing"
    );

    // A new challenge supersedes the open one: only the newest is named.
    let record = issue(&store, &a, asset, 'G', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_ne!(record.challenge_id, file.challenge_id);
    assert_eq!(
        open(&a.principal, &a.workspace, asset)
            .await
            .map_err(fail)?,
        Ok(Some(OpenChallenge {
            challenge_id: record.challenge_id.clone(),
            method: Method::DnsTxt,
            target: HOST.to_owned(),
        }))
    );

    // Read back once, whatever it showed, it is consumed: none is open.
    let verdict = store
        .verify_site(
            &record.challenge_id,
            &Evidence {
                method: Method::DnsTxt,
                location: format!("_nebulavisory-challenge.{HOST}"),
                answer: Answer::Absent,
            },
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert!(verdict.is_ok_and(|verdict| verdict != Verdict::Verified));
    assert_eq!(
        open(&a.principal, &a.workspace, asset)
            .await
            .map_err(fail)?,
        Ok(None),
        "consumed"
    );

    // Another workspace's owner, or a non-member, learns nothing of it.
    issue(&store, &a, asset, 'H', Method::DnsTxt)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        open(&b.principal, &b.workspace, asset)
            .await
            .map_err(fail)?,
        Err(Refused::Unknown)
    );
    assert_eq!(
        open(&b.principal, &a.workspace, asset)
            .await
            .map_err(fail)?,
        Err(Refused::NotOwner)
    );
    assert_eq!(
        open(&a.principal, &a.workspace, NEVER_ISSUED)
            .await
            .map_err(fail)?,
        Err(Refused::Unknown),
        "no such site"
    );

    // A removed site has no open challenge to name.
    assert!(
        store
            .remove_site(&a.principal, &a.workspace, asset, CORRELATION)
            .await
            .map_err(fail)?
            .is_ok()
    );
    assert_eq!(
        open(&a.principal, &a.workspace, asset)
            .await
            .map_err(fail)?,
        Err(Refused::Unknown)
    );

    owner.close().await?;
    scratch.drop().await
}
