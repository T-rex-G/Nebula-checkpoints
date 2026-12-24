//! Site authority under concurrent change, against a real PostgreSQL (mission
//! A1 and A2, 050): an owner's change that waited reads the owner's standing
//! again before it commits; a step of the plane's own waits for a suspension
//! that wrote first, and refuses; and every expiry is judged by the clock as
//! it is once the last lock is held. Every row is synthetic.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::time::Duration;

use nv_authority::site::{
    Answer, Class, Denial, Evidence, Instructions, MAX_DAILY_CHANGES, Method, Policy, Refusal,
    SiteKind, Terms, Verdict,
};
use nv_authority_pg::assets::{AssetStore, Outcome as Stored, Refused};
use nv_authority_pg::sites::{Observed, OpenChallenge, Reservation, Ticket};
use sqlx::Connection;
use sqlx::postgres::PgConnection;

mod common;

use common::{
    ASSET_WRITES, Account, Failure, Outcome, PATIENT, Scratch, account, at_least_waiting,
    someone_waits,
};

const CORRELATION: &str = "test:site-race";
const DOMAIN: &str = "example.com";
const TERMS: Terms<'static> = Terms {
    classes: &[Class::TlsCertificate, Class::SecurityHeaders],
    interval_seconds: 3600,
    daily_budget: 2,
    lifetime_seconds: 86_400,
    scheduled: false,
};
/// What ends an owner's authority, for the principal `$1`.
const ENDINGS: [&str; 2] = [
    "UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid",
    "DELETE FROM nv_account_workspace_members WHERE principal_id = $1::uuid",
];

fn fail<E: std::fmt::Debug>(error: E) -> Failure {
    format!("{error:?}").into()
}

/// A token of the one shape the store accepts, different on every call.
fn token() -> String {
    format!("{:A<43}", common::unique())
        .chars()
        .take(43)
        .collect()
}

async fn writer(scratch: &mut Scratch) -> Result<AssetStore, Failure> {
    let address = scratch.role(&ASSET_WRITES).await?;
    let store = AssetStore::connect_lazy_in(&address, "public", PATIENT).map_err(fail)?;
    store.verify_role().await.map_err(fail)?;
    Ok(store)
}

async fn someone(scratch: &Scratch) -> Result<Account, Failure> {
    let mut owner = scratch.owner().await?;
    let who = account(&mut owner).await?;
    owner.close().await?;
    Ok(who)
}

/// Registers [`DOMAIN`] for `who`: its asset id.
async fn registered(store: &AssetStore, who: &Account) -> Result<String, Failure> {
    Ok(store
        .register_site(
            &who.principal,
            &who.workspace,
            SiteKind::Domain,
            DOMAIN,
            Policy::Customer,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .asset_id)
}

/// Issues a DNS challenge for `asset` and reserves its first read: what
/// settles it, and the evidence that proves it.
async fn challenged(
    store: &AssetStore,
    who: &Account,
    asset: &str,
) -> Result<(OpenChallenge, Evidence), Failure> {
    let issued = store
        .issue_challenge(
            &who.principal,
            &who.workspace,
            asset,
            Method::DnsTxt,
            &token(),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let Instructions::DnsTxt { name, value } = issued.instructions else {
        return Err("a DNS challenge".into());
    };
    let evidence = Evidence {
        method: Method::DnsTxt,
        location: name,
        answer: Answer::Found(vec![value.into_bytes()]),
    };
    let reserved = store
        .reserve_verification(&who.principal, &who.workspace, asset, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let Reservation::Read(open) = reserved else {
        return Err(format!("a read, not {reserved:?}").into());
    };
    Ok((open, evidence))
}

async fn settle(store: &AssetStore, open: &OpenChallenge, evidence: &Evidence) -> Stored<Verdict> {
    store
        .verify_site(&open.challenge_id, open.read, evidence, CORRELATION)
        .await
}

/// Proves `asset` and approves [`TERMS`] for it.
async fn monitored(store: &AssetStore, who: &Account, asset: &str) -> Outcome {
    let (challenge, evidence) = challenged(store, who, asset).await?;
    assert_eq!(
        settle(store, &challenge, &evidence).await.map_err(fail)?,
        Ok(Verdict::Verified)
    );
    store
        .approve_policy(&who.principal, &who.workspace, asset, &TERMS, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    Ok(())
}

async fn admit(store: &AssetStore, who: &Account, asset: &str, ticket: &str) -> Stored<Ticket> {
    store
        .admit_observation(
            &who.principal,
            &who.workspace,
            asset,
            Class::TlsCertificate,
            DOMAIN,
            ticket,
            CORRELATION,
        )
        .await
}

/// A connection of the owner's in a transaction that ran `statement` for `id`.
async fn holding(
    scratch: &Scratch,
    statement: &'static str,
    id: &str,
) -> Result<PgConnection, Failure> {
    let mut owner = scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query(statement).bind(id).execute(&mut owner).await?;
    Ok(owner)
}

async fn commit(mut held: PgConnection) -> Outcome {
    sqlx::raw_sql("COMMIT").execute(&mut held).await?;
    held.close().await?;
    Ok(())
}

async fn count(scratch: &Scratch, query: &'static str, id: &str) -> Result<i64, Failure> {
    let mut owner = scratch.owner().await?;
    let found = sqlx::query_scalar(query)
        .bind(id)
        .fetch_one(&mut owner)
        .await?;
    owner.close().await?;
    Ok(found)
}

const LOCK_SITE: &str = "SELECT 1 FROM nv_asset_sites WHERE asset_id = $1::uuid FOR UPDATE";

/// Each of an owner's site changes, held at a lock while the owner is
/// suspended or removed: none commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_site_change_that_waited_reads_the_owner_again() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut kept = Vec::new();
    for ending in ENDINGS {
        for change in ["issue", "approve", "revoke", "remove", "register"] {
            let who = someone(&scratch).await?;
            let asset = registered(&store, &who).await?;
            monitored(&store, &who, &asset).await?;
            let rows = "SELECT count(*) FROM nv_asset_audit WHERE workspace_id = $1::uuid";
            let before = count(&scratch, rows, &who.workspace).await?;

            let held = if change == "register" {
                holding(
                    &scratch,
                    "SELECT pg_advisory_xact_lock(hashtext('nv.site-registration'), hashtext($1))",
                    &who.workspace,
                )
                .await?
            } else {
                holding(&scratch, LOCK_SITE, &asset).await?
            };
            let changing = {
                let (store, who, asset) = (store.clone(), who.clone(), asset.clone());
                tokio::spawn(async move {
                    let (p, w) = (who.principal.as_str(), who.workspace.as_str());
                    match change {
                        "issue" => store
                            .issue_challenge(p, w, &asset, Method::DnsTxt, &token(), CORRELATION)
                            .await
                            .map(|done| done.map(|_| ())),
                        "approve" => store
                            .approve_policy(p, w, &asset, &TERMS, CORRELATION)
                            .await
                            .map(|done| done.map(|_| ())),
                        "revoke" => store
                            .revoke_policy(p, w, &asset, CORRELATION)
                            .await
                            .map(|done| done.map(|_| ())),
                        "remove" => store.remove_site(p, w, &asset, CORRELATION).await,
                        _ => store
                            .register_site(
                                p,
                                w,
                                SiteKind::Domain,
                                "example.org",
                                Policy::Customer,
                                CORRELATION,
                            )
                            .await
                            .map(|done| done.map(|_| ())),
                    }
                })
            };
            assert!(someone_waits(&scratch).await?, "{change} waits");
            commit(holding(&scratch, ending, &who.principal).await?).await?;
            commit(held).await?;
            let answer = changing.await.map_err(fail)?;
            let left = count(&scratch, rows, &who.workspace).await?;
            // Row-level security refuses a write once the membership is gone,
            // which the store answers as no answer; a suspended owner is still
            // a member, so only the store's own reading refuses that one.
            let removed = ending.starts_with("DELETE") && answer.is_err();
            if (answer != Ok(Err(Refused::NotOwner)) && !removed) || left != before {
                kept.push(format!("{change} after {ending}: {answer:?}"));
            }
        }
    }
    assert!(kept.is_empty(), "committed for a former owner: {kept:#?}");
    scratch.drop().await
}

/// Two changes of one workspace made at once, on two of its sites, do not both find the last place of its day.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_change_of_a_day_is_made_once() -> Outcome {
    const CHANGES: &str = "SELECT count(*) FROM nv_asset_audit WHERE workspace_id = $1::uuid
            AND reason IN ('site_registered', 'site_challenge_issued', 'site_policy_approved')";
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let who = someone(&scratch).await?;
    let (p, w) = (who.principal.as_str(), who.workspace.as_str());
    let mut sites = Vec::new();
    for name in ["one.org", "two.org"] {
        let added =
            store.register_site(p, w, SiteKind::Domain, name, Policy::Customer, CORRELATION);
        let asset = added.await.map_err(fail)?.map_err(fail)?.asset_id;
        challenged(&store, &who, &asset).await?;
        sites.push(asset);
    }
    let made = count(&scratch, CHANGES, w).await?;
    let mut owner = scratch.owner().await?;
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, actor_principal_id)
         SELECT gen_random_uuid(), $1::uuid, now() - interval '1 hour', 'site', 'record', 'site_registered', 'test:day', $2::uuid
           FROM generate_series(1, $3)",
    )
    .bind(w)
    .bind(p)
    .bind(MAX_DAILY_CHANGES - 1 - made)
    .execute(&mut owner)
    .await?;
    owner.close().await?;

    // Held where each has counted the day already and has not written yet.
    let held = holding(
        &scratch,
        "SELECT 1 FROM nv_asset_site_challenges WHERE workspace_id = $1::uuid FOR UPDATE",
        w,
    )
    .await?;
    let asking: Vec<_> = sites
        .into_iter()
        .map(|asset| {
            let (store, who) = (store.clone(), who.clone());
            tokio::spawn(async move {
                store
                    .issue_challenge(
                        &who.principal,
                        &who.workspace,
                        &asset,
                        Method::DnsTxt,
                        &token(),
                        CORRELATION,
                    )
                    .await
                    .map(|done| done.map(|_| ()))
            })
        })
        .collect();
    assert!(at_least_waiting(&scratch, 2).await?, "both wait");
    commit(held).await?;
    let mut answers = Vec::new();
    for one in asking {
        answers.push(one.await.map_err(fail)?.map_err(fail)?);
    }
    answers.sort_by_key(Result::is_err);
    assert_eq!(
        answers,
        [Ok(()), Err(Refused::Site(Refusal::DailyLimit))],
        "one place was left"
    );
    assert_eq!(count(&scratch, CHANGES, w).await?, MAX_DAILY_CHANGES);
    scratch.drop().await
}

/// The plane's own steps wait for a suspension or a removal that wrote first,
/// then refuse, audited with who asked; nothing is admitted, proven or kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_waits_for_an_ending_that_wrote_first() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    for ending in ENDINGS {
        for step in ["settle", "admit", "record"] {
            let who = someone(&scratch).await?;
            let asset = registered(&store, &who).await?;
            let ticket = token();
            let mut challenge = None;
            if step == "settle" {
                challenge = Some(challenged(&store, &who, &asset).await?);
            } else {
                monitored(&store, &who, &asset).await?;
            }
            if step == "record" {
                admit(&store, &who, &asset, &ticket)
                    .await
                    .map_err(fail)?
                    .map_err(fail)?;
            }
            let held = holding(&scratch, ending, &who.principal).await?;
            let stepping = {
                let (store, who, asset) = (store.clone(), who.clone(), asset.clone());
                tokio::spawn(async move {
                    match (step, challenge) {
                        ("settle", Some((id, evidence))) => settle(&store, &id, &evidence)
                            .await
                            .map(|done| done.map(|verdict| format!("{verdict:?}"))),
                        ("admit", _) => admit(&store, &who, &asset, &ticket)
                            .await
                            .map(|done| done.map(|ticket| format!("{ticket:?}"))),
                        _ => store
                            .record_observation(
                                &ticket,
                                &Observed::Recorded(serde_json::json!({ "subject": "CN=x" })),
                                CORRELATION,
                            )
                            .await
                            .map(|done| done.map(|()| "kept".to_owned())),
                    }
                })
            };
            assert!(someone_waits(&scratch).await?, "{step} waits for: {ending}");
            commit(held).await?;
            assert_eq!(
                stepping.await.map_err(fail)?.map_err(fail)?,
                Err(Refused::NotOwner),
                "{step} after: {ending}"
            );
            let wrong = match step {
                "settle" => {
                    "SELECT count(*) FROM nv_asset_sites WHERE asset_id = $1::uuid AND state <> 'pending'"
                }
                "admit" => {
                    "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid"
                }
                _ => {
                    "SELECT count(*) FROM nv_asset_site_observations WHERE asset_id = $1::uuid AND (state <> 'stale' OR result IS NOT NULL)"
                }
            };
            assert_eq!(count(&scratch, wrong, &asset).await?, 0, "{step}: {ending}");
            assert_eq!(
                count(
                    &scratch,
                    "SELECT count(*) FROM nv_asset_audit WHERE actor_principal_id = $1::uuid AND decision = 'deny' AND reason LIKE '%\\_not\\_owner'",
                    &who.principal
                )
                .await?,
                1,
                "{step}: the refusal names who asked"
            );
        }
    }
    scratch.drop().await
}

/// An expiry that passes while a step waits for the site is read by it: the
/// clock is the database's once the lock is held, never the transaction's start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expiry_passed_while_waiting_is_read() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let soon_proof = "UPDATE nv_asset_sites SET verified_until = clock_timestamp() + interval '1 second' WHERE asset_id = $1::uuid";
    let cases = [
        (
            "settle",
            "UPDATE nv_asset_site_challenges SET expires_at = clock_timestamp() + interval '1 second' WHERE asset_id = $1::uuid AND consumed_at IS NULL",
        ),
        ("approve", soon_proof),
        ("admit under a proof", soon_proof),
        (
            "admit under a policy",
            "UPDATE nv_asset_site_policies SET expires_at = clock_timestamp() + interval '1 second' WHERE asset_id = $1::uuid AND revoked_at IS NULL",
        ),
    ];
    let mut wrong = Vec::new();
    for (step, soon) in cases {
        let who = someone(&scratch).await?;
        let asset = registered(&store, &who).await?;
        monitored(&store, &who, &asset).await?;
        // One clock for one write: a proof is exactly its seven days.
        assert_eq!(
            count(
                &scratch,
                "SELECT count(*) FROM nv_asset_sites WHERE asset_id = $1::uuid AND verified_until = verified_at + interval '7 days'",
                &asset
            )
            .await?,
            1
        );
        let (challenge, evidence) = challenged(&store, &who, &asset).await?;
        commit(holding(&scratch, soon, &asset).await?).await?;
        let held = holding(&scratch, LOCK_SITE, &asset).await?;
        let stepping = {
            let (store, who, asset) = (store.clone(), who.clone(), asset.clone());
            tokio::spawn(async move {
                match step {
                    "settle" => settle(&store, &challenge, &evidence)
                        .await
                        .map(|done| done.map(|verdict| format!("{verdict:?}"))),
                    "approve" => store
                        .approve_policy(&who.principal, &who.workspace, &asset, &TERMS, CORRELATION)
                        .await
                        .map(|done| done.map(|_| "approved".to_owned())),
                    _ => admit(&store, &who, &asset, &token())
                        .await
                        .map(|done| done.map(|_| "admitted".to_owned())),
                }
            })
        };
        assert!(someone_waits(&scratch).await?, "{step} waits");
        tokio::time::sleep(Duration::from_millis(1200)).await;
        commit(held).await?;
        let wanted = match step {
            "settle" => Ok("Expired".to_owned()),
            "approve" => Err(Refused::Site(Refusal::NotVerified)),
            "admit under a proof" => Err(Refused::Site(Refusal::Denied(Denial::ProofExpired))),
            _ => Err(Refused::Site(Refusal::Denied(Denial::PolicyExpired))),
        };
        let answer = stepping.await.map_err(fail)?.map_err(fail)?;
        if answer != wanted {
            wrong.push(format!("{step}: {answer:?}, not {wanted:?}"));
        }
    }
    assert!(wrong.is_empty(), "judged on an old clock: {wrong:#?}");
    scratch.drop().await
}
