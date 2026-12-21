//! A workspace's sites (NX-6 continuation, mission §6, migration 048): the
//! domains and hosts it registers with no provider, the challenges that prove
//! control of one, the monitoring policy its owner approves, and the
//! observations admitted under that policy.
//!
//! The decisions are `nv_authority::site`'s; this module reads the facts they
//! rest on in the transaction that acts on them. Every operation locks the
//! site's row first, so registration, a challenge, a verification, a policy
//! change, a removal, an admission and a recorded result on one site happen
//! one after another: a revocation that commits before an admission is seen
//! by it, and one that commits after it moves the epoch the admission
//! recorded, so its result is refused as stale when it comes back.
//!
//! An owner's operation runs in the owner scope and is held to an active
//! owner of the workspace ([`Scope::Owner`]). A verification, an admission
//! and a recorded result are the plane's own steps (its verification
//! capability and its scheduler), in the system scope: they name the
//! challenge, the site or the ticket they act on, and nothing a browser sent.
//!
//! Every decision is a row of `nv_asset_audit` with the stage `site`, written
//! in the transaction that makes it. A refused verification and a refused
//! admission are kept, with their audit row; a refusal that changes nothing
//! (an unknown or used ticket, a duplicate ticket, a target, method or terms
//! out of bounds) leaves nothing behind.
//!
//! Tokens never reach the database: the plane draws each one from its secure
//! random source (`nv_github::codec::random_value(32)`), the store keeps its
//! SHA-256, and a challenge's token goes back to the owner once, in its
//! instructions.
//!
//! A site as its owner reads it carries the latest recorded observation of
//! each class and the findings they show at the database's `now()`
//! ([`crate::site_findings`], ADR-118): derived on read, never stored. An
//! observation admitted but never recorded (the plane's record failed, or
//! its request was cut) is ended `unavailable` by the next admission on its
//! site once it is [`ABANDONED_SECONDS`] old, and audited as abandoned.

use nv_authority::session::Instant;
use nv_authority::site::{
    self, Admission, Challenge, Class, Evidence, Instructions, LivePolicy, Method, Policy, Refusal,
    SiteKind, SiteState, Terms, Verdict,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::assets::{AssetStore, Outcome, Refused, Scope, audit, micros_of};
use crate::site_findings::{self, SiteFinding, Unjudged};

/// The stage every site decision is audited under.
pub const STAGE: &str = "site";

/// The largest observation result kept, as compact JSON. PostgreSQL's text
/// of a `jsonb` value adds a space after each `:` and `,`, so this leaves
/// room under 048's bound of 16 KiB on that text.
pub const MAX_RESULT_BYTES: usize = 8_192;

/// How old an observation still `admitted` is before the next admission on
/// its site ends it `unavailable`: longer than the plane lets any request run
/// (10 s, the probe's 5 s inside), so none whose request may still record it is ended.
pub const ABANDONED_SECONDS: u32 = 120;

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// The database's clock, in microseconds since the Unix epoch.
const NOW: &str = "(extract(epoch FROM now()) * 1000000)::int8";

/// A site as its workspace's owner reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteView {
    pub asset_id: String,
    /// `domain` or `host`.
    pub kind: String,
    pub target: String,
    /// `pending`, `verified`, `expired` (verified once, the proof past its
    /// seven days) or `removed`.
    pub state: String,
    pub verified_method: Option<String>,
    pub verified_at: Option<String>,
    pub verified_until: Option<String>,
    /// Moves on every verification, policy revocation and removal.
    pub epoch: i64,
    pub registered_at: String,
    /// The policy that is not revoked, if any (it may have expired).
    pub policy: Option<PolicyView>,
    /// The latest recorded observation of each class, by class; none for a
    /// removed site. A proof past its seven days keeps its last facts.
    pub observations: Vec<ObservationView>,
    /// What those observations show now: high first, then by rule.
    pub findings: Vec<SiteFinding>,
    /// What of those observations no rule could judge.
    pub unjudged: Vec<Unjudged>,
    /// The challenge still open, if any: its method and end, never its value.
    pub challenge: Option<OpenView>,
}

/// A challenge still open to be read, as the site's view says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenView {
    /// `dns_txt` or `https_well_known`.
    pub method: String,
    pub expires_at: String,
}

/// The latest recorded observation of one class, as kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationView {
    /// `tls_certificate`, `dns_email_policy` or `security_headers`.
    pub class: String,
    pub observed_at: String,
    /// The bounded object the probe kept.
    pub result: serde_json::Value,
}

/// A site's monitoring policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyView {
    pub policy_id: String,
    pub classes: Vec<String>,
    pub interval_seconds: i32,
    pub daily_budget: i32,
    pub approved_at: String,
    pub expires_at: String,
    pub expired: bool,
}

/// A challenge just issued. Its instructions carry the token, which is kept
/// nowhere: hand them to the owner once and do not log them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub challenge_id: String,
    pub method: Method,
    pub expires_at: String,
    pub instructions: Instructions,
}

/// A site's open challenge: where its verification reads, never its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenChallenge {
    pub challenge_id: String,
    pub method: Method,
    /// The exact target it was issued for.
    pub target: String,
}

/// An observation admitted: what the plane may read, and under which epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    pub observation_id: String,
    pub class: Class,
    /// The site's exact canonical target: the only one the observation may reach.
    pub target: String,
    pub epoch: i64,
}

/// What an admitted observation came back with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observed {
    /// The bounded result, a JSON object of at most [`MAX_RESULT_BYTES`].
    Recorded(serde_json::Value),
    /// Nothing could be read.
    Unavailable,
}

/// The site with its live policy, its open challenge (one at most: 048's
/// partial unique index) and, unless it is removed, the latest recorded
/// observation of each class (a JSON array, or NULL for none), as one row.
const VIEW: &str = "SELECT s.asset_id::text AS asset_id, s.kind, s.target,
       CASE WHEN s.state = 'verified' AND s.verified_until <= now() THEN 'expired' ELSE s.state END AS shown_state,
       s.verified_method,
       to_char(s.verified_at AT TIME ZONE 'UTC', {TIME}) AS verified_at,
       to_char(s.verified_until AT TIME ZONE 'UTC', {TIME}) AS verified_until,
       s.epoch::int8 AS epoch,
       to_char(s.registered_at AT TIME ZONE 'UTC', {TIME}) AS registered_at,
       p.policy_id::text AS policy_id, p.classes, p.interval_seconds, p.daily_budget,
       to_char(p.approved_at AT TIME ZONE 'UTC', {TIME}) AS policy_approved_at,
       to_char(p.expires_at AT TIME ZONE 'UTC', {TIME}) AS policy_expires_at,
       p.expires_at <= now() AS policy_expired,
       h.method AS challenge_method,
       to_char(h.expires_at AT TIME ZONE 'UTC', {TIME}) AS challenge_expires_at,
       latest.observations, {NOW} AS now_micros
  FROM nv_asset_sites s
  LEFT JOIN nv_asset_site_policies p
         ON p.asset_id = s.asset_id AND p.workspace_id = s.workspace_id AND p.revoked_at IS NULL
  LEFT JOIN nv_asset_site_challenges h
         ON h.asset_id = s.asset_id AND h.workspace_id = s.workspace_id AND h.consumed_at IS NULL
            AND h.expires_at > now() AND s.state <> 'removed'
  LEFT JOIN LATERAL (
       SELECT jsonb_agg(jsonb_build_object('class', l.class,
                                           'observedAt', to_char(l.observed_at AT TIME ZONE 'UTC', {TIME}),
                                           'result', l.result) ORDER BY l.class)::text AS observations
         FROM (SELECT DISTINCT ON (o.class) o.class, o.observed_at, o.result
                 FROM nv_asset_site_observations o
                WHERE o.workspace_id = s.workspace_id AND o.asset_id = s.asset_id
                  AND o.state = 'recorded' AND s.state <> 'removed'
                ORDER BY o.class, o.observed_at DESC, o.observation_id) l) latest ON true
 WHERE s.workspace_id = $1::uuid";

fn view_sql(filter: &str) -> String {
    format!(
        "{} {filter}",
        VIEW.replace("{TIME}", TIME).replace("{NOW}", NOW)
    )
}

fn view_of(row: &PgRow) -> Result<SiteView, sqlx::Error> {
    let policy = match row.try_get::<Option<String>, _>("policy_id")? {
        Some(policy_id) => Some(PolicyView {
            policy_id,
            classes: row.try_get("classes")?,
            interval_seconds: row.try_get("interval_seconds")?,
            daily_budget: row.try_get("daily_budget")?,
            approved_at: row.try_get("policy_approved_at")?,
            expires_at: row.try_get("policy_expires_at")?,
            expired: row.try_get("policy_expired")?,
        }),
        None => None,
    };
    let observations: Vec<ObservationView> =
        match row.try_get::<Option<String>, _>("observations")? {
            Some(text) => serde_json::from_str(&text).map_err(|_| decode("an observation"))?,
            None => Vec::new(),
        };
    let target: String = row.try_get("target")?;
    let findings = site_findings::findings(&target, &observations, now_of(row)?);
    let unjudged = site_findings::unjudged(&observations);
    let challenge = match row.try_get::<Option<String>, _>("challenge_method")? {
        Some(method) => Some(OpenView {
            method,
            expires_at: row.try_get("challenge_expires_at")?,
        }),
        None => None,
    };
    Ok(SiteView {
        asset_id: row.try_get("asset_id")?,
        kind: row.try_get("kind")?,
        target,
        state: row.try_get("shown_state")?,
        verified_method: row.try_get("verified_method")?,
        verified_at: row.try_get("verified_at")?,
        verified_until: row.try_get("verified_until")?,
        epoch: row.try_get("epoch")?,
        registered_at: row.try_get("registered_at")?,
        policy,
        observations,
        findings,
        unjudged,
        challenge,
    })
}

async fn read_view(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
) -> Result<SiteView, sqlx::Error> {
    let row = sqlx::query(sqlx::AssertSqlSafe(view_sql("AND s.asset_id = $2::uuid")))
        .bind(workspace)
        .bind(asset)
        .fetch_one(&mut *c)
        .await?;
    view_of(&row)
}

fn decode(what: &str) -> sqlx::Error {
    sqlx::Error::Decode(format!("{what} is one 048 allows").into())
}

/// The site's row, locked, with the database's clock: what every operation on
/// one site reads first. `None` when the workspace has no such site, or (with
/// `live`) only a removed one.
async fn lock_site(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
    live: bool,
) -> Result<Option<PgRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT kind, target, state, epoch,
                (extract(epoch FROM verified_until) * 1000000)::int8 AS until_micros,
                {NOW} AS now_micros
           FROM nv_asset_sites
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND ($3 = false OR state <> 'removed')
            FOR UPDATE"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(live)
    .fetch_optional(&mut *c)
    .await
}

fn state_of(row: &PgRow) -> Result<SiteState, sqlx::Error> {
    SiteState::from_text(&row.try_get::<String, _>("state")?).ok_or_else(|| decode("a site state"))
}

fn now_of(row: &PgRow) -> Result<Instant, sqlx::Error> {
    Ok(Instant::from_micros(row.try_get("now_micros")?))
}

/// A site's policy that is not revoked, as stored.
struct StoredPolicy {
    policy_id: String,
    classes: Vec<Class>,
    interval_seconds: u32,
    daily_budget: u32,
    expires_at: Instant,
}

impl StoredPolicy {
    fn live(&self) -> LivePolicy<'_> {
        LivePolicy {
            classes: &self.classes,
            interval_seconds: self.interval_seconds,
            daily_budget: self.daily_budget,
            expires_at: self.expires_at,
        }
    }
}

/// The site's policy that is not revoked, if any. The site's row is locked
/// already, and every change of a policy locks it first.
async fn live_policy(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
) -> Result<Option<StoredPolicy>, sqlx::Error> {
    let Some(row) = sqlx::query(
        "SELECT policy_id::text, classes, interval_seconds, daily_budget,
                (extract(epoch FROM expires_at) * 1000000)::int8 AS expires_micros
           FROM nv_asset_site_policies
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND revoked_at IS NULL",
    )
    .bind(workspace)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await?
    else {
        return Ok(None);
    };
    let classes = row
        .try_get::<Vec<String>, _>("classes")?
        .iter()
        .map(|text| Class::from_text(text).ok_or_else(|| decode("a class")))
        .collect::<Result<_, _>>()?;
    let unsigned = |column: &str| -> Result<u32, sqlx::Error> {
        u32::try_from(row.try_get::<i32, _>(column)?).map_err(|_| decode("a bound"))
    };
    Ok(Some(StoredPolicy {
        policy_id: row.try_get("policy_id")?,
        classes,
        interval_seconds: unsigned("interval_seconds")?,
        daily_budget: unsigned("daily_budget")?,
        expires_at: Instant::from_micros(row.try_get("expires_micros")?),
    }))
}

/// Revokes the site's policy that is not revoked yet, if any, for `by`, and
/// moves the site's epoch so nothing admitted under it is recorded. The
/// site's row is locked already. Returns whether there was one.
async fn end_policy(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asset: &str,
    by: &str,
    correlation: &str,
) -> Result<bool, sqlx::Error> {
    let ended = sqlx::query(
        "UPDATE nv_asset_site_policies SET revoked_at = now(), revoked_by = $3::uuid
          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND revoked_at IS NULL",
    )
    .bind(workspace)
    .bind(asset)
    .bind(by)
    .execute(&mut *c)
    .await?
    .rows_affected()
        > 0;
    if ended {
        sqlx::query(
            "UPDATE nv_asset_sites SET epoch = epoch + 1 WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
        )
        .bind(workspace)
        .bind(asset)
        .execute(&mut *c)
        .await?;
        audit(
            c,
            Some(workspace),
            STAGE,
            "record",
            "site_policy_revoked",
            correlation,
            Some(by),
            None,
            Some(asset),
        )
        .await?;
    }
    Ok(ended)
}

impl AssetStore {
    /// Registers a site for an owner: `target` as [`site::canonical`] gives
    /// it under the deployment's `policy`, pending until a challenge proves
    /// control. A workspace has one live site per target, and
    /// [`site::MAX_LIVE_SITES`] in all.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn register_site(
        &self,
        principal: &str,
        workspace: &str,
        kind: SiteKind,
        target: &str,
        policy: Policy,
        correlation: &str,
    ) -> Outcome<SiteView> {
        let name = match site::canonical(target, policy) {
            Ok(name) => name,
            Err(refusal) => return Ok(Err(Refused::Site(Refusal::Target(refusal)))),
        };
        let (p, w, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                // One workspace's registrations follow one another from here,
                // so two at once cannot both find room under the bound.
                sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.site-registration'), hashtext($1))")
                    .bind(&w)
                    .execute(&mut *c)
                    .await?;
                let (live, held): (i64, bool) = sqlx::query_as(
                    "SELECT count(*), COALESCE(bool_or(target = $2), false)
                       FROM nv_asset_sites WHERE workspace_id = $1::uuid AND state <> 'removed'",
                )
                .bind(&w)
                .bind(&name)
                .fetch_one(&mut *c)
                .await?;
                if held {
                    return Ok(Err(Refused::Site(Refusal::Exists)));
                }
                if live >= site::MAX_LIVE_SITES {
                    return Ok(Err(Refused::Site(Refusal::Limit)));
                }
                let inserted: Option<String> = sqlx::query_scalar(
                    "INSERT INTO nv_asset_sites(asset_id, workspace_id, kind, target, state, registered_by)
                     VALUES (gen_random_uuid(), $1::uuid, $2, $3, 'pending', $4::uuid)
                     ON CONFLICT DO NOTHING
                     RETURNING asset_id::text",
                )
                .bind(&w)
                .bind(kind.as_str())
                .bind(&name)
                .bind(&p)
                .fetch_optional(&mut *c)
                .await?;
                let Some(asset) = inserted else {
                    return Ok(Err(Refused::Site(Refusal::Exists)));
                };
                audit(c, Some(&w), STAGE, "record", "site_registered", &k, Some(&p), None, Some(&asset)).await?;
                Ok(Ok(read_view(c, &w, &asset).await?))
            })
        })
        .await
    }

    /// Issues a challenge for a live site, replacing any challenge still
    /// open. `token` is a fresh value from the plane's secure random source
    /// (43 base64url characters); only its SHA-256 is kept. The challenge is
    /// bound to the workspace, the site, its exact target, the principal, the
    /// method and the purpose `control`, and is open for 72 hours.
    ///
    /// # Errors
    ///
    /// [`StoreError::Configuration`] for a token of another shape; any other
    /// [`StoreError`].
    pub async fn issue_challenge(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        method: Method,
        token: &str,
        correlation: &str,
    ) -> Outcome<Issued> {
        if !site::is_token(token) {
            return Err(StoreError::Configuration);
        }
        let digest = site::token_digest(token.as_bytes());
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        let token = token.to_owned();
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let Some(row) = lock_site(c, &w, &a, true).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let target: String = row.try_get("target")?;
                let kind = SiteKind::from_text(&row.try_get::<String, _>("kind")?).ok_or_else(|| decode("a site kind"))?;
                if !site::fits(method, kind) {
                    return Ok(Err(Refused::Site(Refusal::MethodUnfit)));
                }
                sqlx::query(
                    "UPDATE nv_asset_site_challenges SET consumed_at = now(), outcome = 'superseded'
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND consumed_at IS NULL",
                )
                .bind(&w)
                .bind(&a)
                .execute(&mut *c)
                .await?;
                let issued = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO nv_asset_site_challenges(challenge_id, workspace_id, asset_id, target, method, purpose,
                                                          token_digest, issued_by, expires_at)
                     VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3, $4, 'control', $5, $6::uuid,
                             now() + $7::int8 * interval '1 microsecond')
                     RETURNING challenge_id::text, to_char(expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_text"
                )))
                .bind(&w)
                .bind(&a)
                .bind(&target)
                .bind(method.as_str())
                .bind(&digest)
                .bind(&p)
                .bind(site::CHALLENGE_LIFETIME_MICROS)
                .fetch_one(&mut *c)
                .await?;
                let challenge_id: String = issued.try_get("challenge_id")?;
                audit(c, Some(&w), STAGE, "record", "site_challenge_issued", &k, Some(&p), None, Some(&a)).await?;
                Ok(Ok(Issued {
                    instructions: site::instructions(method, &target, &challenge_id, &token),
                    challenge_id,
                    method,
                    expires_at: issued.try_get("expires_text")?,
                }))
            })
        })
        .await
    }

    /// The live site's challenge not yet consumed, for the owner it was issued
    /// to, so the plane knows where to read it: `None` when it has none open
    /// (048 keeps at most one), or when another owner asked for it. Whether it
    /// still stands is [`Self::verify_site`]'s to judge.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn open_challenge(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<Option<OpenChallenge>> {
        let (p, w, a) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
        );
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let live: Option<i32> = sqlx::query_scalar(
                        "SELECT 1 FROM nv_asset_sites
                          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND state <> 'removed'",
                    )
                    .bind(&w)
                    .bind(&a)
                    .fetch_optional(&mut *c)
                    .await?;
                    if live.is_none() {
                        return Ok(Err(Refused::Unknown));
                    }
                    let row = sqlx::query(
                        "SELECT challenge_id::text AS challenge_id, method, target
                           FROM nv_asset_site_challenges
                          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND issued_by = $3::uuid
                            AND consumed_at IS NULL",
                    )
                    .bind(&w)
                    .bind(&a)
                    .bind(&p)
                    .fetch_optional(&mut *c)
                    .await?;
                    let Some(row) = row else {
                        return Ok(Ok(None));
                    };
                    let method = Method::from_text(&row.try_get::<String, _>("method")?)
                        .ok_or_else(|| decode("a method"))?;
                    Ok(Ok(Some(OpenChallenge {
                        challenge_id: row.try_get("challenge_id")?,
                        method,
                        target: row.try_get("target")?,
                    })))
                })
            },
        )
        .await
    }

    /// Records what the verification capability read for a challenge, as
    /// [`site::verdict`] judges it against the challenge and the site, both
    /// locked. A verified one marks the site verified for the method's proof
    /// age (seven days) and moves its epoch. Every read is counted, and the
    /// challenge is consumed once, by the read [`Verdict::ends`] says ends
    /// it: until then a read that proves nothing leaves it open. A verdict
    /// other than `Verified` changes nothing else, and is audited as refused.
    /// The audit names the principal the challenge was issued to.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn verify_site(
        &self,
        challenge_id: &str,
        evidence: &Evidence,
        correlation: &str,
    ) -> Outcome<Verdict> {
        let (id, evidence, k) = (
            challenge_id.to_owned(),
            evidence.clone(),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some((w, a)) = sqlx::query_as::<_, (String, String)>(
                    "SELECT workspace_id::text, asset_id::text FROM nv_asset_site_challenges WHERE challenge_id = $1::uuid",
                )
                .bind(&id)
                .fetch_optional(&mut *c)
                .await?
                else {
                    return Ok(Err(Refused::Unknown));
                };
                let Some(site_row) = lock_site(c, &w, &a, false).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let row = sqlx::query(
                    "SELECT target, method, token_digest, consumed_at IS NOT NULL AS consumed, reads, issued_by::text AS issued_by,
                            (extract(epoch FROM expires_at) * 1000000)::int8 AS expires_micros
                       FROM nv_asset_site_challenges WHERE challenge_id = $1::uuid FOR UPDATE",
                )
                .bind(&id)
                .fetch_one(&mut *c)
                .await?;
                let (target, digest): (String, String) = (row.try_get("target")?, row.try_get("token_digest")?);
                let method = Method::from_text(&row.try_get::<String, _>("method")?).ok_or_else(|| decode("a method"))?;
                let challenge = Challenge {
                    challenge_id: &id,
                    target: &target,
                    method,
                    token_digest: &digest,
                    expires_at: Instant::from_micros(row.try_get("expires_micros")?),
                    consumed: row.try_get("consumed")?,
                };
                let site_target: String = site_row.try_get("target")?;
                // A removed site's open challenge was replaced when it was
                // removed; this holds even if one was not.
                let verdict = if state_of(&site_row)? == SiteState::Removed {
                    Verdict::Consumed
                } else {
                    site::verdict(&challenge, &site_target, &evidence, now_of(&site_row)?)
                };
                if verdict != Verdict::Consumed {
                    let reads = row.try_get::<i32, _>("reads")?.saturating_add(1);
                    let outcome = verdict.outcome().filter(|_| verdict.ends(reads));
                    sqlx::query(
                        "UPDATE nv_asset_site_challenges
                            SET reads = $2, outcome = $3::text, consumed_at = CASE WHEN $3::text IS NOT NULL THEN now() END
                          WHERE challenge_id = $1::uuid",
                    )
                    .bind(&id)
                    .bind(reads)
                    .bind(outcome)
                    .execute(&mut *c)
                    .await?;
                }
                if verdict == Verdict::Verified {
                    sqlx::query(
                        "UPDATE nv_asset_sites
                            SET state = 'verified', verified_method = $3, verified_at = now(),
                                verified_until = now() + $4::int8 * interval '1 microsecond', epoch = epoch + 1
                          WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
                    )
                    .bind(&w)
                    .bind(&a)
                    .bind(method.as_str())
                    .bind(method.proof_lifetime_micros())
                    .execute(&mut *c)
                    .await?;
                }
                let decision = if verdict == Verdict::Verified { "allow" } else { "deny" };
                let by: String = row.try_get("issued_by")?;
                audit(c, Some(&w), STAGE, decision, verdict.reason(), &k, Some(&by), None, Some(&a)).await?;
                Ok(Ok(verdict))
            })
        })
        .await
    }

    /// Approves a monitoring policy for a verified site whose proof stands,
    /// replacing (and revoking) any policy not yet revoked.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn approve_policy(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        terms: &Terms<'_>,
        correlation: &str,
    ) -> Outcome<SiteView> {
        if !site::terms_hold(terms) {
            return Ok(Err(Refused::Site(Refusal::Terms)));
        }
        let classes: Vec<&'static str> = terms.classes.iter().map(|class| class.as_str()).collect();
        let (interval, budget, lifetime) = (
            i32::try_from(terms.interval_seconds).map_err(|_| StoreError::Configuration)?,
            i32::try_from(terms.daily_budget).map_err(|_| StoreError::Configuration)?,
            i64::from(terms.lifetime_seconds),
        );
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let Some(row) = lock_site(c, &w, &a, true).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                if !site::verified_now(state_of(&row)?, micros_of(&row, "until_micros")?, now_of(&row)?) {
                    return Ok(Err(Refused::Site(Refusal::NotVerified)));
                }
                end_policy(c, &w, &a, &p, &k).await?;
                sqlx::query(
                    "INSERT INTO nv_asset_site_policies(policy_id, workspace_id, asset_id, classes, interval_seconds, daily_budget,
                                                        approved_by, expires_at)
                     VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::text[], $4, $5, $6::uuid,
                             now() + $7::int8 * interval '1 second')",
                )
                .bind(&w)
                .bind(&a)
                .bind(&classes)
                .bind(interval)
                .bind(budget)
                .bind(&p)
                .bind(lifetime)
                .execute(&mut *c)
                .await?;
                audit(c, Some(&w), STAGE, "allow", "site_policy_approved", &k, Some(&p), None, Some(&a)).await?;
                Ok(Ok(read_view(c, &w, &a).await?))
            })
        })
        .await
    }

    /// Revokes a live site's policy and moves its epoch: no observation is
    /// admitted under it again, and none already admitted is recorded. A site
    /// whose policy is already revoked is answered as it stands, unchanged.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn revoke_policy(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        correlation: &str,
    ) -> Outcome<SiteView> {
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    if lock_site(c, &w, &a, true).await?.is_none() {
                        return Ok(Err(Refused::Unknown));
                    }
                    end_policy(c, &w, &a, &p, &k).await?;
                    Ok(Ok(read_view(c, &w, &a).await?))
                })
            },
        )
        .await
    }

    /// Removes a site: its policy is revoked, its open challenge replaced,
    /// its proof cleared and its epoch moved. The target may then be
    /// registered again, as a new site that proves control anew.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn remove_site(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        correlation: &str,
    ) -> Outcome<()> {
        let (p, w, a, k) = (
            principal.to_owned(),
            workspace.to_owned(),
            asset_id.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                if lock_site(c, &w, &a, true).await?.is_none() {
                    return Ok(Err(Refused::Unknown));
                }
                end_policy(c, &w, &a, &p, &k).await?;
                sqlx::query(
                    "UPDATE nv_asset_site_challenges SET consumed_at = now(), outcome = 'superseded'
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND consumed_at IS NULL",
                )
                .bind(&w)
                .bind(&a)
                .execute(&mut *c)
                .await?;
                sqlx::query(
                    "UPDATE nv_asset_sites
                        SET state = 'removed', removed_at = now(), verified_method = NULL, verified_at = NULL,
                            verified_until = NULL, epoch = epoch + 1
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
                )
                .bind(&w)
                .bind(&a)
                .execute(&mut *c)
                .await?;
                audit(c, Some(&w), STAGE, "record", "site_removed", &k, Some(&p), None, Some(&a)).await?;
                Ok(Ok(()))
            })
        })
        .await
    }

    /// Admits one observation of `class` reaching `target`, for the plane's
    /// scheduler, as [`site::admit`] decides on the site, its live policy and
    /// the site's recent observations, all read with the site locked. An
    /// admitted observation is recorded with the site's epoch and the
    /// SHA-256 of `ticket`, a fresh value from the plane's secure random
    /// source that the plane keeps to record the result. A denial is audited
    /// and changes nothing else; a ticket already used changes nothing.
    ///
    /// First, with the site locked and whatever is then decided, every
    /// observation of the site still `admitted` after [`ABANDONED_SECONDS`]
    /// is ended `unavailable` and audited as abandoned: its request is over,
    /// so nothing will record it. It still counts against the day's budget.
    ///
    /// # Errors
    ///
    /// [`StoreError::Configuration`] for a ticket of another shape; any other
    /// [`StoreError`].
    pub async fn admit_observation(
        &self,
        workspace: &str,
        asset_id: &str,
        class: Class,
        target: &str,
        ticket: &str,
        correlation: &str,
    ) -> Outcome<Ticket> {
        if !site::is_token(ticket) {
            return Err(StoreError::Configuration);
        }
        let digest = site::token_digest(ticket.as_bytes());
        let (w, a, t, k) = (
            workspace.to_owned(),
            asset_id.to_owned(),
            target.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(row) = lock_site(c, &w, &a, false).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let abandoned = sqlx::query(
                    "UPDATE nv_asset_site_observations SET state = 'unavailable', observed_at = now()
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND state = 'admitted'
                        AND admitted_at < now() - $3::int8 * interval '1 second'",
                )
                .bind(&w)
                .bind(&a)
                .bind(i64::from(ABANDONED_SECONDS))
                .execute(&mut *c)
                .await?
                .rows_affected();
                for _ in 0..abandoned {
                    audit(c, Some(&w), STAGE, "record", "site_observation_abandoned", &k, None, None, Some(&a)).await?;
                }
                let site_target: String = row.try_get("target")?;
                let epoch: i32 = row.try_get("epoch")?;
                let policy = live_policy(c, &w, &a).await?;
                let (last, in_window): (Option<i64>, i64) = sqlx::query_as(
                    "SELECT (SELECT (extract(epoch FROM max(admitted_at)) * 1000000)::int8
                               FROM nv_asset_site_observations
                              WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND class = $3),
                            (SELECT count(*) FROM nv_asset_site_observations
                              WHERE workspace_id = $1::uuid AND asset_id = $2::uuid
                                AND admitted_at > now() - $4::int8 * interval '1 microsecond')",
                )
                .bind(&w)
                .bind(&a)
                .bind(class.as_str())
                .bind(site::BUDGET_WINDOW_MICROS)
                .fetch_one(&mut *c)
                .await?;
                let facts = Admission {
                    state: state_of(&row)?,
                    verified_until: micros_of(&row, "until_micros")?,
                    site_target: &site_target,
                    target: &t,
                    policy: policy.as_ref().map(StoredPolicy::live),
                    class,
                    last_of_class: last.map(Instant::from_micros),
                    admitted_in_window: u32::try_from(in_window).unwrap_or(u32::MAX),
                    now: now_of(&row)?,
                };
                if let Err(denial) = site::admit(&facts) {
                    audit(c, Some(&w), STAGE, "deny", denial.reason(), &k, None, None, Some(&a)).await?;
                    return Ok(Ok(Err(Refused::Site(Refusal::Denied(denial)))));
                }
                let Some(StoredPolicy { policy_id, .. }) = policy else {
                    return Err(decode("an admitted policy"));
                };
                let inserted: Option<String> = sqlx::query_scalar(
                    "INSERT INTO nv_asset_site_observations(observation_id, workspace_id, asset_id, policy_id, class, epoch,
                                                            ticket_digest, state)
                     VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3::uuid, $4, $5, $6, 'admitted')
                     ON CONFLICT (ticket_digest) DO NOTHING
                     RETURNING observation_id::text",
                )
                .bind(&w)
                .bind(&a)
                .bind(&policy_id)
                .bind(class.as_str())
                .bind(epoch)
                .bind(&digest)
                .fetch_optional(&mut *c)
                .await?;
                let Some(observation_id) = inserted else {
                    return Ok(Err(Refused::Site(Refusal::TicketUsed)));
                };
                audit(c, Some(&w), STAGE, "allow", "site_observation_admitted", &k, None, None, Some(&a)).await?;
                Ok(Ok(Ok(Ticket {
                    observation_id,
                    class,
                    target: site_target,
                    epoch: i64::from(epoch),
                })))
            })
        })
        .await
        // A denial it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// Records the result of the observation `ticket` admitted, once. An
    /// unknown or used ticket changes nothing. A result that comes back after
    /// the site's epoch moved, the site was removed or the policy was revoked
    /// is refused: the observation is marked stale and audited, and its
    /// result is not kept.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn record_observation(
        &self,
        ticket: &str,
        observed: &Observed,
        correlation: &str,
    ) -> Outcome<()> {
        let (state, result) = match observed {
            Observed::Recorded(value) => {
                let text = value.to_string();
                if !value.is_object() || text.len() > MAX_RESULT_BYTES {
                    return Ok(Err(Refused::OutOfRange));
                }
                ("recorded", Some(text))
            }
            Observed::Unavailable => ("unavailable", None),
        };
        let (digest, k) = (
            site::token_digest(ticket.as_bytes()),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some((w, a)) = sqlx::query_as::<_, (String, String)>(
                    "SELECT workspace_id::text, asset_id::text FROM nv_asset_site_observations WHERE ticket_digest = $1",
                )
                .bind(&digest)
                .fetch_optional(&mut *c)
                .await?
                else {
                    return Ok(Err(Refused::Unknown));
                };
                let Some(site_row) = lock_site(c, &w, &a, false).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let row = sqlx::query(
                    "SELECT o.state, o.epoch, p.revoked_at IS NOT NULL AS revoked
                       FROM nv_asset_site_observations o
                       JOIN nv_asset_site_policies p ON p.policy_id = o.policy_id
                      WHERE o.ticket_digest = $1
                        FOR UPDATE OF o",
                )
                .bind(&digest)
                .fetch_one(&mut *c)
                .await?;
                if row.try_get::<String, _>("state")? != "admitted" {
                    return Ok(Err(Refused::Site(Refusal::TicketUsed)));
                }
                let current = site::still_current(
                    state_of(&site_row)?,
                    i64::from(site_row.try_get::<i32, _>("epoch")?),
                    i64::from(row.try_get::<i32, _>("epoch")?),
                    row.try_get("revoked")?,
                );
                if !current {
                    sqlx::query("UPDATE nv_asset_site_observations SET state = 'stale', observed_at = now() WHERE ticket_digest = $1")
                        .bind(&digest)
                        .execute(&mut *c)
                        .await?;
                    audit(c, Some(&w), STAGE, "deny", "site_observation_stale", &k, None, None, Some(&a)).await?;
                    return Ok(Ok(Err(Refused::Site(Refusal::Stale))));
                }
                sqlx::query(
                    "UPDATE nv_asset_site_observations SET state = $2, observed_at = now(), result = $3::jsonb
                      WHERE ticket_digest = $1",
                )
                .bind(&digest)
                .bind(state)
                .bind(&result)
                .execute(&mut *c)
                .await?;
                let reason = if result.is_some() { "site_observation_recorded" } else { "site_observation_unavailable" };
                audit(c, Some(&w), STAGE, "record", reason, &k, None, None, Some(&a)).await?;
                Ok(Ok(Ok(())))
            })
        })
        .await
        // A stale result it audits is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// The workspace's sites that are not removed, newest first.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn sites(&self, principal: &str, workspace: &str) -> Outcome<Vec<SiteView>> {
        let w = workspace.to_owned();
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let rows = sqlx::query(sqlx::AssertSqlSafe(view_sql(
                        "AND s.state <> 'removed' ORDER BY s.registered_at DESC, s.asset_id",
                    )))
                    .bind(&w)
                    .fetch_all(&mut *c)
                    .await?;
                    Ok(Ok(rows
                        .iter()
                        .map(view_of)
                        .collect::<Result<Vec<_>, _>>()?))
                })
            },
        )
        .await
    }

    /// One site of the workspace, removed or not.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn site(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<SiteView> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let row =
                        sqlx::query(sqlx::AssertSqlSafe(view_sql("AND s.asset_id = $2::uuid")))
                            .bind(&w)
                            .bind(&a)
                            .fetch_optional(&mut *c)
                            .await?;
                    match row {
                        Some(row) => Ok(Ok(view_of(&row)?)),
                        None => Ok(Err(Refused::Unknown)),
                    }
                })
            },
        )
        .await
    }
}
