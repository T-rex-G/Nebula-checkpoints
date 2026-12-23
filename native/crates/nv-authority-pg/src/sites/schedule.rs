//! Monitoring that runs on its own (migration 055): which observations a
//! policy's schedule owes now, and which proofs are to be looked for again.
//!
//! Nothing is queued. What is due is worked out from the policy and the last
//! attempt each time it is asked, so a revoked policy, an ended proof or a
//! suspension leaves nothing behind to run, a plane that was down owes each
//! check once and not once for every interval it missed, and a read that
//! failed is not made again before its interval has passed.
//!
//! The lists here are suggestions, read under no lock. Each one acted on is
//! then decided like any other, with the site locked: [`AssetStore::admit_due`]
//! is the owner's own admission, asked for in the name of who approved the
//! policy. So two planes that list the same check make it once, and a list
//! that is out of date reads nothing it should not.

use nv_authority::session::Instant;
use nv_authority::site::{self, Challenge, Class, Evidence, Method, Reading, Refusal};
use sqlx::Row;
use sqlx::postgres::PgRow;

use super::{
    Cost, Step, Ticket, Wanted, clock, count_reads, decode, filled, held_back, instant,
    live_policy, lock_site, state_of, still_owner, suspended, under_way,
};
use crate::assets::{AssetStore, Outcome, Refused, Scope, micros_of};

/// An observation a policy's schedule owes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    pub workspace_id: String,
    pub asset_id: String,
    /// The site's exact canonical target.
    pub target: String,
    pub class: Class,
    /// Who approved the policy: whose standing the read is made on.
    pub approved_by: String,
}

/// A proof to look for again: the challenge that made it, where it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renewal {
    pub workspace_id: String,
    pub asset_id: String,
    pub target: String,
    pub approved_by: String,
    pub challenge_id: String,
    pub method: Method,
    /// The site's epoch: a proof revoked, removed or made anew since is not this one's to renew.
    epoch: i32,
}

/// One look for a proof, reserved by [`AssetStore::reserve_renewal`] and used
/// up by [`AssetStore::settle_renewal`]: made nowhere else and never copied, so
/// no look is settled twice, and one lost with its plane renews nothing.
#[derive(Debug)]
pub struct Look {
    renewal: Renewal,
    /// The policy it was reserved under: another, or none, is no permission for it.
    policy_id: String,
    /// When it was reserved: a later look of the site takes its place.
    tried_at: Instant,
}

/// The policies read on their own, of sites proven now and not suspended.
const SCHEDULED: &str = "FROM nv_asset_site_policies p
     JOIN nv_asset_sites s ON s.asset_id = p.asset_id AND s.workspace_id = p.workspace_id
     {JOIN}
    WHERE p.scheduled AND p.revoked_at IS NULL AND p.expires_at > {AT}
      AND s.state = 'verified' AND s.verified_until > {AT} AND NOT {SUSPENDED}";

/// The challenge a site's proof was made by: the last that proved its own name.
const PROVED_BY: &str = "JOIN LATERAL (
         SELECT c.challenge_id, c.method FROM nv_asset_site_challenges c
          WHERE c.workspace_id = s.workspace_id AND c.asset_id = s.asset_id AND c.target = s.target AND c.outcome = 'verified'
          ORDER BY c.consumed_at DESC LIMIT 1) h ON true";

/// The schedule's day of reads is counted as an admission counts it; the
/// workspaces read least in the last day come first, then the longest waiting.
/// `$2` is the only checks to list, each `target class`, or NULL for any: a
/// check that is never to be made must not take the place of one that is. A
/// workspace whose day ($3) is over has none to make, for the same reason.
const DUE: &str = "SELECT d.* FROM (
       SELECT s.workspace_id, s.asset_id, s.target, p.approved_by, p.interval_seconds, p.daily_budget,
              unnest(p.classes) AS class, ({DAY_OF_NAME}) AS day_micros
       {SCHEDULED}) d
      LEFT JOIN (
       SELECT r.workspace_id, count(*) AS reads FROM nv_asset_site_observations r
        WHERE r.admitted_at > {AT} - interval '24 hours' GROUP BY r.workspace_id) day ON day.workspace_id = d.workspace_id
      CROSS JOIN LATERAL (
       SELECT max(o.admitted_at) AS at FROM nv_asset_site_observations o
        WHERE o.workspace_id = d.workspace_id AND o.asset_id = d.asset_id AND o.class = d.class) last
     WHERE (last.at IS NULL OR last.at + d.interval_seconds * interval '1 second' <= {AT})
       AND COALESCE(cardinality(d.day_micros), 0) < d.daily_budget
       AND ($2::text[] IS NULL OR d.target || ' ' || d.class = ANY($2))
       AND COALESCE(day.reads, 0) < $3::int8
     ORDER BY COALESCE(day.reads, 0), last.at NULLS FIRST, d.asset_id, d.class
     LIMIT $1";

/// The proofs that end soon, the soonest first ([`site::renewal_due`]); `$2`
/// is the only targets to list, or NULL for any.
const ENDING: &str =
    "SELECT s.workspace_id, s.asset_id, s.target, s.epoch, p.approved_by, h.challenge_id, h.method
     {SCHEDULED}
       AND ($2::text[] IS NULL OR s.target = ANY($2))
       AND s.verified_until <= {AT} + $3::int8 * interval '1 microsecond'
       AND s.verified_until < s.proven_at + $4::int8 * interval '1 microsecond'
       AND (s.renewal_tried_at IS NULL OR s.renewal_tried_at <= {AT} - $5::int8 * interval '1 microsecond')
     ORDER BY s.verified_until, s.asset_id
     LIMIT $1";

/// `sql` over the scheduled policies, their ids as text, `join` beside them.
fn listed(sql: &str, columns: &str, join: &str) -> sqlx::AssertSqlSafe<String> {
    let scheduled = SCHEDULED.replace("{JOIN}", join);
    let rows = sql.replace("{SCHEDULED}", &scheduled);
    filled(&format!("SELECT {columns} FROM ({rows}) listed"), "now()")
}

fn text(row: &PgRow, column: &str) -> Result<String, sqlx::Error> {
    row.try_get(column)
}

impl AssetStore {
    /// At most `limit` observations that schedules owe now, of the checks
    /// `only` names where the deployment reads no others.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn due_observations(
        &self,
        limit: i64,
        only: Option<&[(String, Class)]>,
    ) -> Outcome<Vec<Due>> {
        let only: Option<Vec<String>> = only.map(|checks| {
            let named = |(target, class): &(String, Class)| format!("{target} {}", class.as_str());
            checks.iter().map(named).collect()
        });
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move {
                let rows = sqlx::query(listed(
                    DUE,
                    "workspace_id::text, asset_id::text, target, class, approved_by::text",
                    "",
                ))
                .bind(limit)
                .bind(only)
                .bind(site::MAX_DAILY_OBSERVATIONS)
                .fetch_all(&mut *c)
                .await?;
                let due = rows
                    .iter()
                    .map(|row| {
                        Ok(Due {
                            workspace_id: text(row, "workspace_id")?,
                            asset_id: text(row, "asset_id")?,
                            target: text(row, "target")?,
                            class: Class::from_text(&text(row, "class")?)
                                .ok_or_else(|| decode("a class"))?,
                            approved_by: text(row, "approved_by")?,
                        })
                    })
                    .collect::<Result<Vec<_>, sqlx::Error>>()?;
                Ok(Ok(due))
            })
        })
        .await
    }

    /// Admits one observation a schedule owes, as [`AssetStore::admit_observation`]
    /// admits one its owner asks for, on the same bounds and the same day's
    /// budget. A refusal changes nothing and is not audited, save that an
    /// approver who is no longer the owner ends the schedule.
    ///
    /// # Errors
    ///
    /// As [`AssetStore::admit_observation`].
    pub async fn admit_due(&self, due: &Due, ticket: &str, correlation: &str) -> Outcome<Ticket> {
        let wanted = Wanted {
            principal: &due.approved_by,
            workspace: &due.workspace_id,
            asset_id: &due.asset_id,
            class: due.class,
            target: &due.target,
            scheduled: true,
        };
        self.admit(&wanted, ticket, correlation).await
    }

    /// At most `limit` proofs of scheduled sites that end soon and whose own
    /// challenge may renew them, of the names `only` lists where the deployment
    /// reads no others.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn renewals_due(&self, limit: i64, only: Option<&[String]>) -> Outcome<Vec<Renewal>> {
        let only = only.map(<[String]>::to_vec);
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move {
                let rows = sqlx::query(listed(
                    ENDING,
                    "workspace_id::text, asset_id::text, target, epoch, approved_by::text, challenge_id::text, method",
                    PROVED_BY,
                ))
                .bind(limit)
                .bind(only)
                .bind(site::RENEWAL_WINDOW_MICROS)
                .bind(site::MAX_PROOF_LIFE_MICROS)
                .bind(site::RENEWAL_RETRY_MICROS)
                .fetch_all(&mut *c)
                .await?;
                let renewals = rows
                    .iter()
                    .map(|row| {
                        Ok(Renewal {
                            workspace_id: text(row, "workspace_id")?,
                            asset_id: text(row, "asset_id")?,
                            target: text(row, "target")?,
                            approved_by: text(row, "approved_by")?,
                            challenge_id: text(row, "challenge_id")?,
                            method: Method::from_text(&text(row, "method")?)
                                .ok_or_else(|| decode("a method"))?,
                            epoch: row.try_get("epoch")?,
                        })
                    })
                    .collect::<Result<Vec<_>, sqlx::Error>>()?;
                Ok(Ok(renewals))
            })
        })
        .await
    }

    /// Reserves one look for a proof that ends soon, before anything is sent:
    /// it is counted whatever becomes of it, and the next is hours later. The
    /// site must still be the one listed, its policy still read on its own, and
    /// who approved that still the owner, who is otherwise no reason to go on:
    /// the schedule ends.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn reserve_renewal(&self, renewal: &Renewal, correlation: &str) -> Outcome<Look> {
        let (asked, k, day) = (renewal.clone(), correlation.to_owned(), self.site_reads);
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let (w, a) = (asked.workspace_id.as_str(), asked.asset_id.as_str());
                let step = Step { workspace: w, asset: a, correlation: &k, actor: None };
                count_reads(c).await?;
                let Some(row) = lock_site(c, w, a, true).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                if !still_owner(c, w, &asked.approved_by).await? {
                    step.end_schedule(c).await?;
                    return Ok(Ok(Err(Refused::NotOwner)));
                }
                let now = clock(c).await?;
                let tried = micros_of(&row, "tried_micros")?;
                let due = micros_of(&row, "proven_micros")?
                    .zip(micros_of(&row, "until_micros")?)
                    .is_some_and(|(proven, until)| site::renewal_due(proven, until, tried, now));
                let policy = live_policy(c, w, a).await?.filter(|policy| policy.renews(&asked.approved_by, now));
                let Some(policy) = policy.filter(|_| due) else {
                    return Ok(Err(Refused::Site(Refusal::NotVerified)));
                };
                if row.try_get::<i32, _>("epoch")? != asked.epoch {
                    return Ok(Err(Refused::Site(Refusal::NotVerified)));
                }
                // The first look of a day is counted as all the site can have in it, and the others are in that.
                let counted = tried.is_some_and(|tried| {
                    now.micros().saturating_sub(tried.micros()) < site::BUDGET_WINDOW_MICROS
                });
                let cost = Cost {
                    of_name: 1,
                    of_all: if counted { 0 } else { site::MAX_DAILY_RENEWAL_LOOKS },
                };
                if let Some(refusal) = held_back(c, w, &asked.target, Reading::Monitoring, cost, day, now).await? {
                    return Ok(Err(Refused::Site(refusal)));
                }
                if under_way(c, w, now).await? >= site::MAX_READS_UNDER_WAY {
                    return Ok(Err(Refused::Site(Refusal::ReadsUnderWay)));
                }
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE nv_asset_sites SET renewal_tried_at = {} WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
                    instant(3)
                )))
                .bind(w)
                .bind(a)
                .bind(now.micros())
                .execute(&mut *c)
                .await?;
                step.audit(c, "allow", "site_renewal_reserved").await?;
                Ok(Ok(Ok(Look { policy_id: policy.policy_id, tried_at: now, renewal: asked })))
            })
        })
        .await
        // An ended schedule is committed (`transact` rolls back an `Err`), then given.
        .map(Result::flatten)
    }

    /// Settles a look [`Self::reserve_renewal`] reserved, with what was read:
    /// whether the proof was renewed. It is, as [`site::renewed_until`] says
    /// for how long, only while the proof still stands, unchanged since it was listed,
    /// and only by its own challenge still where it was
    /// ([`site::still_published`]). A renewal is new authority and not the
    /// record of a read, so what allowed the look must still allow it now: the
    /// very policy it was reserved under, not expired and still read on its
    /// own, its approver still the owner, no operator's suspension, and no
    /// later look. The epoch does not move: a read under way is not made stale
    /// by a proof that only goes on. Anything else leaves the proof to end on
    /// its own date.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn settle_renewal(
        &self,
        look: Look,
        evidence: &Evidence,
        correlation: &str,
    ) -> Outcome<bool> {
        let Look {
            renewal: asked,
            policy_id,
            tried_at,
        } = look;
        let (evidence, k) = (evidence.clone(), correlation.to_owned());
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let (w, a) = (asked.workspace_id.as_str(), asked.asset_id.as_str());
                let step = Step { workspace: w, asset: a, correlation: &k, actor: None };
                let Some(row) = lock_site(c, w, a, true).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                let digest: Option<String> = sqlx::query_scalar(
                    "SELECT token_digest FROM nv_asset_site_challenges
                      WHERE challenge_id = $1::uuid AND workspace_id = $2::uuid AND asset_id = $3::uuid AND outcome = 'verified'",
                )
                .bind(&asked.challenge_id)
                .bind(w)
                .bind(a)
                .fetch_optional(&mut *c)
                .await?;
                let owner = still_owner(c, w, &asked.approved_by).await?;
                let policy = live_policy(c, w, a).await?;
                let stopped = suspended(c, w, &asked.target).await?;
                let now = clock(c).await?;
                let target: String = row.try_get("target")?;
                let ends = micros_of(&row, "until_micros")?;
                let allowed = policy.is_some_and(|policy| {
                    policy.policy_id == policy_id && policy.renews(&asked.approved_by, now)
                });
                let stands = owner
                    && allowed
                    && !stopped
                    && micros_of(&row, "tried_micros")? == Some(tried_at)
                    && row.try_get::<i32, _>("epoch")? == asked.epoch
                    && site::verified_now(state_of(&row)?, ends, now);
                let until = micros_of(&row, "proven_micros")?
                    .zip(ends)
                    .and_then(|(proven, ends)| site::renewed_until(proven, ends, asked.method, now));
                let published = digest.is_some_and(|digest| {
                    let challenge = Challenge {
                        challenge_id: &asked.challenge_id,
                        target: &asked.target,
                        method: asked.method,
                        token_digest: &digest,
                        expires_at: Instant::from_micros(0),
                        consumed: true,
                    };
                    site::still_published(&challenge, &target, &evidence, now)
                });
                let Some(until) = until.filter(|_| stands && published) else {
                    step.audit(c, "deny", "site_proof_not_renewed").await?;
                    return Ok(Ok(false));
                };
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE nv_asset_sites SET verified_at = {}, verified_until = {}
                      WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
                    instant(3),
                    instant(4)
                )))
                .bind(w)
                .bind(a)
                .bind(now.micros())
                .bind(until.micros())
                .execute(&mut *c)
                .await?;
                step.audit(c, "allow", "site_proof_renewed").await?;
                Ok(Ok(true))
            })
        })
        .await
    }
}
