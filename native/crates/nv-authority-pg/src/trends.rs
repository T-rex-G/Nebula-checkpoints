//! What became of a workspace over the days that its owner asks for (NX-9): an
//! `nv.trends/1` document, told by days of the owner's own calendar.
//!
//! Where a workspace stands is [`crate::posture`]'s to say. This says how it
//! was, in a read of its own, so that the first figures never wait for it.
//!
//! **What is counted** are the repositories that the posture counts, now. Which
//! of them were selected or listed on an earlier day is kept nowhere. So a
//! count of then is one of the repositories of now, and never of those there
//! were.
//!
//! **Nothing is kept for it.** What was open at a moment is worked out from the
//! results, which are never taken away, and from what had been decided by then.
//! A table of counts would be a second truth, to be put right whenever a
//! decision runs out or a repository is given up.
//!
//! **What changed** is told between two results that can be compared and no
//! others, as the posture tells it.
//!
//! **Each part has a bound of its own,** so that a long history costs an answer
//! that part and not the rest. What is over it is told as cut: an entry of
//! which not all was looked at is none, and is never a smaller count.

use serde::Serialize;
use sqlx::postgres::PgRow;

use crate::assets::{AssetStore, Outcome, Refused, Scope};
use crate::period::{Days, Period, period};
use crate::posture::{COUNTED, Said, reach};

mod changed;
mod open;
mod recorded;

pub use changed::{MOST_FOUND, MOST_RESULTS};
pub use open::MOST_LOOKED;
pub use recorded::MOST_REASONS;

/// The form of the answer, for whoever keeps one.
pub const CONTRACT: &str = "nv.trends/1";

/// The repositories that the answer is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Counted {
    pub repositories: i64,
    /// Those with a result by the end of the period.
    pub with_result: i64,
    /// Those that had a result in the period and are counted no more.
    pub left_out: i64,
}

/// How many findings of one severity, as sure as the engine is of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Open {
    pub severity: String,
    pub verdict: String,
    pub count: i64,
}

/// What was open at the end of a bucket: of each repository's result in force
/// then, what no decision held aside then.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenAt {
    /// How many of the repositories had a result by then. The others say nothing.
    pub with_result: i64,
    pub counts: Vec<Open>,
}

/// What was open as the period began and as it ended, of the repositories that
/// had a result at both: the difference is of the findings, and not of how many
/// repositories were read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenSame {
    pub repositories: i64,
    pub then: Vec<Open>,
    pub now: Vec<Open>,
}

/// How often a finding of a severity was `new`, came `back` or was `gone`, as
/// [`crate::posture::Moved`] has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Moved {
    pub severity: String,
    pub verdict: String,
    pub how: String,
    pub count: i64,
}

/// The results that were finished in a bucket, and what they changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changed {
    pub results: i64,
    /// Those that could be compared with the one before.
    pub compared: i64,
    /// Those with none before them.
    pub first: i64,
    pub moved: Vec<Moved>,
}

/// The same of a whole period, however sure the engine was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MovedSame {
    pub severity: String,
    pub how: String,
    pub count: i64,
}

/// What changed in this period and in as many days before it, of the
/// repositories with a result in each that could be compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangesSame {
    pub repositories: i64,
    pub then: Vec<MovedSame>,
    pub now: Vec<MovedSame>,
}

/// How long the findings of a severity were there that went in this period:
/// from the first of the results in a row that had one to the one that no
/// longer did, where each of the two could be compared with the one before it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Lasting {
    pub severity: String,
    /// How many that is told of. Of any other that went it is not known since when it was there.
    pub count: i64,
    /// The most hours that half of them were there, and nine of ten.
    pub p50_hours: Option<i64>,
    pub p90_hours: Option<i64>,
    /// Those of which it is known as well since when they are there, and that
    /// the latest result still has.
    pub open: i64,
}

/// What became of the scans that ended in a bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ended {
    pub succeeded: i64,
    pub failed: i64,
    pub cancelled: i64,
    /// Those that were fenced off since their authority had changed.
    pub fenced: i64,
}

/// Why scans ended without a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReason {
    pub state: String,
    /// The stage that was reached; none where that was not kept.
    pub stage: Option<String>,
    pub reason: String,
    pub count: i64,
}

/// How long the scans took that ended with a result, in seconds: until one was
/// first started, and from then to its result. None where there was none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTimes {
    pub count: i64,
    pub wait_p50: Option<i64>,
    pub wait_p95: Option<i64>,
    pub run_p50: Option<i64>,
    pub run_p95: Option<i64>,
}

/// What was learned of the branches that are followed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Learned {
    /// Since when it is kept, where that is later than the period began.
    pub kept_from: Option<String>,
    /// Pushes that were delivered.
    pub pushes: i64,
    /// Moves that a look found and no delivery had named.
    pub found: i64,
    /// Pushes whose commit was no longer where the branch was when it was looked at.
    pub superseded: i64,
    /// Seconds from when a push was received to when it was settled.
    pub lag_p50: Option<i64>,
    pub lag_p95: Option<i64>,
}

/// How many advisories named a version in use, each once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Advised {
    /// As its database rates it now; none where it does not.
    pub severity: Option<String>,
    pub affected: i64,
    pub possible: i64,
}

/// The advisories that named a version in use at the end of a bucket, and how
/// many began and ended in it, counted as the posture counts them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisedAt {
    pub counts: Vec<Advised>,
    pub began: i64,
    pub ended: i64,
}

/// What was recorded in a bucket about earlier results.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Answered {
    /// Results that stood and were said to stand no more.
    pub recalled: i64,
    /// Checks that were said to stand as passed again.
    pub restored: i64,
    /// Policies that were taken back.
    pub revoked: i64,
    /// Every answer that was written down about a result, the first about each among them.
    pub written: i64,
    /// Those of them about a result that nobody here checked: a record states
    /// it, and somebody signed that, or nobody did. The rest were checked here.
    pub signed: i64,
    pub stated: i64,
}

/// One list has an entry for each bucket, in the order of `buckets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Trends {
    pub contract: &'static str,
    #[serde(flatten)]
    pub period: Period,
    /// The one repository, or the one connection, that was asked for.
    pub asset_id: Option<String>,
    pub connection_id: Option<String>,
    pub scope: Counted,
    /// None where there is more of the history than one answer looks through.
    pub open: Vec<Option<OpenAt>>,
    pub open_cut: bool,
    pub open_same: Option<OpenSame>,
    pub changes: Vec<Changed>,
    /// Whether more results changed something than were looked at: each count is then at least what is told.
    pub changes_cut: bool,
    /// None where not every repository's history was looked through.
    pub changes_same: Option<ChangesSame>,
    pub lasting: Vec<Lasting>,
    /// Whether not every repository's history was looked through.
    pub lasting_cut: bool,
    pub scans: Vec<Ended>,
    /// Of the whole period, the most frequent first.
    pub scan_reasons: Vec<ScanReason>,
    pub scan_times: ScanTimes,
    /// What asked for the scans that ended in the period.
    pub triggers: Vec<Said>,
    /// None where nothing of the period is kept any more.
    pub learned: Option<Learned>,
    /// None before the first that is known of any judgement.
    pub advisories: Vec<Option<AdvisedAt>>,
    pub advisories_from: Option<String>,
    pub assurance: Vec<Answered>,
}

/// What each statement is asked with: whose, of which repositories, and when.
struct Ask<'a> {
    workspace: &'a str,
    /// The repositories that are counted.
    counted: Vec<String>,
    period: Period,
}

impl Ask<'_> {
    /// The rows of a statement, which goes on after `counted`, `period` and the
    /// `earlier` period of as many days.
    async fn rows(
        &self,
        c: &mut sqlx::PgConnection,
        statement: &str,
    ) -> Result<Vec<PgRow>, sqlx::Error> {
        let period = period("$3");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "WITH {COUNTED}, {period},
                  earlier AS MATERIALIZED (SELECT $4::text::timestamptz AS since){statement}"
        )))
        .bind(self.workspace)
        .bind(&self.counted)
        .bind(&self.period.edges)
        .bind(&self.period.before)
        .fetch_all(c)
        .await
    }
}

impl AssetStore {
    /// What became of the workspace over these days, of one repository of it, or of those of one connection.
    ///
    /// # Errors
    ///
    /// [`Refused::OutOfRange`] for a time zone that the database does not know, or days that have not begun there;
    /// [`Refused::Unknown`] for a repository or a connection that this workspace does not hold; [`Refused::NotOwner`],
    /// and any [`crate::StoreError`].
    pub async fn trends(
        &self,
        principal: &str,
        workspace: &str,
        days: &Days,
        [asset, connection]: [Option<&str>; 2],
    ) -> Outcome<Trends> {
        let (w, days) = (workspace.to_owned(), days.clone());
        let [asset_id, connection_id] = [asset, connection].map(|id| id.map(str::to_owned));
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let Some(period) = Period::of(c, &days).await? else {
                        return Ok(Err(Refused::OutOfRange));
                    };
                    let of = [asset_id.as_deref(), connection_id.as_deref()];
                    let reach = reach(c, &w, of, [&period.from, &period.to]).await?;
                    if !reach.known {
                        return Ok(Err(Refused::Unknown));
                    }
                    let ask = Ask {
                        workspace: &w,
                        counted: reach.counted,
                        period,
                    };
                    let opened = open::read(c, &ask).await?;
                    let changed = changed::read(c, &ask).await?;
                    let scans = recorded::scans(c, &ask).await?;
                    let learned = recorded::learned(c, &ask).await?;
                    let (advisories, advisories_from) = recorded::advisories(c, &ask).await?;
                    let assurance = recorded::assurance(c, &ask).await?;
                    Ok(Ok(Trends {
                        contract: CONTRACT,
                        scope: Counted {
                            repositories: i64::try_from(ask.counted.len()).unwrap_or(i64::MAX),
                            with_result: opened.with_result,
                            left_out: reach.left_out,
                        },
                        period: ask.period,
                        asset_id,
                        connection_id,
                        open: opened.open,
                        open_cut: opened.cut,
                        open_same: opened.same,
                        changes: changed.changes,
                        changes_cut: changed.changes_cut,
                        changes_same: changed.same,
                        lasting: changed.lasting,
                        lasting_cut: changed.lasting_cut,
                        scans: scans.ended,
                        scan_reasons: scans.reasons,
                        scan_times: scans.times,
                        triggers: scans.triggers,
                        learned,
                        advisories,
                        advisories_from,
                        assurance,
                    }))
                })
            },
        )
        .await
    }
}
