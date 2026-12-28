//! How many records of each decision there were, by days of the reader's own
//! calendar (NX-9): an `nv.activity-days/1` document. It counts the records that
//! a page of the activity gives which is narrowed to the same.

use serde::Serialize;
use sqlx::Row;

use super::{MEANT, MOST_LOOKED, Page, asked_for, narrowed};
use crate::assets::{AssetStore, Outcome, PLANNED_BY_VALUES, Refused, Scope};
use crate::period::{Days, Period, bucket_of, entry, period, within};

/// The form of the answer, for whoever keeps one.
const CONTRACT: &str = "nv.activity-days/1";

/// How many records there are of each decision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Recorded {
    pub allow: i64,
    pub deny: i64,
    pub record: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityDays {
    pub contract: &'static str,
    #[serde(flatten)]
    pub period: Period,
    /// One for each bucket. None at all where the period has more records than
    /// one answer looks through ([`MOST_LOOKED`]), whatever they are narrowed to.
    pub counts: Option<Vec<Recorded>>,
    pub cut: bool,
}

impl AssetStore {
    /// How many of the workspace's events there were by day, for its active
    /// owner: of those that `page` is narrowed to. Its place, its size and its
    /// instants are not looked at.
    ///
    /// # Errors
    ///
    /// [`Refused::OutOfRange`] for a time zone that the database does not know, or days that have not begun there;
    /// [`Refused::NotOwner`], and any [`crate::StoreError`].
    pub async fn activity_days(
        &self,
        principal: &str,
        workspace: &str,
        days: &Days,
        page: Page,
    ) -> Outcome<ActivityDays> {
        let (w, p, days) = (workspace.to_owned(), principal.to_owned(), days.clone());
        let statement = format!(
            "WITH {period}, {MEANT}
             SELECT o.n, o.decision, count(*) AS looked, count(*) FILTER (WHERE o.asked) AS count
               FROM (SELECT {n} AS n, a.decision, {asked} AS asked
                       FROM (SELECT * FROM nv_asset_audit l WHERE l.workspace_id = $1::uuid AND {within} LIMIT {most}) a) o GROUP BY 1, 2",
            period = period("$9"),
            n = bucket_of("a.at"),
            asked = asked_for(),
            within = within("l.at"),
            most = MOST_LOOKED.saturating_add(1),
        );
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
                    sqlx::raw_sql(PLANNED_BY_VALUES).execute(&mut *c).await?;
                    let rows = narrowed(statement, [&w, &p], page)
                        .bind(&period.edges)
                        .fetch_all(c)
                        .await?;
                    let mut counts = period.each(Recorded::default());
                    let mut looked = 0_i64;
                    for row in &rows {
                        looked = looked.saturating_add(row.try_get("looked")?);
                        let Some(of) = entry(&mut counts, row)? else {
                            continue;
                        };
                        let count = row.try_get("count")?;
                        match row.try_get("decision")? {
                            "allow" => of.allow = count,
                            "deny" => of.deny = count,
                            _ => of.record = count,
                        }
                    }
                    let cut = looked > MOST_LOOKED;
                    Ok(Ok(ActivityDays {
                        contract: CONTRACT,
                        period,
                        counts: (!cut).then_some(counts),
                        cut,
                    }))
                })
            },
        )
        .await
    }
}
