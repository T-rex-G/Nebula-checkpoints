//! Where a repository's default branch was when GitHub was last asked
//! (NX-6, migration 053).
//!
//! An answer at a time, kept so that every page says the same of it: whether
//! the branch had moved past the commit a scan read. It is written only while
//! the authority the question was asked under still stands. Nothing is scanned
//! because an owner asked; what a followed repository's look finds is kept
//! here too (`crate::watch`), and so is what a request for a scan was told,
//! whatever became of the scan (`crate::scans`).

use std::time::Duration;

use nv_authority::session::Instant;
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::assets::{AssetStore, Outcome, Refused, Scope};

/// How long an answer is given again without asking GitHub.
const RECENT_SECONDS: i32 = 60;

/// The commit a repository's default branch was at when GitHub was asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Head {
    pub branch: String,
    pub sha: String,
    pub checked_at: String,
}

/// The columns [`head_of`] reads, of the repository row `r`.
pub(crate) const HEAD_COLUMNS: &str = "r.head_branch, r.head_sha,
                to_char(r.head_checked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS head_checked_at";

pub(crate) fn head_of(row: &PgRow) -> Result<Option<Head>, sqlx::Error> {
    let Some(checked_at) = row.try_get("head_checked_at")? else {
        return Ok(None);
    };
    Ok(Some(Head {
        branch: row.try_get("head_branch")?,
        sha: row.try_get("head_sha")?,
        checked_at,
    }))
}

/// When GitHub was asked: at a moment of the database's clock, or this long ago.
pub(crate) enum Asked {
    At(Instant),
    Ago(Duration),
}

/// Keeps where GitHub said that the default branch is, while the authority it
/// was asked under stands. It is so as of when it was asked, and not of when it
/// is written: what was pushed in between is not in the answer. One that was
/// asked for before the one that is kept changes nothing. Gives what is kept
/// then, and none where the authority moved.
pub(crate) async fn keep_head(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
    (authority, epoch): (&str, u64),
    [branch, sha]: [&str; 2],
    asked: Asked,
) -> Result<Option<Head>, sqlx::Error> {
    let beyond = |_| sqlx::Error::Decode("a value fits PostgreSQL's bigint".into());
    let epoch = i64::try_from(epoch).map_err(beyond)?;
    let (at, micros) = match asked {
        Asked::At(at) => ("timestamptz 'epoch' +", at.micros()),
        Asked::Ago(ago) => (
            "clock_timestamp() -",
            i64::try_from(ago.as_micros()).map_err(beyond)?,
        ),
    };
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE nv_asset_repositories r
            SET default_branch = CASE WHEN r.head_checked_at > asked.at THEN r.default_branch ELSE $3 END,
                head_branch = CASE WHEN r.head_checked_at > asked.at THEN r.head_branch ELSE $3 END,
                head_sha = CASE WHEN r.head_checked_at > asked.at THEN r.head_sha ELSE $4 END,
                head_checked_at = greatest(r.head_checked_at, asked.at)
           FROM (SELECT {at} $7::int8 * interval '1 microsecond' AS at) asked
          WHERE r.workspace_id = $1::uuid AND r.asset_id = $2::uuid
            AND EXISTS (SELECT 1 FROM nv_asset_grants g
                         WHERE g.workspace_id = r.workspace_id AND g.asset_id = r.asset_id
                           AND g.authority_id = $5::uuid AND g.epoch = $6 AND g.state = 'verified')
      RETURNING {HEAD_COLUMNS}"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(branch)
    .bind(sha)
    .bind(authority)
    .bind(epoch)
    .bind(micros)
    .fetch_optional(&mut *c)
    .await?;
    Ok(row.as_ref().map(head_of).transpose()?.flatten())
}

impl AssetStore {
    /// What GitHub answered under a minute ago about the repository's default
    /// branch, if it was asked.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn recent_head(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
    ) -> Outcome<Option<Head>> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "SELECT {HEAD_COLUMNS} FROM nv_asset_repositories r
                          WHERE r.workspace_id = $1::uuid AND r.asset_id = $2::uuid AND r.head_branch = r.default_branch
                            AND r.head_checked_at > clock_timestamp() - make_interval(secs => {RECENT_SECONDS})"
                    )))
                    .bind(&w)
                    .bind(&a)
                    .fetch_optional(&mut *c)
                    .await?;
                    Ok(Ok(row.as_ref().map(head_of).transpose()?.flatten()))
                })
            },
        )
        .await
    }

    /// Keeps what GitHub answered: which branch is the default one, and the
    /// commit it is at. Only while the authority it was asked under stands at
    /// the epoch it was asked at. `asked` is from before the question.
    ///
    /// # Errors
    ///
    /// [`Refused::Changed`] when that moved; any [`crate::StoreError`].
    pub async fn record_head(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        (authority_id, epoch): (&str, u64),
        (branch, sha): (&str, &str),
        asked: std::time::Instant,
    ) -> Outcome<Head> {
        let (w, a, authority, branch, sha) = (
            workspace.to_owned(),
            asset_id.to_owned(),
            authority_id.to_owned(),
            branch.to_owned(),
            sha.to_owned(),
        );
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let asked = Asked::Ago(asked.elapsed());
                    let kept = keep_head(c, [&w, &a], (&authority, epoch), [&branch, &sha], asked);
                    Ok(kept.await?.ok_or(Refused::Changed))
                })
            },
        )
        .await
    }
}
