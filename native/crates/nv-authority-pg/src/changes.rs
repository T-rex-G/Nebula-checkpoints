//! What changed in an asset's tree between its latest succeeded scan and an
//! earlier one, the one before it unless another is named, as its owner
//! reads them (NX-6, D1a and B5).
//!
//! The two scans' recorded listings (`nv_code_scan_files`, the commit's tree
//! as the broker read it from GitHub) joined on path: each path added,
//! removed or modified, counted, and the first [`PATHS`] of each named. A
//! preview of what changed, read from what the store holds: nothing is asked
//! of GitHub. When either listing was never recorded, or GitHub truncated
//! it, what changed is not known, and the answer says so rather than
//! counting a partial tree.
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::assets::{AssetStore, Outcome, Refused, Scope};

const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// The most paths named for each kind of change; its count is exact.
pub const PATHS: i64 = 100;

/// One of the two scans compared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Side {
    pub scan_id: String,
    pub commit_sha: String,
    pub finished_at: String,
    /// When the broker recorded the commit's tree; `None`, it never did.
    pub listed_at: Option<String>,
    /// Whether GitHub truncated the tree it listed; `None` when never listed.
    pub tree_truncated: Option<bool>,
}

/// The paths of one kind of change: how many, and the first of them in
/// byte order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Paths {
    pub count: i64,
    /// Of them all, those under `.github/workflows/`.
    pub workflows: i64,
    /// Of them all, those named as a key or an environment file is, by the
    /// rule Pulsar reads a push with (`webhook-events.ts`). It is said of
    /// the name: nothing here knows what a file holds.
    pub credential_names: i64,
    pub paths: Vec<String>,
}

/// The paths each kind of change names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Diff {
    /// In the latest tree only.
    pub added: Paths,
    /// In the earlier tree only.
    pub removed: Paths,
    /// In both, as another kind of entry or another blob.
    pub modified: Paths,
    /// In both as a symbolic link, a submodule or another entry the store
    /// keeps no content of: whether it changed is not known.
    pub uncompared: Paths,
}

/// An asset's tree changes: `compared` with what changed, or `unknown` with
/// the reason it cannot be told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeChanges {
    pub asset_id: String,
    pub full_name: String,
    pub status: &'static str,
    /// `fewer_than_two_scans`, `listing_missing` or `listing_truncated`.
    pub reason: Option<&'static str>,
    /// The earlier scan.
    pub from: Option<Side>,
    /// The latest scan.
    pub to: Option<Side>,
    pub changes: Option<Diff>,
}

fn side_of(row: &PgRow) -> Result<Side, sqlx::Error> {
    Ok(Side {
        scan_id: row.try_get("scan_id")?,
        commit_sha: row.try_get("commit_sha")?,
        finished_at: row.try_get("finished_text")?,
        listed_at: row.try_get("listed_text")?,
        tree_truncated: row.try_get("tree_truncated")?,
    })
}

/// Why the two sides cannot be compared, if they cannot.
fn unknown(sides: (Option<&Side>, Option<&Side>)) -> Option<&'static str> {
    let (Some(from), Some(to)) = sides else {
        return Some("fewer_than_two_scans");
    };
    if from.listed_at.is_none() || to.listed_at.is_none() {
        return Some("listing_missing");
    }
    if from.tree_truncated != Some(false) || to.tree_truncated != Some(false) {
        return Some("listing_truncated");
    }
    None
}

/// The two listings joined on path, each change counted with its first
/// paths. A path is matched on its bytes (`COLLATE "C"`), as Git names it.
const DIFF: &str = r#"
WITH d AS (
  SELECT COALESCE(t.path, f.path) AS path,
         CASE WHEN f.path IS NULL THEN 'added'
              WHEN t.path IS NULL THEN 'removed'
              WHEN f.kind <> t.kind OR f.blob_sha IS DISTINCT FROM t.blob_sha THEN 'modified'
              WHEN f.kind <> 'blob' THEN 'uncompared' END AS change
    FROM (SELECT path, kind, blob_sha FROM nv_code_scan_files WHERE scan_id = $1::uuid AND workspace_id = $3::uuid) f
    FULL JOIN (SELECT path, kind, blob_sha FROM nv_code_scan_files WHERE scan_id = $2::uuid AND workspace_id = $3::uuid) t
      ON t.path = f.path
), r AS (
  SELECT change, path, row_number() OVER (PARTITION BY change ORDER BY path COLLATE "C") AS n
    FROM d WHERE change IS NOT NULL
)
SELECT change, count(*)::int8 AS total,
       count(*) FILTER (WHERE path LIKE '.github/workflows/%')::int8 AS workflows,
       count(*) FILTER (WHERE path ~* '(^|/)(\.env|id_rsa|id_ed25519|[^/]*\.(pem|p12|key))$')::int8 AS credential_names,
       COALESCE(array_agg(path ORDER BY path COLLATE "C") FILTER (WHERE n <= $4), '{}') AS paths
  FROM r GROUP BY change"#;

async fn read(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
    since: Option<&str>,
) -> Result<Result<TreeChanges, Refused>, sqlx::Error> {
    let Some(full_name): Option<String> = sqlx::query_scalar(
        "SELECT full_name FROM nv_asset_repositories WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
    )
    .bind(workspace)
    .bind(asset)
    .fetch_optional(&mut *c)
    .await?
    else {
        return Ok(Err(Refused::Unknown));
    };
    // The latest, and the one named or else the one before it. A name that is
    // not a succeeded scan of this asset, or is the latest itself, finds no
    // earlier one and is unknown.
    let latest = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT scan_id::text AS scan_id, commit_sha,
                -- A listing no longer kept (056) is none, wherever its scan is named.
                CASE WHEN listing = 'kept' THEN tree_truncated END AS tree_truncated,
                to_char(finished_at AT TIME ZONE 'UTC', {TIME}) AS finished_text,
                to_char(CASE WHEN listing = 'kept' THEN listed_at END AT TIME ZONE 'UTC', {TIME}) AS listed_text
           FROM (SELECT *, row_number() OVER (ORDER BY finished_at DESC, scan_id) AS n
                   FROM nv_code_scans
                  WHERE workspace_id = $1::uuid AND asset_id = $2::uuid AND state = 'succeeded') s
          WHERE n = 1 OR CASE WHEN $3::uuid IS NULL THEN n = 2 ELSE scan_id = $3::uuid END
          ORDER BY n"
    )))
    .bind(workspace)
    .bind(asset)
    .bind(since)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(side_of)
    .collect::<Result<Vec<_>, _>>()?;
    let (to, from) = (latest.first().cloned(), latest.get(1).cloned());
    if since.is_some() && from.is_none() {
        return Ok(Err(Refused::Unknown));
    }
    let reason = unknown((from.as_ref(), to.as_ref()));
    let mut answer = TreeChanges {
        asset_id: asset.to_owned(),
        full_name,
        status: "unknown",
        reason,
        from,
        to,
        changes: None,
    };
    let (None, Some(from), Some(to)) = (reason, &answer.from, &answer.to) else {
        return Ok(Ok(answer));
    };
    let mut diff = Diff::default();
    for row in sqlx::query(DIFF)
        .bind(&from.scan_id)
        .bind(&to.scan_id)
        .bind(workspace)
        .bind(PATHS)
        .fetch_all(&mut *c)
        .await?
    {
        let change: String = row.try_get("change")?;
        let paths = Paths {
            count: row.try_get("total")?,
            workflows: row.try_get("workflows")?,
            credential_names: row.try_get("credential_names")?,
            paths: row.try_get("paths")?,
        };
        match change.as_str() {
            "added" => diff.added = paths,
            "removed" => diff.removed = paths,
            "modified" => diff.modified = paths,
            _ => diff.uncompared = paths,
        }
    }
    answer.status = "compared";
    answer.changes = Some(diff);
    Ok(Ok(answer))
}

impl AssetStore {
    /// What changed in an asset's tree up to its latest succeeded scan, for
    /// its owner: from the succeeded scan `since`, or the one before it.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    pub async fn tree_changes(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        since: Option<&str>,
    ) -> Outcome<TreeChanges> {
        let (w, a) = (workspace.to_owned(), asset_id.to_owned());
        let since = since.map(str::to_owned);
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| Box::pin(async move { read(c, [&w, &a], since.as_deref()).await }),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::{Side, unknown};

    fn side(listed: bool, truncated: Option<bool>) -> Side {
        Side {
            scan_id: "s".to_owned(),
            commit_sha: "c".to_owned(),
            finished_at: "t".to_owned(),
            listed_at: listed.then(|| "t".to_owned()),
            tree_truncated: truncated,
        }
    }

    /// Two listed, untruncated trees are compared; anything less is unknown.
    #[test]
    fn only_two_whole_listings_are_compared() {
        let (whole, unlisted, cut) = (
            side(true, Some(false)),
            side(false, None),
            side(true, Some(true)),
        );
        assert_eq!(unknown((Some(&whole), Some(&whole))), None);
        assert_eq!(unknown((None, Some(&whole))), Some("fewer_than_two_scans"));
        assert_eq!(
            unknown((Some(&unlisted), Some(&cut))),
            Some("listing_missing")
        );
        assert_eq!(
            unknown((Some(&whole), Some(&cut))),
            Some("listing_truncated")
        );
        assert_eq!(
            unknown((Some(&side(true, None)), Some(&whole))),
            Some("listing_truncated")
        );
    }
}
