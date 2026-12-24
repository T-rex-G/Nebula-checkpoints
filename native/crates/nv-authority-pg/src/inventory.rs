//! A scan's component inventory (NX-6, migration 044, ADR-114 §1).
//!
//! The worker publishes the components Uranus listed: each package version
//! a manifest or lockfile of the commit names, with the file that named it.
//! Nothing is looked up here and no source text is kept. The broker holds
//! the inventory to what it knows: the step is judged under the lease as any
//! other, and every component names a file of the scan's tree that it
//! released to the publishing attempt. An attempt publishes one inventory.

use serde::{Deserialize, Serialize};

use crate::assets::{AssetStore, Outcome, Refused, Scope};
use crate::scans::{Step, Verdict, audit_step, digest, end, held, renew};

/// The most components one attempt keeps (044: `kept <= 5000`).
pub const MAX_COMPONENTS: usize = 5_000;

/// One package version, as the engine listed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Component {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: Option<String>,
    /// `lock`, `pin` or `range`: how the version was known.
    pub source: String,
    pub direct: bool,
    pub dev: bool,
    /// The manifest or lockfile that named it.
    pub path: String,
}

/// What became of an inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inventoried {
    /// Kept, and the lease renewed.
    Kept,
    /// Refused for this reason; nothing kept, and the scan goes on.
    Refused(&'static str),
    /// The step was judged and the scan ended, for this reason.
    Stopped(&'static str),
}

impl AssetStore {
    /// A worker's component inventory: `components` kept, in order, with
    /// `listed`, how many the engine counted before any bound, only if
    /// `judge` lets the step go, every path is a blob of the tree released
    /// to this attempt, and the attempt has published none before. All in
    /// one transaction: a refusal keeps nothing.
    ///
    /// # Errors
    ///
    /// Any [`crate::StoreError`].
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_components<J>(
        &self,
        scan_id: &str,
        lease_token: &str,
        renew_seconds: u32,
        listed: u32,
        components: Vec<Component>,
        judge: J,
        correlation: &str,
    ) -> Outcome<Inventoried>
    where
        J: FnOnce(&Step) -> Verdict + Send + 'static,
    {
        let (id, lease, k) = (
            scan_id.to_owned(),
            digest(lease_token),
            correlation.to_owned(),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let Some(step) = held(c, &id, &lease).await? else {
                    return Ok(Err(Refused::Unknown));
                };
                if let Verdict::Stop(ending, reason) = judge(&step) {
                    end(c, &id, ending, reason, &k).await?;
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok(Inventoried::Stopped(reason)));
                }
                renew(c, &id, renew_seconds).await?;
                let kept = i32::try_from(components.len()).unwrap_or(i32::MAX);
                let refused = if components.len() > MAX_COMPONENTS
                    || i64::from(listed) < i64::from(kept)
                {
                    Some("components_invalid")
                } else if unreleased(c, &id, &components).await? > 0 {
                    // The worker names a file it was never given.
                    Some("components_unreleased")
                } else {
                    None
                };
                if let Some(reason) = refused {
                    audit_step(c, &step, "deny", reason, &k).await?;
                    return Ok(Ok(Inventoried::Refused(reason)));
                }
                let first = sqlx::query(
                    "INSERT INTO nv_code_scan_inventories(scan_id, workspace_id, attempt, listed, kept)
                     SELECT scan_id, workspace_id, attempts, $2, $3 FROM nv_code_scans WHERE scan_id = $1::uuid
                     ON CONFLICT (scan_id, attempt) DO NOTHING",
                )
                .bind(&id)
                .bind(i32::try_from(listed).unwrap_or(i32::MAX))
                .bind(kept)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if first == 0 {
                    audit_step(c, &step, "deny", "components_published", &k).await?;
                    return Ok(Ok(Inventoried::Refused("components_published")));
                }
                insert(c, &id, components).await?;
                Ok(Ok(Inventoried::Kept))
            })
        })
        .await
    }
}

/// How many of the paths the components name are not blobs of the tree the
/// broker released to the scan's current attempt.
async fn unreleased(
    c: &mut sqlx::PgConnection,
    scan_id: &str,
    components: &[Component],
) -> Result<i64, sqlx::Error> {
    let mut paths: Vec<&str> = components.iter().map(|one| one.path.as_str()).collect();
    paths.sort_unstable();
    paths.dedup();
    sqlx::query_scalar(
        "SELECT count(*) FROM unnest($2::text[]) AS named(path)
           JOIN nv_code_scans s ON s.scan_id = $1::uuid
           LEFT JOIN nv_code_scan_files f ON f.scan_id = s.scan_id AND f.path = named.path AND f.kind = 'blob'
          WHERE f.path IS NULL OR f.released_attempt IS DISTINCT FROM s.attempts",
    )
    .bind(scan_id)
    .bind(&paths)
    .fetch_one(&mut *c)
    .await
}

/// The components, numbered from 0 in the order given, under the attempt.
async fn insert(
    c: &mut sqlx::PgConnection,
    scan_id: &str,
    components: Vec<Component>,
) -> Result<(), sqlx::Error> {
    let size = components.len();
    let (mut ecosystems, mut names, mut versions, mut purls) = (
        Vec::with_capacity(size),
        Vec::with_capacity(size),
        Vec::with_capacity(size),
        Vec::with_capacity(size),
    );
    let (mut sources, mut directs, mut devs, mut paths) = (
        Vec::with_capacity(size),
        Vec::with_capacity(size),
        Vec::with_capacity(size),
        Vec::with_capacity(size),
    );
    for one in components {
        ecosystems.push(one.ecosystem);
        names.push(one.name);
        versions.push(one.version);
        purls.push(one.purl);
        sources.push(one.source);
        directs.push(one.direct);
        devs.push(one.dev);
        paths.push(one.path);
    }
    sqlx::query(
        "INSERT INTO nv_code_scan_components(scan_id, workspace_id, attempt, ordinal, ecosystem, name, version, purl, source, direct, dev, path)
         SELECT s.scan_id, s.workspace_id, s.attempts, (listed.n - 1)::int4, listed.ecosystem, listed.name, listed.version,
                listed.purl, listed.source, listed.direct, listed.dev, listed.path
           FROM nv_code_scans s,
                unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::bool[], $8::bool[], $9::text[])
                  WITH ORDINALITY AS listed(ecosystem, name, version, purl, source, direct, dev, path, n)
          WHERE s.scan_id = $1::uuid",
    )
    .bind(scan_id)
    .bind(&ecosystems)
    .bind(&names)
    .bind(&versions)
    .bind(&purls)
    .bind(&sources)
    .bind(&directs)
    .bind(&devs)
    .bind(&paths)
    .execute(&mut *c)
    .await?;
    Ok(())
}
