//! How much was read of the repositories that are counted, how old that is, and
//! what was listed and named of their packages (NX-9).
//!
//! How far each repository was read is told of it in the same answer. The sums
//! are made from there and not asked for again, so no page has to make them
//! and the two cannot differ. Where the answer tells of the first repositories
//! alone, the sums are of those.

use nv_authority::clock::rfc3339_micros;
use serde::Serialize;
use sqlx::Row;

use super::Ask;
use crate::advisories::{LISTED, WHOLE};
use crate::findings::{Assessed, Succeeded};

/// A result that is older than this is not told as one of now.
const OLD_DAYS: i64 = 30;
/// Up to how many days old the results of each band are. The last has the rest.
const AGES: [Option<i64>; 4] = [Some(1), Some(7), Some(OLD_DAYS), None];
const DAY_MICROS: i64 = 86_400_000_000;

/// The files of the latest results that say how many there were of each kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Files {
    pub eligible: i64,
    pub read: i64,
    /// Of a kind that the scanner does not read, and so not eligible.
    pub unsupported: i64,
    /// Eligible, and too large or not readable.
    pub oversize: i64,
    pub unreadable: i64,
    /// How many repositories have such a result.
    pub of: i64,
}

/// How many repositories have a latest result that is so many days old at the
/// most, and older than those of the band before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Age {
    pub up_to_days: Option<i64>,
    pub count: i64,
}

/// How far the repositories were read. Each is in one part, by its latest scan
/// whatever became of it: `complete`, `partial`, `unsuccessful`, `running` or
/// `never`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub repositories: i64,
    pub complete: i64,
    pub partial: i64,
    pub unsuccessful: i64,
    pub running: i64,
    pub never: i64,
    /// Of those with a result, by whether it may be told as one of now.
    pub current: i64,
    pub not_current: i64,
    pub files: Files,
    pub ages: Vec<Age>,
}

/// The latest inventories of the repositories that have one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inventory {
    pub of: i64,
    /// Those that are of every manifest, with all that they listed kept.
    pub whole: i64,
    pub packages: i64,
    pub kept: i64,
}

/// The versions that an advisory names which stands, each once for a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Components {
    pub affected: i64,
    /// Those that are not known to be affected by any, and may be.
    pub possible: i64,
    /// Of both together, what a manifest asks for itself, and what is needed for development alone.
    pub direct: i64,
    pub dev: i64,
    /// Those affected of which each advisory that says so names a version that mends it.
    pub fixable: i64,
}

fn count(of: &mut i64) {
    *of = of.saturating_add(1);
}

/// Read in full, as the coverage says and as its own numbers agree.
fn whole(result: &Succeeded) -> bool {
    let read = &result.coverage;
    read.complete && read.read >= read.eligible && read.unreadable == 0
}

/// Whether a result may be told as one of now, as the pages say it
/// (`assetStanding`, `standing-model.ts`): its repository can be read, no later
/// scan took its place without a result, the branch was not found at another
/// commit since it was asked for, it is not old, and it is not silent of what
/// the repository waives, as every result from before that was listed is.
fn is_current(one: &Assessed, result: &Succeeded, age: Option<i64>) -> bool {
    let last = one.latest_scan.as_ref();
    let moved = one.head.as_ref().is_some_and(|head| {
        head.branch == one.default_branch
            && head.sha != result.scan.commit
            && head.checked_at > result.scan.requested_at
    });
    one.authority_current
        && last.is_some_and(|scan| scan.state == "succeeded")
        && !moved
        && result.coverage.waived
        && age.is_some_and(|age| age <= OLD_DAYS.saturating_mul(DAY_MICROS))
}

/// Adds up what is told of each repository that is counted, as of a moment.
pub(super) fn coverage(assets: &[Assessed], as_of: &str) -> Coverage {
    let mut told = Coverage {
        ages: AGES
            .map(|up_to_days| Age {
                up_to_days,
                count: 0,
            })
            .to_vec(),
        ..Coverage::default()
    };
    let now = rfc3339_micros(as_of);
    let counted = |one: &&Assessed| one.selected && one.presence == "listed";
    for one in assets.iter().filter(counted) {
        count(&mut told.repositories);
        let result = one.latest_succeeded.as_ref();
        let last = one.latest_scan.as_ref().map(|scan| scan.state.as_str());
        count(match last {
            None => &mut told.never,
            Some("queued" | "running") => &mut told.running,
            Some("succeeded") if result.is_some_and(whole) => &mut told.complete,
            Some("succeeded") => &mut told.partial,
            Some(_) => &mut told.unsuccessful,
        });
        let Some(result) = result else {
            continue;
        };
        let finished = result.scan.finished_at.as_deref().and_then(rfc3339_micros);
        let age = now
            .zip(finished)
            .and_then(|(now, then)| now.checked_sub(then));
        count(if is_current(one, result, age) {
            &mut told.current
        } else {
            &mut told.not_current
        });
        let within = |band: &&mut Age| {
            band.up_to_days
                .is_none_or(|days| age.is_some_and(|age| age <= days.saturating_mul(DAY_MICROS)))
        };
        if let Some(band) = told.ages.iter_mut().find(within) {
            count(&mut band.count);
        }
        let read = &result.coverage;
        if let Some(unsupported) = read.unsupported {
            let files = &mut told.files;
            for (sum, more) in [
                (&mut files.eligible, read.eligible),
                (&mut files.read, read.read),
                (&mut files.unsupported, unsupported),
                (&mut files.oversize, read.oversize),
                (&mut files.unreadable, read.unreadable),
                (&mut files.of, 1),
            ] {
                *sum = sum.saturating_add(more);
            }
        }
    }
    told
}

pub(super) async fn inventory(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
) -> Result<Inventory, sqlx::Error> {
    let statement = format!(
        " SELECT count(*) AS repositories, count(*) FILTER (WHERE {WHOLE}) AS whole, COALESCE(sum(s.listed), 0)::int8 AS packages, COALESCE(sum(s.kept), 0)::int8 AS kept
           FROM (SELECT asset_id, $1::uuid AS workspace_id FROM counted) r CROSS JOIN LATERAL ({LISTED}) s WHERE $3::int IS NOT NULL"
    );
    let rows = ask.rows(c, &statement).await?;
    let row = rows.first().ok_or(sqlx::Error::RowNotFound)?;
    Ok(Inventory {
        of: row.try_get("repositories")?,
        whole: row.try_get("whole")?,
        packages: row.try_get("packages")?,
        kept: row.try_get("kept")?,
    })
}

pub(super) async fn components(
    c: &mut sqlx::PgConnection,
    ask: &Ask<'_>,
) -> Result<Components, sqlx::Error> {
    let statement = ", named AS (
            SELECT bool_or(o.state = 'affected') AS affected, bool_or(o.direct) AS direct, bool_and(o.dev) AS dev, bool_and(o.fixed IS NOT NULL) FILTER (WHERE o.state = 'affected') AS fixable
              FROM counted CROSS JOIN LATERAL (SELECT * FROM nv_asset_advisories t WHERE t.workspace_id = $1::uuid AND t.asset_id = counted.asset_id AND t.ended_at IS NULL OFFSET 0) o
             WHERE $3::int IS NOT NULL GROUP BY o.asset_id, o.ecosystem, o.name, o.version)
         SELECT count(*) FILTER (WHERE affected) AS affected, count(*) FILTER (WHERE NOT affected) AS possible, count(*) FILTER (WHERE direct) AS direct,
                count(*) FILTER (WHERE dev) AS dev, count(*) FILTER (WHERE fixable) AS fixable FROM named";
    let rows = ask.rows(c, statement).await?;
    let row = rows.first().ok_or(sqlx::Error::RowNotFound)?;
    Ok(Components {
        affected: row.try_get("affected")?,
        possible: row.try_get("possible")?,
        direct: row.try_get("direct")?,
        dev: row.try_get("dev")?,
        fixable: row.try_get("fixable")?,
    })
}
