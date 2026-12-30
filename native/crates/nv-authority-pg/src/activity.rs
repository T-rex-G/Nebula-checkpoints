//! What happened in a workspace, newest first (NX-6): the asset audit the
//! plane already writes, read back for the workspace's owner.
//!
//! Every connection, admission, scan, refusal and finding decision the plane
//! makes is a row of `nv_asset_audit`, written in the same transaction as the
//! change it records. This reads them for one workspace, held to its active
//! owner as every other read is. It names no principal: an event is the
//! reader's own, another member's, or the service's (a provider delivery or a
//! worker's step). Correlation ids, authority and connection ids stay inside.
//!
//! It is read two ways: back in time from the newest, a page at a time, and
//! forward from a cursor, for a reader that follows what is recorded next
//! (NX-7). A record's instant is taken before its transaction commits, so a
//! later instant can be seen first. Forward reading therefore steps past an
//! instant only once no transaction can still add to it ([`SETTLED_SECONDS`]):
//! none is lost, and a young one may be given again, by the same id.

use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::{Postgres, Row};

use crate::assets::{AssetStore, Outcome, PLANNED_BY_VALUES, Scope};
use crate::scans::changed;

mod days;

pub use days::{ActivityDays, Recorded};

/// The most events one read returns.
pub const MAX_EVENTS: i64 = 200;

/// Who an event is attributed to, as the reader sees it.
pub mod actor {
    /// The reader recorded it.
    pub const YOU: &str = "you";
    /// Another member of the workspace recorded it.
    pub const MEMBER: &str = "member";
    /// No principal: a provider delivery or a worker's step.
    pub const SERVICE: &str = "service";
}

/// The stage a finding decision is recorded under (findings.rs).
pub const TRIAGE: &str = "triage";
const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// One recorded decision of the plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub at: String,
    /// Where in the plane it was decided, such as `connect`, `scan` or `triage`.
    pub stage: String,
    /// `allow`, `deny` or `record`.
    pub decision: String,
    /// Why, as a code: `verified`, `not_owner`, `finding_decided`, ...
    pub reason: String,
    /// `you`, `member` or `service`.
    pub actor: String,
    pub asset_id: Option<String>,
    /// The repository's or site's name while this workspace keeps the asset.
    pub full_name: Option<String>,
    pub scan_id: Option<String>,
    /// The audit row's own id: the same event from one read to the next.
    pub event_id: String,
    /// For a scan's own steps (043): the stage the scan had reached.
    pub scan_stage: Option<String>,
    /// For a triage decision (045): the finding it concerns. None for a
    /// decision recorded before the audit kept it.
    pub finding_id: Option<String>,
    /// The commit of the scan it is about, while the scan is kept.
    pub commit: Option<String>,
    /// For a published result: what it changed. None for one published
    /// before that was kept.
    pub change: Option<Change>,
    /// For a repository judged again by advisories (057): how many came to
    /// name a version it states, and how many no longer do.
    pub advisories: Option<Advisories>,
    /// For a repository whose earlier results were asked about again (058):
    /// how many that stood do no more, how many that did not do now, and of
    /// how many something else is said, those among them.
    pub claims: Option<Claims>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Advisories {
    pub begun: i32,
    pub ended: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Claims {
    pub recalled: i32,
    pub restored: i32,
    pub changed: i32,
}

/// What a published result holds, and how it differs from the asset's result
/// before it: counted as it was published, in its own transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub findings: i64,
    /// Whether the scan read every file it called eligible.
    pub complete: bool,
    /// The commit of the result before, or none: this is the asset's first.
    pub since: Option<String>,
    /// Findings it holds that the result before did not.
    pub added: i64,
    /// Findings the result before held that it does not.
    pub gone: i64,
    /// Whether the two looked alike: both read everything, under the same
    /// rules, the same naming of credentials and the same dependency lookups
    /// (advisories, licences, registries), none left unanswered. Where they
    /// did not, a finding that is gone may only not have been looked for, and
    /// one added may be old. Where they did, what a source says of a
    /// dependency may still have changed, and not the code.
    pub alike: bool,
}

/// How long a record may still be on its way. Its instant is no earlier than
/// its transaction's start, and a store's transaction is given three seconds
/// in all ([`crate::Limits`]), its commit included; this leaves two more.
const SETTLED_SECONDS: i64 = 5;
/// How long a writer that does not end holds a reader back: one opened by
/// hand and left open does not keep everyone from what was recorded since.
const HELD_SECONDS: i64 = 60;
/// Before every id of its instant.
const NO_ID: &str = "00000000-0000-0000-0000-000000000000";

/// A page of events, newest first, and whether older ones were left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Activity {
    pub events: Vec<Event>,
    pub truncated: bool,
    /// Where the next, older page starts, while one remains: give it back as `before`.
    pub next_cursor: Option<String>,
    /// For the newest page: where to follow from. Given back as `after`, it
    /// brings all that is recorded from then on, and the youngest events of
    /// this page again.
    pub live_cursor: Option<String>,
}

/// What was recorded after a cursor, the oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Since {
    pub events: Vec<Event>,
    /// Whether more is recorded already.
    pub truncated: bool,
    /// Where to go on from: given back as `after`. An event younger than
    /// [`SETTLED_SECONDS`], or than the second that these began in, is after it
    /// still, and comes again.
    pub cursor: String,
}

/// Where a page starts: before this event, by its instant (microseconds
/// since the epoch) and its id, which keeps the order of one instant's
/// events. Written `<micros>_<event id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub micros: i64,
    pub event_id: String,
}

impl Cursor {
    /// A cursor this store wrote, or `None`: digits, `_`, a lowercase UUID.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (micros, id) = text.split_once('_')?;
        let digits = (1..=19).contains(&micros.len()) && micros.bytes().all(|b| b.is_ascii_digit());
        let shaped = id.len() == 36
            && id.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }
            });
        if !digits || !shaped {
            return None;
        }
        Some(Self {
            micros: micros.parse().ok()?,
            event_id: id.to_owned(),
        })
    }
}

impl std::fmt::Display for Cursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}_{}", self.micros, self.event_id)
    }
}

/// What a page asks for: older than `before`, at most `limit` (1 to
/// [`MAX_EVENTS`]), from an instant until another, which is not of it, and only
/// events of a stage, a decision, an asset, a scan or a source, or of what
/// `text` is a part of. All of them narrow together. The control plane has
/// checked each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    pub before: Option<Cursor>,
    pub limit: Option<i64>,
    /// In microseconds since the epoch, as a [`Cursor`] has them.
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub stage: Option<String>,
    pub decision: Option<String>,
    pub asset_id: Option<String>,
    pub scan_id: Option<String>,
    /// Who or what did it, as [`actor`] has them.
    pub source: Option<String>,
    /// In a repository's or a site's name, or where a commit, or the id of a
    /// scan or of a finding, begins; in either case of letters.
    pub text: Option<String>,
}

/// How many records one answer looks through for those that it is narrowed to,
/// the latest first. A page says from where to go on.
pub const MOST_LOOKED: i64 = 100_000;

/// What the text `$8` is a part of: found once, and not beside each record.
const MEANT: &str = "meant AS MATERIALIZED (
            SELECT r.asset_id FROM nv_asset_repositories r WHERE r.workspace_id = $1::uuid AND $8::text IS NOT NULL AND strpos(lower(r.full_name), lower($8)) > 0
             UNION ALL
            SELECT s.asset_id FROM nv_asset_sites s WHERE s.workspace_id = $1::uuid AND $8::text IS NOT NULL AND strpos(s.target, lower($8)) > 0
         ), of_commit AS MATERIALIZED (
            SELECT n.scan_id FROM nv_code_scans n WHERE n.workspace_id = $1::uuid AND lower($8::text) ~ '^[0-9a-f]+$' AND starts_with(n.commit_sha, lower($8)))";

/// Who an event of the audit row `a` is attributed to, for the reader `$2`.
fn attributed() -> String {
    format!(
        "CASE WHEN a.actor_principal_id IS NULL THEN '{service}' WHEN a.actor_principal_id = $2::uuid THEN '{you}' ELSE '{member}' END",
        service = actor::SERVICE,
        you = actor::YOU,
        member = actor::MEMBER,
    )
}

/// Whether the audit row `a` is of what a [`Page`] is narrowed to, by the
/// parameters that [`narrowed`] gives.
fn asked_for() -> String {
    format!(
        "($3::text IS NULL OR a.stage = $3) AND ($4::text IS NULL OR a.decision = $4) AND ($5::uuid IS NULL OR a.asset_id = $5::uuid)
                AND ($6::uuid IS NULL OR a.job_id = $6::uuid) AND ($7::text IS NULL OR {attributed} = $7)
                AND ($8::text IS NULL OR a.asset_id IN (SELECT meant.asset_id FROM meant) OR a.job_id IN (SELECT of_commit.scan_id FROM of_commit)
                     OR starts_with(a.job_id::text, lower($8)) OR starts_with(lower(a.finding_id), lower($8)))",
        attributed = attributed(),
    )
}

/// A statement asked with whose activity it is, who reads it, and what the page
/// is narrowed to: the parameters from `$1` to `$8`.
fn narrowed(
    statement: String,
    [workspace, principal]: [&str; 2],
    page: Page,
) -> Query<'static, Postgres, PgArguments> {
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .bind(workspace.to_owned())
        .bind(principal.to_owned())
        .bind(page.stage)
        .bind(page.decision)
        .bind(page.asset_id)
        .bind(page.scan_id)
        .bind(page.source)
        .bind(page.text)
}

fn event_of(row: &PgRow) -> Result<Event, sqlx::Error> {
    Ok(Event {
        at: row.try_get("at_text")?,
        stage: row.try_get("stage")?,
        decision: row.try_get("decision")?,
        reason: row.try_get("reason")?,
        actor: row.try_get("actor")?,
        asset_id: row.try_get("asset_id")?,
        full_name: row.try_get("full_name")?,
        scan_id: row.try_get("scan_id")?,
        event_id: row.try_get("event_id")?,
        scan_stage: row.try_get("scan_stage")?,
        finding_id: row.try_get("finding_id")?,
        commit: row.try_get("commit_sha")?,
        change: row
            .try_get::<Option<String>, _>("change")?
            .and_then(|text| serde_json::from_str(&text).ok()),
        advisories: row
            .try_get::<Option<i32>, _>("advisories_begun")?
            .zip(row.try_get("advisories_ended")?)
            .map(|(begun, ended)| Advisories { begun, ended }),
        claims: row
            .try_get::<Option<i32>, _>("claims_recalled")?
            .zip(row.try_get("claims_restored")?)
            .zip(row.try_get("claims_changed")?)
            .map(|((recalled, restored), changed)| Claims {
                recalled,
                restored,
                changed,
            }),
    })
}

/// An event's columns and any `more`, for the reader `$2`, of the audit rows
/// `a` of the workspace `$1`, with its instant to the microsecond.
fn events(more: &str, rows: &str) -> String {
    format!(
        "SELECT {more}to_char(a.at AT TIME ZONE 'UTC', {TIME}) AS at_text, a.stage, a.decision, a.reason, {attributed} AS actor,
                a.asset_id::text AS asset_id, COALESCE(r.full_name, s.target) AS full_name, a.job_id::text AS scan_id,
                a.audit_id::text AS event_id, a.scan_stage, a.finding_id, n.commit_sha,
                CASE WHEN a.reason = 'published' THEN {change}::text END AS change, a.advisories_begun, a.advisories_ended,
                a.claims_recalled, a.claims_restored, a.claims_changed,
                (extract(epoch FROM a.at) * 1000000)::int8 AS at_micros
           FROM {rows} a
           LEFT JOIN nv_asset_repositories r ON r.asset_id = a.asset_id AND r.workspace_id = $1::uuid
           LEFT JOIN nv_asset_sites s ON s.asset_id = a.asset_id AND s.workspace_id = $1::uuid
           LEFT JOIN nv_code_scans n ON n.scan_id = a.job_id AND n.workspace_id = $1::uuid
          WHERE a.workspace_id = $1::uuid",
        attributed = attributed(),
        change = changed("n"),
    )
}

/// One page of what a [`Page`] is narrowed to, before the event of `$9` and
/// `$10`, from `$11` until `$12`, and of `$13` rows at most. The `last` record
/// that one answer looks at is a row whether it is asked for or not, where any
/// older ones are left: from there the next page goes on.
fn page_of_events() -> String {
    let looked = format!(
        "(SELECT o.*, row_number() OVER w = {MOST_LOOKED} AND lead(o.audit_id) OVER w IS NOT NULL AS last FROM nv_asset_audit o
                  WHERE o.workspace_id = $1::uuid AND o.at >= COALESCE(timestamptz 'epoch' + $11::int8 * interval '1 microsecond', '-infinity')
                    AND o.at < COALESCE(timestamptz 'epoch' + $12::int8 * interval '1 microsecond', 'infinity')
                    AND o.at <= COALESCE(timestamptz 'epoch' + $9::int8 * interval '1 microsecond', 'infinity')
                    AND ($9::int8 IS NULL OR (o.at, o.audit_id) < (timestamptz 'epoch' + $9::int8 * interval '1 microsecond', $10::uuid))
                 WINDOW w AS (ORDER BY o.at DESC, o.audit_id DESC) ORDER BY o.at DESC, o.audit_id DESC LIMIT {MOST_LOOKED})"
    );
    let asked = asked_for();
    format!(
        "WITH {MEANT} {events} AND (a.last OR ({asked})) ORDER BY a.at DESC, a.audit_id DESC LIMIT $13",
        events = events(
            &format!("a.last, COALESCE({asked}, false) AS asked, "),
            &looked
        ),
    )
}

/// Where an event is, as a page that goes on from it is asked for.
fn place_of(row: &PgRow) -> Result<Cursor, sqlx::Error> {
    Ok(Cursor {
        micros: row.try_get("at_micros")?,
        event_id: row.try_get("event_id")?,
    })
}

/// The instant before which nothing more can be recorded, in microseconds:
/// read by the transaction's own clock, which is no later than its snapshot,
/// and no later than the oldest writer still at work began ([`AssetStore::writing`]).
/// That one may write for another workspace, so the second before is said, and
/// not the moment.
async fn settled(c: &mut sqlx::PgConnection, writing: Option<i64>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT (extract(epoch FROM date_trunc('second', greatest(
                   least(now() - $1 * interval '1 second', timestamptz 'epoch' + $2::int8 * interval '1 microsecond'),
                   now() - $3 * interval '1 second'))) * 1000000)::int8",
    )
    .bind(SETTLED_SECONDS)
    .bind(writing)
    .bind(HELD_SECONDS)
    .fetch_one(&mut *c)
    .await
}

impl AssetStore {
    /// The workspace's newest events, for its active owner.
    ///
    /// # Errors
    ///
    /// The database's, when it cannot be read.
    pub async fn activity(&self, principal: &str, workspace: &str) -> Outcome<Activity> {
        self.activity_page(principal, workspace, Page::default())
            .await
    }

    /// One page of the workspace's events, newest first, for its active
    /// owner: keyset paged by (instant, id), so a page read later starts
    /// where the one before ended whatever was added since. One that is
    /// narrowed may have fewer events than it has room for, or none, and
    /// still say where older ones are to be looked for ([`MOST_LOOKED`]).
    ///
    /// # Errors
    ///
    /// The database's, when it cannot be read.
    pub async fn activity_page(
        &self,
        principal: &str,
        workspace: &str,
        mut page: Page,
    ) -> Outcome<Activity> {
        let (w, p) = (workspace.to_owned(), principal.to_owned());
        let limit = page.limit.unwrap_or(MAX_EVENTS).clamp(1, MAX_EVENTS);
        let writing = match page.before {
            Some(_) => None,
            None => self.writing().await?,
        };
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let (micros, before) = page
                        .before
                        .take()
                        .map(|cursor| (cursor.micros, cursor.event_id))
                        .unzip();
                    let live_cursor = match micros {
                        Some(_) => None,
                        None => Some(
                            Cursor {
                                micros: settled(c, writing).await?,
                                event_id: NO_ID.to_owned(),
                            }
                            .to_string(),
                        ),
                    };
                    sqlx::raw_sql(PLANNED_BY_VALUES).execute(&mut *c).await?;
                    let (from, to) = (page.from, page.to);
                    let mut rows = narrowed(page_of_events(), [&w, &p], page)
                        .bind(micros)
                        .bind(before)
                        .bind(from)
                        .bind(to)
                        .bind(limit.saturating_add(1))
                        .fetch_all(&mut *c)
                        .await?;
                    let kept = usize::try_from(limit).unwrap_or(usize::MAX);
                    let more = rows.len() > kept;
                    rows.truncate(kept);
                    let next_cursor = match rows.last() {
                        Some(last) if more || last.try_get("last")? => {
                            Some(place_of(last)?.to_string())
                        }
                        _ => None,
                    };
                    let mut events = Vec::new();
                    for row in &rows {
                        if row.try_get("asked")? {
                            events.push(event_of(row)?);
                        }
                    }
                    Ok(Ok(Activity {
                        events,
                        truncated: next_cursor.is_some(),
                        next_cursor,
                        live_cursor,
                    }))
                })
            },
        )
        .await
    }

    /// What was recorded in the workspace after a cursor, for its active
    /// owner, the oldest first and at most [`MAX_EVENTS`]. Read again and
    /// again from the cursor each answer gives, it brings every event at
    /// least once.
    ///
    /// # Errors
    ///
    /// The database's, when it cannot be read.
    pub async fn activity_since(
        &self,
        principal: &str,
        workspace: &str,
        after: Cursor,
    ) -> Outcome<Since> {
        let (w, p) = (workspace.to_owned(), principal.to_owned());
        let writing = self.writing().await?;
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let settled = settled(c, writing).await?;
                    // A cursor ahead of the clock: it was set back since, and what is recorded now comes before the cursor.
                    let after = if after.micros > settled {
                        Cursor {
                            micros: settled,
                            event_id: NO_ID.to_owned(),
                        }
                    } else {
                        after
                    };
                    let mut rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "{}
                            AND (a.at, a.audit_id) > (timestamptz 'epoch' + $3::int8 * interval '1 microsecond', $4::uuid)
                          ORDER BY a.at, a.audit_id
                          LIMIT $5",
                        events("", "nv_asset_audit")
                    )))
                    .bind(&w)
                    .bind(&p)
                    .bind(after.micros)
                    .bind(&after.event_id)
                    .bind(MAX_EVENTS.saturating_add(1))
                    .fetch_all(&mut *c)
                    .await?;
                    let kept = usize::try_from(MAX_EVENTS).unwrap_or(usize::MAX);
                    let truncated = rows.len() > kept;
                    rows.truncate(kept);
                    // As far as nothing can be added any more, and never past an event left out.
                    let mut cursor = after;
                    for row in &rows {
                        let place = place_of(row)?;
                        if place.micros < settled {
                            cursor = place;
                        }
                    }
                    if !truncated && cursor.micros < settled {
                        cursor = Cursor {
                            micros: settled,
                            event_id: NO_ID.to_owned(),
                        };
                    }
                    Ok(Ok(Since {
                        events: rows.iter().map(event_of).collect::<Result<_, _>>()?,
                        truncated,
                        cursor: cursor.to_string(),
                    }))
                })
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::{Cursor, SETTLED_SECONDS};

    #[test]
    fn nothing_settles_while_a_transaction_may_still_add_to_it() {
        let longest = crate::Limits::DEFAULT.read.as_secs();
        assert!(u64::try_from(SETTLED_SECONDS).unwrap_or(0) >= longest + 2);
    }

    #[test]
    fn a_cursor_reads_back_what_it_wrote_and_nothing_else() {
        let cursor = Cursor {
            micros: 1_766_256_000_123_456,
            event_id: "0a1b2c3d-0000-4000-8000-000000000001".to_owned(),
        };
        assert_eq!(Cursor::parse(&cursor.to_string()), Some(cursor));
        for text in [
            "",
            "_0a1b2c3d-0000-4000-8000-000000000001",
            "12_0A1B2C3D-0000-4000-8000-000000000001",
            "12-0a1b2c3d-0000-4000-8000-000000000001",
            "12_0a1b2c3d00004000800000000000000001",
            "x1_0a1b2c3d-0000-4000-8000-000000000001",
            "99999999999999999999_0a1b2c3d-0000-4000-8000-000000000001",
            "12_0a1b2c3d-0000-4000-8000-000000000001_",
        ] {
            assert_eq!(Cursor::parse(text), None, "{text} is not a cursor");
        }
    }
}
