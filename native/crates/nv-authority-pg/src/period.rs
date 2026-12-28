//! Days as a reader's own calendar has them, for what is told by time (NX-9).
//!
//! A day is one of the reader's time zone, and begins when the database's own
//! zones say that it does: one on which the clocks are changed has 23 or 25
//! hours. Every instant is of one bucket, and each begins where the one before
//! it ends.

use nv_authority::clock::rfc3339_micros;
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

/// The most days that may be asked for.
pub const MOST_DAYS: i64 = 92;
/// So many are told day by day. More are told by seven together.
const DAY_BY_DAY: i64 = 31;
/// How many are told where none are named, with today.
const USUAL: i64 = 30;
const DAY_MICROS: i64 = 86_400_000_000;
const TIME: &str = "'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'";

/// The days that are asked for, by the reader's calendar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Days {
    /// The first and the last, both included.
    span: Option<[String; 2]>,
    zone: String,
}

/// The number since 1970 of a day that there is, written `YYYY-MM-DD`.
fn day(text: &str) -> Option<i64> {
    let begins = rfc3339_micros(&format!("{text}T00:00:00Z"));
    let day = begins.filter(|_| text.len() == 10)?.checked_div(DAY_MICROS);
    day.filter(|day| *day >= 0)
}

/// Whether this can be a time zone's name: `UTC`, or an area and a place in it
/// as IANA has them. `PostgreSQL` takes more than that for one. `CET` is an
/// hour to it that no summer moves, and any word with a number behind it is so
/// many hours. So nothing without an area is a name here, and nothing with a
/// number but the whole hours of `Etc`.
fn is_zone(name: &str) -> bool {
    let word = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_uppercase())
            && part
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-'))
    };
    let hours = |said: &str| {
        let hours = said.parse::<i8>();
        hours.is_ok_and(|hours| (-14..=12).contains(&hours) && format!("{hours:+}") == said)
    };
    name == "UTC"
        || (name.len() <= 64 && name.contains('/') && name.split('/').all(word))
        || name.strip_prefix("Etc/GMT").is_some_and(hours)
}

impl Days {
    /// What a question says of its days: the first and the last, both or
    /// neither, and the time zone, which is UTC where it names none. None where
    /// one is not written as it has to be, or more is asked for than may be.
    #[must_use]
    pub fn read(from: Option<String>, to: Option<String>, zone: Option<String>) -> Option<Self> {
        let span = match (from, to) {
            (None, None) => None,
            (Some(from), Some(to)) => {
                let more = day(&to)?.checked_sub(day(&from)?)?;
                Some((0..MOST_DAYS).contains(&more).then_some([from, to])?)
            }
            _ => return None,
        };
        let zone = zone.unwrap_or_else(|| "UTC".to_owned());
        is_zone(&zone).then_some(Self { span, zone })
    }
}

/// A part of the period. Its end is not of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bucket {
    pub from: String,
    pub to: String,
}

/// The days that were asked for, as instants, and the parts they are told by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Period {
    /// The moment that all of the answer is true of.
    pub as_of: String,
    pub from: String,
    /// Not of the period itself, and still to come where today is its last day.
    pub to: String,
    pub zone: String,
    /// `day`, or `week` for seven of them.
    pub bucket: &'static str,
    /// The earliest first. The last is whole, and the first may have fewer days.
    pub buckets: Vec<Bucket>,
    /// Where each of them begins, and then where the last ends.
    #[serde(skip)]
    pub(crate) edges: Vec<String>,
    /// Where the period of as many days before this one begins.
    #[serde(skip)]
    pub(crate) before: String,
}

impl Period {
    /// The days asked for, by the clock and the zones of the database. None
    /// where it has no such zone, or the last of them has not begun there.
    pub(crate) async fn of(
        c: &mut sqlx::PgConnection,
        days: &Days,
    ) -> Result<Option<Self>, sqlx::Error> {
        let starts = |day: &str| {
            format!("to_char(({day})::timestamp AT TIME ZONE $1 AT TIME ZONE 'UTC', {TIME})")
        };
        let read = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT to_char(now() AT TIME ZONE 'UTC', {TIME}) AS as_of, last <= today AS begun, step > 1 AS by_week, {before} AS before,
                    ARRAY(SELECT {begins} FROM (SELECT first UNION SELECT last + 1 - n * step FROM generate_series(0, last - first) n) e(day)
                           WHERE e.day >= first ORDER BY e.day) AS edges
               FROM (SELECT *, CASE WHEN last - first < {DAY_BY_DAY} THEN 1 ELSE 7 END AS step
                       FROM (SELECT today, COALESCE($3::date, today) AS last, COALESCE($2::date, today + 1 - {USUAL}) AS first
                               FROM (SELECT (now() AT TIME ZONE $1)::date AS today) t) d) s",
            before = starts("first - (last + 1 - first)"),
            begins = starts("e.day"),
        )))
        .bind(&days.zone)
        .bind(days.span.as_ref().map(|[from, _]| from))
        .bind(days.span.as_ref().map(|[_, to]| to))
        .fetch_one(c)
        .await;
        let row = match read {
            // `PostgreSQL` has no such zone.
            Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("22023") => {
                return Ok(None);
            }
            read => read?,
        };
        let edges: Vec<String> = row.try_get("edges")?;
        let (Some(from), Some(to), true) = (edges.first(), edges.last(), row.try_get("begun")?)
        else {
            return Ok(None);
        };
        let by_week: bool = row.try_get("by_week")?;
        let buckets = edges.iter().zip(edges.iter().skip(1));
        Ok(Some(Self {
            as_of: row.try_get("as_of")?,
            from: from.clone(),
            to: to.clone(),
            zone: days.zone.clone(),
            bucket: if by_week { "week" } else { "day" },
            buckets: buckets
                .map(|(from, to)| Bucket {
                    from: from.clone(),
                    to: to.clone(),
                })
                .collect(),
            before: row.try_get("before")?,
            edges,
        }))
    }

    /// One of these for each bucket.
    pub(crate) fn each<T: Clone>(&self, empty: T) -> Vec<T> {
        vec![empty; self.buckets.len()]
    }
}

/// The period as a statement asks for it, worked out once from the edges that
/// are its parameter `edges`. Worked out beside a column they were worked out
/// for each row anew, which took longer than to read the row.
pub(crate) fn period(edges: &str) -> String {
    format!(
        "period AS MATERIALIZED (SELECT p.edges, p.edges[1] AS since, p.edges[cardinality(p.edges)] AS until FROM (SELECT {edges}::text[]::timestamptz[] AS edges) p)"
    )
}

/// Which bucket of the period this instant is of. The first is 1.
pub(crate) fn bucket_of(at: &str) -> String {
    format!("width_bucket({at}, (SELECT edges FROM period))")
}

/// Whether this instant is of the period.
pub(crate) fn within(at: &str) -> String {
    format!("{at} >= (SELECT since FROM period) AND {at} < (SELECT until FROM period)")
}

/// Of a list with an entry for each bucket the one that a row is of, by its `n`.
pub(crate) fn entry<'a, T>(
    list: &'a mut [T],
    row: &PgRow,
) -> Result<Option<&'a mut T>, sqlx::Error> {
    let n: i32 = row.try_get("n")?;
    let place = usize::try_from(n).ok().and_then(|n| n.checked_sub(1));
    Ok(place.and_then(|place| list.get_mut(place)))
}

#[cfg(test)]
mod tests {
    use super::{Days, is_zone};

    #[test]
    fn days_are_read_as_they_are_written_or_not_at_all() {
        let read = |from: &str, to: &str| {
            let [from, to] = [from, to].map(|day| (!day.is_empty()).then(|| day.to_owned()));
            Days::read(from, to, None).is_some()
        };
        for (from, to) in [
            ("", ""),
            ("2026-12-20", "2026-12-20"),
            ("2026-10-01", "2026-12-31"),
            ("2024-02-29", "2024-03-01"),
        ] {
            assert!(read(from, to), "{from} to {to}");
        }
        for (from, to) in [
            ("2026-12-20", ""),
            ("", "2026-12-20"),
            ("2026-12-21", "2026-12-20"),
            ("2026-09-30", "2026-12-31"),
            ("2026-02-29", "2026-03-01"),
            ("2026-12-20", "2026-12-32"),
            ("2026-12-20T00:00:00Z", "2026-12-21"),
            ("26-12-20", "26-12-21"),
            ("0000-01-01", "0000-01-02"),
            ("+026-12-20", "+026-12-20"),
        ] {
            assert!(!read(from, to), "{from} to {to}");
        }
    }

    #[test]
    fn a_zone_is_named_with_its_area() {
        for name in [
            "UTC",
            "Europe/Paris",
            "America/Port-au-Prince",
            "America/Argentina/Buenos_Aires",
            "Etc/GMT+12",
            "Etc/GMT-14",
        ] {
            assert!(is_zone(name), "{name}");
        }
        // The database would take most of these for a zone, and for another one than whoever wrote them.
        for name in [
            "",
            "utc",
            "CET",
            "EST5EDT",
            "Europe/Paris5",
            "Foo/Bar+3",
            "+02:00",
            "Etc/GMT+13",
            "Etc/GMT+05",
            "Etc/GMT5",
            "right/Europe/Paris",
            "Europe/",
            "/Paris",
            "Europe/../Paris",
            "Europe/Paris'",
        ] {
            assert!(!is_zone(name), "{name}");
        }
    }
}
