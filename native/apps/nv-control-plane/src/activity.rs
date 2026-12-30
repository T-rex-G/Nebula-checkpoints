//! What was recorded in a workspace, for its owner: a page of it at a time,
//! what was recorded since, and how much there was of it by days.
//!
//! It is of both halves of a workspace's assets, and answers where either is
//! served. No principal, correlation, authority or connection id leaves the
//! plane.

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nv_authority::clock::rfc3339_micros;
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::activity::{Cursor, MAX_EVENTS, Page, actor};
use nv_authority_pg::assets::Refused;
use nv_authority_pg::period::Days;

use crate::assets::{Core, PREFIX, caller, finish, refuse, refused, unavailable};
use crate::assurance::OVER_TIME;
use crate::mint_correlation_id;

/// How many characters a text has that is looked for.
const TEXT: std::ops::RangeInclusive<usize> = 2..=100;

/// A code as the store writes them: `connect`, `assurance`.
fn is_code(text: &str) -> bool {
    let mut bytes = text.bytes();
    text.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Narrows a page by one parameter: `stage` (a stage's code), `decision`
/// (`allow`, `deny` or `record`), `assetId` and `scanId` (lowercase UUIDs),
/// `source` (who or what did it) and `q` (2 to 100 characters). None where it
/// is none of them, is not as it has to be, or was there already.
fn narrow(page: &mut Page, key: &str, value: String) -> Option<()> {
    let slot = match key {
        "stage" if is_code(&value) => &mut page.stage,
        "decision" if matches!(value.as_str(), "allow" | "deny" | "record") => &mut page.decision,
        "assetId" if is_lower_uuid(&value) => &mut page.asset_id,
        "scanId" if is_lower_uuid(&value) => &mut page.scan_id,
        "source" if [actor::YOU, actor::MEMBER, actor::SERVICE].contains(&value.as_str()) => {
            &mut page.source
        }
        "q" if TEXT.contains(&value.chars().count()) && !value.contains(char::is_control) => {
            &mut page.text
        }
        _ => return None,
    };
    slot.replace(value).is_none().then_some(())
}

/// A page as the query asks for it: `before` (a cursor the plane gave), `limit`
/// (1 to 200), `from` and `to` (instants, the second not of it), and what it is
/// narrowed to. Each at most once; anything else, or a value out of shape,
/// refuses.
fn page(raw: Option<&str>) -> Option<Page> {
    let mut page = Page::default();
    for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let is_new = match key.as_ref() {
            "before" => page.before.replace(Cursor::parse(&value)?).is_none(),
            "limit" => {
                let limit = value.parse().ok().filter(|n| (1..=MAX_EVENTS).contains(n));
                page.limit
                    .replace(limit.filter(|_| !value.starts_with('+'))?)
                    .is_none()
            }
            "from" => page.from.replace(rfc3339_micros(&value)?).is_none(),
            "to" => page.to.replace(rfc3339_micros(&value)?).is_none(),
            key => {
                narrow(&mut page, key, value.into_owned())?;
                true
            }
        };
        if !is_new {
            return None;
        }
    }
    let any = page.from.zip(page.to).is_none_or(|(from, to)| from < to);
    any.then_some(page)
}

/// The days that are asked for, and what is counted of them: `from`, `to` and
/// `zone` as in the figures over time, and what a page can be narrowed to.
fn days(raw: Option<&str>) -> Option<(Days, Page)> {
    let (mut from, mut to, mut zone, mut page) = (None, None, None, Page::default());
    for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let value = value.into_owned();
        let slot = match key.as_ref() {
            "from" => &mut from,
            "to" => &mut to,
            "zone" => &mut zone,
            key => {
                narrow(&mut page, key, value)?;
                continue;
            }
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }
    Some((Days::read(from, to, zone)?, page))
}

/// The cursor a reader follows from, when that is all the query says.
fn after(raw: Option<&str>) -> Option<Cursor> {
    Cursor::parse(raw?.strip_prefix("after=")?)
}

/// What cannot be asked, as every question about the activity is refused.
fn invalid(message: &'static str, correlation: &str) -> Response {
    refuse(
        StatusCode::BAD_REQUEST,
        "ACTIVITY_REQUEST_INVALID",
        message,
        correlation,
    )
}

/// The workspace's recorded decisions for its owner, a page at a time: newest
/// first, or, with `after` and nothing else, what was recorded since then,
/// oldest first.
async fn activity(
    State(core): State<Core>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&core, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if let Some(after) = after(raw.as_deref()) {
        return match core
            .store
            .activity_since(&who.principal, &who.workspace, after)
            .await
        {
            Ok(Ok(since)) => finish(Json(since).into_response(), &correlation),
            Ok(Err(refusal)) => refused(refusal, &correlation),
            Err(_) => unavailable(&correlation),
        };
    }
    let Some(page) = page(raw.as_deref()) else {
        return invalid(
            "Ask for activity before a cursor the service gave, at most 200 at a time, from one instant until another, by stage, decision, source, repository, scan or text.",
            &correlation,
        );
    };
    match core
        .store
        .activity_page(&who.principal, &who.workspace, page)
        .await
    {
        Ok(Ok(activity)) => finish(Json(activity).into_response(), &correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

/// How many records of each decision there were on each day.
async fn by_days(
    State(core): State<Core>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    const HOW: &str = "Ask for at most 92 days that have begun, both named or neither, in a time zone by its name, by stage, decision, source, repository, scan or text.";
    let correlation = mint_correlation_id();
    let who = match caller(&core, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some((days, page)) = days(raw.as_deref()) else {
        return invalid(HOW, &correlation);
    };
    let Some(_place) = OVER_TIME.place_for(&who.workspace).await else {
        return unavailable(&correlation);
    };
    match core
        .store
        .activity_days(&who.principal, &who.workspace, &days, page)
        .await
    {
        Ok(Ok(counts)) => finish(Json(counts).into_response(), &correlation),
        Ok(Err(Refused::OutOfRange)) => invalid(HOW, &correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(core: Core) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/activity"), get(activity))
        .route(&format!("{PREFIX}/activity/days"), get(by_days))
        .with_state(core)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "01234567-89ab-4cde-8f01-23456789abcd";

    #[test]
    fn a_page_is_read_whole_or_refused() {
        assert_eq!(page(None), Some(Page::default()));
        let asked = page(Some(&format!(
            "from=2026-12-20T00:00:00Z&to=2026-12-20T00:00:01Z&source=member&q=a%20b&assetId={ID}&stage=scan&decision=record&scanId={ID}&limit=200"
        )));
        let from = 1_797_724_800_000_000;
        assert_eq!(
            asked,
            Some(Page {
                before: None,
                limit: Some(200),
                from: Some(from),
                to: Some(from + 1_000_000),
                stage: Some("scan".to_owned()),
                decision: Some("record".to_owned()),
                asset_id: Some(ID.to_owned()),
                scan_id: Some(ID.to_owned()),
                source: Some("member".to_owned()),
                text: Some("a b".to_owned()),
            })
        );
        let long = format!("q={}", "x".repeat(101));
        for bad in [
            "from=2026-12-20",
            "from=2026-12-20T00:00:00Z&to=2026-12-20T00:00:00Z",
            "from=2026-12-20T00:00:00Z&from=2026-12-20T00:00:00Z",
            "source=system",
            "source=you&source=you",
            "q=a",
            "q=a%00b",
            "q=ab&q=ab",
            &long,
            "limit=0",
            "limit=201",
            "limit=+5",
            "zone=UTC",
            "actor=you",
        ] {
            assert_eq!(page(Some(bad)), None, "{bad}");
        }
        assert!(page(Some("q=%C3%A9%C3%A9")).is_some(), "two characters");
    }

    #[test]
    fn days_are_asked_with_what_a_page_is_narrowed_to() {
        let of = |from: &str, to: &str, zone: &str| {
            Days::read(
                Some(from.to_owned()),
                Some(to.to_owned()),
                Some(zone.to_owned()),
            )
        };
        let read = days(Some(
            "from=2026-12-01&to=2026-12-20&zone=Europe/Paris&source=you&q=ab",
        ));
        let read = read.map(|(days, page)| (Some(days), page.source, page.text));
        assert_eq!(
            read,
            Some((
                of("2026-12-01", "2026-12-20", "Europe/Paris"),
                Some("you".to_owned()),
                Some("ab".to_owned())
            ))
        );
        assert!(days(None).is_some());
        for bad in [
            "from=2026-12-01",
            "zone=UTC&zone=UTC",
            "zone=CET",
            "limit=5",
            "before=1_x",
            "after=1_x",
            "q=a",
        ] {
            assert!(days(Some(bad)).is_none(), "{bad}");
        }
    }
}
