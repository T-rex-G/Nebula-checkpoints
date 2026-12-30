//! What became of a workspace over the days that its owner asks for (NX-9):
//! counted by the store in one snapshot, for its owner alone. It is a read of
//! its own, in a line of its own, so that the figures of now never wait for it.

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::assets::Refused;
use nv_authority_pg::period::Days;

use crate::assets::{Assets, caller, finish, refuse, refused, unavailable};
use crate::assurance::OVER_TIME;
use crate::mint_correlation_id;
use crate::scans::PREFIX;

/// What is asked for: `from` and `to` (days, both or neither), `zone`, and
/// `assetId` or `connectionId`, each once at the most. Anything else is
/// refused, so that nobody takes the figures of a workspace, or of other days,
/// for those they named.
fn asked(raw: Option<&str>) -> Option<(Days, [Option<String>; 2])> {
    let (mut from, mut to, mut zone, mut asset, mut connection) = (None, None, None, None, None);
    for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let slot = match key.as_ref() {
            "from" => &mut from,
            "to" => &mut to,
            "zone" => &mut zone,
            "assetId" if is_lower_uuid(&value) => &mut asset,
            "connectionId" if is_lower_uuid(&value) => &mut connection,
            _ => return None,
        };
        if slot.replace(value.into_owned()).is_some() {
            return None;
        }
    }
    let days = Days::read(from, to, zone)?;
    (asset.is_none() || connection.is_none()).then_some((days, [asset, connection]))
}

fn invalid(correlation: &str) -> Response {
    refuse(
        StatusCode::BAD_REQUEST,
        "TRENDS_REQUEST_INVALID",
        "Ask for at most 92 days that have begun, both named or neither, in a time zone by its name, of the workspace, of one connection or of one repository.",
        correlation,
    )
}

async fn trends(
    State(assets): State<Assets>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some((days, of)) = asked(raw.as_deref()) else {
        return invalid(&correlation);
    };
    let Some(_place) = OVER_TIME.place_for(&who.workspace).await else {
        return unavailable(&correlation);
    };
    let of = of.each_ref().map(Option::as_deref);
    match assets
        .store
        .trends(&who.principal, &who.workspace, &days, of)
        .await
    {
        Ok(Ok(trends)) => finish(Json(trends).into_response(), &correlation),
        Ok(Err(Refused::OutOfRange)) => invalid(&correlation),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/trends"), get(trends))
        .with_state(assets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_is_read_whole_or_refused() {
        let id = "01234567-89ab-4cde-8f01-23456789abcd";
        let days = |days: [&str; 2], zone: &str| {
            let [from, to] = days.map(|day| Some(day.to_owned()));
            Days::read(from, to, Some(zone.to_owned()))
        };
        assert_eq!(
            asked(None),
            Days::read(None, None, None).map(|days| (days, [None, None]))
        );
        assert_eq!(
            asked(Some(&format!(
                "zone=Europe%2FParis&to=2026-12-20&from=2026-12-01&connectionId={id}"
            ))),
            days(["2026-12-01", "2026-12-20"], "Europe/Paris")
                .map(|days| (days, [None, Some(id.to_owned())]))
        );
        assert!(asked(Some(&format!("assetId={id}"))).is_some());
        for bad in [
            "from=2026-12-01",
            "to=2026-12-01",
            "from=2026-12-02&to=2026-12-01",
            "from=2026-01-01&to=2026-12-01",
            "from=2026-12-01&from=2026-12-01&to=2026-12-20",
            "zone=Paris",
            "zone=",
            "days=30",
            "assetId=x",
            "assetId=01234567-89AB-4CDE-8F01-23456789ABCD",
            &format!("assetId={id}&connectionId={id}"),
            &format!("assetId={id}&workspaceId={id}"),
        ] {
            assert_eq!(asked(Some(bad)), None, "{bad}");
        }
    }
}
