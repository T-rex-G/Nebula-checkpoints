//! Where a workspace stands, and what became of it over some days (ADR-128):
//! the figures of its first page, counted by the store in one snapshot for
//! its owner alone.

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::posture::{Posture, WINDOWS};
use serde::Serialize;

use crate::assets::{Assets, caller, finish, refuse, refused, unavailable};
use crate::assurance::place_for;
use crate::mint_correlation_id;
use crate::scans::PREFIX;

/// How many days are told of where the query does not say.
const DAYS: i32 = 30;

/// The figures, and whether this deployment looks at what is followed at all:
/// where it does not, what is followed is scanned by nobody.
#[derive(Serialize)]
struct Answer {
    #[serde(flatten)]
    posture: Posture,
    looks: bool,
}

/// What is asked for: `days` (7, 30 or 90) and `assetId`, each once at the
/// most. Anything else is refused, so that nobody takes the figures of a
/// workspace for those of something they named.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    days: i32,
    asset: Option<String>,
}

fn asked(raw: Option<&str>) -> Option<Asked> {
    let (mut days, mut asset) = (None, None);
    for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        let taken = match key.as_ref() {
            "days" => {
                let said = WINDOWS.into_iter().find(|days| days.to_string() == value)?;
                days.replace(said).is_some()
            }
            "assetId" if is_lower_uuid(&value) => asset.replace(value.into_owned()).is_some(),
            _ => return None,
        };
        if taken {
            return None;
        }
    }
    Some(Asked {
        days: days.unwrap_or(DAYS),
        asset,
    })
}

async fn posture(
    State(assets): State<Assets>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let Some(asked) = asked(raw.as_deref()) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "POSTURE_REQUEST_INVALID",
            "Ask for the last 7, 30 or 90 days, of the workspace or of one repository.",
            &correlation,
        );
    };
    let Some(_place) = place_for(&who.workspace).await else {
        return unavailable(&correlation);
    };
    let read = assets.store.posture(
        &who.principal,
        &who.workspace,
        asked.asset.as_deref(),
        asked.days,
    );
    match read.await {
        Ok(Ok(posture)) => {
            let looks = assets.makes_looks();
            finish(
                Json(Answer { posture, looks }).into_response(),
                &correlation,
            )
        }
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/posture"), get(posture))
        .with_state(assets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_is_read_whole_or_refused() {
        let of = |days, asset: Option<&str>| {
            Some(Asked {
                days,
                asset: asset.map(str::to_owned),
            })
        };
        let id = "01234567-89ab-4cde-8f01-23456789abcd";
        assert_eq!(asked(None), of(30, None));
        assert_eq!(asked(Some("")), of(30, None));
        assert_eq!(asked(Some("days=7")), of(7, None));
        assert_eq!(
            asked(Some(&format!("assetId={id}&days=90"))),
            of(90, Some(id))
        );
        for bad in [
            "days=1",
            "days=07",
            "days=+7",
            "days=7&days=30",
            "days=",
            "asset=x",
            "assetId=x",
            "assetId=01234567-89AB-4CDE-8F01-23456789ABCD",
            "days=7&workspaceId=01234567-89ab-4cde-8f01-23456789abcd",
        ] {
            assert_eq!(asked(Some(bad)), None, "{bad}");
        }
    }
}
