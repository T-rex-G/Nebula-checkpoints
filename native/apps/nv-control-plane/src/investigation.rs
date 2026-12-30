//! One question about the workspace's records, followed from an advisory,
//! from a finding or from an earlier result (ADR-129). The store reads it in
//! one snapshot for the owner alone; nothing is kept of what was asked.

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::investigation::Start;

use crate::assets::{Assets, caller, finish, refuse, refused, unavailable};
use crate::assurance::place_for;
use crate::mint_correlation_id;
use crate::scans::{PREFIX, STANDING_BYTES};

/// Where a question starts, as the query says it: `advisory`, and `assetId`
/// for one repository alone; or `assetId`, and `findingId` or `claimId`. Each
/// once at the most, and nothing else, so that nobody takes one answer for
/// another.
#[derive(Debug, Default, PartialEq, Eq)]
struct Asked {
    advisory: Option<String>,
    asset: Option<String>,
    finding: Option<String>,
    claim: Option<String>,
}

/// An advisory's id, or another name that it goes by, as its feed writes one.
fn is_advisory(said: &str) -> bool {
    (3..=64).contains(&said.len())
        && said.starts_with(|c: char| c.is_ascii_alphabetic())
        && said
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_finding(said: &str) -> bool {
    (1..=128).contains(&said.len())
        && said
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl Asked {
    fn of(raw: Option<&str>) -> Option<Self> {
        let mut asked = Self::default();
        for (key, value) in form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
            let part = match key.as_ref() {
                "advisory" if is_advisory(&value) => &mut asked.advisory,
                "assetId" if is_lower_uuid(&value) => &mut asked.asset,
                "findingId" if is_finding(&value) => &mut asked.finding,
                "claimId" if is_lower_uuid(&value) => &mut asked.claim,
                _ => return None,
            };
            if part.replace(value.into_owned()).is_some() {
                return None;
            }
        }
        Some(asked)
    }

    fn start(&self) -> Option<Start<'_>> {
        let asset = self.asset.as_deref();
        let of = [&self.advisory, &self.finding, &self.claim].map(Option::as_deref);
        match of {
            [Some(id), None, None] => Some(Start::Advisory { id, asset }),
            [None, Some(finding), None] => asset.map(|asset| Start::Finding { asset, finding }),
            [None, None, Some(claim)] => asset.map(|asset| Start::Claim { asset, claim }),
            _ => None,
        }
    }
}

async fn investigation(
    State(assets): State<Assets>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let asked = Asked::of(raw.as_deref());
    let Some(start) = asked.as_ref().and_then(Asked::start) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "INVESTIGATION_REQUEST_INVALID",
            "Ask about one advisory, or about one finding or one earlier result of one repository.",
            &correlation,
        );
    };
    let Some(_place) = place_for(&who.workspace).await else {
        return unavailable(&correlation);
    };
    let read = assets
        .store
        .investigation(&who.principal, &who.workspace, start);
    match read.await {
        Ok(Ok(investigation)) => finish(
            Json(investigation.within(STANDING_BYTES)).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/investigation"), get(investigation))
        .with_state(assets)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSET: &str = "01234567-89ab-4cde-8f01-23456789abcd";

    /// Whether a query is read, and starts at this.
    fn starts(query: &str, at: Start<'_>) -> bool {
        Asked::of(Some(query)).is_some_and(|asked| asked.start() == Some(at))
    }

    #[test]
    fn a_question_starts_at_one_thing_or_is_refused() {
        let id = "GHSA-aaaa-bbbb-cccc";
        let everywhere = Start::Advisory { id, asset: None };
        assert!(starts(&format!("advisory={id}"), everywhere));
        let asset = Some(ASSET);
        let one = Start::Advisory { id, asset };
        assert!(starts(&format!("assetId={ASSET}&advisory={id}"), one));
        let (asset, finding) = (ASSET, "f_1-a");
        let found = Start::Finding { asset, finding };
        assert!(starts(&format!("assetId={ASSET}&findingId=f_1-a"), found));
        let claim = "76543210-89ab-4cde-8f01-23456789abcd";
        let claimed = Start::Claim { asset, claim };
        assert!(starts(&format!("claimId={claim}&assetId={ASSET}"), claimed));

        for unread in [
            "advisory=GH",
            "advisory=1GHSA-x",
            "advisory=GHSA%20x",
            "advisory=a..b/c",
            "assetId=x",
            "findingId=",
            "findingId=a%2Fb",
            "claimId=x",
            "claimId=01234567-89AB-4CDE-8F01-23456789ABCD",
            "advisory=CVE-1&advisory=CVE-1",
            "advisory=CVE-1&workspaceId=01234567-89ab-4cde-8f01-23456789abcd",
        ] {
            assert_eq!(Asked::of(Some(unread)), None, "{unread}");
        }
        for unsaid in [
            None,
            Some(""),
            Some("findingId=f_1"),
            Some("claimId=01234567-89ab-4cde-8f01-23456789abcd"),
            Some(
                "claimId=01234567-89ab-4cde-8f01-23456789abcd&findingId=f_1&assetId=01234567-89ab-4cde-8f01-23456789abcd",
            ),
            Some("assetId=01234567-89ab-4cde-8f01-23456789abcd"),
            Some("advisory=CVE-1&findingId=f_1&assetId=01234567-89ab-4cde-8f01-23456789abcd"),
        ] {
            let asked = Asked::of(unsaid);
            assert!(
                asked.is_some_and(|asked| asked.start().is_none()),
                "{unsaid:?}"
            );
        }
    }
}
