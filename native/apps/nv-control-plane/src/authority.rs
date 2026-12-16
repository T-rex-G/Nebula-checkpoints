//! The native workspace contract (Genesis NX-3, ADR-111): the TypeScript
//! server's `GET /api/workspaces/current/contract`, decided natively from one
//! read-only snapshot of the database.
//!
//! The route answers what the reference answers for the same rows: 401
//! `ACCOUNT_SIGNED_OUT` for no value, a malformed one or one that opens no
//! live session; 401 `ACCOUNT_REVERIFY` for a session to confirm again; 404
//! `WORKSPACE_NOT_FOUND` for a principal no member of its session's
//! workspace; otherwise the contract, never cached. It differs where it must
//! stay a shadow: it never writes a cookie (the reference clears one that
//! opens nothing), writes nothing to the database (the reference may note
//! when a session was last seen), and answers 503 where it could not read
//! (the reference's unknown failure is a 500). Both refuse.
//!
//! Nothing consumes these answers: the TypeScript server stays the only
//! authority until the owner moves it (ADR-106).

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nv_authority::session::SignedOutReason;
use nv_authority::workspace::WorkspaceDecision;
use nv_authority_pg::{AuthorityStore, StoreError};
use nv_contracts::workspace::{WorkspaceFacts, workspace_contract};

use nv_contracts::envelope::{CORRELATION_HEADER, FailureFacts, public_error_body};

use crate::{mint_correlation_id, refusal_for};

/// The route's path.
pub const CONTRACT_PATH: &str = "/api/native/v1/workspaces/current/contract";
/// The session cookie (`ACCOUNT_COOKIE` in account-session-routes.ts).
pub const ACCOUNT_COOKIE: &str = "nv_account";
/// The session cookie in production (`ACCOUNT_COOKIE_SECURE`).
pub const ACCOUNT_COOKIE_SECURE: &str = "__Host-nv_account";

/// An account refusal, as the reference's guards throw it: a status, a code
/// and a message, and nothing said of a provider (no provider is asked), so
/// the public body reads its change as unknown, as the reference's does.
#[derive(Debug, Clone, Copy)]
struct AccountRefusal {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl IntoResponse for AccountRefusal {
    fn into_response(self) -> Response {
        let body = public_error_body(
            &FailureFacts {
                message: Some(self.message),
                code: Some(self.code),
                ..FailureFacts::default()
            },
            None,
            mint_correlation_id,
        );
        let reference = HeaderValue::from_str(&body.correlation_id).ok();
        let mut response = (self.status, Json(body)).into_response();
        if let Some(value) = reference {
            response.headers_mut().insert(CORRELATION_HEADER, value);
        }
        response
    }
}

const SIGNED_OUT: AccountRefusal = AccountRefusal {
    status: StatusCode::UNAUTHORIZED,
    code: "ACCOUNT_SIGNED_OUT",
    message: "Sign in to continue.",
};
const REVERIFY: AccountRefusal = AccountRefusal {
    status: StatusCode::UNAUTHORIZED,
    code: "ACCOUNT_REVERIFY",
    message: "Confirm your sign-in to continue.",
};
const NOT_FOUND: AccountRefusal = AccountRefusal {
    status: StatusCode::NOT_FOUND,
    code: "WORKSPACE_NOT_FOUND",
    message: "Workspace not found.",
};

/// The route's state: the store, and the cookie the deployment names.
#[derive(Debug, Clone)]
pub struct Authority {
    store: AuthorityStore,
    cookie: &'static str,
}

impl Authority {
    /// Reads the production cookie when `production`, as the reference does
    /// when `NODE_ENV` is `production`.
    #[must_use]
    pub const fn new(store: AuthorityStore, production: bool) -> Self {
        Self {
            store,
            cookie: if production {
                ACCOUNT_COOKIE_SECURE
            } else {
                ACCOUNT_COOKIE
            },
        }
    }
}

/// What `String.prototype.trim` removes, among the characters a header's
/// bytes are read as (Node reads them as Latin-1).
const fn is_js_space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ' | 0xa0)
}

fn trim_js(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        if !is_js_space(*first) {
            break;
        }
        bytes = rest;
    }
    while let [rest @ .., last] = bytes {
        if !is_js_space(*last) {
            break;
        }
        bytes = rest;
    }
    bytes
}

/// `readCookie` (platform/authorization/session-cookie.ts): the value of the
/// first part named `name`, trimmed. Node joins repeated `Cookie` headers
/// with `"; "`, so they are read as one.
#[must_use]
pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<Vec<u8>> {
    let joined = headers
        .get_all(header::COOKIE)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect::<Vec<_>>()
        .join(&b"; "[..]);
    joined.split(|byte| *byte == b';').find_map(|part| {
        let at = part.iter().position(|byte| *byte == b'=')?;
        let (key, value) = part.split_at(at);
        (trim_js(key) == name.as_bytes())
            .then(|| trim_js(value.get(1..).unwrap_or_default()).to_vec())
    })
}

/// The decision for a request's headers. An empty value is no value, as in
/// the reference; a value that is not text is not in the server's shape.
async fn decide(
    authority: &Authority,
    headers: &HeaderMap,
) -> Result<WorkspaceDecision, StoreError> {
    match read_cookie(headers, authority.cookie).filter(|value| !value.is_empty()) {
        None => authority.store.decide(None).await,
        Some(bytes) => match String::from_utf8(bytes) {
            Ok(value) => authority.store.decide(Some(&value)).await,
            Err(_) => Ok(WorkspaceDecision::SignedOut(SignedOutReason::Malformed)),
        },
    }
}

/// The answer for a decision, never cached.
#[must_use]
pub fn answer(decision: Result<WorkspaceDecision, StoreError>) -> Response {
    let mut response = match decision {
        Ok(WorkspaceDecision::Admitted(grant)) => match workspace_contract(&WorkspaceFacts {
            id: &grant.stamp.workspace_id,
            kind: &grant.kind,
            role: &grant.stamp.role,
            created_at: &grant.created_at_text,
            expires_at: &grant.expires_at_text,
            verified_until: &grant.verified_until_text,
            // A production deployment serves no feature in account mode yet.
            offered: &[],
        }) {
            Ok(contract) => (StatusCode::OK, Json(contract)).into_response(),
            Err(invalid) => {
                tracing::error!(
                    field = invalid.field(),
                    "the snapshot's facts make no contract"
                );
                refusal_for(StatusCode::INTERNAL_SERVER_ERROR).into_response()
            }
        },
        Ok(WorkspaceDecision::SignedOut(_)) => SIGNED_OUT.into_response(),
        Ok(WorkspaceDecision::Reverify(_)) => REVERIFY.into_response(),
        Ok(WorkspaceDecision::NotFound) => NOT_FOUND.into_response(),
        Err(error) => {
            tracing::warn!(?error, "the authority store gave no decision");
            refusal_for(StatusCode::SERVICE_UNAVAILABLE).into_response()
        }
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn contract(State(authority): State<Authority>, headers: HeaderMap) -> Response {
    answer(decide(&authority, &headers).await)
}

/// The route, over `authority`.
pub fn routes(authority: Authority) -> Router {
    Router::new()
        .route(CONTRACT_PATH, get(contract))
        .with_state(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&[u8]]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for value in values {
            if let Ok(value) = HeaderValue::from_bytes(value) {
                map.append(header::COOKIE, value);
            }
        }
        map
    }

    #[test]
    fn the_cookie_is_read_as_the_reference_reads_it() {
        let read = |values: &[&[u8]]| read_cookie(&headers(values), ACCOUNT_COOKIE);
        assert_eq!(read(&[b"nv_account=abc"]), Some(b"abc".to_vec()));
        assert_eq!(
            read(&[b"a=1; nv_account= abc ; b=2"]),
            Some(b"abc".to_vec())
        );
        // The first part named wins, an empty one included.
        assert_eq!(read(&[b"nv_account=; nv_account=abc"]), Some(Vec::new()));
        assert_eq!(
            read(&[b"nv_account=one; nv_account=two"]),
            Some(b"one".to_vec())
        );
        // Repeated headers are one header, joined in order.
        assert_eq!(read(&[b"a=1", b"nv_account=two"]), Some(b"two".to_vec()));
        // Names are compared exactly, after the same trim.
        assert_eq!(read(&[b"\xa0nv_account\t=x"]), Some(b"x".to_vec()));
        assert_eq!(read(&[b"NV_ACCOUNT=x; nv_accounts=y; xnv_account=z"]), None);
        assert_eq!(read(&[b"nv_account"]), None);
        assert_eq!(read(&[]), None);
        // `=` inside the value stays in it.
        assert_eq!(read(&[b"nv_account=a=b"]), Some(b"a=b".to_vec()));
        assert_eq!(
            read_cookie(&headers(&[b"__Host-nv_account=v"]), ACCOUNT_COOKIE_SECURE),
            Some(b"v".to_vec())
        );
        assert_eq!(read(&[b"__Host-nv_account=v"]), None);
    }

    #[test]
    fn every_answer_is_never_cached_and_writes_no_cookie() {
        for decision in [
            Ok(WorkspaceDecision::SignedOut(SignedOutReason::NoValue)),
            Ok(WorkspaceDecision::NotFound),
            Err(StoreError::Unavailable),
        ] {
            let response = answer(decision);
            assert_eq!(
                response.headers().get(header::CACHE_CONTROL),
                Some(&HeaderValue::from_static("no-store"))
            );
            assert!(response.headers().get(header::SET_COOKIE).is_none());
        }
        assert_eq!(
            answer(Err(StoreError::Exhausted)).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
