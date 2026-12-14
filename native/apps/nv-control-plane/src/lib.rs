//! The native control plane's HTTP composition (Genesis NX-1).
//!
//! Scope, deliberately small: a liveness answer, the service's identity, and
//! the read-only evaluation routes of the slices it hosts. It holds no session,
//! tenant, provider credential or database connection, and `main` refuses to
//! listen anywhere but a loopback address. Nothing routes production traffic
//! here; the TypeScript server remains the only authority.
//!
//! Every request is bounded before a handler sees it: body size, wall-clock
//! time and the number of requests in flight. Every refusal is a
//! `PublicErrorBody` with a support reference echoed in a header.

pub mod codeowners;

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::JsonRejection;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use nv_contracts::envelope::{
    CORRELATION_HEADER, FailureFacts, PublicErrorBody, public_error_body,
};
use serde::Serialize;
use tower::ServiceBuilder;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

/// The largest request body any route reads, in bytes: the CODEOWNERS
/// evaluation's. Routes that read no body never read past it either.
pub const BODY_LIMIT_BYTES: usize = codeowners::BODY_LIMIT_BYTES;
/// Requests handled at once; further requests wait for a slot within the timeout.
pub const CONCURRENCY_LIMIT: usize = 64;
/// How long a request may take before it is answered 408.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The service's identity, as `/api/native/v1/version` reports it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionAnswer {
    pub native_contract_version: u32,
    pub service: &'static str,
    pub version: &'static str,
    pub authority: &'static str,
}

const VERSION: VersionAnswer = VersionAnswer {
    native_contract_version: nv_contracts::NATIVE_CONTRACT_VERSION,
    service: "nv-control-plane",
    version: env!("CARGO_PKG_VERSION"),
    authority: "none: read-only evaluation, loopback only",
};

/// A refusal: the status it is sent with and the facts the public body is built from.
#[derive(Debug, Clone, Copy)]
pub struct Refusal {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: &'static str,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let body: PublicErrorBody = public_error_body(
            &FailureFacts {
                message: Some(self.message),
                code: Some(self.code),
                provider_changed: Some(false),
                ..FailureFacts::default()
            },
            None,
            mint_correlation_id,
        );
        let reference = HeaderValue::from_str(&body.correlation_id).ok();
        let mut response = (self.status, axum::Json(body)).into_response();
        if let Some(value) = reference {
            response.headers_mut().insert(CORRELATION_HEADER, value);
        }
        response
    }
}

/// Maps a JSON extraction failure to a refusal without echoing its detail.
#[must_use]
pub fn json_refusal(rejection: &JsonRejection) -> Refusal {
    match rejection {
        JsonRejection::MissingJsonContentType(_) => Refusal {
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code: "UNSUPPORTED_MEDIA_TYPE",
            message: "The request body must be JSON.",
        },
        JsonRejection::BytesRejection(_) => Refusal {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "PAYLOAD_TOO_LARGE",
            message: "The request body is larger than this route accepts.",
        },
        _ => Refusal {
            status: StatusCode::BAD_REQUEST,
            code: "INVALID_REQUEST",
            message: "The request body is not a valid request for this route.",
        },
    }
}

/// A fresh support reference: `nvx-` and 16 lower-case hexadecimal digits.
/// It names a request for support; it is not a secret and grants nothing.
#[must_use]
pub fn mint_correlation_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    format!("nvx-{:016x}", hasher.finish())
}

async fn healthz() -> &'static str {
    "ok"
}

async fn version() -> axum::Json<VersionAnswer> {
    axum::Json(VERSION)
}

async fn not_found() -> Refusal {
    Refusal {
        status: StatusCode::NOT_FOUND,
        code: "NOT_FOUND",
        message: "No such native route.",
    }
}

/// Everything the service answers, with its bounds applied.
pub fn router() -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/native/v1/version", get(version))
        .route(
            "/api/native/v1/codeowners/evaluate",
            post(codeowners::evaluate).layer(DefaultBodyLimit::max(codeowners::BODY_LIMIT_BYTES)),
        )
        .fallback(not_found)
        .layer(
            ServiceBuilder::new()
                .layer(TraceLayer::new_for_http())
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    REQUEST_TIMEOUT,
                ))
                .layer(ConcurrencyLimitLayer::new(CONCURRENCY_LIMIT))
                .layer(RequestBodyLimitLayer::new(BODY_LIMIT_BYTES)),
        )
}
