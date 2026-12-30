//! One line for a request, so that what a person quotes can be found.
//!
//! This service answers with a support reference, the server hands it on, and
//! the server's own line of the request names it too
//! (`apps/api/src/http/pipeline/request-log.ts`): one reference leads to both.
//!
//! The route is named as it is registered, never as it was asked for, since a
//! path holds identifiers. Nothing of the query, the headers, the cookie or
//! the body is written.

use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use nv_contracts::envelope::CORRELATION_HEADER;

/// Writes the line once there is an answer. A read that went well is written
/// at the debug level only: the server has a line for each, and reads some
/// answers again every few seconds. So is the answer that there is nothing to
/// do, which an idle scan worker is given every other second.
pub(crate) async fn written(request: Request, next: Next) -> Response {
    let begun = Instant::now();
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|path| path.as_str().to_owned());
    let response = next.run(request).await;
    let (status, ms) = (response.status(), begun.elapsed().as_millis());
    macro_rules! line {
        ($level:ident) => {
            tracing::$level!(
                %method,
                route = route.as_deref(),
                status = status.as_u16(),
                ms = u64::try_from(ms).unwrap_or(u64::MAX),
                reference = response
                    .headers()
                    .get(CORRELATION_HEADER)
                    .and_then(|value| value.to_str().ok()),
                "a request was answered"
            )
        };
    }
    if status.is_server_error() {
        line!(error);
    } else if status.is_client_error() || !(method.is_safe() || status == StatusCode::NO_CONTENT) {
        line!(info);
    } else {
        line!(debug);
    }
    response
}
