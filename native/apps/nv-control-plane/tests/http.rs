//! The service over HTTP semantics, without a socket: every route, and every
//! refusal with its status, code and public body.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use nv_contracts::envelope::CORRELATION_HEADER;
use nv_contracts::ids::is_correlation_id;
use std::time::Duration;

use axum::Router;
use nv_control_plane::codeowners::{
    CODEOWNERS_MAX_BYTES, EVALUATION_BUDGET, MAX_PATH_UNITS, MAX_PATHS, Slots,
};
use nv_control_plane::{BODY_LIMIT_BYTES, Limits, bounded, router, routes};
use serde_json::{Value, json};
use tower::ServiceExt;

const EVALUATE: &str = "/api/native/v1/codeowners/evaluate";
/// 508 rules of nine words, against 100 paths of 1024 units: over the budget.
const HOSTILE_COST: u64 = 508 * 9 * 100 * 1024;
const _: () = assert!(EVALUATION_BUDGET < HOSTILE_COST);

async fn send(request: Request<Body>) -> (StatusCode, Option<String>, Value) {
    send_to(router(), request).await
}

async fn send_to(app: Router, request: Request<Body>) -> (StatusCode, Option<String>, Value) {
    let response = app.oneshot(request).await.unwrap_or_default();
    let status = response.status();
    let reference = response
        .headers()
        .get(CORRELATION_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_or_default(http_body_util::Collected::to_bytes);
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, reference, body)
}

fn post_json(body: impl Into<Body>) -> Request<Body> {
    Request::post(EVALUATE)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.into())
        .unwrap_or_default()
}

/// A refusal is the public error body, its reference echoed in the header,
/// and nothing of the request.
fn assert_refusal(
    (status, reference, body): (StatusCode, Option<String>, Value),
    want_status: StatusCode,
    want_code: &str,
) {
    assert_eq!(status, want_status, "{body}");
    assert_eq!(body.get("code").and_then(Value::as_str), Some(want_code));
    let id = body
        .get("correlationId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(is_correlation_id(id), "{id}");
    assert_eq!(reference.as_deref(), Some(id));
    assert_eq!(
        body.get("providerChanged").and_then(Value::as_str),
        Some("no")
    );
    let keys: Vec<&String> = body.as_object().map_or_default(|map| map.keys().collect());
    assert_eq!(keys.len(), 6, "{body}");
}

#[tokio::test]
async fn liveness_and_identity() {
    let (status, _, body) = send(
        Request::get("/healthz")
            .body(Body::empty())
            .unwrap_or_default(),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::OK, Value::String("ok".to_owned()))
    );
    let (status, _, body) = send(
        Request::get("/api/native/v1/version")
            .body(Body::empty())
            .unwrap_or_default(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body.get("service").and_then(Value::as_str),
        Some("nv-control-plane")
    );
    assert_eq!(
        body.get("authority").and_then(Value::as_str),
        Some("none: read-only evaluation, loopback only")
    );
}

#[tokio::test]
async fn unknown_routes_and_methods_are_refused() {
    assert_refusal(
        send(
            Request::get("/api/native/v1/nothing")
                .body(Body::empty())
                .unwrap_or_default(),
        )
        .await,
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
    );
    let response = router()
        .oneshot(
            Request::get(EVALUATE)
                .body(Body::empty())
                .unwrap_or_default(),
        )
        .await
        .unwrap_or_default();
    assert_eq!(
        response
            .headers()
            .get(header::ALLOW)
            .and_then(|value| value.to_str().ok()),
        Some("POST")
    );
    assert_refusal(
        send(
            Request::get(EVALUATE)
                .body(Body::empty())
                .unwrap_or_default(),
        )
        .await,
        StatusCode::METHOD_NOT_ALLOWED,
        "METHOD_NOT_ALLOWED",
    );
}

#[tokio::test]
async fn owners_are_answered() {
    let request = json!({
        "contractVersion": 1,
        "codeowners": "*.js @js\n/docs/ @docs docs@example.com\n\\*.md @star\n",
        "paths": ["src/app.js", "docs/a.md", "*.md", "x.md", "/docs/b"]
    });
    let (status, _, body) = send(post_json(request.to_string())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "contractVersion": 1,
            "ruleCount": 3,
            "rules": [
                { "pattern": "*.js", "owners": ["@js"] },
                { "pattern": "/docs/", "owners": ["@docs", "docs@example.com"] },
                { "pattern": "\\*.md", "owners": ["@star"] }
            ],
            "owners": [
                { "path": "src/app.js", "owners": ["@js"] },
                { "path": "docs/a.md", "owners": ["@docs", "docs@example.com"] },
                { "path": "*.md", "owners": ["@star"] },
                { "path": "x.md", "owners": [] },
                { "path": "/docs/b", "owners": ["@docs", "docs@example.com"] }
            ]
        })
    );
}

#[tokio::test]
async fn malformed_requests_are_refused() {
    let missing_type = Request::post(EVALUATE)
        .body(Body::from("{}"))
        .unwrap_or_default();
    assert_refusal(
        send(missing_type).await,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "UNSUPPORTED_MEDIA_TYPE",
    );
    assert_refusal(
        send(post_json("{")).await,
        StatusCode::BAD_REQUEST,
        "INVALID_REQUEST",
    );
    let unknown = json!({ "contractVersion": 1, "codeowners": "", "paths": [], "extra": true });
    assert_refusal(
        send(post_json(unknown.to_string())).await,
        StatusCode::BAD_REQUEST,
        "INVALID_REQUEST",
    );
    let missing = json!({ "contractVersion": 1, "codeowners": "" });
    assert_refusal(
        send(post_json(missing.to_string())).await,
        StatusCode::BAD_REQUEST,
        "INVALID_REQUEST",
    );
    let lone_surrogate = r#"{"contractVersion":1,"codeowners":"\ud800","paths":[]}"#;
    assert_refusal(
        send(post_json(lone_surrogate)).await,
        StatusCode::BAD_REQUEST,
        "INVALID_REQUEST",
    );
    let version = json!({ "contractVersion": 2, "codeowners": "", "paths": [] });
    assert_refusal(
        send(post_json(version.to_string())).await,
        StatusCode::BAD_REQUEST,
        "UNSUPPORTED_CONTRACT_VERSION",
    );
}

#[tokio::test]
async fn every_bound_has_its_refusal() {
    let file = json!({ "contractVersion": 1, "codeowners": "a".repeat(CODEOWNERS_MAX_BYTES + 1), "paths": [] });
    assert_refusal(
        send(post_json(file.to_string())).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "CODEOWNERS_TOO_LARGE",
    );
    let at_cap = json!({ "contractVersion": 1, "codeowners": "a".repeat(CODEOWNERS_MAX_BYTES), "paths": [] });
    assert_eq!(send(post_json(at_cap.to_string())).await.0, StatusCode::OK);

    let paths: Vec<String> = (0..=MAX_PATHS).map(|index| format!("p{index}")).collect();
    let many = json!({ "contractVersion": 1, "codeowners": "* @o", "paths": paths });
    assert_refusal(
        send(post_json(many.to_string())).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "TOO_MANY_PATHS",
    );

    let long = json!({ "contractVersion": 1, "codeowners": "* @o", "paths": ["\u{1F600}".repeat(MAX_PATH_UNITS / 2 + 1)] });
    assert_refusal(
        send(post_json(long.to_string())).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "PATH_TOO_LONG",
    );

    // Streamed past the limit: the extractor refuses it.
    let body = vec![b' '; BODY_LIMIT_BYTES + 1];
    assert_refusal(
        send(post_json(body)).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "PAYLOAD_TOO_LARGE",
    );
    // Declared past the limit, as every ordinary client declares it: refused
    // before a byte is read, with the same public body.
    let declared = Request::post(EVALUATE)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, BODY_LIMIT_BYTES + 1)
        .body(Body::from(vec![b' '; BODY_LIMIT_BYTES + 1]))
        .unwrap_or_default();
    assert_refusal(
        send(declared).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "PAYLOAD_TOO_LARGE",
    );
}

#[tokio::test]
async fn a_request_that_cannot_get_an_evaluation_slot_is_refused_not_queued() {
    let slots = Slots::new(1, Duration::from_millis(50));
    let app = || bounded(routes(slots.clone()), &Limits::DEFAULT);
    let request = || {
        post_json(json!({ "contractVersion": 1, "codeowners": "* @o", "paths": ["a"] }).to_string())
    };
    let held = slots.permits().acquire_owned().await;
    assert_refusal(
        send_to(app(), request()).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "EVALUATION_BUSY",
    );
    drop(held);
    assert_eq!(send_to(app(), request()).await.0, StatusCode::OK);
}

#[tokio::test]
async fn work_beyond_the_budget_is_refused_before_it_starts() {
    let rule = format!("*{}b @o", "a*".repeat(255));
    let rules: Vec<&str> = (0..508).map(|_| rule.as_str()).collect();
    let paths: Vec<String> = (0..MAX_PATHS)
        .map(|_| format!("b{}", "a".repeat(MAX_PATH_UNITS - 1)))
        .collect();
    let request = json!({ "contractVersion": 1, "codeowners": rules.join("\n"), "paths": paths });
    let started = std::time::Instant::now();
    assert_refusal(
        send(post_json(request.to_string())).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "EVALUATION_TOO_LARGE",
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}
