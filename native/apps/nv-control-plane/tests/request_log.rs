//! What the service writes of a request (`src/request_log.rs`).
//!
//! A program of its own, with one test: `tracing` settles once for the whole
//! process whether a place in the code is listened to, and it may ask the
//! thread of another test, which listens to nothing.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::post;
use nv_contracts::envelope::CORRELATION_HEADER;
use nv_control_plane::{Limits, bounded, router};
use serde_json::{Value, json};
use tower::ServiceExt;
use tracing::Level;
use tracing::instrument::WithSubscriber;

const EVALUATE: &str = "/api/native/v1/codeowners/evaluate";

/// Where the log lines go.
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut held) = self.0.lock() {
            held.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The answer's status and reference, and what the service wrote meanwhile at `level` and above.
async fn logged(level: Level, request: Request<Body>) -> (StatusCode, Option<String>, String) {
    logged_by(router(), level, request).await
}

async fn logged_by(
    app: Router,
    level: Level,
    request: Request<Body>,
) -> (StatusCode, Option<String>, String) {
    let written = Written::default();
    let to = written.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(level)
        .with_writer(move || to.clone())
        .finish();
    let answered = app.oneshot(request).with_subscriber(subscriber);
    let response = answered.await.unwrap_or_default();
    let reference = response.headers().get(CORRELATION_HEADER);
    let reference = reference.and_then(|value| value.to_str().ok());
    let held = written.0.lock().map_or_default(|held| held.clone());
    (
        response.status(),
        reference.map(str::to_owned),
        String::from_utf8_lossy(&held).into_owned(),
    )
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap_or_default()
}

/// What a person quotes is in the log, with the route as it is registered.
/// What a request held is not: no path, query, header, cookie or body.
#[tokio::test]
async fn a_request_that_changes_or_is_refused_is_one_line_under_its_reference() {
    let refused = Request::post(format!("{EVALUATE}?token=held-in-the-query"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, "nv_account=held-in-the-cookie")
        .header("x-other", "held-in-a-header")
        .body(Body::from("held in the body"))
        .unwrap_or_default();
    let (status, reference, log) = logged(Level::INFO, refused).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let line: Value = serde_json::from_str(&log).unwrap_or_default();
    let fields = line.get("fields").cloned().unwrap_or_default();
    for (name, value) in [
        ("message", json!("a request was answered")),
        ("method", json!("POST")),
        ("route", json!(EVALUATE)),
        ("status", json!(400)),
        ("reference", json!(reference)),
    ] {
        assert_eq!(fields.get(name), Some(&value), "{name} of {log}");
    }
    assert!(reference.is_some() && !log.contains("held"), "{log}");

    let nowhere = get("/api/native/held-in-the-path");
    let (status, reference, log) = logged(Level::INFO, nowhere).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        reference.is_some_and(|given| log.contains(&given)),
        "a path that is no route is refused under a reference too: {log}"
    );
    assert!(!log.contains("held"), "and is not named: {log}");

    // A read that went well is a line where somebody asked for more, and otherwise none.
    let (.., quiet) = logged(Level::INFO, get("/healthz")).await;
    let (.., asked) = logged(Level::DEBUG, get("/healthz")).await;
    assert_eq!((quiet.as_str(), asked.contains("/healthz")), ("", true));

    // What changed something is a line though it went well. That there was nothing to do is told an idle worker every other
    // second, and is a line only where somebody asked for more.
    for (answer, at_info) in [
        (StatusCode::ACCEPTED, true),
        (StatusCode::NO_CONTENT, false),
    ] {
        for (level, is_written) in [(Level::INFO, at_info), (Level::DEBUG, true)] {
            let routes = Router::new().route("/asked", post(move || async move { answer }));
            let request = Request::post("/asked").body(Body::empty());
            let app = bounded(routes, &Limits::DEFAULT);
            let (status, _, log) = logged_by(app, level, request.unwrap_or_default()).await;
            assert_eq!(status, answer);
            assert_eq!(log.contains("/asked"), is_written, "{answer} at {level}");
        }
    }
}
