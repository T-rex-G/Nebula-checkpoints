//! The service over real loopback sockets: the bounds that live below HTTP
//! semantics (connections, request heads, shutdown), the concurrency bound
//! across connections, and the refusals middleware writes on the wire.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use nv_contracts::envelope::CORRELATION_HEADER;
use nv_control_plane::codeowners::Slots;
use nv_control_plane::{Limits, bounded, routes, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Short clocks and small counts, so each bound shows within a test.
const QUICK: Limits = Limits {
    concurrency: 2,
    request_timeout: Duration::from_millis(300),
    max_connections: 8,
    listen_backlog: 8,
    connection_lifetime: Duration::from_secs(2),
    header_read_timeout: Duration::from_millis(300),
    max_head_bytes: 16 * 1024,
    shutdown_grace: Duration::from_secs(2),
};

const EVALUATE: &str = "/api/native/v1/codeowners/evaluate";

struct Running {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    served: JoinHandle<()>,
}

async fn start(app: Router, limits: Limits) -> Option<Running> {
    let listener = TcpListener::bind("127.0.0.1:0").await.ok()?;
    let address = listener.local_addr().ok()?;
    let (stop, stopped) = oneshot::channel::<()>();
    let served = tokio::spawn(async move {
        serve(listener, app, &limits, async {
            let _ = stopped.await;
        })
        .await;
    });
    Some(Running {
        address,
        stop,
        served,
    })
}

fn service(limits: Limits) -> Router {
    bounded(routes(Slots::default()), &limits)
}

/// Writes `raw` on a fresh connection and reads until the server closes it,
/// if it does so within `within`.
async fn exchange(address: SocketAddr, raw: &str, within: Duration) -> Option<String> {
    let mut stream = TcpStream::connect(address).await.ok()?;
    stream.write_all(raw.as_bytes()).await.ok()?;
    read_all(&mut stream, within).await
}

async fn read_all(stream: &mut TcpStream, within: Duration) -> Option<String> {
    let mut answer = Vec::new();
    tokio::time::timeout(within, stream.read_to_end(&mut answer))
        .await
        .ok()?
        .ok()?;
    Some(String::from_utf8_lossy(&answer).into_owned())
}

fn status_of(answer: &str) -> Option<u16> {
    answer.split(' ').nth(1)?.parse().ok()
}

/// The answer is the public error body with `code`, its reference echoed in
/// the header.
fn assert_public_refusal(answer: &str, status: u16, code: &str) {
    assert_eq!(status_of(answer), Some(status), "{answer}");
    let lower = answer.to_ascii_lowercase();
    assert!(
        lower.contains("\r\ncontent-type: application/json"),
        "{answer}"
    );
    assert!(
        lower.contains(&format!("\r\n{CORRELATION_HEADER}: nvx-")),
        "{answer}"
    );
    assert!(answer.contains(&format!("\"code\":\"{code}\"")), "{answer}");
}

#[tokio::test]
async fn middleware_refusals_on_the_wire_are_public_bodies() {
    let running = start(service(QUICK), QUICK).await;
    assert!(running.is_some());
    let Some(running) = running else { return };

    // A declared body over the limit: refused before a byte of it is read.
    let declared = format!(
        "POST {EVALUATE} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 3000000\r\nConnection: close\r\n\r\n"
    );
    let answer = exchange(running.address, &declared, Duration::from_secs(3)).await;
    assert_public_refusal(&answer.unwrap_or_default(), 413, "PAYLOAD_TOO_LARGE");

    // A body that never comes: the request timeout answers.
    let stalled = format!(
        "POST {EVALUATE} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"
    );
    let answer = exchange(running.address, &stalled, Duration::from_secs(3)).await;
    assert_public_refusal(&answer.unwrap_or_default(), 408, "REQUEST_TIMEOUT");

    let _ = running.stop.send(());
    let _ = running.served.await;
}

async fn slow() -> &'static str {
    tokio::time::sleep(Duration::from_millis(800)).await;
    "slow"
}

async fn fast() -> &'static str {
    "fast"
}

#[tokio::test]
async fn one_concurrency_bound_holds_across_connections() {
    let limits = Limits {
        request_timeout: Duration::from_secs(5),
        header_read_timeout: Duration::from_secs(5),
        ..QUICK
    };
    let app = bounded(
        Router::new()
            .route("/slow", get(slow))
            .route("/fast", get(fast)),
        &limits,
    );
    let running = start(app, limits).await;
    assert!(running.is_some());
    let Some(running) = running else { return };
    let address = running.address;
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");

    // Two slow requests, each on its own connection, take both places.
    let first = tokio::spawn({
        let request = get("/slow");
        async move { exchange(address, &request, Duration::from_secs(5)).await }
    });
    let second = tokio::spawn({
        let request = get("/slow");
        async move { exchange(address, &request, Duration::from_secs(5)).await }
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    // A third connection waits for a place: the bound is shared, not per connection.
    let started = Instant::now();
    let third = exchange(address, &get("/fast"), Duration::from_secs(5)).await;
    let waited = started.elapsed();
    assert_eq!(status_of(&third.unwrap_or_default()), Some(200));
    assert!(waited >= Duration::from_millis(450), "{waited:?}");

    for slow in [first, second] {
        let answer = slow.await.ok().flatten().unwrap_or_default();
        assert_eq!(status_of(&answer), Some(200), "{answer}");
    }
    let _ = running.stop.send(());
    let _ = running.served.await;
}

async fn stuck() -> &'static str {
    tokio::time::sleep(Duration::from_secs(2)).await;
    "stuck"
}

#[tokio::test]
async fn waiting_for_a_place_runs_on_the_request_clock() {
    let limits = Limits {
        concurrency: 1,
        header_read_timeout: Duration::from_secs(5),
        ..QUICK
    };
    let app = bounded(
        Router::new()
            .route("/stuck", get(stuck))
            .route("/fast", get(fast)),
        &limits,
    );
    let running = start(app, limits).await;
    assert!(running.is_some());
    let Some(running) = running else { return };
    let address = running.address;
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");

    // Three requests that outlive the timeout queue for the one place.
    let mut stuck_requests = Vec::new();
    for _ in 0..3 {
        let request = get("/stuck");
        stuck_requests.push(tokio::spawn(async move {
            exchange(address, &request, Duration::from_secs(5)).await
        }));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    // A fourth request is answered within its own timeout, not after the
    // three ahead of it have each used theirs.
    let started = Instant::now();
    let fourth = exchange(address, &get("/fast"), Duration::from_secs(5))
        .await
        .unwrap_or_default();
    let took = started.elapsed();
    assert!(took < Duration::from_millis(600), "{took:?}");
    assert!(matches!(status_of(&fourth), Some(200 | 408)), "{fourth}");

    for request in stuck_requests {
        let answer = request.await.ok().flatten().unwrap_or_default();
        assert_public_refusal(&answer, 408, "REQUEST_TIMEOUT");
    }
    let _ = running.stop.send(());
    let _ = running.served.await;
}

#[tokio::test]
async fn a_request_head_must_arrive_in_time_and_idle_connections_close() {
    let running = start(service(QUICK), QUICK).await;
    assert!(running.is_some());
    let Some(running) = running else { return };

    let started = Instant::now();
    let partial = exchange(
        running.address,
        "GET /healthz HTTP/1.1\r\nHost: x\r\n",
        Duration::from_secs(3),
    )
    .await;
    assert!(partial.is_some(), "a partial head kept its connection open");
    assert!(!partial.unwrap_or_default().contains(" 200 "));
    assert!(started.elapsed() < Duration::from_secs(2));

    let idle = exchange(running.address, "", Duration::from_secs(3)).await;
    assert!(idle.is_some(), "an idle connection stayed open");

    let _ = running.stop.send(());
    let _ = running.served.await;
}

#[tokio::test]
async fn a_head_over_its_bound_is_refused() {
    let running = start(service(QUICK), QUICK).await;
    assert!(running.is_some());
    let Some(running) = running else { return };
    let oversized = format!(
        "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Filler: {}\r\nConnection: close\r\n\r\n",
        "a".repeat(QUICK.max_head_bytes)
    );
    let answer = exchange(running.address, &oversized, Duration::from_secs(3)).await;
    assert_eq!(status_of(&answer.unwrap_or_default()), Some(431));
    let _ = running.stop.send(());
    let _ = running.served.await;
}

#[tokio::test]
async fn connections_beyond_the_bound_wait_for_one_to_close() {
    let limits = Limits {
        max_connections: 1,
        header_read_timeout: Duration::from_secs(5),
        ..QUICK
    };
    let running = start(service(limits), limits).await;
    assert!(running.is_some());
    let Some(running) = running else { return };

    let holder = TcpStream::connect(running.address).await;
    assert!(holder.is_ok());
    tokio::time::sleep(Duration::from_millis(100)).await;

    let waiting = TcpStream::connect(running.address).await;
    assert!(waiting.is_ok());
    let Ok(mut waiting) = waiting else { return };
    let request = "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    assert!(waiting.write_all(request.as_bytes()).await.is_ok());
    let mut byte = [0_u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(400), waiting.read(&mut byte)).await;
    assert!(
        early.is_err(),
        "the second connection was served while the first was open"
    );

    drop(holder);
    let rest = read_all(&mut waiting, Duration::from_secs(3)).await;
    let answer = format!(
        "{}{}",
        String::from_utf8_lossy(&byte),
        rest.unwrap_or_default()
    );
    assert!(answer.contains(" 200 "), "{answer}");

    let _ = running.stop.send(());
    let _ = running.served.await;
}

#[tokio::test]
async fn shutdown_stops_accepting_and_is_bounded_by_its_grace() {
    let limits = Limits {
        header_read_timeout: Duration::from_secs(30),
        shutdown_grace: Duration::from_millis(300),
        ..QUICK
    };
    let running = start(service(limits), limits).await;
    assert!(running.is_some());
    let Some(running) = running else { return };

    // A client that never finishes its head would hold an unbounded drain open.
    let stalled = TcpStream::connect(running.address).await;
    assert!(stalled.is_ok());
    let Ok(mut stalled) = stalled else { return };
    assert!(
        stalled
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n")
            .await
            .is_ok()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;

    let started = Instant::now();
    let _ = running.stop.send(());
    let finished = tokio::time::timeout(Duration::from_secs(3), running.served).await;
    assert!(finished.is_ok(), "serve did not return after its grace");
    assert!(started.elapsed() < Duration::from_secs(2));

    assert!(TcpStream::connect(running.address).await.is_err());
    drop(stalled);
}

/// A client may send a request at any moment while a connection is open, so
/// one that is old enough is never closed between two: its next answer says
/// that it is the last.
#[tokio::test]
async fn an_old_connection_closes_with_an_answer_that_says_so() {
    let limits = Limits {
        connection_lifetime: Duration::from_millis(200),
        header_read_timeout: Duration::from_secs(2),
        ..QUICK
    };
    let running = start(service(limits), limits).await;
    assert!(running.is_some());
    let Some(running) = running else { return };
    let stream = TcpStream::connect(running.address).await;
    assert!(stream.is_ok());
    let Ok(mut stream) = stream else { return };
    let ask = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
    assert!(stream.write_all(ask).await.is_ok());
    let mut first = vec![0_u8; 4096];
    let read = stream.read(&mut first).await.unwrap_or(0);
    let first = String::from_utf8_lossy(first.get(..read).unwrap_or_default()).to_lowercase();
    assert!(
        first.contains(" 200 ") && !first.contains("connection: close"),
        "{first}"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(stream.write_all(ask).await.is_ok());
    let last = read_all(&mut stream, Duration::from_secs(1)).await;
    let last = last.unwrap_or_default().to_lowercase();
    assert!(
        last.contains(" 200 ") && last.contains("\r\nconnection: close"),
        "{last}"
    );
    let _ = running.stop.send(());
    let _ = running.served.await;
}

/// An answer far larger than any socket buffer: a client that does not read
/// it stalls the write.
async fn huge() -> Vec<u8> {
    vec![b'x'; 16 * 1024 * 1024]
}

#[tokio::test]
async fn a_client_that_never_reads_its_answer_gives_its_place_back() {
    let limits = Limits {
        max_connections: 2,
        connection_lifetime: Duration::from_millis(600),
        ..QUICK
    };
    let app = bounded(routes(Slots::default()).route("/huge", get(huge)), &limits);
    let running = start(app, limits).await;
    assert!(running.is_some());
    let Some(running) = running else { return };

    // Both places taken by clients that ask for the large answer and never read it.
    let mut holders = Vec::new();
    for _ in 0..2 {
        let holder = TcpStream::connect(running.address).await;
        assert!(holder.is_ok());
        let Ok(mut holder) = holder else { return };
        assert!(
            holder
                .write_all(b"GET /huge HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .is_ok()
        );
        holders.push(holder);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Without a lifetime the next request would wait forever; with one, the
    // places come back after the lifetime and its grace.
    let started = Instant::now();
    let answer = exchange(
        running.address,
        "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        Duration::from_secs(4),
    )
    .await;
    assert!(
        answer.unwrap_or_default().contains(" 200 "),
        "no place was given back"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "it was served while both places were held"
    );

    drop(holders);
    let _ = running.stop.send(());
    let _ = running.served.await;
}

#[tokio::test]
async fn a_body_that_cannot_be_read_is_not_called_too_large() {
    let running = start(service(QUICK), QUICK).await;
    assert!(running.is_some());
    let Some(running) = running else { return };
    let malformed = format!(
        "POST {EVALUATE} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nzz\r\n"
    );
    let answer = exchange(running.address, &malformed, Duration::from_secs(3)).await;
    assert_public_refusal(&answer.unwrap_or_default(), 400, "BODY_UNREADABLE");
    let _ = running.stop.send(());
    let _ = running.served.await;
}

#[tokio::test]
async fn a_client_that_closes_its_sending_side_still_gets_its_answer() {
    let running = start(service(QUICK), QUICK).await;
    assert!(running.is_some());
    let Some(running) = running else { return };
    let body = r#"{"contractVersion":1,"codeowners":"* @o","paths":["a.rs"]}"#;
    let raw = format!(
        "POST {EVALUATE} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let stream = TcpStream::connect(running.address).await;
    assert!(stream.is_ok());
    let Ok(mut stream) = stream else { return };
    assert!(stream.write_all(raw.as_bytes()).await.is_ok());
    // The request is complete: close the sending side and wait.
    assert!(stream.shutdown().await.is_ok());
    let answer = read_all(&mut stream, Duration::from_secs(3))
        .await
        .unwrap_or_default();
    assert_eq!(status_of(&answer), Some(200), "{answer}");
    assert!(answer.contains("\"@o\""), "{answer}");
    let _ = running.stop.send(());
    let _ = running.served.await;
}

#[tokio::test]
async fn the_listen_backlog_bounds_the_connections_waiting_to_be_taken() {
    let limits = Limits {
        listen_backlog: 2,
        ..QUICK
    };
    let address: Result<SocketAddr, _> = "127.0.0.1:0".parse();
    assert!(address.is_ok());
    let Ok(address) = address else { return };
    let listener = nv_control_plane::listen(address, &limits);
    assert!(listener.is_ok());
    let Ok(listener) = listener else { return };
    let bound = listener.local_addr();
    assert!(bound.is_ok());
    let Ok(bound) = bound else { return };

    // Nothing takes the connections: the kernel completes only as many
    // handshakes as the backlog holds (Linux allows one more), and no more.
    let mut completed = Vec::new();
    for _ in 0..8 {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(Duration::from_millis(300), TcpStream::connect(bound)).await
        {
            completed.push(stream);
        }
    }
    assert!(!completed.is_empty(), "no connection was queued at all");
    assert!(
        completed.len() <= 3,
        "{} connections were queued past a backlog of 2",
        completed.len()
    );
    drop(listener);
}

/// Runs the service binary with `value` as its listen address and says
/// whether it refused to start (exited unsuccessfully within the wait).
#[cfg(unix)]
fn refused_to_start(value: &std::ffi::OsStr) -> bool {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_nv-control-plane"))
        .env("NV_NATIVE_LISTEN", value)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return false };
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        if let Ok(Some(status)) = child.try_wait() {
            return !status.success();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

#[cfg(unix)]
#[test]
fn only_a_readable_loopback_address_is_listened_on() {
    use std::os::unix::ffi::OsStrExt;
    for value in [
        std::ffi::OsStr::from_bytes(b"127.0.0.1:\xff"),
        std::ffi::OsStr::new("0.0.0.0:0"),
        std::ffi::OsStr::new("[::]:0"),
        std::ffi::OsStr::new("192.0.2.1:0"),
        std::ffi::OsStr::new("localhost:0"),
        std::ffi::OsStr::new("127.0.0.1"),
    ] {
        assert!(refused_to_start(value), "{value:?} was not refused");
    }
}
