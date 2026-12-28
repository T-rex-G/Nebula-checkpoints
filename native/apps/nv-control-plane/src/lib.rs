//! The native control plane's HTTP composition (Genesis NX-1).
//!
//! Scope, deliberately small: a liveness answer, the service's identity, and
//! the read-only evaluation routes of the slices it hosts. It holds no
//! session, tenant or provider credential, and `main` refuses to listen
//! anywhere but a loopback address. Only when `NV_NATIVE_AUTHORITY_DATABASE_URL`
//! names a database does it read one, for the workspace contract
//! ([`authority`]), through a role it has verified can only read; it writes
//! nothing there. Nothing routes production traffic here; the TypeScript
//! server remains the only authority.
//!
//! Every request is bounded before a handler sees it, by [`Limits`]: the
//! connections waiting in the listen backlog and open at once, the time a
//! request head may take, how long a connection may live, the body's size,
//! the request's wall-clock time and the requests in flight across all
//! connections together.
//!
//! Every refusal the service writes is a `PublicErrorBody` with a support
//! reference echoed in a header, including the ones middleware and routing
//! produce (405, 408, 413). Two refusals happen before the service sees a
//! request, and they have an empty body: hyper answers a head it cannot
//! parse with 400, and a head larger than `max_head_bytes` with 431.
//!
//! Every answer that changes something or refuses is one line in the log
//! (`request_log.rs`), and how a connection at GitHub ended is one of its own.

pub mod activity;
pub mod advisory_feed;
pub mod advisory_import;
mod advisory_index;
pub mod archive;
pub mod assets;
pub mod assurance;
pub mod authority;
pub mod changes;
pub mod codeowners;
pub mod dependencies;
mod envelope;
pub mod head;
pub mod investigation;
pub mod lookups;
mod node_releases;
pub mod posture;
pub mod probe;
pub mod provenance;
pub mod provider;
pub mod relationships;
pub mod repo_watch;
mod request_log;
pub mod scans;
pub mod site_schedule;
pub mod sites;
pub mod trends;

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use nv_contracts::envelope::{
    CORRELATION_HEADER, FailureFacts, PublicErrorBody, public_error_body,
};
use serde::Serialize;
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{Semaphore, watch};
use tower::{ServiceBuilder, ServiceExt};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

/// The largest request body any route reads, in bytes: the CODEOWNERS
/// evaluation's. Routes that read no body never read past it either.
pub const BODY_LIMIT_BYTES: usize = codeowners::BODY_LIMIT_BYTES;

/// The service's bounds. `main` serves with [`Limits::DEFAULT`]; tests
/// shorten the clocks and the counts to observe each bound.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests handled at once, across every connection together. Others
    /// wait for a place within `request_timeout`.
    pub concurrency: usize,
    /// How long a request may take, its wait for a place included, before it
    /// is answered 408.
    pub request_timeout: Duration,
    /// Connections open at once. Further connections wait in the listen
    /// backlog until one closes.
    pub max_connections: usize,
    /// Connections the kernel may hold accepted but not yet taken by the
    /// service (the listen backlog). Beyond it the kernel takes no more, and
    /// a client's connect retries until it gives up.
    pub listen_backlog: u32,
    /// How long one connection is used. The next answer on it then says that
    /// it closes, so no client sends another request into a connection that
    /// closes under it; an idle one closes by `header_read_timeout`. What is
    /// open after that as well is asked to close, and dropped if it has not
    /// within `request_timeout` more: a client that never reads its answer
    /// holds its place for the three together at most.
    pub connection_lifetime: Duration,
    /// How long a client may take to send a request head, and how long a
    /// connection may sit idle before one, before it is closed.
    pub header_read_timeout: Duration,
    /// The largest request head, in bytes (at least 8 KiB).
    pub max_head_bytes: usize,
    /// How long shutdown waits for open connections before it returns anyway.
    pub shutdown_grace: Duration,
}

impl Limits {
    /// The bounds the service runs with. At these numbers the request bodies
    /// held at once stay under 32 MiB (16 places of 2 MiB).
    pub const DEFAULT: Self = Self {
        concurrency: 16,
        request_timeout: Duration::from_secs(10),
        max_connections: 64,
        listen_backlog: 64,
        connection_lifetime: Duration::from_secs(30),
        header_read_timeout: Duration::from_secs(10),
        max_head_bytes: 16 * 1024,
        shutdown_grace: Duration::from_secs(15),
    };
}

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

const PAYLOAD_TOO_LARGE: Refusal = Refusal {
    status: StatusCode::PAYLOAD_TOO_LARGE,
    code: "PAYLOAD_TOO_LARGE",
    message: "The request body is larger than this route accepts.",
};

/// Maps a JSON extraction failure to a refusal without echoing its detail.
#[must_use]
pub fn json_refusal(rejection: &JsonRejection) -> Refusal {
    match rejection {
        JsonRejection::MissingJsonContentType(_) => Refusal {
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code: "UNSUPPORTED_MEDIA_TYPE",
            message: "The request body must be JSON.",
        },
        // Too long is 413; a body that could not be read at all (malformed
        // chunking, a reset) is not a size, and says so.
        JsonRejection::BytesRejection(inner) if inner.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            PAYLOAD_TOO_LARGE
        }
        JsonRejection::BytesRejection(_) => Refusal {
            status: StatusCode::BAD_REQUEST,
            code: "BODY_UNREADABLE",
            message: "The request body could not be read.",
        },
        _ => Refusal {
            status: StatusCode::BAD_REQUEST,
            code: "INVALID_REQUEST",
            message: "The request body is not a valid request for this route.",
        },
    }
}

/// The refusal for a status that middleware or routing chose: the request
/// timeout (408), the body limit read from `Content-Length` (413) and a
/// method a route does not answer (405).
#[must_use]
pub fn refusal_for(status: StatusCode) -> Refusal {
    match status {
        StatusCode::METHOD_NOT_ALLOWED => Refusal {
            status,
            code: "METHOD_NOT_ALLOWED",
            message: "This route does not answer that method.",
        },
        StatusCode::REQUEST_TIMEOUT => Refusal {
            status,
            code: "REQUEST_TIMEOUT",
            message: "The request was not completed within the time this service allows.",
        },
        StatusCode::PAYLOAD_TOO_LARGE => PAYLOAD_TOO_LARGE,
        _ if status.is_server_error() => Refusal {
            status,
            code: "SERVICE_UNAVAILABLE",
            message: "The request could not be completed.",
        },
        _ => Refusal {
            status,
            code: "REQUEST_REFUSED",
            message: "The request was refused.",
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

/// Turns an error answer that carries no support reference into the public
/// body for its status, keeping the `Allow` header a 405 names.
async fn public_refusal(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let status = response.status();
    let refused = status.is_client_error() || status.is_server_error();
    if !refused || response.headers().contains_key(CORRELATION_HEADER) {
        return response;
    }
    let allow = response.headers().get(header::ALLOW).cloned();
    let mut replaced = refusal_for(status).into_response();
    if let Some(allow) = allow {
        replaced.headers_mut().insert(header::ALLOW, allow);
    }
    replaced
}

/// Holds one of the shared places for the request's life. It waits inside the
/// request's call, so the wait runs on the request timeout's clock; a tower
/// concurrency limit would wait in `poll_ready`, which no timeout measures.
async fn in_flight(State(places): State<Arc<Semaphore>>, request: Request, next: Next) -> Response {
    match places.acquire_owned().await {
        Ok(_place) => next.run(request).await,
        Err(_) => refusal_for(StatusCode::SERVICE_UNAVAILABLE).into_response(),
    }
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

/// The routes, before the bounds, with the evaluation slots they share.
pub fn routes(slots: codeowners::Slots) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/native/v1/version", get(version))
        .route(
            "/api/native/v1/codeowners/evaluate",
            post(codeowners::evaluate).layer(DefaultBodyLimit::max(codeowners::BODY_LIMIT_BYTES)),
        )
        .with_state(slots)
        .fallback(not_found)
}

/// Applies `limits` to `routes`. The concurrency bound is one semaphore that
/// every connection shares (axum re-applies route layers for each connection,
/// so a per-layer limit would bound nothing), taken inside the timeout.
pub fn bounded(routes: Router, limits: &Limits) -> Router {
    let places = Arc::new(Semaphore::new(limits.concurrency));
    routes.layer(
        ServiceBuilder::new()
            .layer(from_fn(request_log::written))
            .layer(from_fn(public_refusal))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                limits.request_timeout,
            ))
            .layer(from_fn_with_state(places, in_flight))
            .layer(RequestBodyLimitLayer::new(BODY_LIMIT_BYTES)),
    )
}

/// Everything the service answers, with its default bounds applied.
pub fn router() -> Router {
    router_with(None)
}

/// [`router`], with the workspace contract route when `authority` is given.
/// Without it the route is no route at all: nothing answers for a database
/// the service was not given.
pub fn router_with(authority: Option<authority::Authority>) -> Router {
    router_for(authority, None, None)
}

/// [`router_with`], with each half of the connected-asset routes that is given
/// (ADR-112, ADR-119): the repositories' only where a GitHub App and an origin
/// were configured, the sites' with neither, and activity with either. A half
/// that is not given is no route at all.
pub fn router_for(
    authority: Option<authority::Authority>,
    repositories: Option<assets::Assets>,
    sites: Option<sites::SitePlane>,
) -> Router {
    let mut routes = routes(codeowners::Slots::default());
    if let Some(authority) = authority {
        routes = routes.merge(authority::routes(authority));
    }
    let core = repositories.as_deref().or(sites.as_deref()).cloned();
    if let Some(core) = core {
        routes = routes.merge(activity::routes(core));
    }
    if let Some(sites) = sites {
        routes = routes.merge(sites::routes(sites));
    }
    if let Some(assets) = repositories {
        routes = routes
            .merge(scans::routes(assets.clone()))
            .merge(dependencies::routes(assets.clone()))
            .merge(assurance::routes(assets.clone()))
            .merge(changes::routes(assets.clone()))
            .merge(head::routes(assets.clone()))
            .merge(repo_watch::routes(assets.clone()))
            .merge(relationships::routes(assets.clone()))
            .merge(posture::routes(assets.clone()))
            .merge(trends::routes(assets.clone()))
            .merge(investigation::routes(assets.clone()))
            .merge(assets::routes(assets));
    }
    bounded(routes, &Limits::DEFAULT)
}

/// Returns once the database is found at another build's schema, so the plane
/// stops rather than serve on it: when a write of the asset store found it
/// (`assets`), or when the authority store, asked again `every` so often,
/// does. A plane that writes nothing learns of a migration only by asking. A
/// migration still running, or a database that does not answer, decides
/// nothing here: each request is refused on its own.
pub async fn schema_moved(
    sessions: Option<nv_authority_pg::AuthorityStore>,
    assets: Option<watch::Receiver<bool>>,
    every: Duration,
) {
    let written = async {
        if let Some(mut moved) = assets
            && moved.wait_for(|moved| *moved).await.is_ok()
        {
            return;
        }
        std::future::pending::<()>().await;
    };
    let asked = async {
        let Some(sessions) = sessions else {
            return std::future::pending::<()>().await;
        };
        loop {
            tokio::time::sleep(every).await;
            if let Err(error) = sessions.verify_schema().await
                && error.schema_moved()
            {
                return;
            }
        }
    };
    tokio::select! {
        () = written => {},
        () = asked => {},
    }
}

/// Binds `address` for [`serve`], with the listen backlog `limits` names, so
/// the connections waiting to be taken are bounded too.
///
/// # Errors
///
/// When the socket cannot be created, bound or put to listening.
pub fn listen(address: SocketAddr, limits: &Limits) -> std::io::Result<TcpListener> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(limits.listen_backlog)
}

/// Serves `app` on `listener` until `shutdown` completes. Then it stops
/// accepting, asks every open connection to close once its request is
/// answered, and returns when they have, or after `limits.shutdown_grace`.
///
/// Each connection is HTTP/1 with hyper's header-read timer, which also
/// closes a connection that sits idle; at most `limits.max_connections` are
/// open at once.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    limits: &Limits,
    shutdown: impl Future<Output = ()>,
) {
    // Turn every handler into a route once, not per connection.
    let app: Router = app.with_state(());
    let connections = Arc::new(Semaphore::new(limits.max_connections));
    let (stop, stopping) = watch::channel(());
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout)
        .max_buf_size(limits.max_head_bytes)
        // A client may close its sending side once its request is complete and
        // still wait for the answer. Without this, hyper closes the connection on
        // that end of input and the answer is lost while the evaluation runs on.
        // The connection stays bound by the request clock and its lifetime.
        .half_close(true);
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            () = &mut shutdown => break,
            permit = Arc::clone(&connections).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let stream = tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(error) => {
                    // Usually a transient lack of file descriptors: wait, then retry.
                    tracing::warn!(%error, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let (opened, lifetime) = (Instant::now(), limits.connection_lifetime);
        let answers = ServiceExt::<Request<Incoming>>::map_response(
            app.clone(),
            move |mut answer: Response| {
                if opened.elapsed() >= lifetime {
                    let close = HeaderValue::from_static("close");
                    answer.headers_mut().insert(header::CONNECTION, close);
                }
                answer
            },
        );
        let connection =
            builder.serve_connection(TokioIo::new(stream), TowerToHyperService::new(answers));
        let mut stopping = stopping.clone();
        let spent = lifetime.saturating_add(limits.header_read_timeout);
        let close_grace = limits.request_timeout;
        tokio::spawn(async move {
            let _open = permit;
            tokio::pin!(connection);
            let outcome = tokio::select! {
                outcome = connection.as_mut() => outcome,
                _ = stopping.changed() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
                () = tokio::time::sleep(spent) => {
                    // It has been told to close, or was idle, and has not
                    // closed: finish the request under way, then close. Only
                    // one whose last answer began before the lifetime ended,
                    // and was read past it, is closed without having been told.
                    // A client that will not take its answer is dropped, and
                    // its place freed, after the grace.
                    connection.as_mut().graceful_shutdown();
                    if let Ok(outcome) = tokio::time::timeout(close_grace, connection.as_mut()).await {
                        outcome
                    } else {
                        tracing::debug!("connection outlived its lifetime and grace; dropped");
                        Ok(())
                    }
                }
            };
            if let Err(error) = outcome {
                tracing::debug!(%error, "connection closed with an error");
            }
        });
    }
    drop(listener);
    stop.send_replace(());
    let every = u32::try_from(limits.max_connections).unwrap_or(u32::MAX);
    if tokio::time::timeout(limits.shutdown_grace, connections.acquire_many(every))
        .await
        .is_err()
    {
        tracing::warn!("connections still open after the shutdown grace; stopping anyway");
    }
}
