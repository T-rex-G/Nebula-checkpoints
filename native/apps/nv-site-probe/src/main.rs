//! The public site prober (mission section 5, C2; ADR-121): the one process
//! that may reach a public site, for the control plane alone.
//!
//! The plane holds the database's roles and the GitHub App's key, so it is not
//! what should talk to strangers. This process holds nothing: no database, no
//! provider, no session. It listens on a loopback port, answers whoever
//! presents the secret it shares with the plane, and will read of a site only
//! what the operator's approval names (`nv_authority::public_read`), one
//! bounded read at a time ([`site`]).
//!
//! It is not part of any deployment. No image contains it, and it refuses to
//! start without all four of its settings, none of which has a default:
//!
//! - `NV_SITE_PUBLIC_PORT`, the loopback port the plane asks at;
//! - `NV_SITE_PUBLIC_SECRET_FILE`, 32 characters or more, the plane's too;
//! - `NV_SITE_PUBLIC_APPROVAL_FILE`, the approval;
//! - `NV_SITE_RESOLVER`, the address of the DNS resolver, asked on port 53
//!   over TCP. Which one is the owner's choice: it learns every name read.

use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use nv_authority::public_read::{
    Approval, Ask, Failure, MAX_APPROVAL_BYTES, READ_PATH, Reply, SEAL_HEADER, Sealed, is_sealed,
    seal,
};
use nv_authority::session::Instant;
use rustls::RootCertStore;
use tokio::sync::Semaphore;
use tracing_subscriber::EnvFilter;

mod certificate;
mod dns;
mod site;

use site::Reader;

const DNS: u16 = 53;

/// How long one read may take, from the question to the answer: less than the
/// plane waits for it, so the plane is told why and does not only give up.
const DEADLINE: Duration = Duration::from_secs(4);

/// The most reads under way at once: twice the plane's own places, since one
/// look at an email policy is two reads.
const PLACES: usize = 12;

const MAX_ASK_BYTES: usize = 1024;

/// A day, in microseconds.
const DAY_MICROS: i64 = 24 * 3_600_000_000;

/// The reads made on the day last read on.
#[derive(Debug, Default)]
struct Spent {
    day: i64,
    reads: u32,
}

#[derive(Debug)]
struct Prober {
    reader: Reader,
    approval: Approval,
    /// Shared with the plane: what an ask and its answer are sealed with.
    secret: String,
    places: Semaphore,
    spent: Mutex<Spent>,
}

impl Prober {
    fn new(reader: Reader, approval: Approval, secret: &str) -> Self {
        Self {
            reader,
            approval,
            secret: secret.to_owned(),
            places: Semaphore::new(PLACES),
            spent: Mutex::new(Spent::default()),
        }
    }

    /// The nonce of an ask the plane sealed: `body` as it stands, by whoever
    /// holds the secret.
    fn sealed<'a>(&self, headers: &'a HeaderMap, body: &[u8]) -> Option<&'a str> {
        let (nonce, claimed) = headers.get(SEAL_HEADER)?.to_str().ok()?.split_once('.')?;
        is_sealed(&self.secret, Sealed::Ask, nonce, body, claimed).then_some(nonce)
    }

    /// Counts one read against the approval's day (UTC), when one is left.
    fn spend(&self, now: Instant) -> bool {
        let Ok(mut spent) = self.spent.lock() else {
            return false;
        };
        let day = now.micros().checked_div_euclid(DAY_MICROS).unwrap_or(0);
        if spent.day != day {
            *spent = Spent { day, reads: 0 };
        }
        let left = spent.reads < self.approval.daily_reads;
        if left {
            spent.reads = spent.reads.saturating_add(1);
        }
        left
    }

    /// The answer to `ask` at `now`: the approval first, then the day's reads,
    /// then a place, and only then anything of the site's.
    async fn answer(&self, ask: &Ask, now: Instant) -> Reply {
        if !self.approval.allows(&ask.host, ask.read.purpose(), now) {
            return Reply::Unavailable(Failure::NotApproved);
        }
        let Ok(_place) = self.places.try_acquire() else {
            return Reply::Unavailable(Failure::Busy);
        };
        if !self.spend(now) {
            return Reply::Unavailable(Failure::Budget);
        }
        match tokio::time::timeout(DEADLINE, self.reader.read(ask)).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(failure)) => Reply::Unavailable(failure),
            Err(_) => Reply::Unavailable(Failure::Timeout),
        }
    }
}

/// This machine's time. An approval's dates are judged by it, as nothing here
/// may ask a database.
fn now() -> Instant {
    let micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_micros()).ok());
    // A clock that cannot be read is before every approval.
    Instant::from_micros(micros.unwrap_or(0))
}

async fn read(State(prober): State<Arc<Prober>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(nonce) = prober.sealed(&headers, &body) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some(ask) = serde_json::from_slice::<Ask>(&body).ok().filter(Ask::holds) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let reply = prober.answer(&ask, now()).await;
    // What was read and how it ended; never whose site it is.
    let purpose = ask.read.purpose().as_str();
    if let Reply::Unavailable(failure) = &reply {
        tracing::warn!(purpose, ?failure, "nothing read");
    } else {
        tracing::info!(purpose, "read");
    }
    let sealed = serde_json::to_vec(&reply).ok().and_then(|answer| {
        let sealed = seal(&prober.secret, Sealed::Answer, nonce, &answer)?;
        Some(([(SEAL_HEADER, sealed)], answer).into_response())
    });
    sealed.unwrap_or_else(|| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn router(prober: Arc<Prober>) -> Router {
    Router::new()
        .route(READ_PATH, post(read))
        .layer(DefaultBodyLimit::max(MAX_ASK_BYTES))
        .with_state(prober)
}

fn required(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is required"))
}

/// What the file a variable names holds: at most `most` bytes of text.
fn file(name: &str, most: usize) -> Result<String, String> {
    std::fs::read_to_string(required(name)?)
        .ok()
        .filter(|text| text.len() <= most)
        .ok_or_else(|| format!("the file {name} names cannot be read"))
}

/// The platform's roots, which a site's certificate is verified by.
fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
}

fn configured() -> Result<(SocketAddr, Prober), String> {
    let port = required("NV_SITE_PUBLIC_PORT")?
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or("NV_SITE_PUBLIC_PORT must be a port number")?;
    let resolver = required("NV_SITE_RESOLVER")?
        .parse::<Ipv4Addr>()
        .map_err(|_| "NV_SITE_RESOLVER must be an IPv4 address, as the kernel's rules take one")?;
    let secret = file("NV_SITE_PUBLIC_SECRET_FILE", MAX_ASK_BYTES)?;
    let secret = secret.trim_end_matches(['\n', '\r']);
    if secret.len() < 32 {
        return Err("the prober's secret must be at least 32 characters".to_owned());
    }
    let approval = file("NV_SITE_PUBLIC_APPROVAL_FILE", MAX_APPROVAL_BYTES)?;
    let approval: Approval = serde_json::from_str(&approval)
        .map_err(|refused| format!("the approval is refused: {refused}"))?;
    let reader = Reader::new(SocketAddr::new(resolver.into(), DNS), roots())
        .ok_or("the platform has no root certificates to verify a site by")?;
    let listen = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
    Ok((listen, Prober::new(reader, approval, secret)))
}

async fn stopped() {
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let (address, prober) = match configured() {
        Ok(configured) => configured,
        Err(problem) => {
            tracing::error!(%problem, "refusing to start");
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%address, %error, "could not listen");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(%address, daily_reads = prober.approval.daily_reads, "nv-site-probe listening");
    match axum::serve(listener, router(Arc::new(prober)))
        .with_graceful_shutdown(stopped())
        .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "nv-site-probe stopped");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
