//! Starts the native control plane on a loopback address.
//!
//! `NV_NATIVE_LISTEN` names the address (default `127.0.0.1:7810`). An address
//! that is not loopback is refused: NX-1 adds no network exposure.
//!
//! `NV_NATIVE_AUTHORITY_DATABASE_URL`, when set, names the database the
//! workspace contract route reads (NX-3, ADR-111). The service refuses to
//! start when the address is unreadable or the role it names may do more than
//! read the authority's tables. The address is never logged: it may carry a
//! credential.

use std::net::SocketAddr;
use std::process::ExitCode;

use nv_authority_pg::{AuthorityStore, Limits as StoreLimits};
use nv_control_plane::authority::Authority;
use tracing_subscriber::EnvFilter;

const DEFAULT_LISTEN: &str = "127.0.0.1:7810";

fn listen_address() -> Result<SocketAddr, String> {
    // Absent means the default; present but unreadable is refused, never read as absent.
    let raw = match std::env::var("NV_NATIVE_LISTEN") {
        Ok(raw) => raw,
        Err(std::env::VarError::NotPresent) => DEFAULT_LISTEN.to_owned(),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("NV_NATIVE_LISTEN is not valid UTF-8".to_owned());
        }
    };
    let address: SocketAddr = raw
        .parse()
        .map_err(|_| format!("NV_NATIVE_LISTEN is not a socket address: {raw}"))?;
    if address.ip().is_loopback() {
        Ok(address)
    } else {
        Err(format!(
            "NV_NATIVE_LISTEN must be a loopback address in NX-1, not {address}"
        ))
    }
}

/// The authority store, when the deployment names a database; verified before it serves.
async fn authority() -> Result<Option<Authority>, String> {
    let address = match std::env::var("NV_NATIVE_AUTHORITY_DATABASE_URL") {
        Ok(address) => address,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("NV_NATIVE_AUTHORITY_DATABASE_URL is not valid UTF-8".to_owned());
        }
    };
    let store = AuthorityStore::connect_lazy(&address, StoreLimits::DEFAULT)
        .map_err(|_| "NV_NATIVE_AUTHORITY_DATABASE_URL is not a PostgreSQL address".to_owned())?;
    store
        .verify_role()
        .await
        .map_err(|error| format!("the authority store's role is refused: {error:?}"))?;
    let production = std::env::var("NODE_ENV").is_ok_and(|value| value == "production");
    Ok(Some(Authority::new(store, production)))
}

async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        if let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = interrupt => {},
                _ = terminate.recv() => {},
            }
            return;
        }
    }
    let _ = interrupt.await;
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let address = match listen_address() {
        Ok(address) => address,
        Err(problem) => {
            tracing::error!(%problem, "refusing to start");
            return ExitCode::FAILURE;
        }
    };
    let authority = match authority().await {
        Ok(authority) => authority,
        Err(problem) => {
            tracing::error!(%problem, "refusing to start");
            return ExitCode::FAILURE;
        }
    };
    let reads_database = authority.is_some();
    let listener = match nv_control_plane::listen(address, &nv_control_plane::Limits::DEFAULT) {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%address, %error, "could not listen");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(%address, reads_database, "nv-control-plane listening");
    nv_control_plane::serve(
        listener,
        nv_control_plane::router_with(authority),
        &nv_control_plane::Limits::DEFAULT,
        shutdown_signal(),
    )
    .await;
    tracing::info!("nv-control-plane stopped");
    ExitCode::SUCCESS
}
