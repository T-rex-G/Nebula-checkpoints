//! Starts the native control plane on a loopback address.
//!
//! `NV_NATIVE_LISTEN` names the address (default `127.0.0.1:7810`). An address
//! that is not loopback is refused: NX-1 adds no network exposure.

use std::net::SocketAddr;
use std::process::ExitCode;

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
    let listener = match nv_control_plane::listen(address, &nv_control_plane::Limits::DEFAULT) {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%address, %error, "could not listen");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(%address, "nv-control-plane listening");
    nv_control_plane::serve(
        listener,
        nv_control_plane::router(),
        &nv_control_plane::Limits::DEFAULT,
        shutdown_signal(),
    )
    .await;
    tracing::info!("nv-control-plane stopped");
    ExitCode::SUCCESS
}
