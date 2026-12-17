//! Serves the GitHub simulator on a loopback address.
//!
//! `NV_SIM_LISTEN` names the address and must be loopback. `NV_SIM_SCENARIO_FILE`
//! is the scenario's JSON; `NV_SIM_APP_KEY_FILE` the app's PEM private key, read
//! only for its public half. Nothing secret is ever printed.

use std::net::SocketAddr;
use std::process::ExitCode;

use nv_github_sim::{Sim, router};

fn setting(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} must be set (UTF-8)"))
}

fn configured() -> Result<(SocketAddr, Sim), String> {
    let raw = setting("NV_SIM_LISTEN")?;
    let address: SocketAddr = raw
        .parse()
        .map_err(|_| format!("NV_SIM_LISTEN is not a socket address: {raw}"))?;
    if !address.ip().is_loopback() {
        return Err(format!(
            "NV_SIM_LISTEN must be a loopback address, not {address}"
        ));
    }
    let scenario = std::fs::read_to_string(setting("NV_SIM_SCENARIO_FILE")?)
        .map_err(|_| "NV_SIM_SCENARIO_FILE cannot be read".to_owned())?;
    // Only syntax errors are reported: their text never quotes the scenario's values.
    let scenario = serde_json::from_str(&scenario)
        .map_err(|error| format!("NV_SIM_SCENARIO_FILE is not JSON: {error}"))?;
    let pem = std::fs::read_to_string(setting("NV_SIM_APP_KEY_FILE")?)
        .map_err(|_| "NV_SIM_APP_KEY_FILE cannot be read".to_owned())?;
    let key = nv_github::AppKey::from_pem(&pem)
        .ok_or("NV_SIM_APP_KEY_FILE is not an RSA private key in PEM")?;
    Ok((address, Sim::new(scenario, key.public_der())?))
}

#[tokio::main]
async fn main() -> ExitCode {
    let (address, sim) = match configured() {
        Ok(configured) => configured,
        Err(problem) => {
            eprintln!("nv-github-sim: refusing to start: {problem}");
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("nv-github-sim: cannot listen on {address}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let bound = listener.local_addr().unwrap_or(address);
    eprintln!("nv-github-sim listening on {bound}");
    match axum::serve(listener, router(sim)).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nv-github-sim: stopped: {error}");
            ExitCode::FAILURE
        }
    }
}
