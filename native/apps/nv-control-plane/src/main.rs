//! Starts the native control plane on a loopback address; or, given arguments,
//! runs the one command that they name and ends (`advisory_import::USAGE`):
//! which packages this deployment names, and a new feed of advisories for them.
//! Nothing of a command runs while the program serves, so what serves fetches
//! no advisory by itself.
//!
//! `NV_NATIVE_LISTEN` names the address (default `127.0.0.1:7810`). An address
//! that is not loopback is refused: NX-1 adds no network exposure.
//!
//! `NV_NATIVE_AUTHORITY_DATABASE_URL`, when set, names the database the
//! workspace contract route reads (NX-3, ADR-111). The service refuses to
//! start when the address is unreadable or the role it names may do more than
//! read the authority's tables. The address is never logged: it may carry a
//! credential. A database beyond this host is reached only with
//! `sslmode=verify-full` (the platform's roots, or the `sslrootcert` the
//! address names for a private CA); any other mode is refused at start. A
//! loopback address or a local socket may go without, for local work.
//!
//! `NV_NATIVE_ASSETS_DATABASE_URL`, when set, turns on the connected-asset
//! routes (NX-4, ADR-112): it needs the authority's database above, and a role
//! that holds exactly the asset store's grants. `NV_NATIVE_ASSETS_SERVES` names
//! which of them this deployment serves: `sites` (domains and sites, which need
//! no provider), `repositories`, or `repositories,sites`, the default. Any
//! other value, or one without that database, is refused at start; and a
//! missing GitHub App never turns repositories off by itself.
//!
//! Where repositories are served, every one of these is required, or the
//! service refuses to start: `NV_GITHUB_APP_ID`, `NV_GITHUB_APP_SLUG`,
//! `NV_GITHUB_CLIENT_ID`; the files `NV_GITHUB_CLIENT_SECRET_FILE`,
//! `NV_GITHUB_PRIVATE_KEY_FILE` and `NV_GITHUB_WEBHOOK_SECRET_FILE` (secrets
//! are read from files the operator's secret store mounts, never from the
//! environment or a command line); and `NV_PUBLIC_ORIGIN`, the origin GitHub
//! returns the browser to. `NV_GITHUB_API_BASE` and `NV_GITHUB_WEB_BASE`
//! default to GitHub's; plain HTTP to a loopback address (the local
//! simulator) needs `NV_GITHUB_ALLOW_LOOPBACK_HTTP=1` outside production.
//! `NV_SCAN_WORKER_SECRET_FILE` (32+ characters), when set, opens the scan
//! broker's worker routes (NX-5, ADR-113) to a worker that presents it;
//! `NV_SCAN_RULESET_DIGEST` (64 lowercase hex), when set, admits only a worker
//! that declares that Uranus ruleset, and is the one that every plane of the
//! deployment says is in force (ADR-127), with a worker's secret or without;
//! `NV_SCAN_SECRET_KEY_FILE` (32+ characters, not the worker's secret), when
//! set, has every scan look for committed credentials under fingerprints keyed
//! by it (ADR-120). Keep that file as long as the database: another key makes
//! every credential another finding. With `NV_AUTOMATIC_SCANS=0` the deployment queues no automatic
//! scan, whatever owners turned on (ADR-123); unset, or `1`, it does.
//! `NV_ADVISORY_FEED_FILE`, when set, is the absolute path of a local file of
//! advisories in the OSV schema, by which the inventory of each connected
//! repository is judged again whenever the file changes (ADR-125). It is read
//! where it is, and nothing is fetched. `NV_PROVENANCE_TRUST_FILE`, when set, is
//! the absolute path of the local file that names the builders whose signature
//! on a record of a build counts, by their public keys (ADR-127). Unset, none
//! does. It is not read where others than its owner may write it.
//!
//! `NV_SITE_PROBE` names how the site routes read what a site publishes
//! (mission §6): `disabled`, the default, reads nothing; `fixture` (scenarios
//! from the file `NV_SITE_PROBE_FIXTURES` names, or none) and `loopback` (a
//! lab's fixture server on `127.0.0.1:NV_SITE_PROBE_LOOPBACK_PORT`) serve a
//! local lab, and production refuses them, and either variable, at start.
//! `public` reads the public sites an operator's approval names, through the
//! site prober (ADR-121), and starts only with all of
//! `NV_SITE_PUBLIC_PORT` (the prober's, on loopback),
//! `NV_SITE_PUBLIC_SECRET_FILE` (32+ characters, shared with it),
//! `NV_SITE_PUBLIC_APPROVAL_FILE` and the `NV_PUBLIC_ORIGIN` the approval is for.
//!
//! The database must hold exactly the migrations this build was made with, by
//! name and checksum (`nv_authority_pg::schema`), with none running, or the
//! service refuses to start. Every write of the asset store holds it to that
//! again, and so does a check every half minute: the one that finds the
//! schema moved stops the service, which then exits failed.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nv_authority_pg::advisories::MOST_NAMED;
use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::schema::SCHEMA;
use nv_authority_pg::{AuthorityStore, Limits as StoreLimits, StoreError};
use nv_control_plane::advisory_import::{self, Asked, Bounds};
use nv_control_plane::assets::{Assets, Core, Serves};
use nv_control_plane::authority::{ACCOUNT_COOKIE, ACCOUNT_COOKIE_SECURE, Authority};
use nv_control_plane::sites::{self, PublicSettings, SitePlane, Sites};
use nv_github::{AppConfig, Base, Github};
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

fn production() -> bool {
    std::env::var("NODE_ENV").is_ok_and(|value| value == "production")
}

/// A variable that is absent (`None`), or present and valid UTF-8.
fn variable(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
    }
}

fn required(name: &str) -> Result<String, String> {
    variable(name)?
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{name} is required where repositories are served"))
}

/// A secret, from the file a variable names; its content is never logged.
fn secret_file(name: &str) -> Result<String, String> {
    let path = required(name)?;
    std::fs::read_to_string(&path)
        .map(|text| text.trim_end_matches(['\n', '\r']).to_owned())
        .map_err(|_| format!("the file {name} names cannot be read"))
}

/// Why a database address is refused, without repeating the address.
fn address_refused(name: &str, error: &StoreError) -> String {
    match error {
        StoreError::Transport => {
            format!("{name} names a database beyond this host without sslmode=verify-full")
        }
        _ => format!("{name} is not a PostgreSQL address"),
    }
}

/// The authority store, when the deployment names a database; verified before it serves.
async fn authority() -> Result<Option<AuthorityStore>, String> {
    let Some(address) = variable("NV_NATIVE_AUTHORITY_DATABASE_URL")? else {
        return Ok(None);
    };
    let store = AuthorityStore::connect_lazy(&address, StoreLimits::DEFAULT)
        .map_err(|error| address_refused("NV_NATIVE_AUTHORITY_DATABASE_URL", &error))?;
    store
        .verify_role()
        .await
        .map_err(|error| format!("the authority store's role is refused: {error:?}"))?;
    store.verify_schema().await.map_err(|e| unfit(&e))?;
    Ok(Some(store))
}

/// How often a running plane holds the database's schema to its own again.
const SCHEMA_CHECK: Duration = Duration::from_secs(30);

/// Why a database is not this build's to serve.
fn unfit(error: &StoreError) -> String {
    match error {
        StoreError::Migrating => {
            "a migration is running: start the plane once it has ended".to_owned()
        }
        StoreError::Schema(newest) => format!(
            "the database is at migration {}, and this build is for {SCHEMA}",
            newest.as_deref().unwrap_or("none")
        ),
        StoreError::SchemaRecord => format!(
            "the database is at migration {SCHEMA}, as this build is, but an earlier migration is missing from its record or was applied with another checksum"
        ),
        other => format!("the database's schema could not be read: {other:?}"),
    }
}

/// The probe the site routes read through: none by default (mission §6), a
/// lab's outside production, or the public site prober, which every one of its
/// settings must name (ADR-121). A setting of one beside another is refused.
fn sites() -> Result<Sites, String> {
    let mode = variable("NV_SITE_PROBE")?;
    let port = variable("NV_SITE_PROBE_LOOPBACK_PORT")?;
    let fixtures = variable("NV_SITE_PROBE_FIXTURES")?;
    let public = [
        "NV_SITE_PUBLIC_PORT",
        "NV_SITE_PUBLIC_SECRET_FILE",
        "NV_SITE_PUBLIC_APPROVAL_FILE",
    ];
    if mode.as_deref() != Some("public") {
        for name in public {
            if variable(name)?.is_some() {
                return Err(format!("{name} goes with NV_SITE_PROBE=public only"));
            }
        }
        return sites::configured(
            mode.as_deref(),
            port.as_deref(),
            fixtures.as_deref(),
            production(),
        );
    }
    if port.is_some() || fixtures.is_some() {
        return Err("a lab's NV_SITE_PROBE settings are refused with NV_SITE_PROBE=public".into());
    }
    for name in public {
        if variable(name)?.is_none_or(|value| value.is_empty()) {
            return Err(format!("{name} is required with NV_SITE_PROBE=public"));
        }
    }
    sites::public(PublicSettings {
        port: variable("NV_SITE_PUBLIC_PORT")?.as_deref(),
        secret: Some(&secret_file("NV_SITE_PUBLIC_SECRET_FILE")?),
        approval: Some(&secret_file("NV_SITE_PUBLIC_APPROVAL_FILE")?),
        origin: variable("NV_PUBLIC_ORIGIN")?.as_deref(),
    })
}

/// What a command's own read of every workspace may take. It grows with the
/// deployment, and nobody waits for it but whoever runs the command.
const PATIENT: StoreLimits = StoreLimits {
    statement: Duration::from_secs(60),
    read: Duration::from_secs(90),
    ..StoreLimits::DEFAULT
};

/// The store of what is connected, its role and schema verified.
async fn asset_store(address: &str, limits: StoreLimits) -> Result<AssetStore, String> {
    let store = AssetStore::connect_lazy_in(address, "public", limits)
        .map_err(|error| address_refused("NV_NATIVE_ASSETS_DATABASE_URL", &error))?;
    store
        .verify_role()
        .await
        .map_err(|error| format!("the asset store's role is refused: {error:?}"))?;
    store.verify_schema().await.map_err(|e| unfit(&e))?;
    Ok(store)
}

/// What every connected-asset route needs, when the deployment names an asset
/// database; its role and schema verified before it serves.
async fn core(sessions: Option<&AuthorityStore>) -> Result<Option<Core>, String> {
    let Some(address) = variable("NV_NATIVE_ASSETS_DATABASE_URL")? else {
        return Ok(None);
    };
    let sessions =
        sessions.ok_or("NV_NATIVE_ASSETS_DATABASE_URL needs NV_NATIVE_AUTHORITY_DATABASE_URL")?;
    let store = asset_store(&address, StoreLimits::DEFAULT).await?;
    let cookie = if production() {
        ACCOUNT_COOKIE_SECURE
    } else {
        ACCOUNT_COOKIE
    };
    Ok(Some(Core {
        sessions: sessions.clone(),
        cookie,
        store,
    }))
}

/// The repository half over `core`: it needs the GitHub App and the public
/// origin, and the service refuses to start without either.
async fn repositories(core: Core) -> Result<Assets, String> {
    let loopback = variable("NV_GITHUB_ALLOW_LOOPBACK_HTTP")?.as_deref() == Some("1");
    if loopback && production() {
        return Err("NV_GITHUB_ALLOW_LOOPBACK_HTTP is refused in production".to_owned());
    }
    let base = |name: &str, default: &str| -> Result<Base, String> {
        let text = variable(name)?.unwrap_or_else(|| default.to_owned());
        Base::parse(&text, loopback)
            .ok_or_else(|| format!("{name} must be https (or loopback http when allowed)"))
    };
    let app_id = required("NV_GITHUB_APP_ID")?
        .parse::<u64>()
        .map_err(|_| "NV_GITHUB_APP_ID is not a number".to_owned())?;
    let config = AppConfig::new(
        app_id,
        &required("NV_GITHUB_APP_SLUG")?,
        &required("NV_GITHUB_CLIENT_ID")?,
        &secret_file("NV_GITHUB_CLIENT_SECRET_FILE")?,
        &secret_file("NV_GITHUB_PRIVATE_KEY_FILE")?,
        &secret_file("NV_GITHUB_WEBHOOK_SECRET_FILE")?,
        base("NV_GITHUB_API_BASE", "https://api.github.com")?,
        base("NV_GITHUB_WEB_BASE", "https://github.com")?,
    )
    .ok_or("the GitHub App's configuration is malformed (slug, client id, secrets of 16+ characters, an RSA key)")?;
    let origin = required("NV_PUBLIC_ORIGIN")?;
    if Base::parse(&origin, !production())
        .is_none_or(|_| origin.ends_with('/') || origin.matches('/').count() != 2)
    {
        return Err("NV_PUBLIC_ORIGIN must be an origin: https://host[:port], or http to loopback outside production".to_owned());
    }
    core.store
        .register_issuer(app_id, &config.app_slug)
        .await
        .map_err(|error| format!("the app could not be registered as an issuer: {error:?}"))?;
    let github = Github::new(config, Duration::from_secs(10))
        .map_err(|error| format!("the GitHub adapter could not start: {error:?}"))?;
    let assets = Assets::new(core, github, origin);
    // Dependency lookups only where the deployment allows them; the loopback base never in production (ADR-114).
    let assets = match nv_control_plane::lookups::configured(
        variable("NV_DEPENDENCY_LOOKUPS")?.as_deref(),
        variable("NV_DEPENDENCY_LOOKUP_BASE")?.as_deref(),
        production(),
    )? {
        Some(lookups) => assets.with_lookups(lookups),
        None => assets,
    };
    let automatic =
        nv_control_plane::repo_watch::allowed(variable("NV_AUTOMATIC_SCANS")?.as_deref())?;
    broker(pinned(assets.with_automatic_scans(automatic))?)
}

/// What the deployment configured, each part verified: the sessions' store,
/// the asset routes' core, and the halves it names of them.
struct Configured {
    sessions: Option<AuthorityStore>,
    core: Option<Core>,
    repositories: Option<Assets>,
    sites: Option<SitePlane>,
    /// The operator's own files, where repositories are served: a feed of
    /// advisories, and the builders that are trusted.
    feed: Option<PathBuf>,
    trust: Option<PathBuf>,
}

async fn configured() -> Result<Configured, String> {
    let sessions = authority().await?;
    let core = core(sessions.as_ref()).await?;
    let serves = Serves::configured(
        core.is_some(),
        variable("NV_NATIVE_ASSETS_SERVES")?.as_deref(),
    )?;
    // Read whichever half is served, so production refuses a lab's probe settings either way.
    let probe = sites()?;
    let sites = core
        .clone()
        .filter(|_| serves.sites)
        .map(|core| SitePlane::new(core, probe));
    let repositories = match core.clone().filter(|_| serves.repositories) {
        Some(core) => Some(repositories(core).await?),
        None => None,
    };
    let feed =
        nv_control_plane::advisory_feed::configured(variable("NV_ADVISORY_FEED_FILE")?.as_deref())?
            .filter(|_| repositories.is_some());
    let trust =
        nv_control_plane::provenance::configured(variable("NV_PROVENANCE_TRUST_FILE")?.as_deref())?
            .filter(|_| repositories.is_some());
    Ok(Configured {
        sessions,
        core,
        repositories,
        sites,
        feed,
        trust,
    })
}

/// The rules that the deployment holds its scans to, whether or not this plane
/// takes any: each says which are in force (ADR-127).
fn pinned(assets: Assets) -> Result<Assets, String> {
    match variable("NV_SCAN_RULESET_DIGEST")? {
        Some(pin)
            if pin.len() == 64
                && pin
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Ok(assets.with_ruleset_pin(&pin))
        }
        Some(_) => {
            Err("NV_SCAN_RULESET_DIGEST must be 64 lowercase hexadecimal characters".to_owned())
        }
        None => Ok(assets),
    }
}

/// The scan broker's worker routes, which exist only when a worker secret is
/// mounted (ADR-113).
fn broker(assets: Assets) -> Result<Assets, String> {
    if variable("NV_SCAN_WORKER_SECRET_FILE")?.is_none() {
        return Ok(assets);
    }
    let secret = secret_file("NV_SCAN_WORKER_SECRET_FILE")?;
    if secret.len() < 32 {
        return Err("the scan worker's secret must be at least 32 characters".to_owned());
    }
    let assets = assets.with_worker_secret(&secret);
    match variable("NV_SCAN_SECRET_KEY_FILE")? {
        Some(_) => {
            let key = secret_file("NV_SCAN_SECRET_KEY_FILE")?;
            if key.len() < 32 || key == secret {
                return Err("NV_SCAN_SECRET_KEY_FILE must hold at least 32 characters, and not the worker's secret".to_owned());
            }
            Ok(assets.with_scan_secret_key(&key))
        }
        None => Ok(assets),
    }
}

/// The packages that this deployment names, as a list that is given out: its
/// id, from which turn on it had no room, and a line for each package with its
/// turn. That there are more is said apart as well: the lines go into a file.
async fn packages() -> Result<String, String> {
    let address = variable("NV_NATIVE_ASSETS_DATABASE_URL")?
        .ok_or("NV_NATIVE_ASSETS_DATABASE_URL is needed to ask which packages are named")?;
    let store = asset_store(&address, PATIENT).await?;
    let named = store
        .packages(MOST_NAMED)
        .await
        .map_err(|error| format!("which packages are named could not be read: {error:?}"))?;
    let mut lines = format!("# list {}\n", named.list);
    if let Some(cut) = named.cut {
        let _ = writeln!(lines, "# cut {cut}");
        eprintln!(
            "nv-control-plane: more packages are named than the {MOST_NAMED} that a feed may cover, and those from turn {cut} on are not covered: they are of the workspaces that name most"
        );
    }
    for (turn, package) in &named.packages {
        let _ = writeln!(lines, "{turn} {package}");
    }
    Ok(lines)
}

/// What a command comes to, to be told on the program's output.
async fn told(asked: Asked) -> Result<String, String> {
    let Asked::Import(import) = asked else {
        return packages().await;
    };
    let named = match &import.packages {
        Some(file) => std::fs::read_to_string(file)
            .map_err(|error| format!("{} cannot be read: {error}", file.display()))?,
        None => packages().await?,
    };
    advisory_import::import(&import, &named, &Bounds::DEFAULT).await
}

/// Runs the command that the program's arguments name, and nothing else.
async fn command(arguments: Vec<OsString>) -> ExitCode {
    let words: Result<Vec<String>, _> = arguments.into_iter().map(OsString::into_string).collect();
    let words = words.map_err(|_| "an argument is not UTF-8".to_owned());
    let asked = match words.and_then(|words| advisory_import::asked(&words)) {
        Ok(asked) => asked,
        Err(problem) => {
            eprintln!("nv-control-plane: {problem}\n\n{}", advisory_import::USAGE);
            return ExitCode::from(2);
        }
    };
    let told = told(asked).await.and_then(|told| {
        let mut out = std::io::stdout();
        let written = out.write_all(told.as_bytes()).and_then(|()| out.flush());
        written.map_err(|error| format!("what came of it cannot be told: {error}"))
    });
    match told {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("nv-control-plane: {problem}");
            ExitCode::FAILURE
        }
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
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    if !arguments.is_empty() {
        return command(arguments).await;
    }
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
    let Configured {
        sessions,
        core,
        repositories,
        sites,
        feed,
        trust,
    } = match configured().await {
        Ok(configured) => configured,
        Err(problem) => {
            tracing::error!(%problem, "refusing to start");
            return ExitCode::FAILURE;
        }
    };
    let reads_database = sessions.is_some();
    let (serves_repositories, serves_sites) = (repositories.is_some(), sites.is_some());
    // Which of the two stopped the service is the exit code's to say.
    let moved = Arc::new(AtomicBool::new(false));
    let stop = {
        let found = nv_control_plane::schema_moved(
            sessions.clone(),
            core.as_ref().map(Core::schema_moved),
            SCHEMA_CHECK,
        );
        let moved = Arc::clone(&moved);
        async move {
            tokio::select! {
                () = shutdown_signal() => {},
                () = found => moved.store(true, Ordering::Relaxed),
            }
        }
    };
    let authority = sessions.map(|store| Authority::new(store, production()));
    let listener = match nv_control_plane::listen(address, &nv_control_plane::Limits::DEFAULT) {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%address, %error, "could not listen");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(%address, version = env!("CARGO_PKG_VERSION"), schema = SCHEMA, reads_database, serves_repositories, serves_sites, "nv-control-plane listening");
    // What owners approved to be read on its own, for as long as the service runs.
    let mut unasked = tokio::task::JoinSet::new();
    if let Some(sites) = sites.clone() {
        unasked.spawn(nv_control_plane::site_schedule::run(sites));
    }
    if let Some(assets) = repositories.clone() {
        unasked.spawn(nv_control_plane::repo_watch::run(assets.clone()));
        let mut looked = Vec::new();
        let mut first = || {
            let one = Arc::new(tokio::sync::Notify::new());
            looked.push(Arc::clone(&one));
            (assets.store.clone(), one)
        };
        if let Some(feed) = feed {
            let (store, first) = first();
            unasked.spawn(nv_control_plane::advisory_feed::run(store, feed, first));
        }
        if let Some(trust) = trust {
            let (store, first) = first();
            unasked.spawn(nv_control_plane::provenance::run(store, trust, first));
        }
        unasked.spawn(nv_control_plane::assurance::run(assets, looked));
    }
    Box::pin(nv_control_plane::serve(
        listener,
        nv_control_plane::router_for(authority, repositories, sites),
        &nv_control_plane::Limits::DEFAULT,
        stop,
    ))
    .await;
    drop(unasked);
    // Exit failed, so the orchestrator starts the plane again into the
    // start's refusal, which says how the schema differs.
    if moved.load(Ordering::Relaxed) {
        tracing::error!(
            expected = SCHEMA,
            "nv-control-plane stopped: the database's schema is not this build's"
        );
        return ExitCode::FAILURE;
    }
    tracing::info!("nv-control-plane stopped");
    ExitCode::SUCCESS
}
