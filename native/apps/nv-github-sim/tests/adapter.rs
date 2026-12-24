//! The native adapter (`nv_github`) against the simulator over loopback: the
//! whole install-and-read flow, the code exchange's refusals, faults as the
//! adapter's errors, an overreaching provider, scenario changes under live
//! tokens, and the binary's loopback rule.
//!
//! The app's key is made at test time with `openssl genrsa`: no key is ever a
//! file in the repository, and nothing here prints a key or a token.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use nv_github::codec::{pkce_challenge, random_value};
use nv_github::{AppConfig, AppKey, Base, Github, GithubError, InstallationToken};
use nv_github_sim::{Fault, Sim, router};
use serde_json::{Value, json};

const CLIENT_SECRET: &str = "sim-client-secret-fixture";
const WEBHOOK_SECRET: &str = "sim-webhook-secret-fixture";
const READ: &[(&str, &str)] = &[("contents", "read"), ("metadata", "read")];
const ALPHA: &str = "octo-owner/alpha";
const BETA: &str = "octo-owner/beta";
const GAMMA: &str = "octo-owner/gamma";
const APP_JS: &str = "console.log('alpha');\n";

type Outcome = Result<(), String>;

trait Checked<T> {
    fn or_fail(self, what: &str) -> Result<T, String>;
}

impl<T, E: std::fmt::Debug> Checked<T> for Result<T, E> {
    fn or_fail(self, what: &str) -> Result<T, String> {
        self.map_err(|error| format!("{what}: {error:?}"))
    }
}

impl<T> Checked<T> for Option<T> {
    fn or_fail(self, what: &str) -> Result<T, String> {
        self.ok_or_else(|| format!("{what}: nothing"))
    }
}

/// The app's PEM key, made once per run.
fn app_key() -> Result<String, String> {
    static KEY: OnceLock<Result<String, String>> = OnceLock::new();
    KEY.get_or_init(|| {
        let made = Command::new("openssl")
            .args(["genrsa", "-traditional", "2048"])
            .stderr(Stdio::null())
            .output()
            .or_fail("openssl genrsa")?;
        if !made.status.success() {
            return Err("openssl genrsa failed".to_owned());
        }
        String::from_utf8(made.stdout).map_err(|_| "the key is not text".to_owned())
    })
    .clone()
}

fn scenario(base: &str, overreach: bool) -> Value {
    json!({
        "app_id": 42,
        "app_slug": "nebulavisory-dev",
        "client_id": "Iv1simclient",
        "client_secret": CLIENT_SECRET,
        "setup_url": format!("{base}/api/assets/v1/connections/github/setup"),
        "users": [{ "id": 900, "login": "octo-owner", "installations": [7] }],
        "install_as": { "user": 900, "installation": 7 },
        "installations": [{
            "id": 7,
            "account": { "id": 900, "login": "octo-owner", "type": "User" },
            "repository_selection": "selected",
            "permissions": { "contents": "read", "metadata": "read" },
            "suspended": false,
            "repositories": [101, 102],
        }],
        "repositories": [
            {
                "id": 101, "full_name": ALPHA, "default_branch": "main", "private": true,
                "files": [
                    { "path": "src/app.js", "content": APP_JS },
                    { "path": "link", "mode": "120000", "content": "src/app.js" },
                    { "path": "vendor/sub", "kind": "commit" },
                ],
            },
            {
                "id": 102, "full_name": BETA, "default_branch": "trunk", "private": false,
                "files": [
                    { "path": "README.md", "content": "beta\n" },
                    // Answered with other bytes than the blob its id names.
                    { "path": "tampered.txt", "content": "tampered\n", "answer": "gamma\n" }
                ],
            },
        ],
        "token_overreach": overreach,
    })
}

fn levels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, level)| ((*name).to_owned(), (*level).to_owned()))
        .collect()
}

fn query_value(url: &str, key: &str) -> Option<String> {
    url.split_once('?')?
        .1
        .split('&')
        .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('=').map(str::to_owned))
}

struct Harness {
    sim: Sim,
    address: SocketAddr,
    base: String,
}

async fn start(overreach: bool) -> Result<Harness, String> {
    start_with(|base| scenario(base, overreach)).await
}

/// A simulator for the scenario `world` makes for its base URL.
async fn start_with(world: impl FnOnce(&str) -> Value) -> Result<Harness, String> {
    let key = AppKey::from_pem(&app_key()?).or_fail("the app key")?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .or_fail("bind")?;
    let address = listener.local_addr().or_fail("address")?;
    let base = format!("http://{address}");
    let sim = Sim::new(world(&base), key.public_der())?;
    let app = router(sim.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(Harness { sim, address, base })
}

impl Harness {
    fn adapter(&self, deadline: Duration) -> Result<Github, String> {
        let base = || Base::parse(&self.base, true).or_fail("base");
        let config = AppConfig::new(
            42,
            "nebulavisory-dev",
            "Iv1simclient",
            CLIENT_SECRET,
            &app_key()?,
            WEBHOOK_SECRET,
            base()?,
            base()?,
        )
        .or_fail("config")?;
        Github::new(config, deadline).or_fail("adapter")
    }

    fn redirect_uri(&self) -> String {
        format!("{}/api/assets/v1/connections/github/callback", self.base)
    }

    /// One request on a fresh connection, no redirect followed: status, Location, body.
    async fn raw(
        &self,
        method: &'static str,
        url: &str,
        body: &str,
    ) -> Result<(u16, String, String), String> {
        let target = url.strip_prefix(&self.base).unwrap_or(url).to_owned();
        let (address, body) = (self.address, body.to_owned());
        tokio::task::spawn_blocking(move || {
            let mut stream = TcpStream::connect(address).or_fail("connect")?;
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .or_fail("read timeout")?;
            write!(
                stream,
                "{method} {target} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .or_fail("write")?;
            let mut answer = String::new();
            stream.read_to_string(&mut answer).or_fail("read")?;
            let (head, rest) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
            let status = head
                .split(' ')
                .nth(1)
                .and_then(|code| code.parse().ok())
                .or_fail("status")?;
            let location = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("location")
                        .then(|| value.trim().to_owned())
                })
                .unwrap_or_default();
            Ok((status, location, rest.to_owned()))
        })
        .await
        .or_fail("blocking read")?
    }

    /// A code for `verifier`, through the authorize redirect.
    async fn code(&self, github: &Github, verifier: &str) -> Result<String, String> {
        let state = random_value(16).or_fail("state")?;
        let url =
            github
                .config()
                .authorize_url(&state, &pkce_challenge(verifier), &self.redirect_uri());
        let (status, location, _) = self.raw("GET", &url, "").await?;
        assert_eq!(status, 302);
        assert!(location.starts_with(&format!("{}?code=", self.redirect_uri())));
        assert_eq!(query_value(&location, "state"), Some(state));
        query_value(&location, "code").or_fail("code")
    }
}

/// The token for 101 reads 101 and finds nothing of 102.
async fn reads_only_its_repository(github: &Github, token: &InstallationToken) -> Outcome {
    let sha = github
        .commit(token, ALPHA, "main")
        .await
        .or_fail("commit")?;
    assert_eq!(github.commit(token, ALPHA, &sha).await, Ok(sha.clone()));
    let tree = github.tree(token, ALPHA, &sha).await.or_fail("tree")?;
    assert!(!tree.truncated);
    let shape: Vec<(&str, &str, &str)> = tree
        .entries
        .iter()
        .map(|entry| {
            (
                entry.path.as_str(),
                entry.mode.as_str(),
                entry.kind.as_str(),
            )
        })
        .collect();
    assert_eq!(
        shape,
        [
            ("link", "120000", "blob"),
            ("src", "040000", "tree"),
            ("src/app.js", "100644", "blob"),
            ("vendor", "040000", "tree"),
            ("vendor/sub", "160000", "commit"),
        ]
    );
    let app = tree
        .entries
        .iter()
        .find(|entry| entry.path == "src/app.js")
        .or_fail("src/app.js")?;
    assert_eq!(app.size, u64::try_from(APP_JS.len()).ok());
    let bytes = github
        .blob(token, ALPHA, &app.sha, 1024)
        .await
        .or_fail("blob")?;
    assert_eq!(bytes, APP_JS.as_bytes());

    // 102 is the installation's, but not this token's.
    let other = github
        .installation_token(7, READ, Some(&[102]))
        .await
        .or_fail("token for 102")?;
    let beta = github
        .commit(&other, BETA, "trunk")
        .await
        .or_fail("commit of 102")?;
    let beta_tree = github
        .tree(&other, BETA, &beta)
        .await
        .or_fail("tree of 102")?;
    let readme = beta_tree.entries.first().or_fail("README.md")?;
    let tampered = beta_tree
        .entries
        .iter()
        .find(|entry| entry.path == "tampered.txt")
        .or_fail("tampered.txt")?;
    assert_eq!(
        github.blob(&other, BETA, &readme.sha, 1024).await,
        Ok(b"beta\n".to_vec()),
        "the blob its id names"
    );
    assert_eq!(
        github.blob(&other, BETA, &tampered.sha, 1024).await,
        Err(GithubError::Malformed),
        "bytes that are not the blob asked for are refused"
    );
    assert_eq!(
        github.commit(token, BETA, "trunk").await,
        Err(GithubError::NotFound)
    );
    assert_eq!(
        github.tree(token, BETA, &beta).await,
        Err(GithubError::NotFound)
    );
    assert_eq!(
        github.blob(token, BETA, &readme.sha, 1024).await,
        Err(GithubError::NotFound)
    );
    Ok(())
}

/// The log names each credential's kind and never holds one.
async fn log_names_kinds_not_tokens(harness: &Harness, code: &str) -> Outcome {
    let log = harness.sim.requests();
    for expected in [
        ("GET", "/login/oauth/authorize", "none"),
        ("POST", "/login/oauth/access_token", "none"),
        ("GET", "/user", "user"),
        ("GET", "/user/installations", "user"),
        ("GET", "/app/installations/7", "app"),
        ("POST", "/app/installations/7/access_tokens", "app"),
        ("GET", "/installation/repositories", "installation"),
        (
            "GET",
            "/repos/octo-owner/alpha/commits/main",
            "installation",
        ),
    ] {
        assert!(
            log.iter()
                .any(|entry| (entry.method.as_str(), entry.path.as_str(), entry.auth) == expected),
            "{expected:?}"
        );
    }
    // Only reads, and the two token exchanges: the adapter writes nothing to GitHub.
    for entry in &log {
        let installation_token = entry
            .path
            .strip_prefix("/app/installations/")
            .and_then(|rest| rest.strip_suffix("/access_tokens"))
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()));
        assert!(
            entry.method == "GET"
                || (entry.method == "POST"
                    && (entry.path == "/login/oauth/access_token" || installation_token)),
            "a provider write: {} {}",
            entry.method,
            entry.path
        );
    }
    let (status, _, body) = harness.raw("GET", "/_sim/requests", "").await?;
    assert_eq!(status, 200);
    let logged: Value = serde_json::from_str(&body).or_fail("the log is JSON")?;
    assert_eq!(logged.as_array().map(Vec::len), Some(log.len()));
    assert!(!body.contains("simuser_") && !body.contains("siminst_") && !body.contains(code));
    Ok(())
}

#[tokio::test]
async fn the_whole_flow_reaches_exactly_what_was_asked() -> Outcome {
    let harness = start(false).await?;
    let github = harness.adapter(Duration::from_secs(2))?;
    let state = random_value(16).or_fail("state")?;
    let install = github.config().install_url(&state);
    let (status, location, _) = harness.raw("GET", &install, "").await?;
    assert_eq!(status, 302);
    assert_eq!(
        location,
        format!(
            "{}/api/assets/v1/connections/github/setup?installation_id=7&setup_action=install&state={state}",
            harness.base
        )
    );

    let verifier = random_value(32).or_fail("verifier")?;
    let code = harness.code(&github, &verifier).await?;
    let user = github
        .exchange_code(&code, &verifier, &harness.redirect_uri())
        .await
        .or_fail("exchange")?;
    assert_eq!(github.user_id(&user).await, Ok(900));
    assert_eq!(github.user_reaches(&user, 7).await, Ok(true));
    assert_eq!(github.user_reaches(&user, 8).await, Ok(false));

    let facts = github.installation(7).await.or_fail("installation")?;
    assert_eq!(
        (facts.installation_id, facts.app_id, facts.account_id),
        (7, 42, 900)
    );
    assert_eq!(
        (
            facts.account_login.as_str(),
            facts.account_kind.as_str(),
            facts.repository_selection.as_str(),
            facts.suspended
        ),
        ("octo-owner", "User", "selected", false)
    );
    assert_eq!(facts.permissions, levels(READ));

    let token = github
        .installation_token(7, READ, Some(&[101]))
        .await
        .or_fail("token")?;
    assert_eq!(token.scope.repositories, Some(vec![101]));
    assert_eq!(token.scope.permissions, levels(READ));
    let listed = github.repositories(&token).await.or_fail("repositories")?;
    let listed: Vec<(u64, &str)> = listed
        .iter()
        .map(|repository| (repository.id, repository.full_name.as_str()))
        .collect();
    assert_eq!(listed, [(101, ALPHA)]);

    reads_only_its_repository(&github, &token).await?;
    log_names_kinds_not_tokens(&harness, &code).await
}

/// With `confirm_pages`, the install and authorize pages wait for a click, as
/// GitHub's do: a page whose one link is the redirect, escaped, and no redirect.
#[tokio::test]
async fn confirm_pages_wait_for_a_click() -> Outcome {
    let harness = start_with(|base| {
        let mut world = scenario(base, false);
        if let Some(fields) = world.as_object_mut() {
            fields.insert("confirm_pages".to_owned(), json!(true));
        }
        world
    })
    .await?;
    let github = harness.adapter(Duration::from_secs(2))?;
    let state = random_value(16).or_fail("state")?;
    let (status, location, page) = harness
        .raw("GET", &github.config().install_url(&state), "")
        .await?;
    assert_eq!((status, location.as_str()), (200, ""));
    assert!(
        page.contains(&format!(
            "<a href=\"{}/api/assets/v1/connections/github/setup?installation_id=7&amp;setup_action=install&amp;state={state}\">Install</a>",
            harness.base
        )),
        "{page}"
    );
    let verifier = random_value(32).or_fail("verifier")?;
    let url =
        github
            .config()
            .authorize_url(&state, &pkce_challenge(&verifier), &harness.redirect_uri());
    let (status, location, page) = harness.raw("GET", &url, "").await?;
    assert_eq!((status, location.as_str()), (200, ""));
    assert!(
        page.contains(&format!("<a href=\"{}?code=", harness.redirect_uri()))
            && page.contains(&format!("&amp;state={state}\">Authorize</a>")),
        "{page}"
    );
    Ok(())
}

#[tokio::test]
async fn a_code_is_single_use_and_proven_by_its_verifier() -> Outcome {
    let harness = start(false).await?;
    let github = harness.adapter(Duration::from_secs(2))?;
    let redirect = harness.redirect_uri();
    let verifier = random_value(32).or_fail("verifier")?;
    let rejected = Err(GithubError::Rejected);

    let code = harness.code(&github, &verifier).await?;
    assert!(
        github
            .exchange_code(&code, &verifier, &redirect)
            .await
            .is_ok()
    );
    let reused = github.exchange_code(&code, &verifier, &redirect).await;
    assert_eq!(reused.map(|_| ()), rejected);

    let code = harness.code(&github, &verifier).await?;
    let wrong = random_value(32).or_fail("another verifier")?;
    let guessed = github.exchange_code(&code, &wrong, &redirect).await;
    assert_eq!(guessed.map(|_| ()), rejected);
    // The failed attempt spent it.
    let after = github.exchange_code(&code, &verifier, &redirect).await;
    assert_eq!(after.map(|_| ()), rejected);

    let code = harness.code(&github, &verifier).await?;
    let elsewhere = github
        .exchange_code(&code, &verifier, &format!("{redirect}/elsewhere"))
        .await;
    assert_eq!(elsewhere.map(|_| ()), rejected);
    Ok(())
}

#[tokio::test]
async fn faults_reach_the_adapter_as_its_errors() -> Outcome {
    let harness = start(false).await?;
    let github = harness.adapter(Duration::from_secs(2))?;
    for (status, expected) in [
        (503, GithubError::Unavailable),
        (401, GithubError::Unauthorized),
        (429, GithubError::RateLimited),
        (403, GithubError::RateLimited),
    ] {
        harness
            .sim
            .set_fault("/app/installations", Fault::Status(status), 1);
        let answer = github.installation(7).await;
        assert_eq!(answer.map(|_| ()), Err(expected), "{status}");
    }
    // Each fault was spent by one request.
    assert!(github.installation(7).await.is_ok());

    let fault = r#"{"path_prefix":"/app/installations","status":503,"count":1,"delay_ms":0}"#;
    let (status, _, _) = harness.raw("POST", "/_sim/faults", fault).await?;
    assert_eq!(status, 204);
    let answer = github.installation(7).await;
    assert_eq!(answer.map(|_| ()), Err(GithubError::Unavailable));

    let hasty = harness.adapter(Duration::from_millis(200))?;
    harness.sim.set_fault(
        "/app/installations",
        Fault::Delay(Duration::from_millis(1_000)),
        1,
    );
    let answer = hasty.installation(7).await;
    assert_eq!(answer.map(|_| ()), Err(GithubError::Timeout));
    Ok(())
}

#[tokio::test]
async fn an_overreaching_provider_answers_a_wider_scope_than_asked() -> Outcome {
    let harness = start(true).await?;
    let github = harness.adapter(Duration::from_secs(2))?;
    let asked = [("contents", "read")];
    let token = github
        .installation_token(7, &asked, Some(&[101]))
        .await
        .or_fail("token")?;
    // The adapter reports what the provider said; holding it to the request is its caller's work.
    assert_ne!(token.scope.repositories, Some(vec![101]));
    assert_ne!(token.scope.permissions, levels(&asked));
    Ok(())
}

/// A tag may have the branch's name: a bare name is then the tag's, and
/// `heads/` names the branch.
#[tokio::test]
async fn a_tag_of_the_branchs_name_takes_the_bare_name_alone() -> Outcome {
    let harness = start(false).await?;
    let github = harness.adapter(Duration::from_secs(2))?;
    let token = github
        .installation_token(7, READ, None)
        .await
        .or_fail("token")?;
    let first = github
        .commit(&token, ALPHA, "heads/main")
        .await
        .or_fail("commit")?;
    harness.sim.update_repository(
        101,
        &json!({ "tag": "main", "files": [{ "path": "README.md", "content": "moved\n" }] }),
    )?;
    assert_eq!(
        github.commit(&token, ALPHA, "main").await,
        Ok(first.clone())
    );
    let branch = github
        .commit(&token, ALPHA, "heads/main")
        .await
        .or_fail("commit")?;
    assert_ne!(branch, first);
    assert_eq!(
        github.commit(&token, ALPHA, "heads/other").await,
        Err(GithubError::NotFound)
    );
    Ok(())
}

#[tokio::test]
async fn scenario_changes_reach_live_tokens() -> Outcome {
    let harness = start(false).await?;
    let github = harness.adapter(Duration::from_secs(2))?;
    let token = github
        .installation_token(7, READ, None)
        .await
        .or_fail("token")?;
    let sha = github
        .commit(&token, ALPHA, "main")
        .await
        .or_fail("commit")?;

    harness
        .sim
        .update_installation(7, &json!({ "suspended": true }))?;
    let forbidden = Err(GithubError::Forbidden);
    assert_eq!(github.commit(&token, ALPHA, "main").await, forbidden);
    assert_eq!(
        github.tree(&token, ALPHA, &sha).await,
        Err(GithubError::Forbidden)
    );
    assert_eq!(
        github.repositories(&token).await,
        Err(GithubError::Forbidden)
    );
    assert!(
        github
            .installation(7)
            .await
            .or_fail("installation")?
            .suspended
    );
    let refused = github.installation_token(7, READ, None).await;
    assert_eq!(refused.map(|_| ()), Err(GithubError::Forbidden));

    let (status, _, _) = harness
        .raw("POST", "/_sim/installations/7", r#"{"suspended":false}"#)
        .await?;
    assert_eq!(status, 204);
    assert_eq!(github.commit(&token, ALPHA, "main").await, Ok(sha.clone()));

    harness
        .sim
        .update_repository(101, &json!({ "full_name": GAMMA }))?;
    // A name it had is redirected, and no redirect is followed.
    assert_eq!(
        github.commit(&token, ALPHA, "main").await,
        Err(GithubError::Unavailable)
    );
    assert_eq!(
        github.repository(&token, ALPHA).await,
        Err(GithubError::NotFound)
    );
    let named = github
        .repository(&token, GAMMA)
        .await
        .or_fail("repository")?;
    assert_eq!((named.id, named.default_branch.as_str()), (101, "main"));

    // Its branch moves on: where it is now is another commit, and the one it left is still read.
    harness.sim.update_repository(
        101,
        &json!({ "files": [{ "path": "README.md", "content": "moved\n" }] }),
    )?;
    let moved = github
        .commit(&token, GAMMA, "main")
        .await
        .or_fail("commit")?;
    assert_ne!(moved, sha);
    let left = github
        .tree(&token, GAMMA, &sha)
        .await
        .or_fail("the tree it left")?;
    assert!(left.entries.iter().any(|entry| entry.path == "src/app.js"));

    // The name is given to a public repository that is not the token's: it is
    // described, as GitHub does, under its own id, and nothing of it is read.
    harness
        .sim
        .update_repository(102, &json!({ "full_name": ALPHA, "private": false }))?;
    let only_101 = github
        .installation_token(7, READ, Some(&[101]))
        .await
        .or_fail("token for 101")?;
    let theirs = github
        .repository(&only_101, ALPHA)
        .await
        .or_fail("repository")?;
    assert_eq!(theirs.id, 102);
    assert_eq!(
        github.commit(&only_101, ALPHA, "trunk").await,
        Err(GithubError::NotFound)
    );
    harness
        .sim
        .update_repository(102, &json!({ "full_name": BETA }))?;

    harness
        .sim
        .update_installation(7, &json!({ "deleted": true }))?;
    assert_eq!(
        github.commit(&token, BETA, "trunk").await,
        Err(GithubError::Unauthorized)
    );
    assert_eq!(github.installation(7).await, Err(GithubError::NotFound));
    Ok(())
}

#[test]
fn the_binary_serves_only_on_loopback() -> Outcome {
    let binary = env!("CARGO_BIN_EXE_nv-github-sim");
    let refused = Command::new(binary)
        .env("NV_SIM_LISTEN", "0.0.0.0:0")
        .output()
        .or_fail("run")?;
    assert!(!refused.status.success());

    let dir = std::env::temp_dir().join(format!("nv-github-sim-{}", std::process::id()));
    std::fs::create_dir_all(&dir).or_fail("temporary directory")?;
    let (scenario_file, key_file) = (dir.join("scenario.json"), dir.join("app.pem"));
    let key = app_key()?;
    let written = std::fs::write(
        &scenario_file,
        scenario("http://127.0.0.1:1", false).to_string(),
    )
    .and_then(|()| std::fs::write(&key_file, key.as_bytes()));
    let started = written.and_then(|()| {
        Command::new(binary)
            .env("NV_SIM_LISTEN", "127.0.0.1:0")
            .env("NV_SIM_SCENARIO_FILE", &scenario_file)
            .env("NV_SIM_APP_KEY_FILE", &key_file)
            .stderr(Stdio::piped())
            .spawn()
    });
    let mut line = String::new();
    let read = started.map(|mut child| {
        let read = child
            .stderr
            .take()
            .map(|stderr| BufReader::new(stderr).read_line(&mut line));
        let _ = child.kill();
        let _ = child.wait();
        read
    });
    let _ = std::fs::remove_dir_all(&dir);
    read.or_fail("start")?.or_fail("stderr")?.or_fail("read")?;
    assert!(line.starts_with("nv-github-sim listening on 127.0.0.1:"));
    Ok(())
}
