//! What an answer over HTTP tells of another workspace (NX-9, ADR-125): nothing.
//!
//! The same workspace lives in two worlds that differ only in what another one
//! has: in the first that one uses ten thousand private packages, each named by
//! an advisory of its own, and the runtime, and one of `PyPI`, whose archive stood
//! still for years; and an advisory that named this workspace's package was
//! corrected since to name one of those; and a build of that one was signed, by a
//! builder whom the operator names there alone. A plane serves each world, and is
//! asked the same. What comes back has to be the same: the status, the headers,
//! the length and the text, but for ids and times of now; and how long it takes
//! may not tell the two worlds apart.
//!
//! Times are of a machine that does other work as well. So each question is
//! asked in pairs, now the one world first and now the other, in rounds, and
//! held to limits that were written down before anything was measured. By the
//! same measure an answer that comes two milliseconds late has to be found out.
//! That is no proof that the time is constant: it says that a difference of
//! that size would have shown.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::cmp::Ordering;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::{AuthorityStore, Limits as StoreLimits};
use nv_control_plane::assets::{Assets, Core};
use nv_control_plane::authority::{ACCOUNT_COOKIE, Authority};
use nv_github::{AppConfig, AppKey, Base, Github};
use serde_json::Value;

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::lived::{Lived, PRIVATE, WEAK, advisory, and_of_others, apart, plain};
use common::scanned::fail;
use common::{ASSET_WRITES, Failure, Outcome, new_lineage, session, value_of};

const SECRET: &str = "synthetic-secret-0123456789-0123456789";
/// How many private packages the other workspace has in the one world.
const THEIRS: usize = 10_000;
/// An advisory about one of those, and an id of the same length that nobody has.
const OF_THEIRS: &str = "GHSA-theirs-0001";
const OF_NOBODY: &str = "GHSA-nobody-0001";

/// How each question is measured: in so many rounds of so many pairs.
const ROUNDS: usize = 3;
const PAIRS: usize = 70;
/// What was allowed before anything was measured. Of a hundred pairs of a time
/// of the one world and of the other, the first is the longer in fifty, give or
/// take so many, in the middle one of the rounds.
const COIN: u64 = 20;
/// And the middle times of all rounds lie no further apart than one part in so
/// many of the longer, or than so many microseconds where that is less.
const PART: u64 = 5;
const LEAST: u64 = 1_000;
/// How late an answer comes that has to be found out before anything else is
/// measured, and how often that is tried on a machine that is busy.
const LATE: Duration = Duration::from_millis(2);
const TRIES: usize = 6;

fn app_key() -> Result<String, Failure> {
    let made = Command::new("openssl")
        .args(["genrsa", "2048"])
        .stderr(Stdio::null())
        .output()?;
    Ok(String::from_utf8(made.stdout)?)
}

/// A world with a plane that serves it, and the cookie of its first workspace's owner.
struct Served {
    lived: Lived,
    address: SocketAddr,
    cookie: String,
}

/// What came back: its head and its text, without the reference that each
/// answer is given for whoever asks about it.
struct Answer {
    head: String,
    text: String,
}

/// As it came, without the digits of such references.
fn without_references(told: &str) -> String {
    let mut parts = told.split("nvx-");
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |all, part| {
        let own = part.get(..16);
        let own = own.is_some_and(|own| own.bytes().all(|b| b.is_ascii_hexdigit()));
        let rest = if own { part.get(16..) } else { Some(part) };
        all + "nvx-" + rest.unwrap_or_default()
    })
}

impl Answer {
    /// The status line and each header, but for the hour and the ids of now.
    fn heads(&self) -> String {
        let lines = self.head.lines();
        let kept = lines.filter(|line| !line.to_lowercase().starts_with("date:"));
        plain(&kept.collect::<Vec<_>>().join("\n"))
    }

    fn status(&self) -> &str {
        self.head.split(' ').nth(1).unwrap_or_default()
    }
}

impl Served {
    async fn new(others: &[&str]) -> Result<Self, Failure> {
        let mut lived = Lived::new(others).await?;
        let reader = lived.world.scratch.reader().await?;
        let writer = lived.world.scratch.role(&ASSET_WRITES).await?;
        let sessions = AuthorityStore::connect_lazy(&reader, StoreLimits::DEFAULT).map_err(fail)?;
        let store = AssetStore::connect_lazy_in(&writer, "public", StoreLimits::DEFAULT);
        let store = store.map_err(fail)?;
        store.verify_role().await.map_err(fail)?;
        let limits = &nv_control_plane::Limits::DEFAULT;
        let listener = nv_control_plane::listen("127.0.0.1:0".parse()?, limits)?;
        let address = listener.local_addr()?;
        // Nothing here asks GitHub anything: there is nobody at that address.
        let nowhere = || Base::parse("http://127.0.0.1:9", true).ok_or("an address");
        let key = app_key()?;
        AppKey::from_pem(&key).ok_or("the app key")?;
        let config = AppConfig::new(
            42,
            "nebulavisory-dev",
            "Iv1simclient",
            SECRET,
            &key,
            SECRET,
            nowhere()?,
            nowhere()?,
        );
        let config = config.ok_or("the app's configuration")?;
        let github = Github::new(config, Duration::from_secs(1)).map_err(fail)?;
        let core = Core {
            sessions: sessions.clone(),
            cookie: ACCOUNT_COOKIE,
            store,
        };
        let assets = Assets::new(core, github, format!("http://{address}"));
        let authority = Authority::new(sessions, false);
        let routes = nv_control_plane::router_for(Some(authority), Some(assets), None);
        tokio::spawn(async move {
            let limits = &nv_control_plane::Limits::DEFAULT;
            nv_control_plane::serve(listener, routes, limits, std::future::pending()).await;
        });
        let cookie = value_of(None);
        let (owner, lineage) = (&mut lived.world.owner, new_lineage());
        let idle = Some("10 minutes");
        session(owner, &lived.who, &cookie, &lineage, idle, "12 hours").await?;
        Ok(Self {
            lived,
            address,
            cookie,
        })
    }

    /// One exchange on a connection of its own, and how many microseconds it took.
    fn timed(&self, target: &str, late: Duration) -> Result<(Answer, u64), Failure> {
        let request = format!(
            "GET {target} HTTP/1.1\r\nHost: plane.test\r\nConnection: close\r\nCookie: {ACCOUNT_COOKIE}={}\r\n\r\n",
            self.cookie
        );
        tokio::task::block_in_place(|| {
            let begun = Instant::now();
            let mut stream = TcpStream::connect(self.address)?;
            stream.set_read_timeout(Some(Duration::from_secs(20)))?;
            stream.write_all(request.as_bytes())?;
            let mut raw = String::new();
            stream.read_to_string(&mut raw)?;
            if !late.is_zero() {
                std::thread::sleep(late);
            }
            let took = u64::try_from(begun.elapsed().as_micros())?;
            let (head, text) = raw.split_once("\r\n\r\n").ok_or("an answer")?;
            let [head, text] = [head, text].map(without_references);
            Ok((Answer { head, text }, took))
        })
    }

    fn ask(&self, target: &str) -> Result<Answer, Failure> {
        Ok(self.timed(target, Duration::ZERO)?.0)
    }

    /// Every page of the activity, two records at a time, each begun where the one before says.
    fn activity(&self) -> Result<Vec<Answer>, Failure> {
        let (mut pages, mut next) = (Vec::new(), Some(String::new()));
        while let Some(from) = next {
            let answer = self.ask(&format!("/api/assets/v1/activity?limit=2{from}"))?;
            let read: Value = serde_json::from_str(answer.text.trim())?;
            let cursor = read.get("nextCursor").and_then(Value::as_str);
            next = cursor.map(|cursor| format!("&before={cursor}"));
            pages.push(answer);
        }
        Ok(pages)
    }
}

/// Everything that an owner's pages ask, by what it is about, and what a
/// stranger to it might ask: of an advisory that somebody else has, of one that
/// nobody has, of a repository that is not theirs, and of nothing.
fn questions(asset: &str) -> Vec<(&'static str, String)> {
    let code = "/api/code-security/v1";
    let one = format!("{code}/assets/{asset}");
    let other = "0a1b2c3d-0000-4000-8000-000000000001";
    let investigate = |id: &str| format!("{code}/investigation?advisory={id}");
    vec![
        ("its packages", format!("{one}/dependencies")),
        ("its packages as a file", format!("{one}/dependencies/sbom")),
        ("what changed", format!("{one}/changes")),
        ("findings", format!("{code}/findings")),
        ("its scans", format!("{code}/scans?assetId={asset}")),
        ("earlier results", format!("{code}/assurance")),
        ("its earlier results", format!("{one}/assurance")),
        ("posture", format!("{code}/posture")),
        ("its posture", format!("{code}/posture?assetId={asset}")),
        ("trends", format!("{code}/trends")),
        ("its trends", format!("{code}/trends?assetId={asset}")),
        ("activity by day", "/api/assets/v1/activity/days".to_owned()),
        (
            "activity narrowed by a text",
            "/api/assets/v1/activity?limit=200&q=acme".to_owned(),
        ),
        ("overview", "/api/assets/v1/overview".to_owned()),
        ("its own advisory", investigate(WEAK)),
        (
            "its own advisory by another name",
            investigate(&format!("CVE-{WEAK}")),
        ),
        (
            "its own advisory in it",
            format!("{}&assetId={asset}", investigate(WEAK)),
        ),
        ("an advisory of the other's", investigate(OF_THEIRS)),
        (
            "an advisory of the other's by another name",
            investigate(&format!("CVE-{OF_THEIRS}")),
        ),
        (
            "an advisory of the other's in it",
            format!("{}&assetId={asset}", investigate(OF_THEIRS)),
        ),
        ("an advisory of nobody's", investigate(OF_NOBODY)),
        (
            "a result of nobody's",
            format!("{code}/investigation?assetId={asset}&claimId={other}"),
        ),
        (
            "a result of a repository of nobody's",
            format!("{code}/investigation?assetId={other}&claimId={other}"),
        ),
        ("an id that is none", investigate("x")),
        ("no question", format!("{code}/investigation")),
        (
            "a repository of nobody's",
            format!("{code}/assets/{other}/dependencies"),
        ),
    ]
}

/// Both worlds, up to where the advisory was corrected to name another's package.
async fn both() -> Result<[Served; 2], Failure> {
    let theirs: Vec<String> = (1..THEIRS)
        .map(|n| format!("acme-private-{n:04}"))
        .collect();
    let theirs: Vec<&str> = theirs.iter().map(String::as_str).chain([PRIVATE]).collect();
    let of_theirs = theirs.iter().zip(1..).map(|(name, n)| {
        let id = format!("GHSA-theirs-{n:04}");
        advisory(&id, 1, "Synthetic: of another", "HIGH", &[(name, "2.0.0")])
    });
    let ours = [("our-parser", "2.0.0")];
    let archive: Vec<Value> = of_theirs
        .chain([
            advisory(WEAK, 1, "Synthetic: of the parser", "MODERATE", &ours),
            advisory(
                "GHSA-lodash0",
                1,
                "Synthetic: lodash",
                "HIGH",
                &[("lodash", "4.17.21")],
            ),
        ])
        .collect();
    let says = "Synthetic: of the billing core after all";
    let corrected = advisory(WEAK, 2, says, "CRITICAL", &[(PRIVATE, "3.0.0")]);
    let others = archive
        .iter()
        .filter(|one| one.get("id") != Some(&WEAK.into()));
    let after: Vec<Value> = others.cloned().chain([corrected]).collect();

    let mut worlds = [
        Served::new(&theirs).await?,
        Served::new(&["left-pad"]).await?,
    ];
    let built = match &mut worlds {
        [first, _] => {
            first.lived.beside = and_of_others;
            first.lived.ago(90).await?
        }
    };
    for (Served { lived, .. }, too) in worlds.iter_mut().zip([true, false]) {
        lived.built.clone_from(&built);
        let states = [
            ("lodash", "4.17.20", "lock"),
            ("our-parser", "1.0.0", "lock"),
        ];
        lived.scan(1, &states).await?;
        lived.build("our-parser").await?;
        // Each has a build that was signed, and in the first world the other workspace has one as well.
        let (who, ours) = (lived.who.clone(), lived.asset.clone());
        let (other, theirs) = lived.other.clone();
        let named = [&*ours, &*theirs];
        lived.trust(if too { &named } else { &named[..1] }).await?;
        lived
            .sign((&who, &ours), "our-parser")
            .await?
            .map_err(fail)?;
        if too {
            lived
                .sign((&other, &theirs), PRIVATE)
                .await?
                .map_err(fail)?;
        }
        lived.import(&archive).await?;
        lived.import(&after).await?;
        sqlx::raw_sql("ANALYZE")
            .execute(&mut lived.world.owner)
            .await?;
    }
    for (served, has) in worlds.iter_mut().zip([THEIRS.saturating_add(2), 1]) {
        let held = "SELECT count(*) FROM nv_advisories";
        let held: i64 = sqlx::query_scalar(held)
            .fetch_one(&mut served.lived.world.owner)
            .await?;
        assert_eq!(usize::try_from(held)?, has, "the feeds are not alike");
        let told = served.ask("/api/code-security/v1/assurance")?.text;
        assert!(told.contains(r#""standing":"trusted""#), "{told}");
    }
    Ok(worlds)
}

/// What two answers to one question do not have in common.
fn unlike(what: &str, one: &Answer, other: &Answer) -> Option<String> {
    let lines = |text: &str| plain(text).replace(",\"", ",\n\"");
    let told = apart(&lines(&one.text), &lines(&other.text))
        .or_else(|| apart(&one.heads(), &other.heads()))
        .or_else(|| {
            let lengths = [one.text.len(), other.text.len()];
            (one.text.len() != other.text.len()).then(|| format!("lengths {lengths:?}"))
        })?;
    Some(format!("{what}: {told}"))
}

fn agree(worlds: &[Served; 2], when: &str) -> Outcome {
    let [with, without] = worlds;
    let mut told = Vec::new();
    let asked = questions(&with.lived.asset).into_iter();
    for ((what, one), (_, other)) in asked.zip(questions(&without.lived.asset)) {
        let answers = [with.ask(&one)?, without.ask(&other)?];
        let [one, other] = &answers;
        assert!(!one.status().is_empty(), "{what}");
        assert!(!one.text.contains("billing"), "{what}: {}", one.text);
        assert!(!one.text.contains("acme"), "{what}: {}", one.text);
        told.extend(unlike(what, one, other));
    }
    let pages = [with.activity()?, without.activity()?];
    let [one, other] = &pages;
    assert!(one.len() > 1, "there is more than a page of it");
    assert_eq!(one.len(), other.len(), "{when}: the pages of the activity");
    let pages = one.iter().zip(other);
    told.extend(pages.filter_map(|(one, other)| unlike("a page of the activity", one, other)));
    assert_eq!(told, Vec::<String>::new(), "{when}");
    Ok(())
}

/// Every answer, right or refused, is the same in both worlds: also once the
/// access has ended, and also of what is not this workspace's to know, which is
/// answered as what nobody has is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_another_workspace_has_changes_nothing_of_an_answer() -> Outcome {
    let worlds = both().await?;
    agree(&worlds, "after the correction")?;
    let [with, without] = &worlds;
    for served in &worlds {
        let of = |id: &str| format!("/api/code-security/v1/investigation?advisory={id}");
        let known = served.ask(&of(WEAK))?;
        assert_eq!(known.status(), "200", "{}", known.text);
        assert!(known.text.contains("Synthetic: of the parser"));
        let [theirs, nobodys] = [served.ask(&of(OF_THEIRS))?, served.ask(&of(OF_NOBODY))?];
        assert_eq!(theirs.status(), "404", "{}", theirs.text);
        assert_eq!(unlike("of one world", &theirs, &nobodys), None);
    }
    for served in [with, without] {
        served.lived.give_up().await?;
    }
    agree(&worlds, "once the access has ended")?;
    let [with, without] = worlds;
    with.lived.world.end().await?;
    without.lived.world.end().await
}

/// Of a hundred pairs of a time of the one and of the other, in how many the
/// first is the longer; two that are the same are half a pair.
fn longer(one: &[u64], other: &[u64]) -> u64 {
    let halves = |time: &u64| {
        let each = other.iter().map(|than| match time.cmp(than) {
            Ordering::Greater => 2_u64,
            Ordering::Equal => 1,
            Ordering::Less => 0,
        });
        each.sum::<u64>()
    };
    let halves: u64 = one.iter().map(halves).sum();
    let all = one.len().saturating_mul(other.len()).saturating_mul(2);
    let all = u64::try_from(all).unwrap_or(u64::MAX);
    halves.saturating_mul(100).checked_div(all).unwrap_or(50)
}

fn middle(times: &[u64]) -> u64 {
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    sorted.get(sorted.len() / 2).copied().unwrap_or_default()
}

/// What the measure of one question comes to.
struct Measured {
    /// Of a hundred pairs, in how many the first was the longer: of each round.
    rounds: Vec<u64>,
    /// The middle time of each, in microseconds.
    middles: [u64; 2],
}

impl Measured {
    /// Whether the two are apart by no more than was allowed beforehand.
    fn is_alike(&self) -> bool {
        let [one, other] = self.middles;
        let allowed = (one.max(other) / PART).max(LEAST);
        middle(&self.rounds).abs_diff(50) <= COIN && one.abs_diff(other) <= allowed
    }
}

fn measure(
    (first, one): (&Served, &str),
    (second, other): (&Served, &str),
    late: Duration,
) -> Result<Measured, Failure> {
    let (mut rounds, mut all) = (Vec::new(), [Vec::new(), Vec::new()]);
    // The first answers of each are of a cache that is filled by them.
    for _ in 0..10 {
        first.ask(one)?;
        second.ask(other)?;
    }
    for _ in 0..ROUNDS {
        let mut times = [Vec::with_capacity(PAIRS), Vec::with_capacity(PAIRS)];
        let [ones, others] = &mut times;
        for nth in 0..PAIRS {
            if nth % 2 == 0 {
                ones.push(first.timed(one, Duration::ZERO)?.1);
                others.push(second.timed(other, late)?.1);
            } else {
                others.push(second.timed(other, late)?.1);
                ones.push(first.timed(one, Duration::ZERO)?.1);
            }
        }
        rounds.push(longer(ones, others));
        for (all, of_round) in all.iter_mut().zip(times) {
            all.extend(of_round);
        }
    }
    let middles = all.each_ref().map(|times| middle(times));
    Ok(Measured { rounds, middles })
}

/// How long an answer takes is as much alike in the two worlds as the same
/// question asked twice of one; and so it is for an advisory that another
/// workspace has beside one that nobody has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn how_long_an_answer_takes_does_not_tell_the_worlds_apart() -> Outcome {
    let worlds = both().await?;
    let [with, without] = &worlds;
    let of = |served: &Served, what: &str| -> Result<String, Failure> {
        let mut all = questions(&served.lived.asset).into_iter();
        let one = all.find(|(name, _)| *name == what);
        Ok(one.ok_or("one of the questions")?.1)
    };
    // What was measured is told on the program's output, whatever it comes to.
    #[allow(clippy::print_stdout)]
    let alike = |what: &str, measured: &Measured| {
        println!(
            "{what}: {:?} of a hundred the longer, middle times {:?} microseconds",
            measured.rounds, measured.middles
        );
        measured.is_alike()
    };
    // The measure itself first. Where a machine is too busy for an answer to be found out that is late by so little,
    // that two others are alike says nothing.
    let packages = of(with, "its packages")?;
    let mut finds = false;
    for _ in 0..TRIES {
        let late = measure((with, &packages), (with, &packages), LATE)?;
        finds = !alike("the same question, late on purpose", &late);
        if finds {
            break;
        }
    }
    assert!(finds, "{LATE:?} are not found out here, so nothing is");

    let mut apart = Vec::new();
    for what in [
        "its packages",
        "its own advisory",
        "an advisory of the other's",
        "its earlier results",
        "posture",
    ] {
        let [one, other] = [of(with, what)?, of(without, what)?];
        let measured = measure((with, &one), (without, &other), Duration::ZERO)?;
        if !alike(what, &measured) {
            apart.push(what);
        }
    }
    let theirs = of(with, "an advisory of the other's")?;
    let nobodys = of(with, "an advisory of nobody's")?;
    let one_world = measure((with, &theirs), (with, &nobodys), Duration::ZERO)?;
    if !alike("another's advisory beside nobody's", &one_world) {
        apart.push("another's advisory beside nobody's");
    }
    assert_eq!(apart, Vec::<&str>::new(), "beyond what was allowed");
    let [with, without] = worlds;
    with.lived.world.end().await?;
    without.lived.world.end().await
}
