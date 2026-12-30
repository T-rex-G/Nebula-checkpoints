//! A record of a build that is signed, as an attacker would hand it in (NX-9,
//! ADR-127): over HTTP to a plane that serves, with the operator's own file on
//! disk, against a real PostgreSQL.
//!
//! Whoever makes a report makes its checksum as well. So nothing in these is
//! told apart by a checksum: each one is what somebody can do who holds the
//! report, an envelope, a key or a place to hand them in, and none of them comes
//! to a result that is told as signed. Every key is made when a test runs, and
//! is gone when it ends.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::{AuthorityStore, Limits as StoreLimits};
use nv_control_plane::assets::{Assets, Core};
use nv_control_plane::authority::{ACCOUNT_COOKIE, Authority};
use nv_control_plane::provenance::{Seen, look};
use nv_github::{AppConfig, AppKey, Base, Github, codec};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::scanned::{CORRELATION, World, fail};
use common::{ASSET_WRITES, Account, Failure, Outcome, new_lineage, session, unique, value_of};

const SECRET: &str = "synthetic-secret-0123456789-0123456789";
const TYPE: &str = "application/vnd.in-toto+json";

/// Somebody with a key of their own, of either kind.
enum Key {
    Ed25519(Ed25519KeyPair),
    P256(EcdsaKeyPair),
}

struct Builder {
    name: &'static str,
    key: Key,
}

impl Builder {
    fn ed25519(name: &'static str) -> Result<Self, Failure> {
        let made = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(fail)?;
        let key = Key::Ed25519(Ed25519KeyPair::from_pkcs8(made.as_ref()).map_err(fail)?);
        Ok(Self { name, key })
    }

    fn p256(name: &'static str) -> Result<Self, Failure> {
        let (how, random) = (&ECDSA_P256_SHA256_ASN1_SIGNING, SystemRandom::new());
        let made = EcdsaKeyPair::generate_pkcs8(how, &random).map_err(fail)?;
        let key = EcdsaKeyPair::from_pkcs8(how, made.as_ref(), &random).map_err(fail)?;
        Ok(Self {
            name,
            key: Key::P256(key),
        })
    }

    fn spki(&self) -> Vec<u8> {
        let (before, key): (&[u8], &[u8]) = match &self.key {
            Key::Ed25519(key) => (b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00", key.public_key().as_ref()),
            Key::P256(key) => (
                b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00",
                key.public_key().as_ref(),
            ),
        };
        [before, key].concat()
    }

    fn id(&self) -> String {
        codec::sha256_hex(&self.spki())
    }

    fn pem(&self) -> String {
        let text = STANDARD.encode(self.spki());
        format!("-----BEGIN PUBLIC KEY-----\n{text}\n-----END PUBLIC KEY-----\n")
    }

    fn sign(&self, message: &[u8]) -> Result<String, Failure> {
        Ok(STANDARD.encode(match &self.key {
            Key::Ed25519(key) => key.sign(message).as_ref().to_vec(),
            Key::P256(key) => {
                let signed = key.sign(&SystemRandom::new(), message).map_err(fail)?;
                signed.as_ref().to_vec()
            }
        }))
    }

    /// The envelope around this text that they sign.
    fn envelope(&self, payload: &[u8]) -> Result<Value, Failure> {
        let sig = self.sign(&encoded(TYPE, payload))?;
        Ok(around(
            payload,
            &json!([{ "keyid": self.id(), "sig": sig }]),
        ))
    }
}

/// DSSE's encoding of what is signed, written out here once more.
fn encoded(kind: &str, payload: &[u8]) -> Vec<u8> {
    let of = format!("DSSEv1 {} {kind} {} ", kind.len(), payload.len());
    [of.as_bytes(), payload].concat()
}

fn around(payload: &[u8], signatures: &Value) -> Value {
    json!({ "payloadType": TYPE, "payload": STANDARD.encode(payload), "signatures": signatures })
}

/// What a record says of a build that was observed then, and what its one check came to.
fn record(observed_at: &str, outcome: &str) -> Value {
    json!({
        "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": format!("sha256:{}", "b".repeat(64)),
        "observedAt": observed_at, "policy": { "id": "release-gate", "version": 2 },
        "components": [{ "layer": "resolved", "kind": "source", "name": "native", "version": "9f8e7d", "foundIn": "a synthetic build" }],
        "claims": [{
            "key": "server.tests", "title": "Synthetic: the programs pass", "scope": "All of them.", "outcome": outcome,
            "engine": { "name": "node", "version": "26.15.1", "digest": null }, "freshDays": 30,
            "restsOn": [{ "layer": "resolved", "kind": "source", "name": "native" }],
        }],
    })
}

/// The statement about it, as `scripts/qualification-record.js` makes one.
fn statement(repository: i64, record: &Value) -> Value {
    let archive = at(record, "/artifact").as_str().unwrap_or_default();
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            { "name": "nebulavisory.zip", "digest": { "sha256": archive.replace("sha256:", "") } },
            { "name": "octo-7/repo-1", "digest": { "gitCommit": at(record, "/revision") } },
        ],
        "predicateType": "https://nebulavisory.com/qualification/v1",
        "predicate": {
            "madeBy": "a CI run", "invocationId": "github-actions/1/1", "startedOn": null, "finishedOn": at(record, "/observedAt"), "notShown": {},
            "repository": { "provider": "github", "id": repository, "name": "octo-7/repo-1" }, "record": record,
        },
    })
}

/// The same with this in the place of what is there.
fn with(mut document: Value, place: &str, value: Value) -> Result<Value, Failure> {
    let there = document.pointer_mut(place);
    *there.ok_or_else(|| format!("nothing at {place}"))? = value;
    Ok(document)
}

/// What stands there; null where nothing does.
fn at<'a>(of: &'a Value, place: &str) -> &'a Value {
    static NOTHING: Value = Value::Null;
    of.pointer(place).unwrap_or(&NOTHING)
}

/// Writes this there, whether or not something was.
fn put(of: &mut Value, field: &str, value: Value) -> Outcome {
    let fields = of.as_object_mut().ok_or("a document")?;
    fields.insert(field.to_owned(), value);
    Ok(())
}

fn text(document: &Value) -> Vec<u8> {
    document.to_string().into_bytes()
}

/// What came back: the status, the head without the hour, and the text.
struct Answer {
    status: u16,
    head: String,
    text: String,
}

impl Answer {
    fn json(&self) -> Result<Value, Failure> {
        serde_json::from_str(&self.text).map_err(|error| format!("{error}: {}", self.text).into())
    }

    /// The status, and why it was refused.
    fn why(&self) -> Result<(u16, String), Failure> {
        let code = at(&self.json()?, "/code")
            .as_str()
            .unwrap_or("none")
            .to_owned();
        Ok((self.status, code))
    }

    /// The status, and by how many signatures it was taken, and why not by each of the others.
    fn taken(&self) -> Result<(u16, bool, usize, String), Failure> {
        let read = self.json()?;
        let again = at(&read, "/again")
            .as_bool()
            .ok_or_else(|| self.text.clone())?;
        let by = at(&read, "/signed/by").as_array().map_or(0, Vec::len);
        Ok((
            self.status,
            again,
            by,
            at(&read, "/signed/others").to_string(),
        ))
    }
}

/// A plane that serves an owner's repositories, and the operator's file that it reads.
struct Served {
    world: World,
    alice: Account,
    assets: Vec<String>,
    address: SocketAddr,
    cookie: String,
    file: PathBuf,
    seen: Seen,
}

impl Served {
    async fn new(repositories: u64) -> Result<Self, Failure> {
        let mut world = World::new().await?;
        let (alice, assets) = world.owner_of(7, repositories).await?;
        let reader = world.scratch.reader().await?;
        let writer = world.scratch.role(&ASSET_WRITES).await?;
        let sessions = AuthorityStore::connect_lazy(&reader, StoreLimits::DEFAULT).map_err(fail)?;
        let store = AssetStore::connect_lazy_in(&writer, "public", StoreLimits::DEFAULT);
        let store = store.map_err(fail)?;
        store.verify_role().await.map_err(fail)?;
        let limits = &nv_control_plane::Limits::DEFAULT;
        let listener = nv_control_plane::listen("127.0.0.1:0".parse()?, limits)?;
        let address = listener.local_addr()?;
        // Nothing here asks GitHub anything: there is nobody at that address.
        let nowhere = || Base::parse("http://127.0.0.1:9", true).ok_or("an address");
        let made = openssl(&["genrsa", "2048"], &[])?;
        let key = String::from_utf8(made)?;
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
        let assets_routes = Assets::new(core, github, format!("http://{address}"));
        let authority = Authority::new(sessions, false);
        let routes = nv_control_plane::router_for(Some(authority), Some(assets_routes), None);
        tokio::spawn(async move {
            let limits = &nv_control_plane::Limits::DEFAULT;
            nv_control_plane::serve(listener, routes, limits, std::future::pending()).await;
        });
        let cookie = signed_in(&mut world, &alice).await?;
        Ok(Self {
            world,
            alice,
            assets,
            address,
            cookie,
            file: std::env::temp_dir().join(format!("nv-trust-{}.json", unique())),
            seen: Seen::default(),
        })
    }

    async fn end(self) -> Outcome {
        if self.file.exists() {
            std::fs::remove_file(&self.file)?;
        }
        self.world.end().await
    }

    fn asset(&self, nth: usize) -> Result<&str, Failure> {
        Ok(self.assets.get(nth).ok_or("a repository")?)
    }

    /// GitHub's number of a repository.
    async fn number(&mut self, nth: usize) -> Result<i64, Failure> {
        let of =
            "SELECT provider_repository_id FROM nv_asset_repositories WHERE asset_id = $1::uuid";
        let of = sqlx::query_scalar(of).bind(self.asset(nth)?.to_owned());
        Ok(of.fetch_one(&mut self.world.owner).await?)
    }

    /// So many minutes from now, as a file or a record says it.
    async fn at(&mut self, minutes: i32) -> Result<String, Failure> {
        let at = "SELECT to_char((clock_timestamp() + $1 * interval '1 minute') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')";
        let at = sqlx::query_scalar(at).bind(minutes);
        Ok(at.fetch_one(&mut self.world.owner).await?)
    }

    /// A signer as the operator writes one down, trusted from a day ago until in a day.
    async fn named(&mut self, builder: &Builder, repositories: &[i64]) -> Result<Value, Failure> {
        let (from, until) = (self.at(-1440).await?, self.at(1440).await?);
        Ok(
            json!({ "name": builder.name, "key": builder.pem(), "repositories": repositories, "from": from, "until": until }),
        )
    }

    /// The operator writes the file, and the plane looks at it.
    async fn trust(&mut self, signers: &[Value]) -> Outcome {
        let file = json!({ "schema": "nebulavisory.provenance-trust/1", "signers": signers });
        std::fs::write(&self.file, file.to_string())?;
        self.look().await;
        assert_eq!(self.problem().await?, None);
        Ok(())
    }

    async fn look(&mut self) {
        look(&self.world.store, &self.file, &mut self.seen).await;
    }

    async fn problem(&mut self) -> Result<Option<String>, Failure> {
        let problem = "SELECT problem FROM nv_provenance_trust";
        Ok(sqlx::query_scalar(problem)
            .fetch_one(&mut self.world.owner)
            .await?)
    }

    fn send(&self, request: &str, body: &[u8], cookie: &str) -> Result<Answer, Failure> {
        let head = format!(
            "{request} HTTP/1.1\r\nHost: plane.test\r\nConnection: close\r\nCookie: {ACCOUNT_COOKIE}={cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        tokio::task::block_in_place(|| {
            let mut stream = TcpStream::connect(self.address)?;
            stream.set_read_timeout(Some(Duration::from_secs(20)))?;
            stream.write_all(head.as_bytes())?;
            // A body that is longer than it may be is answered before all of it was sent.
            let sent = stream.write_all(body);
            let mut raw = String::new();
            if let Err(error) = stream.read_to_string(&mut raw)
                && raw.is_empty()
            {
                return Err(format!("{error}, sent {sent:?}").into());
            }
            let (head, text) = raw.split_once("\r\n\r\n").ok_or("an answer")?;
            let status = head.split(' ').nth(1).unwrap_or_default().parse()?;
            let kept = head
                .lines()
                .filter(|line| !line.to_lowercase().starts_with("date:"));
            let [head, text] = [kept.collect::<Vec<_>>().join("\n"), text.to_owned()]
                .map(|part| without_reference(&part));
            Ok(Answer { status, head, text })
        })
    }

    /// Alice hands this in for one of her repositories.
    fn hand_in(&self, nth: usize, body: &[u8]) -> Result<Answer, Failure> {
        let to = format!(
            "POST /api/code-security/v1/assets/{}/assurance/records",
            self.asset(nth)?
        );
        self.send(&to, body, &self.cookie)
    }

    fn envelope(&self, nth: usize, envelope: &Value) -> Result<Answer, Failure> {
        self.hand_in(nth, &text(envelope))
    }

    /// Each claim of a repository that nothing took the place of, as its owner's page is told it: what it came to, how it
    /// stands and why, whose word it is and what that is worth. What is due is asked about before.
    async fn told(&self, nth: usize) -> Result<Vec<String>, Failure> {
        for asset in self
            .world
            .store
            .to_review(Vec::new(), 100)
            .await
            .map_err(fail)?
        {
            self.world
                .store
                .review(&asset, CORRELATION)
                .await
                .map_err(fail)?;
        }
        let of = format!(
            "GET /api/code-security/v1/assets/{}/assurance",
            self.asset(nth)?
        );
        let read = self.send(&of, &[], &self.cookie)?.json()?;
        let claims = read
            .pointer("/assets/0/claims")
            .and_then(Value::as_array)
            .ok_or("claims")?;
        let first = claims.iter().filter(|one| at(one, "/state") != "replaced");
        let told = first.map(|one| {
            let text = |value: &Value| value.as_str().unwrap_or("nobody").to_owned();
            let because = at(one, "/because").as_array().into_iter().flatten();
            let why: Vec<String> = because
                .map(|one| format!("{} {}", text(at(one, "/why")), text(at(one, "/now"))))
                .collect();
            let by = at(one, "/evidence/record/signature");
            let whose = [text(at(by, "/signer")), text(at(by, "/standing"))].join(" ");
            format!(
                "{} {} [{}] {whose}",
                text(at(one, "/outcome")),
                text(at(one, "/state")),
                why.join(", ")
            )
        });
        Ok(told.collect())
    }

    async fn count(&mut self, table: &'static str) -> Result<i64, Failure> {
        let count = sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}"));
        Ok(sqlx::query_scalar(count)
            .fetch_one(&mut self.world.owner)
            .await?)
    }
}

/// As it came, without the digits of the reference that each answer is given.
fn without_reference(told: &str) -> String {
    let mut parts = told.split("nvx-");
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |all, part| {
        all + "nvx-" + part.get(16..).unwrap_or_default()
    })
}

async fn signed_in(world: &mut World, who: &Account) -> Result<String, Failure> {
    let (cookie, idle) = (value_of(None), Some("10 minutes"));
    session(
        &mut world.owner,
        who,
        &cookie,
        &new_lineage(),
        idle,
        "12 hours",
    )
    .await?;
    Ok(cookie)
}

fn openssl(arguments: &[&str], given: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut run = Command::new("openssl")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    run.stdin.take().ok_or("its input")?.write_all(given)?;
    let done = run.wait_with_output()?;
    if done.status.success() {
        Ok(done.stdout)
    } else {
        Err(format!("openssl {arguments:?} failed").into())
    }
}

fn refused(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

/// What the rest of these are about: a builder that the operator trusts signs
/// what it says, and it is told by the builder's name. Beside it stands what
/// somebody only states, which has nobody's name and is told as that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_trusted_builder_signs_is_told_by_its_name() -> Outcome {
    let mut served = Served::new(3).await?;
    let builders = [
        Builder::ed25519("Release builder")?,
        Builder::p256("Nightly builder")?,
    ];
    let mut numbers = Vec::new();
    for nth in 0..3 {
        numbers.push(served.number(nth).await?);
    }
    let mut signers = Vec::new();
    for builder in &builders {
        signers.push(served.named(builder, &numbers).await?);
    }
    served.trust(&signers).await?;
    let record = record(&served.at(-60).await?, "pass");
    for (nth, (builder, number)) in builders.iter().zip(numbers).enumerate() {
        let envelope = builder.envelope(&text(&statement(number, &record)))?;
        let answer = served.envelope(nth, &envelope)?;
        let mut read = answer.json()?;
        let id = read.pointer_mut("/recordId").map(Value::take);
        assert!(id.is_some_and(|id| id.is_string()), "{}", answer.text);
        let by = json!([{ "signer": builder.name, "keyId": builder.id() }]);
        assert_eq!(
            read,
            json!({ "recordId": null, "again": false, "signed": { "by": by, "others": [] } })
        );
        assert_eq!(answer.status, 201);
        let told = format!("pass current [] {} trusted", builder.name);
        assert_eq!(served.told(nth).await?, [told]);
        let kept = "SELECT envelope FROM nv_assurance_records WHERE asset_id = $1::uuid";
        let kept = sqlx::query_scalar(kept).bind(served.asset(nth)?.to_owned());
        let kept: String = kept.fetch_one(&mut served.world.owner).await?;
        assert_eq!(kept, envelope.to_string(), "as it came");
    }
    let stated = served.hand_in(2, &text(&record))?;
    let read = stated.json()?;
    assert_eq!(
        (stated.status, read.get("signed")),
        (201, None),
        "{}",
        stated.text
    );
    assert_eq!(served.told(2).await?, ["pass current [] nobody nobody"]);
    served.end().await
}

/// Somebody has the report, may write what it says, and works its checksum out
/// again. They have no key. Whatever they do with the builder's envelope, or
/// with one of their own, nothing is told as signed, and none of it is kept as
/// something less.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_controls_the_report_and_its_checksum_signs_nothing() -> Outcome {
    let mut served = Served::new(1).await?;
    let (builder, nobody) = (Builder::p256("Release builder")?, Builder::p256("Nobody")?);
    let number = served.number(0).await?;
    let signer = served.named(&builder, &[number]).await?;
    served.trust(&[signer]).await?;
    let failed = record(&served.at(-60).await?, "fail");
    let first = builder.envelope(&text(&statement(number, &failed)))?;
    assert_eq!(served.envelope(0, &first)?.status, 201);

    // Of another archive, that passed, a minute later: its digests are worked out again.
    let other = format!("sha256:{}", "c".repeat(64));
    let passed = with(
        record(&served.at(-59).await?, "pass"),
        "/artifact",
        json!(other),
    )?;
    let payload = text(&statement(number, &passed));
    let (by_builder, by_nobody) = (
        at(&first, "/signatures"),
        nobody.sign(&encoded(TYPE, &payload))?,
    );
    let conflict = |code| refused(409, code);
    let wrong = |code| refused(400, code);
    for (what, body, why) in [
        (
            "the builder's signature on it",
            around(&payload, by_builder),
            wrong("PROVENANCE_SIGNATURE_WRONG"),
        ),
        (
            "their own",
            around(
                &payload,
                &json!([{ "keyid": nobody.id(), "sig": by_nobody }]),
            ),
            conflict("PROVENANCE_SIGNER_UNKNOWN"),
        ),
        (
            "their own, said to be the builder's",
            around(
                &payload,
                &json!([{ "keyid": builder.id(), "sig": by_nobody }]),
            ),
            wrong("PROVENANCE_SIGNATURE_WRONG"),
        ),
        (
            "their own, by nobody's name",
            around(&payload, &json!([{ "sig": by_nobody }])),
            conflict("PROVENANCE_SIGNER_UNKNOWN"),
        ),
        (
            "no signature",
            around(&payload, &json!([])),
            wrong("PROVENANCE_ENVELOPE_INVALID"),
        ),
        (
            "one that is empty",
            around(&payload, &json!([{ "sig": "" }])),
            conflict("PROVENANCE_SIGNER_UNKNOWN"),
        ),
        (
            "the statement by itself",
            statement(number, &passed),
            wrong("ASSURANCE_RECORD_INVALID"),
        ),
        (
            "the record by itself",
            passed.clone(),
            conflict("ASSURANCE_RECORD_UNSIGNED"),
        ),
    ] {
        let answer = served.envelope(0, &body)?;
        assert_eq!(answer.why()?, why, "{what}: {}", answer.text);
    }
    assert_eq!(served.count("nv_assurance_records").await?, 1);
    assert_eq!(
        served.told(0).await?,
        ["fail current [] Release builder trusted"]
    );
    served.end().await
}

/// Somebody in between changes one byte of what the builder signed, or of how it
/// is signed; or finds something else that the builder signed once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_changes_a_byte_on_the_way_breaks_it() -> Outcome {
    let mut served = Served::new(1).await?;
    let builder = Builder::ed25519("Release builder")?;
    let number = served.number(0).await?;
    let signer = served.named(&builder, &[number]).await?;
    served.trust(&[signer]).await?;
    let payload = text(&statement(number, &record(&served.at(-60).await?, "fail")));
    let whole = builder.envelope(&payload)?;
    let flipped = |bytes: &[u8], at: usize| {
        let bytes = bytes.iter().enumerate();
        STANDARD.encode(
            bytes
                .map(|(nth, byte)| byte ^ u8::from(nth == at))
                .collect::<Vec<_>>(),
        )
    };
    let sig = STANDARD
        .decode(
            at(&whole, "/signatures/0/sig")
                .as_str()
                .ok_or("a signature")?,
        )
        .map_err(fail)?;
    let place = String::from_utf8(payload.clone())?
        .find("\"fail\"")
        .ok_or("what it came to")?;
    let wrong = "PROVENANCE_SIGNATURE_WRONG";
    let form = "PROVENANCE_ENVELOPE_INVALID";
    for (what, at, value, code) in [
        (
            "the first byte of the payload",
            "/payload",
            json!(flipped(&payload, 0)),
            wrong,
        ),
        (
            "one of what it came to",
            "/payload",
            json!(flipped(&payload, place + 1)),
            wrong,
        ),
        (
            "its last",
            "/payload",
            json!(flipped(&payload, payload.len() - 1)),
            wrong,
        ),
        (
            "the first of the signature",
            "/signatures/0/sig",
            json!(flipped(&sig, 0)),
            wrong,
        ),
        (
            "its last",
            "/signatures/0/sig",
            json!(flipped(&sig, sig.len() - 1)),
            wrong,
        ),
        (
            "one of the type",
            "/payloadType",
            json!(TYPE.replace("in-toto", "in-tato")),
            form,
        ),
        (
            "the padding of the signature",
            "/signatures/0/sig",
            json!(STANDARD.encode(&sig).trim_end_matches('=')),
            form,
        ),
    ] {
        let answer = served.envelope(0, &with(whole.clone(), at, value)?)?;
        assert_eq!(answer.why()?, refused(400, code), "{what}: {}", answer.text);
    }
    // What the builder signed is another thing where it is not encoded as it is here, or is of another type.
    for (what, message) in [
        ("the payload alone", payload.clone()),
        ("its base64", STANDARD.encode(&payload).into_bytes()),
        ("a text of another type", encoded("text/plain", &payload)),
    ] {
        let of = around(
            &payload,
            &json!([{ "keyid": builder.id(), "sig": builder.sign(&message)? }]),
        );
        assert_eq!(
            served.envelope(0, &of)?.why()?,
            refused(400, wrong),
            "{what}"
        );
    }
    assert_eq!(served.count("nv_assurance_records").await?, 0);
    assert_eq!(
        served.envelope(0, &whole)?.status,
        201,
        "as it was signed it is taken"
    );
    served.end().await
}

/// A builder that is trusted signs for something else than it is handed in for:
/// another repository, or a statement that says another thing than the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_hands_it_in_for_something_else_is_told_for_what_it_is() -> Outcome {
    let mut served = Served::new(3).await?;
    let builder = Builder::ed25519("Release builder")?;
    let numbers = [served.number(0).await?, served.number(1).await?];
    let signer = served.named(&builder, &numbers).await?;
    served.trust(&[signer]).await?;
    let record = record(&served.at(-60).await?, "pass");
    let whole = statement(numbers[0], &record);
    let (another, commit) = ("c".repeat(64), "c".repeat(40));
    let archive = "/subject/0/digest/sha256";
    let said = "PROVENANCE_STATEMENT_INVALID";
    for (what, statement, why) in [
        (
            "another repository",
            statement(numbers[1], &record),
            refused(409, "PROVENANCE_REPOSITORY_DIFFERS"),
        ),
        (
            "its name and another's number",
            with(whole.clone(), "/predicate/repository/id", json!(numbers[1]))?,
            refused(409, "PROVENANCE_REPOSITORY_DIFFERS"),
        ),
        (
            "another archive",
            with(whole.clone(), archive, json!(another))?,
            refused(400, "PROVENANCE_ARCHIVE_DIFFERS"),
        ),
        (
            "no archive in the record",
            with(whole.clone(), "/predicate/record/artifact", json!(null))?,
            refused(400, "PROVENANCE_ARCHIVE_DIFFERS"),
        ),
        (
            "another commit",
            with(whole.clone(), "/subject/1/digest/gitCommit", json!(commit))?,
            refused(400, "PROVENANCE_COMMIT_DIFFERS"),
        ),
        (
            "another commit in the record",
            with(whole.clone(), "/predicate/record/revision", json!(commit))?,
            refused(400, "PROVENANCE_COMMIT_DIFFERS"),
        ),
        (
            "of no commit",
            with(whole.clone(), "/subject/1/digest", json!({}))?,
            refused(400, said),
        ),
        (
            "of no repository",
            with(whole.clone(), "/predicate/repository", json!(null))?,
            refused(400, said),
        ),
        (
            "a check of this service's own",
            with(
                whole.clone(),
                "/predicate/record/claims/0/key",
                json!("scan.code"),
            )?,
            refused(400, "ASSURANCE_RECORD_INVALID"),
        ),
    ] {
        let answer = served.envelope(0, &builder.envelope(&text(&statement))?)?;
        assert_eq!(answer.why()?, why, "{what}: {}", answer.text);
    }
    // The very envelope that is right for the first is handed in for a second that the key speaks for as well, and for a third.
    let envelope = builder.envelope(&text(&whole))?;
    assert_eq!(
        served.envelope(1, &envelope)?.why()?,
        refused(409, "PROVENANCE_REPOSITORY_DIFFERS")
    );
    assert_eq!(
        served.envelope(2, &envelope)?.why()?,
        refused(409, "PROVENANCE_SIGNER_UNKNOWN")
    );
    assert_eq!(served.count("nv_assurance_records").await?, 0);
    assert_eq!(served.envelope(0, &envelope)?.status, 201);
    served.end().await
}

/// Somebody stole the builder's key. What they sign is worth nothing once the
/// operator took it back, however they date it, while what was received before
/// the theft stays. And what they had taken in between ends with the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_has_a_stolen_key_cannot_date_back() -> Outcome {
    let mut served = Served::new(2).await?;
    let builder = Builder::p256("Release builder")?;
    let numbers = [served.number(0).await?, served.number(1).await?];
    let signer = served.named(&builder, &numbers).await?;
    served.trust(std::slice::from_ref(&signer)).await?;
    let (early, late) = (served.at(-600).await?, served.at(-300).await?);
    let own = builder.envelope(&text(&statement(numbers[0], &record(&late, "pass"))))?;
    assert_eq!(served.envelope(0, &own)?.status, 201);
    let stolen_at = served.at(0).await?;
    // The operator does not know of it yet, and the thief signs for the second repository.
    let thief = builder.envelope(&text(&statement(numbers[1], &record(&late, "pass"))))?;
    assert_eq!(served.envelope(1, &thief)?.status, 201);
    let holds = ["pass current [] Release builder trusted"];
    assert_eq!(
        [served.told(0).await?, served.told(1).await?],
        [holds, holds]
    );

    let mut taken_back = signer;
    let revoked =
        json!({ "since": stolen_at, "why": "Its PRIVATE KEY was copied from the runner" });
    put(&mut taken_back, "revoked", revoked)?;
    served.trust(&[taken_back]).await?;
    // Of a time long before the theft, by what it says of itself; and the envelope of before once more.
    let dated_back = statement(numbers[0], &record(&early, "pass"));
    for envelope in [builder.envelope(&text(&dated_back))?, own.clone(), thief] {
        for nth in [0, 1] {
            let answer = served.envelope(nth, &envelope)?;
            assert_eq!(
                answer.why()?,
                refused(409, "PROVENANCE_SIGNER_REVOKED"),
                "{}",
                answer.text
            );
        }
    }
    assert_eq!(served.told(0).await?, holds, "it was received before");
    let ended = ["pass unknown [signature_uncounted revoked] Release builder revoked"];
    assert_eq!(served.told(1).await?, ended);
    assert_eq!(served.count("nv_assurance_records").await?, 2);
    served.end().await
}

/// Somebody has an old key, or one that is not to be used yet, or gives a
/// statement a date that its key was never trusted at.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_has_an_old_key_extends_nothing() -> Outcome {
    let mut served = Served::new(1).await?;
    let builder = Builder::ed25519("Release builder")?;
    let number = served.number(0).await?;
    let mut signer = served.named(&builder, &[number]).await?;
    let yesterday = served.at(-1500).await?;
    let [ago, over, soon] = [
        served.at(-60).await?,
        served.at(-1).await?,
        served.at(1).await?,
    ];
    let mut hand_in =
        async |served: &mut Served, observed: &str, term: [&str; 2]| -> Result<_, Failure> {
            let [from, until] = term;
            put(&mut signer, "from", json!(from))?;
            put(&mut signer, "until", json!(until))?;
            served.trust(std::slice::from_ref(&signer)).await?;
            let statement = statement(number, &record(observed, "pass"));
            served
                .envelope(0, &builder.envelope(&text(&statement))?)?
                .why()
        };
    let out_of_time = refused(409, "PROVENANCE_SIGNER_OUT_OF_TIME");
    assert_eq!(
        hand_in(&mut served, &ago, [&yesterday, &over]).await?,
        out_of_time,
        "its time is over"
    );
    assert_eq!(
        hand_in(&mut served, &ago, [&soon, "2099-01-01T00:00:00Z"]).await?,
        out_of_time,
        "it has not begun"
    );
    let dated = refused(409, "PROVENANCE_RECORD_OUT_OF_TIME");
    assert_eq!(
        hand_in(&mut served, &yesterday, [&ago, &soon]).await?,
        dated,
        "of before it was trusted"
    );
    assert_eq!(served.count("nv_assurance_records").await?, 0);
    // Of now it is taken, and nothing says that it is of a time to come.
    let ahead = served.at(30).await?;
    let to_come = hand_in(&mut served, &ahead, [&ago, "2099-01-01T00:00:00Z"]).await?;
    assert_eq!(to_come, refused(400, "ASSURANCE_RECORD_AHEAD"));
    let now = served.at(0).await?;
    assert_eq!(
        hand_in(&mut served, &now, [&ago, "2099-01-01T00:00:00Z"])
            .await?
            .0,
        201
    );
    served.end().await
}

/// Somebody has an envelope that was taken once, and hands it in again: as it
/// is, wrapped otherwise, with a signature more, and an old one after a newer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_hands_an_envelope_in_again_changes_nothing() -> Outcome {
    let mut served = Served::new(1).await?;
    let (builder, too) = (
        Builder::ed25519("Release builder")?,
        Builder::p256("Nightly builder")?,
    );
    let nobody = Builder::ed25519("Nobody")?;
    let number = served.number(0).await?;
    let mut signers = Vec::new();
    for one in [&builder, &too] {
        signers.push(served.named(one, &[number]).await?);
    }
    served.trust(&signers).await?;
    let old = text(&statement(number, &record(&served.at(-600).await?, "pass")));
    let new = text(&statement(number, &record(&served.at(-300).await?, "fail")));
    let sign = |by: &Builder, payload: &[u8]| -> Result<Value, Failure> {
        Ok(json!({ "keyid": by.id(), "sig": by.sign(&encoded(TYPE, payload))? }))
    };
    let first = builder.envelope(&new)?;
    let id = at(&served.envelope(0, &first)?.json()?, "/recordId").clone();
    let none = "[]".to_owned();
    let unknown = r#"["PROVENANCE_SIGNER_UNKNOWN"]"#.to_owned();
    let of_two = json!([sign(&builder, &new)?, sign(&too, &new)?]);
    let of_nobody = json!([sign(&nobody, &new)?, sign(&builder, &new)?]);
    let mut spaced = first.clone();
    put(
        &mut spaced,
        "comment",
        json!("a field that DSSE does not know"),
    )?;
    for (what, envelope, taken) in [
        ("as it was", first.clone(), (200, true, 1, none.clone())),
        (
            "in the other alphabet",
            with(first.clone(), "/payload", json!(URL_SAFE.encode(&new)))?,
            (200, true, 1, none.clone()),
        ),
        ("with a field more", spaced, (200, true, 1, none.clone())),
        (
            "signed by nobody as well",
            around(&new, &of_nobody),
            (200, true, 1, unknown),
        ),
        (
            "signed by another builder as well",
            around(&new, &of_two),
            (201, false, 2, none.clone()),
        ),
        (
            "and once more",
            around(&new, &of_two),
            (200, true, 2, none.clone()),
        ),
    ] {
        let answer = served.envelope(0, &envelope)?;
        assert_eq!(answer.taken()?, taken, "{what}: {}", answer.text);
        assert_eq!(at(&answer.json()?, "/recordId"), &id, "{what}");
    }
    assert_eq!(served.count("nv_assurance_records").await?, 1);
    // The old pass comes after the new failure, and takes no place of it.
    assert_eq!(served.envelope(0, &builder.envelope(&old)?)?.status, 201);
    let fails = ["fail current [] Release builder trusted"];
    assert_eq!(served.told(0).await?, fails);
    // And of two that are of one moment, the worse is asked about.
    let mut same = record(&served.at(-300).await?, "pass");
    let signed: Value = serde_json::from_slice(&new)?;
    let moment = at(&signed, "/predicate/record/observedAt").clone();
    put(&mut same, "observedAt", moment)?;
    assert_eq!(
        served
            .envelope(0, &builder.envelope(&text(&statement(number, &same)))?)?
            .status,
        201
    );
    assert_eq!(served.told(0).await?, fails);
    served.end().await
}

/// Whoever may hand records in, and signs none, says that a build failed that its
/// builder said had passed: that takes its place, as nobody's word. That it passed
/// does not, whatever its time, until the builder says so again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_signs_nothing_can_only_make_it_worse() -> Outcome {
    let mut served = Served::new(1).await?;
    let builder = Builder::ed25519("Release builder")?;
    let number = served.number(0).await?;
    let named = served.named(&builder, &[number]).await?;
    served.trust(&[named]).await?;
    let mut times = Vec::new();
    for minutes in [-300, -400, -200, -100, -50] {
        times.push(served.at(minutes).await?);
    }
    let [first, before, after, later, last] = &times[..] else {
        return Err("five times".into());
    };
    let signed = |at: &str| builder.envelope(&text(&statement(number, &record(at, "pass"))));
    assert_eq!(served.envelope(0, &signed(first)?)?.status, 201);
    let unsigned = refused(409, "ASSURANCE_RECORD_UNSIGNED");
    for (at, outcome) in [(before, "fail"), (before, "pass"), (after, "pass")] {
        let answer = served.hand_in(0, &text(&record(at, outcome)))?;
        assert_eq!(answer.why()?, unsigned, "{outcome}: {}", answer.text);
    }
    let holds = ["pass current [] Release builder trusted"];
    assert_eq!(served.told(0).await?, holds);
    assert_eq!(
        served.hand_in(0, &text(&record(after, "fail")))?.status,
        201
    );
    let failed = ["fail current [] nobody nobody"];
    assert_eq!(served.told(0).await?, failed);
    // Nor does whoever said that take it back so.
    let taken_back = served.hand_in(0, &text(&record(later, "pass")))?;
    assert_eq!(taken_back.why()?, unsigned);
    assert_eq!(served.told(0).await?, failed);
    assert_eq!(served.envelope(0, &signed(last)?)?.status, 201);
    assert_eq!(served.told(0).await?, holds);
    served.end().await
}

/// Two planes serve one database, and only one of the two machines has the
/// operator's new file, which takes a stolen key back and names a new builder.
/// Whichever plane looked last, the stolen key signs nothing any more; and the
/// new file is in force again as soon as its plane has looked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plane_with_the_file_of_before_gives_no_stolen_key_back() -> Outcome {
    let mut served = Served::new(1).await?;
    let (stolen, new) = (
        Builder::ed25519("Release builder")?,
        Builder::p256("Its successor")?,
    );
    let number = served.number(0).await?;
    let mut signer = served.named(&stolen, &[number]).await?;
    served.trust(std::slice::from_ref(&signer)).await?;
    let elsewhere = served.file.with_extension("other");
    std::fs::copy(&served.file, &elsewhere)?;
    let revoked = json!({ "since": served.at(0).await?, "why": "Stolen" });
    put(&mut signer, "revoked", revoked)?;
    let successor = served.named(&new, &[number]).await?;
    served.trust(&[signer, successor]).await?;
    let (mut of_the_other, ago) = (Seen::default(), served.at(-60).await?);
    let mut nth = 0;
    let mut hand_in = |served: &Served, by: &Builder| {
        nth += 1;
        let record = with(record(&ago, "pass"), "/name", json!(format!("Build {nth}")))?;
        let answer = served.envelope(0, &by.envelope(&text(&statement(number, &record)))?)?;
        Ok::<_, Failure>(answer.why()?.1)
    };
    for round in 0..2 {
        look(&served.world.store, &elsewhere, &mut of_the_other).await;
        let said = [hand_in(&served, &stolen)?, hand_in(&served, &new)?];
        let expected = ["PROVENANCE_SIGNER_REVOKED", "PROVENANCE_SIGNER_UNKNOWN"];
        assert_eq!(said, expected, "after the other plane, {round}");
        served.look().await;
        let said = [hand_in(&served, &stolen)?, hand_in(&served, &new)?];
        assert_eq!(
            said,
            ["PROVENANCE_SIGNER_REVOKED", "none"],
            "after ours, {round}"
        );
    }
    std::fs::remove_file(&elsewhere)?;
    served.end().await
}

/// The operator's file goes, breaks, has a private key in it, may be written by
/// others, and is back. What was trusted last is trusted until nobody could read
/// it for minutes, and nothing of a file that is not right is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_file_goes_and_breaks_and_comes_back() -> Outcome {
    let mut served = Served::new(1).await?;
    let builder = Builder::ed25519("Release builder")?;
    let number = served.number(0).await?;
    let ago = served.at(-60).await?;
    let handed = |n: u32| -> Result<Value, Failure> {
        let record = with(record(&ago, "pass"), "/name", json!(format!("Build {n}")))?;
        builder.envelope(&text(&statement(number, &record)))
    };
    let nobody = refused(409, "PROVENANCE_NO_TRUST");
    // No setting, then a setting with no file.
    assert_eq!(served.envelope(0, &handed(1)?)?.why()?, nobody);
    served.look().await;
    assert_eq!(served.problem().await?.as_deref(), Some("trust_missing"));
    assert_eq!(served.envelope(0, &handed(1)?)?.why()?, nobody);

    let signer = served.named(&builder, &[number]).await?;
    served.trust(std::slice::from_ref(&signer)).await?;
    assert_eq!(served.envelope(0, &handed(1)?)?.status, 201);
    let holds = ["pass current [] Release builder trusted"];
    assert_eq!(served.told(0).await?, holds);

    let private = openssl(&["genpkey", "-algorithm", "ed25519"], &[])?;
    let with_private = json!({ "schema": "nebulavisory.provenance-trust/1", "signers": [with(signer.clone(), "/key", json!(String::from_utf8(private)?))?] });
    let whole = std::fs::read(&served.file)?;
    let half = whole.split_at(whole.len() / 2).0.to_vec();
    for (what, bytes, mode, problem) in [
        ("broken off", half, 0o600, "trust_unreadable"),
        (
            "with a private key in it",
            text(&with_private),
            0o600,
            "trust_private_key",
        ),
        ("written by anybody", whole.clone(), 0o666, "trust_writable"),
        (
            "too large",
            vec![b' '; (1 << 20) + 1],
            0o600,
            "trust_too_large",
        ),
    ] {
        std::fs::write(&served.file, bytes)?;
        std::fs::set_permissions(&served.file, std::fs::Permissions::from_mode(mode))?;
        for _ in 0..2 {
            served.look().await;
            assert_eq!(served.problem().await?.as_deref(), Some(problem), "{what}");
        }
        assert_eq!(served.told(0).await?, holds, "{what}");
    }
    std::fs::remove_file(&served.file)?;
    served.look().await;
    assert_eq!(
        served.envelope(0, &handed(2)?)?.status,
        201,
        "one look is no silence yet"
    );
    // Six minutes later nobody has read it still.
    let later = "UPDATE nv_provenance_trust SET read_at = read_at - interval '6 minutes'";
    sqlx::query(later).execute(&mut served.world.owner).await?;
    served.look().await;
    let unsaid = ["pass unknown [signature_uncounted unsaid] Release builder unsaid"];
    assert_eq!(served.told(0).await?, unsaid);
    assert_eq!(served.envelope(0, &handed(3)?)?.why()?, nobody);

    // It is there again, as it was: every signature counts again, and so does the next.
    std::fs::write(&served.file, &whole)?;
    std::fs::set_permissions(&served.file, std::fs::Permissions::from_mode(0o644))?;
    served.look().await;
    assert_eq!(served.problem().await?, None);
    assert_eq!(served.told(0).await?, holds);
    assert_eq!(served.envelope(0, &handed(3)?)?.status, 201);
    // The operator trusts nobody any more, and a file says so.
    served.trust(&[]).await?;
    assert_eq!(
        served.envelope(0, &handed(4)?)?.why()?,
        refused(409, "PROVENANCE_SIGNER_UNKNOWN")
    );
    let unlisted = ["pass unknown [signature_uncounted unlisted] Release builder unlisted"];
    assert_eq!(served.told(0).await?, unlisted);
    served.end().await
}

/// Another workspace's builder is trusted for that workspace's repository. In a
/// second world the operator has never heard of it. Whatever somebody hands in
/// here to find that out, both worlds answer the same: the status, the headers,
/// the length and the text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whom_the_operator_trusts_for_others_is_not_told() -> Outcome {
    let (ours, theirs) = (
        Builder::ed25519("Release builder")?,
        Builder::ed25519("Another's")?,
    );
    let mut worlds = [Served::new(1).await?, Served::new(1).await?];
    let observed = worlds[0].at(-60).await?;
    for (served, is_known) in worlds.iter_mut().zip([true, false]) {
        let (_, _) = served.world.owner_of(8, 1).await?;
        let number = served.number(0).await?;
        let mut signers = vec![served.named(&ours, &[number]).await?];
        if is_known {
            signers.push(served.named(&theirs, &[801]).await?);
        }
        served.trust(&signers).await?;
    }
    let number = worlds[0].number(0).await?;
    assert_eq!(worlds[1].number(0).await?, number);
    let payload = text(&statement(number, &record(&observed, "pass")));
    let of_theirs = text(&statement(801, &record(&observed, "pass")));
    let broken = STANDARD.encode([7; 64]);
    let mut alike = Vec::new();
    for (what, envelope, code) in [
        (
            "signed by it",
            theirs.envelope(&payload)?,
            "PROVENANCE_SIGNER_UNKNOWN",
        ),
        (
            "signed by it, for its own repository",
            theirs.envelope(&of_theirs)?,
            "PROVENANCE_SIGNER_UNKNOWN",
        ),
        (
            "said to be by it, and broken",
            around(&payload, &json!([{ "keyid": theirs.id(), "sig": broken }])),
            "PROVENANCE_SIGNER_UNKNOWN",
        ),
        (
            "said to be by ours, and broken",
            around(&payload, &json!([{ "keyid": ours.id(), "sig": broken }])),
            "PROVENANCE_SIGNATURE_WRONG",
        ),
    ] {
        let [one, other] = [
            worlds[0].envelope(0, &envelope)?,
            worlds[1].envelope(0, &envelope)?,
        ];
        assert_eq!(one.why()?.1, code, "{what}: {}", one.text);
        assert_eq!((&one.head, &one.text), (&other.head, &other.text), "{what}");
        assert!(!one.text.contains("Another's"), "{what}");
        alike.push(one.text);
    }
    let [one, other, ..] = alike.as_slice() else {
        return Err("two answers".into());
    };
    assert_eq!(one, other, "nor is it told for which it would count");
    // Beside a signature that counts, what is said of theirs is the same as well.
    let both = json!([{ "sig": ours.sign(&encoded(TYPE, &payload))? }, { "keyid": theirs.id(), "sig": theirs.sign(&encoded(TYPE, &payload))? }]);
    for served in &worlds {
        let taken = served.envelope(0, &around(&payload, &both))?.taken()?;
        assert_eq!(
            taken,
            (201, false, 1, r#"["PROVENANCE_SIGNER_UNKNOWN"]"#.to_owned())
        );
    }
    let [one, other] = worlds;
    one.end().await?;
    other.end().await
}

/// Somebody who is not signed in, or whose repository it is not, learns nothing
/// by an envelope: not even whether it would be taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_has_no_part_in_the_repository_learns_nothing_by_an_envelope() -> Outcome {
    let mut served = Served::new(1).await?;
    let builder = Builder::ed25519("Release builder")?;
    let number = served.number(0).await?;
    let signer = served.named(&builder, &[number]).await?;
    served.trust(&[signer]).await?;
    let envelope = builder.envelope(&text(&statement(
        number,
        &record(&served.at(-60).await?, "pass"),
    )))?;
    let to = format!(
        "POST /api/code-security/v1/assets/{}/assurance/records",
        served.asset(0)?
    );
    let (bob, _) = served.world.owner_of(8, 1).await?;
    let his = signed_in(&mut served.world, &bob).await?;
    for body in [
        text(&envelope),
        text(&with(envelope.clone(), "/payload", json!(""))?),
    ] {
        assert_eq!(
            served.send(&to, &body, "nobody")?.why()?,
            refused(401, "ACCOUNT_SIGNED_OUT")
        );
    }
    assert_eq!(
        served.send(&to, &text(&envelope), &his)?.why()?,
        refused(404, "ASSET_NOT_FOUND")
    );
    assert_eq!(served.count("nv_assurance_records").await?, 0);
    let hers = signed_in(&mut served.world, &served.alice.clone()).await?;
    assert_eq!(served.send(&to, &text(&envelope), &hers)?.status, 201);
    served.end().await
}

/// The largest record there may be fits its envelope, with as many signatures as
/// there may be; and one byte more than an envelope may have is refused as that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_largest_there_may_be_is_taken_and_a_byte_more_is_not() -> Outcome {
    let mut served = Served::new(1).await?;
    let number = served.number(0).await?;
    let mut builders = Vec::new();
    for name in ["One", "Two", "Three", "Four", "Five"] {
        builders.push(Builder::p256(name)?);
    }
    let mut signers = Vec::new();
    for builder in &builders {
        signers.push(served.named(builder, &[number]).await?);
    }
    served.trust(&signers).await?;
    let mut largest = record(&served.at(-60).await?, "pass");
    let part = at(&largest, "/components/0").clone();
    let parts = largest.pointer_mut("/components");
    let parts = parts.and_then(Value::as_array_mut).ok_or("parts")?;
    for n in 0..199 {
        let mut one = part.clone();
        put(&mut one, "name", json!(format!("part-{n:03}")))?;
        put(&mut one, "foundIn", json!("x".repeat(60)))?;
        parts.push(one);
    }
    let left = (32 << 10) - largest.to_string().len();
    let found = at(&largest, "/components/0/foundIn")
        .as_str()
        .ok_or("where")?
        .len();
    assert!(left < 4000, "it is nearly as long as it may be: {left}");
    // The rest of it in the words of its parts, which may be 200 long each.
    let mut rest = left;
    let parts = largest.pointer_mut("/components");
    let parts = parts.and_then(Value::as_array_mut).ok_or("parts")?;
    for one in parts.iter_mut().skip(1) {
        let more = rest.min(140);
        put(one, "foundIn", json!("x".repeat(60 + more)))?;
        rest -= more;
    }
    assert_eq!((largest.to_string().len(), rest, found), (32 << 10, 0, 17));
    let payload = text(&statement(number, &largest));
    let mut signatures = Vec::new();
    for builder in &builders {
        signatures
            .push(json!({ "keyid": builder.id(), "sig": builder.sign(&encoded(TYPE, &payload))? }));
    }
    let envelope = around(&payload, &json!(signatures)).to_string();
    let limit = 64 << 10;
    assert!(envelope.len() < limit, "{}", envelope.len());
    // Spaces after it belong to no part of it, and are counted all the same.
    let to = |length: usize| [envelope.as_bytes(), &vec![b' '; length - envelope.len()]].concat();
    let too_long = served.hand_in(0, &to(limit + 1))?;
    assert_eq!(
        too_long.why()?,
        refused(413, "ASSURANCE_RECORD_TOO_LARGE"),
        "{}",
        too_long.text
    );
    assert_eq!(served.count("nv_assurance_records").await?, 0);
    let taken = served.hand_in(0, &to(limit))?;
    assert_eq!(taken.taken()?, (201, false, 5, "[]".to_owned()));

    // A record that is too long by itself is so in an envelope too.
    let longer = with(largest, "/claims/0/scope", json!("All of them.."))?;
    let first = builders.first().ok_or("a builder")?;
    let envelope = first.envelope(&text(&statement(number, &longer)))?;
    let refused_for = served.envelope(0, &envelope)?;
    assert_eq!(refused_for.why()?, refused(400, "ASSURANCE_RECORD_INVALID"));
    assert!(refused_for.text.contains("32 KiB"), "{}", refused_for.text);
    served.end().await
}

/// What another program signed, by the letter of the two specifications, is
/// taken: OpenSSL makes the keys, writes the public ones, and signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_openssl_signed_is_taken() -> Outcome {
    let mut served = Served::new(3).await?;
    let folder = std::env::temp_dir().join(format!("nv-openssl-{}", unique()));
    std::fs::create_dir(&folder)?;
    let [private, signed] =
        ["key.pem", "signed"].map(|name| folder.join(name).display().to_string());
    for (nth, algorithm, how) in [
        (
            0,
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
            vec!["dgst", "-sha256", "-sign"],
        ),
        (
            1,
            vec!["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
            vec!["dgst", "-sha384", "-sign"],
        ),
        (
            2,
            vec!["-algorithm", "ED25519"],
            vec!["pkeyutl", "-sign", "-rawin", "-inkey"],
        ),
    ] {
        openssl(
            &[vec!["genpkey", "-out", &private], algorithm].concat(),
            &[],
        )?;
        let public = String::from_utf8(openssl(&["pkey", "-in", &private, "-pubout"], &[])?)?;
        let number = served.number(nth).await?;
        let (from, until) = (served.at(-1440).await?, served.at(1440).await?);
        served.trust(&[json!({ "name": "OpenSSL", "key": public, "repositories": [number], "from": from, "until": until })]).await?;
        let payload = text(&statement(number, &record(&served.at(-60).await?, "pass")));
        std::fs::write(&signed, encoded(TYPE, &payload))?;
        let input = if nth == 2 {
            vec!["-in", &*signed]
        } else {
            vec![&*signed]
        };
        let sig = openssl(&[how, vec![&private], input].concat(), &[])?;
        let answer = served.envelope(
            nth,
            &around(&payload, &json!([{ "sig": STANDARD.encode(sig) }])),
        )?;
        assert_eq!(
            answer.taken()?,
            (201, false, 1, "[]".to_owned()),
            "{}",
            answer.text
        );
    }
    std::fs::remove_file(&private)?;
    std::fs::remove_file(&signed)?;
    std::fs::remove_dir(&folder)?;
    served.end().await
}
