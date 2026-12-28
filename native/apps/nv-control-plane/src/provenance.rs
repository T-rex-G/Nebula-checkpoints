//! The operator's own file of the builders that are trusted (NX-9, ADR-127):
//! one local file, read again when it changes.
//!
//! It is `{"schema": …, "signers": […]}`. Each signer has a `name` for people,
//! its public `key` as PEM, the `repositories` that it may speak for by their
//! numbers at GitHub, `from` when and `until` when, and where its key was taken
//! back `revoked`, `since` when and `why`. A repository's name can be another's
//! by tomorrow. Its number stays its own.
//!
//! Every signature that counts here does by this file. So nobody but the
//! operator may have a part in it: one that its group or everybody may write is
//! not taken, and neither is one that has a private key in it, which is a
//! mistake to be told of. Who owns it, and who may write to the folders above
//! it, is not looked at. It is taken whole or not at all, and what was taken
//! last stays until then. Where it could not be read for minutes, no signature
//! counts. A key that a file took back stays taken back, whatever a later one
//! says of it.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use nv_authority::provenance::Term;
use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::provenance::{KEYS_PER_REPOSITORY, Signer, Trust};
use nv_github::codec;
use serde::Deserialize;
use tokio::sync::Notify;

use crate::advisory_feed::absolute;
use crate::assurance::said;
use crate::envelope::is_key;

/// What the one form that is read calls itself.
const SCHEMA: &str = "nebulavisory.provenance-trust/1";
/// How often the file is looked at.
const LOOK: Duration = Duration::from_secs(15);
/// The largest file that is read, and the most signers in one.
const LARGEST: u64 = 1 << 20;
const MOST_SIGNERS: usize = 1000;
/// The most repositories of one key.
const MOST_REPOSITORIES: usize = 100;
const LONGEST_NAME: usize = 80;
const LONGEST_REASON: usize = 300;

/// The operator's setting `NV_PROVENANCE_TRUST_FILE`: the file's absolute path,
/// or unset, and then no signature counts.
///
/// # Errors
///
/// A path that is not absolute.
pub fn configured(setting: Option<&str>) -> Result<Option<PathBuf>, String> {
    absolute("NV_PROVENANCE_TRUST_FILE", setting)
}

/// What the plane remembers between two looks: the file that it read, if there
/// was one, and why that was not taken, if it was not.
#[derive(Debug, Default)]
pub struct Seen {
    digest: Option<String>,
    problem: Option<&'static str>,
}

/// Looks at the file for as long as it is let run, and tells `first` once it has.
pub async fn run(store: AssetStore, path: PathBuf, first: Arc<Notify>) {
    let mut seen = Seen::default();
    loop {
        look(&store, &path, &mut seen).await;
        first.notify_one();
        tokio::time::sleep(LOOK).await;
    }
}

/// Reads the file, and hands in the signers that it names. The store takes them
/// where another file was the last one that it took: this plane's own of before,
/// or that of another plane. So what is in force is what a plane reads now, and
/// where two planes have two files, both say so at each look.
pub async fn look(store: &AssetStore, path: &Path, seen: &mut Seen) {
    let (path, before) = (path.to_owned(), std::mem::take(seen));
    let last = before.problem;
    // Not on a thread that answers requests.
    let read = tokio::task::spawn_blocking(move || {
        let bytes = file(&path)?;
        let digest = codec::sha256_hex(&bytes);
        let same = before.digest.as_ref() == Some(&digest);
        // Why it is not taken is told once.
        let found = match before.problem.filter(|_| same) {
            Some(problem) => Err(problem),
            None => parse(&bytes, digest.clone()),
        };
        Ok((digest, same, found))
    });
    let read = read.await.unwrap_or(Err("trust_unreadable"));
    let (digest, same, found) = match read {
        Ok((digest, same, found)) => (Some(digest), same, found),
        Err(problem) => (None, false, Err(problem)),
    };
    let problem = found.as_ref().err().copied();
    if let Some(problem) = problem.filter(|_| problem != last) {
        tracing::warn!(problem, "the file of trusted builders was not taken");
    }
    let kept = match found {
        Ok(trust) => store.take_trust(trust).await.map(|took| {
            let new = took.new;
            if same && new {
                tracing::warn!(
                    "another file of trusted builders was in force: another plane has one, or the database is of before. The file of this plane was taken again"
                );
            } else if !same {
                tracing::info!(new, "the file of trusted builders was taken");
            }
            for key_id in took.stay_taken_back {
                tracing::warn!(
                    key_id,
                    "a key that was taken back stays so, whatever the file of trusted builders says of it now"
                );
            }
        }),
        Err(_) => store.trust_checked(problem).await,
    };
    match kept {
        Ok(()) => *seen = Seen { digest, problem },
        // It is handed in again at the next look.
        Err(error) => tracing::warn!(?error, "which builders are trusted could not be kept"),
    }
}

/// The file's bytes, or why there are none.
fn file(path: &Path) -> Result<Vec<u8>, &'static str> {
    let missing = "trust_missing";
    // Asked before it is opened: opening a pipe waits for whoever writes to it.
    let about = std::fs::metadata(path).map_err(|_| missing)?;
    if !about.is_file() {
        return Err(missing);
    }
    // By its group, or by everybody.
    if about.permissions().mode() & 0o022 != 0 {
        return Err("trust_writable");
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| missing)?
        .take(LARGEST.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| missing)?;
    if u64::try_from(bytes.len()).is_ok_and(|read| read <= LARGEST) {
        Ok(bytes)
    } else {
        Err("trust_too_large")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stated {
    schema: String,
    signers: Vec<Named>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    name: String,
    key: String,
    repositories: Vec<i64>,
    from: String,
    until: String,
    revoked: Option<Revoked>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoked {
    since: String,
    why: String,
}

/// The key of a PEM block (RFC 7468) as DER, if it is a public one of a kind
/// that is read.
fn key(pem: &str) -> Option<Vec<u8>> {
    let pem = pem.trim().strip_prefix("-----BEGIN PUBLIC KEY-----")?;
    let pem = pem.strip_suffix("-----END PUBLIC KEY-----")?;
    let text: String = pem.split_ascii_whitespace().collect();
    STANDARD.decode(text).ok().filter(|der| is_key(der))
}

/// A signer and the repositories that it may speak for, or what of it does not
/// hold together.
fn signer(one: Named) -> Result<(Signer, Vec<i64>), &'static str> {
    let key = key(&one.key).ok_or("key")?;
    let at = |text: &str, what| codec::rfc3339_micros(text).ok_or(what);
    let (since, why) = one.revoked.map(|of| (of.since, of.why)).unzip();
    let term = Term {
        from: at(&one.from, "from")?,
        until: at(&one.until, "until")?,
        revoked_since: since.map(|since| at(&since, "revoked")).transpose()?,
    };
    let numbers: HashSet<i64> = one.repositories.iter().copied().collect();
    let some = (1..=MOST_REPOSITORIES).contains(&one.repositories.len());
    for (what, sound) in [
        ("name", said(&one.name, LONGEST_NAME)),
        ("until", term.from < term.until),
        (
            "revoked",
            why.as_deref().is_none_or(|why| said(why, LONGEST_REASON)),
        ),
        (
            "repositories",
            some && numbers.len() == one.repositories.len() && numbers.iter().all(|id| *id > 0),
        ),
    ] {
        if !sound {
            return Err(what);
        }
    }
    let signer = Signer {
        key_id: codec::sha256_hex(&key),
        name: one.name,
        key,
        term,
        revoked_why: why,
    };
    Ok((signer, one.repositories))
}

/// The signers that the file names, or why it is not taken. What is told of
/// that is where in it, and never what stands there.
fn parse(bytes: &[u8], digest: String) -> Result<Trust, &'static str> {
    // As a key is written, and not as a reason may name one.
    if String::from_utf8_lossy(bytes).contains("PRIVATE KEY-----") {
        return Err("trust_private_key");
    }
    let unreadable = "trust_unreadable";
    let stated: Stated = serde_json::from_slice(bytes).map_err(|error| {
        let (line, column) = (error.line(), error.column());
        tracing::warn!(line, column, "the file of trusted builders is of no form");
        unreadable
    })?;
    if stated.schema != SCHEMA {
        return Err(unreadable);
    }
    if stated.signers.len() > MOST_SIGNERS {
        return Err("trust_too_large");
    }
    let mut trust = Trust {
        digest,
        signers: Vec::with_capacity(stated.signers.len()),
    };
    let (mut ids, mut keys): (HashSet<String>, HashMap<i64, i64>) = Default::default();
    for (place, one) in stated.signers.into_iter().enumerate() {
        let read = signer(one).and_then(|one| {
            let new = ids.insert(one.0.key_id.clone());
            if new { Ok(one) } else { Err("key") }
        });
        let (signer, repositories) = read.map_err(|what| {
            tracing::warn!(place, what, "a trusted builder does not hold together");
            unreadable
        })?;
        for id in &repositories {
            let of = keys.entry(*id).or_default();
            *of = of.saturating_add(1);
            if *of > KEYS_PER_REPOSITORY {
                return Err("trust_too_large");
            }
        }
        trust.signers.push((signer, repositories));
    }
    Ok(trust)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use nv_authority::provenance::Term;
    use nv_authority_pg::provenance::{KEYS_PER_REPOSITORY, Signer};
    use nv_github::codec;
    use serde_json::{Value, json};

    use super::{LARGEST, configured, file, parse};

    /// A public key of Ed25519, whose own bytes are all this one: nobody needs to sign by it.
    fn der(byte: u8) -> Vec<u8> {
        let of = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        [&of[..], &[byte; 32]].concat()
    }

    fn pem(what: &str, der: &[u8]) -> String {
        let text = STANDARD.encode(der);
        format!("-----BEGIN {what}-----\n{text}\n-----END {what}-----\n")
    }

    fn one(byte: u8) -> Value {
        json!({ "name": "Release builder", "key": pem("PUBLIC KEY", &der(byte)), "repositories": [42, 7],
                "from": "2026-12-01T00:00:00Z", "until": "2027-12-01T00:00:00Z" })
    }

    fn read(signers: &Value) -> Result<usize, &'static str> {
        let file = json!({ "schema": "nebulavisory.provenance-trust/1", "signers": signers });
        parse(file.to_string().as_bytes(), String::new()).map(|trust| trust.signers.len())
    }

    #[test]
    fn a_file_is_named_by_an_absolute_path_or_not_at_all() {
        assert_eq!(configured(None), Ok(None));
        assert_eq!(configured(Some("")), Ok(None));
        assert_eq!(configured(Some("/a/t.json")), Ok(Some("/a/t.json".into())));
        let refused = configured(Some("t.json"));
        assert!(refused.is_err_and(|why| why.contains("NV_PROVENANCE_TRUST_FILE")));
    }

    #[test]
    fn who_is_trusted_is_read_whole_or_not_at_all() {
        assert_eq!(read(&json!([])), Ok(0), "nobody is trusted any more");
        assert_eq!(read(&json!([one(1), one(2)])), Ok(2));
        let with = |field: &str, value: Value| {
            let mut other = one(2);
            if let Some(fields) = other.as_object_mut() {
                fields.insert(field.to_owned(), value);
            }
            read(&json!([one(1), other]))
        };
        let day = "2026-12-10T00:00:00Z";
        assert_eq!(
            with("revoked", json!({ "since": day, "why": "Stolen" })),
            Ok(2)
        );
        assert_eq!(with("revoked", json!(null)), Ok(2));
        for (field, value) in [
            ("name", json!("")),
            ("name", json!("two\nlines")),
            ("name", json!("x".repeat(81))),
            ("key", json!("the release key")),
            ("key", json!(STANDARD.encode(der(2)))),
            ("key", json!(pem("CERTIFICATE", &der(2)))),
            ("key", json!(pem("PUBLIC KEY", b"another kind"))),
            // One that is there twice: whose word would it be?
            ("key", json!(pem("PUBLIC KEY", &der(1)))),
            ("repositories", json!([])),
            ("repositories", json!([0])),
            ("repositories", json!([42, 42])),
            ("repositories", json!(["42"])),
            ("repositories", json!((1..=101).collect::<Vec<_>>())),
            ("from", json!("2026-12-01")),
            ("until", json!("2026-12-01T00:00:00Z")),
            ("until", json!(null)),
            ("revoked", json!({ "since": day })),
            ("revoked", json!({ "since": "yesterday", "why": "Stolen" })),
            ("revoked", json!({ "since": day, "why": "" })),
            ("revokedSince", json!(day)),
        ] {
            let said = with(field, value.clone());
            assert_eq!(said, Err("trust_unreadable"), "{field} {value}");
        }
        let later = r#"{"schema":"nebulavisory.provenance-trust/2","signers":[]}"#;
        for text in ["{", "[]", later] {
            let read = parse(text.as_bytes(), String::new());
            assert_eq!(read.map(|_| ()), Err("trust_unreadable"), "{text}");
        }
    }

    #[test]
    fn a_key_is_known_by_its_own_digest_and_told_with_its_time() {
        let mut one = one(3);
        let since = "2026-12-10T00:00:00.5Z";
        if let Some(fields) = one.as_object_mut() {
            let revoked = json!({ "since": since, "why": "Stolen" });
            fields.insert("revoked".to_owned(), revoked);
        }
        let file = json!({ "schema": "nebulavisory.provenance-trust/1", "signers": [one] });
        let trust = parse(file.to_string().as_bytes(), "a digest".to_owned());
        let read = trust.ok().and_then(|mut trust| trust.signers.pop());
        let (signer, of) = read.unzip();
        let at = |text: &str| codec::rfc3339_micros(text).unwrap_or_default();
        let expected = Signer {
            key_id: codec::sha256_hex(&der(3)),
            name: "Release builder".to_owned(),
            key: der(3),
            term: Term {
                from: at("2026-12-01T00:00:00Z"),
                until: at("2027-12-01T00:00:00Z"),
                revoked_since: Some(at(since)),
            },
            revoked_why: Some("Stolen".to_owned()),
        };
        assert_eq!((signer, of), (Some(expected), Some(vec![42, 7])));
    }

    /// Whoever writes a private key there has given it to everybody who may read the file.
    #[test]
    fn a_private_key_is_refused_by_name_wherever_it_stands() {
        let private = pem("PRIVATE KEY", b"what nobody else may have");
        let mut one = one(1);
        if let Some(fields) = one.as_object_mut() {
            fields.insert("key".to_owned(), json!(private));
        }
        assert_eq!(read(&json!([one])), Err("trust_private_key"));
        for what in ["PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
            let read = parse(pem(what, b"x").as_bytes(), String::new());
            assert_eq!(read.map(|_| ()), Err("trust_private_key"));
        }
        // Why a key is taken back may say of what.
        let why = json!({ "since": "2026-12-10T00:00:00Z", "why": "The PRIVATE KEY was stolen." });
        let mut stolen = self::one(1);
        if let Some(fields) = stolen.as_object_mut() {
            fields.insert("revoked".to_owned(), why);
        }
        assert_eq!(read(&json!([stolen])), Ok(1));
    }

    #[test]
    fn a_repository_has_no_more_keys_than_are_tried() {
        let keys = |many: usize| {
            let bytes = (0_u8..).take(many);
            read(&bytes.map(one).collect())
        };
        let most = usize::try_from(KEYS_PER_REPOSITORY).unwrap_or(0);
        assert_eq!(keys(most), Ok(20));
        assert_eq!(keys(most + 1), Err("trust_too_large"));
    }

    #[test]
    fn a_file_that_others_may_write_is_not_read() -> std::io::Result<()> {
        let folder = std::env::temp_dir().join(format!("nv-trust-{}", std::process::id()));
        std::fs::create_dir(&folder)?;
        let path = folder.join("trust.json");
        assert_eq!(file(&path), Err("trust_missing"));
        assert_eq!(file(&folder), Err("trust_missing"));
        std::fs::write(&path, "{}")?;
        for (mode, found) in [
            (0o600, Ok(b"{}".to_vec())),
            (0o644, Ok(b"{}".to_vec())),
            (0o664, Err("trust_writable")),
            (0o646, Err("trust_writable")),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            assert_eq!(file(&path), found, "{mode:o}");
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::write(&path, vec![b' '; usize::try_from(LARGEST).unwrap_or(0) + 1])?;
        assert_eq!(file(&path), Err("trust_too_large"));
        std::fs::remove_file(&path)?;
        std::fs::remove_dir(&folder)
    }
}
