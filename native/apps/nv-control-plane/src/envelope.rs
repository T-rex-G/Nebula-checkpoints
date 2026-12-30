//! A record of a build in the envelope that its builder signed (NX-9, ADR-127).
//!
//! The envelope is DSSE's: a type, a payload, and signatures over the two
//! together. The payload is an in-toto Statement about an archive and the
//! commit that it is of, and holds the record. What is read is the very bytes
//! that a signature was found to be over, and not before it was.
//!
//! A key counts for what the operator named it for, as the store has it
//! ([`Trusted`]). Nothing in an envelope makes one count: the id beside a
//! signature is a hint, and says at the most whose it is meant to be. What a
//! signature proves is who said this, and that nobody changed it since. That it
//! is so, it does not prove.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use nv_authority::provenance::Worth;
use nv_authority_pg::assurance::Record;
use nv_authority_pg::provenance::{Signature, Signed, Signer, Trusted};
use nv_github::codec;
use ring::signature::{ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use tokio::sync::Semaphore;

use crate::assurance::unread;

/// The most signatures of one. Each is tried with every key of the repository.
const MOST_SIGNATURES: usize = 5;
const TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT: &str = "https://in-toto.io/Statement/v1";
/// What `scripts/qualification-record.js` calls what it says.
const PREDICATE: &str = "https://nebulavisory.com/qualification/v1";
/// A public key as DER (`SubjectPublicKeyInfo`), up to the key itself: one of
/// Ed25519 (RFC 8410), and those of ECDSA on P-256 and on P-384 (RFC 5480).
const ED25519_KEY: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const P256_KEY: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const P384_KEY: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// Why an envelope is not taken, or a signature on it is worth nothing. Where
/// none of several counts, the first of these is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Why {
    /// It is by a key that is taken back.
    TakenBack,
    /// It is by a key whose time has not begun, or is over.
    OutOfTerm,
    /// It is said to be by a key of the repository, and is not.
    Wrong,
    /// It is by no key of the repository.
    Unknown,
    /// It is by a key that signed this already.
    Twice,
    /// What is signed says that it is of a time that the key is not trusted for.
    OutOfItsTime,
    /// It is no envelope of the form that is read.
    Form,
    /// Nobody is trusted here.
    NoTrust,
    /// What is signed is no statement of the form that is read.
    Statement,
    Repository,
    /// The record in it is not taken, and why.
    Record(&'static str),
    Archive,
    Commit,
}

impl Why {
    /// What is answered where it is why the whole is not taken. By the code it
    /// is also told why a signature is worth nothing beside one that counts.
    pub(crate) fn answer(self) -> (StatusCode, &'static str, &'static str) {
        let (wrong, conflict) = (StatusCode::BAD_REQUEST, StatusCode::CONFLICT);
        match self {
            Self::Form => (
                wrong,
                "PROVENANCE_ENVELOPE_INVALID",
                "This is not an envelope in the form that is read here: DSSE around an in-toto Statement, with one to five signatures, all in base64 with its padding.",
            ),
            Self::NoTrust => (
                conflict,
                "PROVENANCE_NO_TRUST",
                "No signature counts here now: whoever runs this service has named no builder that is trusted, or the file that names them could not be read for minutes.",
            ),
            Self::Unknown => (
                conflict,
                "PROVENANCE_SIGNER_UNKNOWN",
                "It is signed by nobody whose key is trusted for this repository.",
            ),
            Self::Wrong => (
                wrong,
                "PROVENANCE_SIGNATURE_WRONG",
                "It names a key that is trusted for this repository, and is not signed by it: it was changed since it was signed, or somebody else signed it.",
            ),
            Self::TakenBack => (
                conflict,
                "PROVENANCE_SIGNER_REVOKED",
                "The key that signed it was taken back, and nothing that is received since that moment counts, whatever its date.",
            ),
            Self::OutOfTerm => (
                conflict,
                "PROVENANCE_SIGNER_OUT_OF_TIME",
                "The key that signed it is not trusted now: its time has not begun, or is over.",
            ),
            Self::Twice => (
                wrong,
                "PROVENANCE_SIGNED_TWICE",
                "The same key signed it already.",
            ),
            Self::OutOfItsTime => (
                conflict,
                "PROVENANCE_RECORD_OUT_OF_TIME",
                "The record says that it was observed at a time that the key which signed it is not trusted for.",
            ),
            Self::Statement => (
                wrong,
                "PROVENANCE_STATEMENT_INVALID",
                "What is signed is not a statement in the form that is read here: about one archive by its SHA-256 and one commit, of a repository that it names, with a qualification record in it.",
            ),
            Self::Repository => (
                conflict,
                "PROVENANCE_REPOSITORY_DIFFERS",
                "What is signed is of another repository.",
            ),
            Self::Record(reason) => (wrong, "ASSURANCE_RECORD_INVALID", unread(reason)),
            Self::Archive => (
                wrong,
                "PROVENANCE_ARCHIVE_DIFFERS",
                "The statement is about another archive than the record in it, or the record names none.",
            ),
            Self::Commit => (
                wrong,
                "PROVENANCE_COMMIT_DIFFERS",
                "The statement is about another commit than the record in it.",
            ),
        }
    }
}

/// An envelope as it is written. What else stands in it is passed over, as DSSE
/// has it.
#[derive(Deserialize)]
struct Written {
    #[serde(rename = "payloadType")]
    kind: String,
    payload: String,
    signatures: Vec<Signing>,
}

#[derive(Deserialize)]
struct Signing {
    keyid: Option<String>,
    sig: String,
}

/// One that was read, of whose payload nothing is known yet.
#[derive(Debug)]
pub(crate) struct Envelope {
    text: String,
    payload: Vec<u8>,
    signatures: Vec<One>,
}

#[derive(Debug)]
struct One {
    /// By which key it is said to be.
    hint: Option<String>,
    bytes: Vec<u8>,
    text: String,
}

/// What an envelope holds, by those of its signatures that count.
#[derive(Debug)]
pub(crate) struct Opened {
    pub(crate) record: Record,
    pub(crate) signed: Signed,
    /// What each of the others is worth nothing for.
    pub(crate) others: Vec<Why>,
}

/// What this base64 is of, in either of its alphabets, where it is written as
/// an encoder writes it: with its padding, and no bit left over.
fn bytes(text: &str) -> Option<Vec<u8>> {
    let read = STANDARD.decode(text).or_else(|_| URL_SAFE.decode(text));
    read.ok()
}

/// What is signed: the type and the payload, each with its length before it, so
/// that neither can be read as a part of the other (DSSE's PAE).
fn message(kind: &str, payload: &[u8]) -> Vec<u8> {
    let (of_kind, of_payload) = (kind.len(), payload.len());
    let mut message = format!("DSSEv1 {of_kind} {kind} {of_payload} ").into_bytes();
    message.extend_from_slice(payload);
    message
}

/// The key that these bytes are, if it is of a kind that is read. How it signs
/// is said by its own form, and by nothing that comes with a signature.
fn key(spki: &[u8]) -> Option<UnparsedPublicKey<&[u8]>> {
    if let Some(key) = spki.strip_prefix(&ED25519_KEY) {
        return (key.len() == 32).then(|| UnparsedPublicKey::new(&ED25519, key));
    }
    let (how, point, length) = match spki.strip_prefix(&P256_KEY) {
        Some(point) => (&ECDSA_P256_SHA256_ASN1, point, 65),
        None => (&ECDSA_P384_SHA384_ASN1, spki.strip_prefix(&P384_KEY)?, 97),
    };
    let whole = point.len() == length && point.first() == Some(&4);
    whole.then(|| UnparsedPublicKey::new(how, point))
}

/// Whether these bytes are a public key of a kind that is read.
pub(crate) fn is_key(spki: &[u8]) -> bool {
    key(spki).is_some()
}

impl Envelope {
    /// Whether what was handed in is meant to be one, and no record by itself,
    /// which has none of these.
    pub(crate) fn is_meant(document: &Value) -> bool {
        let of = ["payloadType", "payload", "signatures"];
        of.iter().any(|one| document.get(one).is_some())
    }

    /// The envelope that these bytes are.
    ///
    /// # Errors
    ///
    /// [`Why::Form`].
    pub(crate) fn read(text: &[u8]) -> Result<Self, Why> {
        let written: Written = serde_json::from_slice(text).map_err(|_| Why::Form)?;
        let some = (1..=MOST_SIGNATURES).contains(&written.signatures.len());
        if written.kind != TYPE || !some {
            return Err(Why::Form);
        }
        let one = |one: Signing| {
            Some(One {
                hint: one.keyid,
                bytes: bytes(&one.sig)?,
                text: one.sig,
            })
        };
        let signatures: Option<Vec<One>> = written.signatures.into_iter().map(one).collect();
        Ok(Self {
            text: String::from_utf8(text.to_vec()).map_err(|_| Why::Form)?,
            payload: bytes(&written.payload).ok_or(Why::Form)?,
            signatures: signatures.ok_or(Why::Form)?,
        })
    }

    /// The same as [`Self::open`], on a thread that answers nobody meanwhile,
    /// and one at a time: five signatures by nobody, each tried with twenty keys
    /// of P-384, take 80 ms of a processor in an optimised build, and more than
    /// ten times that in one that is not. None where it came to no end.
    pub(crate) async fn open_aside(self, trusted: Trusted) -> Option<Result<Opened, Why>> {
        static ONE: Semaphore = Semaphore::const_new(1);
        let turn = ONE.acquire().await.ok()?;
        let opening = tokio::task::spawn_blocking(move || {
            // Kept until this has ended, also where nobody waits for it any more.
            let _turn = turn;
            self.open(&trusted)
        });
        opening.await.ok()
    }

    /// The record in it, by whoever of these signers signed it.
    ///
    /// # Errors
    ///
    /// Why it is not taken.
    fn open(self, trusted: &Trusted) -> Result<Opened, Why> {
        let message = message(TYPE, &self.payload);
        let (mut by, mut others): (Vec<(&Signer, &One)>, Vec<Why>) = (Vec::new(), Vec::new());
        for one in &self.signatures {
            let is_by = |signer: &&Signer| {
                key(&signer.key).is_some_and(|key| key.verify(&message, &one.bytes).is_ok())
            };
            let Some(signer) = trusted.signers.iter().find(is_by) else {
                let mut known = trusted.signers.iter().map(|signer| &signer.key_id);
                let named = known.any(|id| one.hint.as_ref() == Some(id));
                others.push(if named { Why::Wrong } else { Why::Unknown });
                continue;
            };
            match signer.term.at(trusted.at) {
                Worth::Counts if by.iter().any(|(known, _)| *known == signer) => {
                    others.push(Why::Twice);
                }
                Worth::Counts => by.push((signer, one)),
                Worth::TakenBack => others.push(Why::TakenBack),
                Worth::OutOfTerm => others.push(Why::OutOfTerm),
            }
        }
        if by.is_empty() {
            return Err(others.into_iter().min().unwrap_or(Why::Unknown));
        }

        // Nothing of the payload is read before somebody who is trusted is found to have signed it.
        let mut record = record(&self.payload, trusted.repository)?;
        // One text is one record, however it is wrapped, and whoever signs it.
        record.digest = codec::sha256_hex(&self.payload);
        let in_time = |by: &Signer| by.term.of(trusted.at, record.observed_at) == Worth::Counts;
        let (by, late): (Vec<_>, Vec<_>) = by.into_iter().partition(|(by, _)| in_time(by));
        if by.is_empty() {
            return Err(Why::OutOfItsTime);
        }
        others.extend(late.iter().map(|_| Why::OutOfItsTime));
        let signatures = by.into_iter().map(|(signer, one)| Signature {
            key_id: signer.key_id.clone(),
            signer: signer.name.clone(),
            sig: one.text.clone(),
        });
        let signed = Signed {
            signatures: signatures.collect(),
            envelope: self.text,
            seq: trusted.seq,
            received_at: trusted.at,
        };
        Ok(Opened {
            record,
            signed,
            others,
        })
    }
}

/// An in-toto Statement (v1). What else stands in it is passed over, as in-toto
/// has it.
#[derive(Deserialize)]
struct Statement {
    #[serde(rename = "_type")]
    kind: String,
    subject: Vec<Subject>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: Predicate,
}

/// What it is about, which is known by its digest and not by its name.
#[derive(Deserialize)]
struct Subject {
    digest: BTreeMap<String, String>,
}

/// What it says, in a form of our own: so there is nothing else in it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicate {
    repository: Repository,
    record: Value,
    // What its maker says of itself. That is signed as well, and nothing here rests on it.
    #[serde(rename = "madeBy", default)]
    _made_by: IgnoredAny,
    #[serde(rename = "invocationId", default)]
    _invocation_id: IgnoredAny,
    #[serde(rename = "startedOn", default)]
    _started_on: IgnoredAny,
    #[serde(rename = "finishedOn", default)]
    _finished_on: IgnoredAny,
    #[serde(rename = "notShown", default)]
    _not_shown: IgnoredAny,
}

/// A repository by its number at its provider. Its name is for people: tomorrow
/// another repository may have it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Repository {
    provider: String,
    id: i64,
    #[serde(rename = "name")]
    _name: String,
}

/// The record that this payload holds, where all that is said beside it agrees
/// with it, and with the repository that it is handed in for.
fn record(payload: &[u8], repository: i64) -> Result<Record, Why> {
    let read: Statement = serde_json::from_slice(payload).map_err(|_| Why::Statement)?;
    let of = |one: &Subject| ["sha256", "gitCommit"].map(|by| one.digest.get(by).cloned());
    let mut subjects: Vec<_> = read.subject.iter().map(of).collect();
    subjects.sort();
    // The one that has no SHA-256 is the first of the two.
    let [[None, Some(commit)], [Some(archive), None]] = subjects.as_slice() else {
        return Err(Why::Statement);
    };
    if read.kind != STATEMENT || read.predicate_type != PREDICATE {
        return Err(Why::Statement);
    }
    let said = read.predicate;
    if said.repository.provider != "github" || said.repository.id != repository {
        return Err(Why::Repository);
    }
    let record = Record::read(&said.record).map_err(Why::Record)?;
    if record.artifact != Some(format!("sha256:{archive}")) {
        return Err(Why::Archive);
    }
    if record.revision != *commit {
        return Err(Why::Commit);
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    use nv_authority::provenance::Term;
    use nv_authority_pg::provenance::{Signer, Trusted};
    use nv_github::codec;
    use ring::rand::SystemRandom;
    use ring::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair,
    };
    use serde_json::{Value, json};

    use super::{ED25519_KEY, Envelope, Opened, P256_KEY, P384_KEY, TYPE, Why, is_key, message};

    type Tested = Result<(), Box<dyn std::error::Error>>;

    const DAY: i64 = 86_400_000_000;
    /// 21 December 2026, ten in the morning.
    const NOW: i64 = 1_797_847_200_000_000;
    const REPOSITORY: i64 = 42;

    /// A key of any kind that is read, made for one test and gone with it.
    enum Key {
        Ed25519(Ed25519KeyPair),
        /// And what stands before the point where the key is written.
        Ecdsa(EcdsaKeyPair, &'static [u8]),
    }

    impl Key {
        fn ed25519() -> Result<Self, Box<dyn std::error::Error>> {
            let made = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new());
            let made = made.map_err(|_| "no key")?;
            let key = Ed25519KeyPair::from_pkcs8(made.as_ref());
            Ok(Self::Ed25519(key.map_err(|_| "no key")?))
        }

        fn ecdsa(
            how: &'static EcdsaSigningAlgorithm,
            before: &'static [u8],
        ) -> Result<Self, Box<dyn std::error::Error>> {
            let random = SystemRandom::new();
            let made = EcdsaKeyPair::generate_pkcs8(how, &random).map_err(|_| "no key")?;
            let key = EcdsaKeyPair::from_pkcs8(how, made.as_ref(), &random);
            Ok(Self::Ecdsa(key.map_err(|_| "no key")?, before))
        }

        fn p256() -> Result<Self, Box<dyn std::error::Error>> {
            Self::ecdsa(&ECDSA_P256_SHA256_ASN1_SIGNING, &P256_KEY)
        }

        fn p384() -> Result<Self, Box<dyn std::error::Error>> {
            Self::ecdsa(&ECDSA_P384_SHA384_ASN1_SIGNING, &P384_KEY)
        }

        fn spki(&self) -> Vec<u8> {
            match self {
                Self::Ed25519(key) => [&ED25519_KEY, key.public_key().as_ref()].concat(),
                Self::Ecdsa(key, before) => [before, key.public_key().as_ref()].concat(),
            }
        }

        fn id(&self) -> String {
            codec::sha256_hex(&self.spki())
        }

        fn sign(&self, message: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
            let random = SystemRandom::new();
            Ok(STANDARD.encode(match self {
                Self::Ed25519(key) => key.sign(message).as_ref().to_vec(),
                Self::Ecdsa(key, _) => {
                    let signed = key.sign(&random, message).map_err(|_| "not signed")?;
                    signed.as_ref().to_vec()
                }
            }))
        }

        fn trusted(&self, name: &str) -> Signer {
            Signer {
                key_id: self.id(),
                name: name.to_owned(),
                key: self.spki(),
                term: Term {
                    from: NOW - 30 * DAY,
                    until: NOW + 30 * DAY,
                    revoked_since: None,
                },
                revoked_why: None,
            }
        }
    }

    fn by(signers: Vec<Signer>) -> Trusted {
        Trusted {
            seq: 3,
            at: NOW,
            repository: REPOSITORY,
            signers,
        }
    }

    fn statement() -> Value {
        let (commit, archive) = ("a".repeat(40), "b".repeat(64));
        json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [
                { "name": "release.zip", "digest": { "sha256": archive } },
                { "name": "acme/shop", "digest": { "gitCommit": commit } }
            ],
            "predicateType": "https://nebulavisory.com/qualification/v1",
            "predicate": {
                "madeBy": "a CI run", "invocationId": "github-actions/1/1", "startedOn": null, "finishedOn": "2026-12-20T09:00:00Z", "notShown": {},
                "repository": { "provider": "github", "id": REPOSITORY, "name": "acme/shop" },
                "record": {
                    "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": commit, "artifact": format!("sha256:{archive}"),
                    "observedAt": "2026-12-20T10:00:00Z", "policy": { "id": "release-gate", "version": 2 },
                    "components": [{ "layer": "resolved", "kind": "npm", "name": "node", "version": "26.15.0", "foundIn": "node -v in the gate" }],
                    "claims": [{
                        "key": "unit", "title": "The unit programs pass", "scope": "464 programs", "outcome": "pass",
                        "engine": { "name": "node", "version": "26.15.0", "digest": null }, "freshDays": 30,
                        "restsOn": [{ "layer": "resolved", "kind": "npm", "name": "node" }]
                    }]
                }
            }
        })
    }

    /// An envelope around these bytes, with these signatures, each with the key it says it is by.
    fn envelope(payload: &[u8], signatures: &[(Option<&str>, &str)]) -> Value {
        let signatures: Vec<Value> = signatures
            .iter()
            .map(|(keyid, sig)| match keyid {
                Some(keyid) => json!({ "keyid": keyid, "sig": sig }),
                None => json!({ "sig": sig }),
            })
            .collect();
        json!({ "payloadType": TYPE, "payload": STANDARD.encode(payload), "signatures": signatures })
    }

    fn open(envelope: &Value, trusted: &Trusted) -> Result<Opened, Why> {
        Envelope::read(envelope.to_string().as_bytes())?.open(trusted)
    }

    fn signed(key: &Key, payload: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
        let sig = key.sign(&message(TYPE, payload))?;
        Ok(envelope(payload, &[(Some(&key.id()), &sig)]))
    }

    /// Why it is not taken; none where it is.
    fn refused(envelope: &Value, trusted: &Trusted) -> Option<Why> {
        open(envelope, trusted).err()
    }

    /// The names of those whose signatures count.
    fn whose(opened: &Opened) -> Vec<&str> {
        let by = opened.signed.signatures.iter();
        by.map(|one| &*one.signer).collect()
    }

    #[test]
    fn what_each_kind_of_key_signed_is_taken_as_it_came() -> Tested {
        // The text of the specification's own example.
        assert_eq!(
            message("http://example.com/HelloWorld", b"hello world"),
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
        let payload = statement().to_string().into_bytes();
        for key in [Key::ed25519()?, Key::p256()?, Key::p384()?] {
            assert!(is_key(&key.spki()));
            let envelope = signed(&key, &payload)?;
            let opened = open(&envelope, &by(vec![key.trusted("Release builder")]))
                .map_err(|why| format!("{why:?}"))?;
            assert_eq!(opened.record.digest, codec::sha256_hex(&payload));
            assert_eq!(opened.record.claims.len(), 1);
            assert_eq!(opened.signed.envelope, envelope.to_string());
            assert_eq!((opened.signed.seq, opened.signed.received_at), (3, NOW));
            assert_eq!(whose(&opened), ["Release builder"]);
            let ids = opened.signed.signatures.iter().map(|one| &one.key_id);
            assert!(ids.eq([&key.id()]));
            assert_eq!(opened.others, []);
        }
        // Half of a key is none, and neither is one of another kind.
        let [ed25519, p256, p384] =
            [Key::ed25519()?, Key::p256()?, Key::p384()?].map(|key| key.spki());
        for (spki, last) in [(&ed25519, 43), (&p256, 90), (&p384, 119)] {
            assert!(!spki.get(..last).is_some_and(is_key));
            assert!(!is_key(&[spki, &[0][..]].concat()));
        }
        // Of a curve a point that is packed (its first byte 2 or 3) is not read, nor is one of the other's.
        for (spki, first) in [(&p256, 26), (&p384, 23)] {
            let mut packed = spki.clone();
            if let Some(first) = packed.get_mut(first) {
                *first = 2;
            }
            assert!(!is_key(&packed));
        }
        let of_the_other = [&P256_KEY, p384.get(23..).ok_or("a point")?].concat();
        assert!(!is_key(&of_the_other));
        Ok(())
    }

    /// The largest part of what somebody in between can do: change a byte of it.
    #[test]
    fn one_byte_that_is_another_is_no_signature() -> Tested {
        let payload = statement().to_string().into_bytes();
        for key in [Key::ed25519()?, Key::p256()?, Key::p384()?] {
            let trusted = by(vec![key.trusted("Release builder")]);
            let (id, sig) = (key.id(), key.sign(&message(TYPE, &payload))?);
            for place in 0..payload.len() {
                let mut other = payload.clone();
                if let Some(byte) = other.get_mut(place) {
                    *byte ^= 1;
                }
                let envelope = envelope(&other, &[(Some(&id), &sig)]);
                assert_eq!(refused(&envelope, &trusted), Some(Why::Wrong), "{place}");
            }
            let bytes = STANDARD.decode(&sig).map_err(|_| "no base64")?;
            for place in 0..bytes.len() {
                let mut other = bytes.clone();
                if let Some(byte) = other.get_mut(place) {
                    *byte ^= 1;
                }
                let envelope = envelope(&payload, &[(Some(&id), &STANDARD.encode(other))]);
                assert_eq!(refused(&envelope, &trusted), Some(Why::Wrong), "{place}");
            }
        }
        Ok(())
    }

    /// The type is signed as well, and so is where the payload begins.
    #[test]
    fn what_was_signed_without_the_encoding_or_under_another_type_is_not_signed() -> Tested {
        let (key, payload) = (Key::ed25519()?, statement().to_string().into_bytes());
        let trusted = by(vec![key.trusted("Release builder")]);
        for text in [
            payload.clone(),
            STANDARD.encode(&payload).into_bytes(),
            message("application/json", &payload),
            [format!("DSSEv1 {TYPE} ").as_bytes(), &payload].concat(),
        ] {
            let envelope = envelope(&payload, &[(Some(&key.id()), &key.sign(&text)?)]);
            assert_eq!(refused(&envelope, &trusted), Some(Why::Wrong));
        }
        // And one that says so is not of the form that is read.
        let mut other = signed(&key, &payload)?;
        if let Some(kind) = other.get_mut("payloadType") {
            *kind = json!("application/vnd.in-toto+jsoo");
        }
        assert_eq!(refused(&other, &trusted), Some(Why::Form));
        Ok(())
    }

    #[test]
    fn whose_a_signature_is_goes_by_the_key_and_not_by_what_it_says() -> Tested {
        let (ours, theirs) = (Key::ed25519()?, Key::ed25519()?);
        let payload = statement().to_string().into_bytes();
        let text = message(TYPE, &payload);
        let trusted = by(vec![ours.trusted("Release builder")]);
        let (our, their) = (ours.sign(&text)?, theirs.sign(&text)?);
        let (our_id, their_id) = (ours.id(), theirs.id());
        for (hint, sig, why) in [
            (Some(&*our_id), &our, None),
            (Some(&*their_id), &our, None),
            (Some("the release key"), &our, None),
            (None, &our, None),
            (Some(&*our_id), &their, Some(Why::Wrong)),
            (Some(&*their_id), &their, Some(Why::Unknown)),
            (None, &their, Some(Why::Unknown)),
        ] {
            let envelope = envelope(&payload, &[(hint, sig)]);
            assert_eq!(refused(&envelope, &trusted), why, "{hint:?}");
        }
        // Where nobody is trusted, nobody signed it.
        let envelope = envelope(&payload, &[(Some(&our_id), &our)]);
        assert_eq!(refused(&envelope, &by(vec![])), Some(Why::Unknown));
        Ok(())
    }

    /// The costliest there may be: five signatures by nobody, and twenty keys of
    /// P-384 to try each with. There is one thread for all here, and somebody
    /// else is answered on it before the envelope is.
    #[tokio::test(flavor = "current_thread")]
    async fn nobody_waits_for_the_envelope_of_another() -> Tested {
        let mut signers = Vec::new();
        for _ in 0..20 {
            signers.push(Key::p384()?.trusted("Another"));
        }
        let (trusted, payload) = (by(signers), statement().to_string().into_bytes());
        let sig = Key::p384()?.sign(&message(TYPE, &payload))?;
        let costly = envelope(&payload, &[(None, sig.as_str()); 5]).to_string();
        let costly = Envelope::read(costly.as_bytes()).map_err(|_| "an envelope")?;
        let mut opening = std::pin::pin!(costly.open_aside(trusted));
        let first = tokio::select! {
            biased;
            _ = &mut opening => "the envelope",
            () = std::future::ready(()) => "somebody else",
        };
        assert_eq!(first, "somebody else");
        let why = opening.await.ok_or("an end")?.err();
        assert_eq!(why, Some(Why::Unknown));
        Ok(())
    }

    #[test]
    fn of_several_signatures_one_that_counts_is_enough() -> Tested {
        let (one, two, stolen) = (Key::ed25519()?, Key::p256()?, Key::ed25519()?);
        let (over, nobody) = (Key::p256()?, Key::ed25519()?);
        let mut signers = vec![one.trusted("One"), two.trusted("Two")];
        for (key, until, revoked_since) in [(&stolen, NOW + DAY, Some(NOW)), (&over, NOW, None)] {
            let mut signer = key.trusted("Another");
            (signer.term.until, signer.term.revoked_since) = (until, revoked_since);
            signers.push(signer);
        }
        let (trusted, payload) = (by(signers), statement().to_string().into_bytes());
        let text = message(TYPE, &payload);
        let [by_one, by_two] = [one.sign(&text)?, two.sign(&text)?];
        let [by_stolen, by_over, by_nobody] =
            [stolen.sign(&text)?, over.sign(&text)?, nobody.sign(&text)?];
        // By each of these, with no hint.
        let of = |all: &[&str]| {
            let all: Vec<_> = all.iter().map(|sig| (None, *sig)).collect();
            envelope(&payload, &all)
        };

        let all = of(&[&by_nobody, &by_one, &by_stolen, &by_over, &by_two]);
        let opened = open(&all, &trusted).map_err(|why| format!("{why:?}"))?;
        assert_eq!(whose(&opened), ["One", "Two"]);
        let worthless = [Why::Unknown, Why::TakenBack, Why::OutOfTerm];
        assert_eq!(opened.others, worthless);

        // The same key twice is one signer; and a signature that is another's says so beside one that counts.
        let id = one.id();
        let twice = [
            (None, &*by_two),
            (None, &*by_two),
            (Some(&*id), &*by_nobody),
        ];
        let opened = open(&envelope(&payload, &twice), &trusted);
        let opened = opened.map_err(|why| format!("{why:?}"))?;
        assert_eq!(whose(&opened), ["Two"]);
        assert_eq!(opened.others, [Why::Twice, Why::Wrong]);

        // Where none counts, what is told is of the one that comes nearest to it.
        let named = [(None, &*by_nobody), (Some(&*id), &*by_nobody)];
        for (some, why) in [
            (of(&[&by_nobody, &by_over, &by_stolen]), Why::TakenBack),
            (of(&[&by_nobody, &by_over]), Why::OutOfTerm),
            (envelope(&payload, &named), Why::Wrong),
            (of(&[&by_nobody]), Why::Unknown),
        ] {
            assert_eq!(refused(&some, &trusted), Some(why));
        }
        Ok(())
    }

    #[test]
    fn a_key_signs_for_as_long_as_it_is_trusted_and_no_date_makes_that_longer() -> Tested {
        let (key, payload) = (Key::p256()?, statement().to_string().into_bytes());
        let envelope = signed(&key, &payload)?;
        // The record is of 20 December, ten in the morning: a day before it is received.
        let observed = NOW - DAY;
        for (from, until, revoked_since, why) in [
            (observed, NOW + 1, None, None),
            (observed, NOW + 1, Some(NOW + 1), None),
            (NOW + 1, NOW + DAY, None, Some(Why::OutOfTerm)),
            (observed, NOW, None, Some(Why::OutOfTerm)),
            (observed, NOW + 1, Some(NOW), Some(Why::TakenBack)),
            // Dated back to before the theft, and received after it.
            (observed, NOW + 1, Some(observed + 1), Some(Why::TakenBack)),
            // It says that it is of before the key was trusted.
            (observed + 1, NOW + 1, None, Some(Why::OutOfItsTime)),
        ] {
            let term = Term {
                from,
                until,
                revoked_since,
            };
            let signer = Signer {
                term,
                ..key.trusted("Release builder")
            };
            let said = refused(&envelope, &by(vec![signer]));
            assert_eq!(said, why, "{term:?}");
        }
        Ok(())
    }

    /// The statement with this in the place of what is there.
    fn with(pointer: &str, value: Value) -> Value {
        let mut statement = statement();
        if let Some(place) = statement.pointer_mut(pointer) {
            *place = value;
        }
        statement
    }

    /// The statement with one field more there.
    fn more(statement: Value, pointer: &str, field: &str) -> Value {
        let mut statement = statement;
        let there = statement.pointer_mut(pointer);
        if let Some(fields) = there.and_then(Value::as_object_mut) {
            fields.insert(field.to_owned(), json!({ "a": 1 }));
        }
        statement
    }

    #[test]
    fn what_is_said_beside_the_record_agrees_with_it() -> Tested {
        let key = Key::ed25519()?;
        let trusted = by(vec![key.trusted("Release builder")]);
        let said = |statement: &Value| -> Result<Option<Why>, Box<dyn std::error::Error>> {
            let envelope = signed(&key, statement.to_string().as_bytes())?;
            Ok(refused(&envelope, &trusted))
        };
        let (archive, commit) = ("/subject/0/digest", "/subject/1/digest");
        let (record, repository) = ("/predicate/record", "/predicate/repository");
        let another = format!("sha256:{}", "c".repeat(64));
        let both = json!({ "gitCommit": "a".repeat(40), "sha256": "b".repeat(64) });
        for (pointer, value, why) in [
            (repository, "id", json!(43), Why::Repository),
            (repository, "provider", json!("gitlab"), Why::Repository),
            (archive, "sha256", json!("c".repeat(64)), Why::Archive),
            (record, "artifact", json!(null), Why::Archive),
            (record, "artifact", json!(another), Why::Archive),
            (commit, "gitCommit", json!("c".repeat(40)), Why::Commit),
            (record, "revision", json!("c".repeat(40)), Why::Commit),
        ]
        .map(|(of, field, value, why)| (format!("{of}/{field}"), value, why))
        {
            let statement = with(&pointer, value.clone());
            assert_eq!(said(&statement)?, Some(why), "{pointer} {value}");
        }

        // A statement of another form, or about something else.
        let of_slsa = json!("https://slsa.dev/provenance/v1");
        let third = json!([{ "digest": both }, { "digest": {} }, { "digest": {} }]);
        for (pointer, value) in [
            ("/_type", json!("https://in-toto.io/Statement/v0.1")),
            ("/predicateType", of_slsa),
            ("/subject", json!([])),
            ("/subject", third),
            (archive, json!({ "sha512": "c".repeat(128) })),
            (commit, json!({ "sha256": "b".repeat(64) })),
            (commit, both),
            (repository, json!(null)),
            ("/predicate/repository/id", json!("42")),
        ] {
            let statement = with(pointer, value.clone());
            let why = Some(Why::Statement);
            assert_eq!(said(&statement)?, why, "{pointer} {value}");
        }
        let text = signed(&key, b"not a statement")?;
        assert_eq!(refused(&text, &trusted), Some(Why::Statement));
        let of_ours = with("/predicate/record/claims/0/key", json!("scan.code"));
        let unreadable = Why::Record("record_unreadable");
        assert_eq!(said(&of_ours)?, Some(unreadable));

        // What nobody here reads is refused where the form is ours, and passed over in in-toto's, as that has it.
        for (of, why) in [
            ("/predicate", Some(Why::Statement)),
            (repository, Some(Why::Statement)),
            (record, Some(unreadable)),
            ("/predicate/notShown", None),
            ("", None),
            ("/subject/0", None),
        ] {
            assert_eq!(said(&more(statement(), of, "deployed"))?, why, "{of}");
        }
        // The subjects are known by their digests, in whatever order they stand.
        let mut turned = statement();
        let subjects = turned.pointer_mut("/subject").and_then(Value::as_array_mut);
        subjects.ok_or("no subjects")?.reverse();
        assert_eq!(said(&turned)?, None);
        Ok(())
    }

    #[test]
    fn an_envelope_is_read_whole_or_not_at_all() -> Tested {
        let (key, payload) = (Key::ed25519()?, statement().to_string().into_bytes());
        let trusted = by(vec![key.trusted("Release builder")]);
        let sig = key.sign(&message(TYPE, &payload))?;
        let one = json!({ "sig": sig });
        let of = |payload: &str, signatures: Vec<&Value>| {
            let kind = TYPE;
            json!({ "payloadType": kind, "payload": payload, "signatures": signatures })
        };
        let (whole, url_safe) = (STANDARD.encode(&payload), URL_SAFE.encode(&payload));
        let (unsigned, no_base64) = (json!({ "keyid": key.id() }), json!({ "sig": "%%%%" }));
        for (name, envelope, why) in [
            ("either alphabet", of(&url_safe, vec![&one]), None),
            ("five", of(&whole, vec![&one; 5]), None),
            ("a field more", more(of(&whole, vec![&one]), "", "x"), None),
            ("none", of(&whole, vec![]), Some(Why::Form)),
            ("six", of(&whole, vec![&one; 6]), Some(Why::Form)),
            // Other bytes, as an encoder writes them, and as none does.
            ("other", of("Zm91cg==", vec![&one]), Some(Why::Unknown)),
            ("no padding", of("Zm91cg", vec![&one]), Some(Why::Form)),
            ("bits over", of("Zm91ch==", vec![&one]), Some(Why::Form)),
            ("two lines", of("Zm91\ncg==", vec![&one]), Some(Why::Form)),
            ("no signature", of(&whole, vec![&unsigned]), Some(Why::Form)),
            ("no base64", of(&whole, vec![&no_base64]), Some(Why::Form)),
            ("a record by itself", statement(), Some(Why::Form)),
        ] {
            assert_eq!(refused(&envelope, &trusted), why, "{name}");
        }
        // A field of its own that is there twice is neither the one nor the other.
        let twice = of(&whole, vec![&one]).to_string();
        let twice = twice.replacen('{', r#"{"payload":"","#, 1);
        let read = Envelope::read(twice.as_bytes());
        assert_eq!(read.map(|_| ()), Err(Why::Form));
        for (document, is) in [
            (json!({ "payload": "" }), true),
            (json!({ "schema": "x" }), false),
            (json!([]), false),
        ] {
            assert_eq!(Envelope::is_meant(&document), is, "{document}");
        }
        Ok(())
    }
}
