//! What a read of a public site is allowed to be (mission section 5, C2 and
//! C4): the owner of the deployment's approval of exact targets, and the
//! closed list of questions the plane may put to the process that asks them.
//!
//! Proof that a customer controls a name is not permission to read it from
//! this deployment. That permission is an [`Approval`]: a file the operator
//! writes, which names one deployment, at most [`MAX_TARGETS`] exact names,
//! what may be read of them and for how long. It has no wildcard, suffix or
//! "any" form. The plane and the prober each hold it, and each asks it again
//! at every read, so an approval that ends stops the reads with no restart.
//!
//! An [`Ask`] names a host and one of six [`Read`]s. It has no URL, address,
//! port, method, path or header, so whoever may ask cannot make the prober a
//! general client. What comes back is a [`Reply`], which the plane treats as
//! untrusted and judges with the bounds it holds every probe to.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::clock::rfc3339_micros;
use crate::session::{Instant, is_lower_uuid};
use crate::site::{self, Class, Policy, same_digest, token_digest};

/// The most names one approval may list.
pub const MAX_TARGETS: usize = 10;

/// The longest an approval may stand: 30 days.
pub const MAX_APPROVAL_MICROS: i64 = 30 * 24 * 3_600_000_000;

/// The most reads a day an approval may allow, all its names together.
pub const MAX_APPROVED_READS: u32 = 1_000;

/// The largest approval file that is read, in bytes.
pub const MAX_APPROVAL_BYTES: usize = 16 * 1024;

/// The most bytes read of a challenge's file. A challenge is 43 of them.
pub const MAX_FILE_BYTES: usize = 4_096;

/// Where the prober is asked, on loopback.
pub const READ_PATH: &str = "/v1/read";

/// The header an ask and its answer are sealed in: `nonce.seal` on the ask,
/// and the seal alone on the answer.
pub const SEAL_HEADER: &str = "x-nv-site-probe";

/// Which of the two is sealed, so that neither is ever taken for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sealed {
    Ask,
    Answer,
}

/// The seal of `body` under the secret the plane and the prober share, for the
/// ask made with `nonce`: the digest of its HMAC-SHA-256. The secret itself is
/// never sent, so whoever holds the port while the prober is down learns
/// nothing by being asked, and can answer nothing that is believed.
#[must_use]
pub fn seal(secret: &str, what: Sealed, nonce: &str, body: &[u8]) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(match what {
        Sealed::Ask => b"ask\n",
        Sealed::Answer => b"answer\n",
    });
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(body);
    Some(token_digest(&mac.finalize().into_bytes()))
}

/// Whether `claimed` is that seal; how long it takes says nothing of the right one.
#[must_use]
pub fn is_sealed(secret: &str, what: Sealed, nonce: &str, body: &[u8], claimed: &str) -> bool {
    seal(secret, what, nonce, body).is_some_and(|right| same_digest(&right, claimed))
}

/// The longest text of who approved it, or of where that is recorded.
const MAX_NOTE_BYTES: usize = 200;

/// What a read is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Purpose {
    /// Reading a challenge back, to prove control of a name.
    ControlProof,
    /// One class of passive observation.
    Observe(Class),
}

impl Purpose {
    /// Every purpose.
    pub const ALL: [Self; 4] = [
        Self::ControlProof,
        Self::Observe(Class::TlsCertificate),
        Self::Observe(Class::DnsEmailPolicy),
        Self::Observe(Class::SecurityHeaders),
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ControlProof => "control_proof",
            Self::Observe(class) => class.as_str(),
        }
    }

    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        if text == "control_proof" {
            Some(Self::ControlProof)
        } else {
            Class::from_text(text).map(Self::Observe)
        }
    }
}

/// One read of a site: where it goes and how is the prober's to know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Read {
    /// The TXT records at the challenge's own name.
    DnsChallenge,
    /// The file of the challenge with this id.
    FileChallenge(String),
    /// The TXT records at the site's name.
    Spf,
    /// The TXT records at `_dmarc.` before the site's name.
    Dmarc,
    /// The status and headers of the site's landing page.
    Page,
    /// The certificate the site presents, with no request made.
    Certificate,
}

impl Read {
    #[must_use]
    pub const fn purpose(&self) -> Purpose {
        match self {
            Self::DnsChallenge | Self::FileChallenge(_) => Purpose::ControlProof,
            Self::Spf | Self::Dmarc => Purpose::Observe(Class::DnsEmailPolicy),
            Self::Page => Purpose::Observe(Class::SecurityHeaders),
            Self::Certificate => Purpose::Observe(Class::TlsCertificate),
        }
    }
}

/// A question to the prober.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    pub host: String,
    pub read: Read,
}

impl Ask {
    /// Whether it names a customer's public site by its canonical name, and a
    /// challenge by an id of the shape the store makes.
    #[must_use]
    pub fn holds(&self) -> bool {
        site::canonical(&self.host, Policy::Customer).as_deref() == Ok(self.host.as_str())
            && match &self.read {
                Read::FileChallenge(id) => is_lower_uuid(id),
                _ => true,
            }
    }
}

/// Why nothing was read. It says what failed, never what was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    /// The approval does not allow it, or no longer does.
    NotApproved,
    /// The approval's reads for the day are spent.
    Budget,
    /// As many reads are under way as may be.
    Busy,
    Timeout,
    /// The resolver could not be asked, refused, or answered what cannot be read.
    Dns,
    /// The name has no address.
    NoAddress,
    /// One of the name's addresses is not public.
    RefusedAddress,
    Connect,
    Tls,
    Http,
}

/// What a certificate says, as read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Certificate {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub not_after: Option<String>,
    pub names: Vec<String>,
}

/// The prober's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    /// The name has no such record.
    Absent,
    Unavailable(Failure),
    /// TXT records, each one's strings joined.
    Records(Vec<Vec<u8>>),
    /// A page's or a file's answer. `body` is read of a challenge's file only,
    /// and is absent when it was longer than a challenge may be.
    Page {
        status: u16,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    },
    Certificate(Certificate),
}

/// The approval as its file writes it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Stated {
    version: u32,
    origin: String,
    targets: Vec<String>,
    purposes: Vec<String>,
    not_before: String,
    not_after: String,
    daily_reads: u32,
    approved_by: String,
    reference: String,
}

/// The operator's permission to read exact public names from one deployment.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Stated")]
pub struct Approval {
    /// The deployment it is for, by the origin it is served at.
    pub origin: String,
    targets: Vec<String>,
    purposes: Vec<Purpose>,
    not_before: Instant,
    not_after: Instant,
    pub daily_reads: u32,
    pub approved_by: String,
    pub reference: String,
}

impl TryFrom<Stated> for Approval {
    type Error = &'static str;

    fn try_from(stated: Stated) -> Result<Self, Self::Error> {
        if stated.version != 1 {
            return Err("the approval's version is not 1");
        }
        let distinct = |texts: &[String]| {
            let mut seen = texts.to_vec();
            seen.sort_unstable();
            seen.dedup();
            seen.len() == texts.len()
        };
        if !(1..=MAX_TARGETS).contains(&stated.targets.len())
            || !distinct(&stated.targets)
            || !stated
                .targets
                .iter()
                .all(|name| site::canonical(name, Policy::Customer).as_deref() == Ok(name.as_str()))
        {
            return Err("the approval names 1 to 10 exact public names, once each, in lowercase");
        }
        let purposes: Option<Vec<Purpose>> = stated
            .purposes
            .iter()
            .map(|text| Purpose::from_text(text))
            .collect();
        let purposes = purposes
            .filter(|all| !all.is_empty() && distinct(&stated.purposes))
            .ok_or(
                "the approval's purposes are control_proof or a class of observation, once each",
            )?;
        let (Some(not_before), Some(not_after)) = (
            rfc3339_micros(&stated.not_before),
            rfc3339_micros(&stated.not_after),
        ) else {
            return Err("the approval's times are not RFC 3339");
        };
        if !(1..=MAX_APPROVAL_MICROS).contains(&not_after.saturating_sub(not_before)) {
            return Err("the approval ends after it begins, and within 30 days");
        }
        if !(1..=MAX_APPROVED_READS).contains(&stated.daily_reads) {
            return Err("the approval allows 1 to 1000 reads a day");
        }
        let noted = |text: &str| !text.trim().is_empty() && text.len() <= MAX_NOTE_BYTES;
        if !noted(&stated.approved_by) || !noted(&stated.reference) || stated.origin.is_empty() {
            return Err(
                "the approval says for which origin it is, who gave it and where that is recorded",
            );
        }
        Ok(Self {
            origin: stated.origin,
            targets: stated.targets,
            purposes,
            not_before: Instant::from_micros(not_before),
            not_after: Instant::from_micros(not_after),
            daily_reads: stated.daily_reads,
            approved_by: stated.approved_by,
            reference: stated.reference,
        })
    }
}

impl Approval {
    /// Whether it stands at `now`.
    #[must_use]
    pub fn stands(&self, now: Instant) -> bool {
        self.not_before <= now && now < self.not_after
    }

    /// The exact names it lists.
    #[must_use]
    pub fn targets(&self) -> &[String] {
        &self.targets
    }

    /// Whether `target`, by its exact name, may be read for `purpose` at `now`.
    #[must_use]
    pub fn allows(&self, target: &str, purpose: Purpose, now: Instant) -> bool {
        self.stands(now)
            && self.purposes.contains(&purpose)
            && self.targets.iter().any(|name| name == target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn stated() -> Value {
        json!({
            "version": 1,
            "origin": "https://genesis.nebulavisory.com",
            "targets": ["nebulavisory.com", "www.nebulavisory.com"],
            "purposes": ["control_proof", "tls_certificate"],
            "notBefore": "2027-01-04T00:00:00Z",
            "notAfter": "2027-01-11T00:00:00Z",
            "dailyReads": 50,
            "approvedBy": "The owner",
            "reference": "a decision's record"
        })
    }

    fn with(field: &str, value: Value) -> Result<Approval, String> {
        let mut all = stated();
        if let Some(fields) = all.as_object_mut() {
            fields.insert(field.to_owned(), value);
        }
        serde_json::from_value(all).map_err(|refused| refused.to_string())
    }

    fn at(text: &str) -> Instant {
        Instant::from_micros(rfc3339_micros(text).unwrap_or_default())
    }

    #[test]
    fn a_seal_is_of_one_ask_or_its_answer_and_of_every_byte() {
        let (secret, nonce, body) = ("s".repeat(32), "one", b"{}".as_slice());
        let ask = seal(&secret, Sealed::Ask, nonce, body).unwrap_or_default();
        assert_eq!(ask.len(), 64);
        assert!(is_sealed(&secret, Sealed::Ask, nonce, body, &ask));
        assert!(!is_sealed(&secret, Sealed::Answer, nonce, body, &ask));
        assert!(!is_sealed(&secret, Sealed::Ask, "two", body, &ask));
        assert!(!is_sealed(&secret, Sealed::Ask, nonce, b"[]", &ask));
        assert!(!is_sealed("another", Sealed::Ask, nonce, body, &ask));
        assert!(!is_sealed(&secret, Sealed::Ask, nonce, body, ""));
    }

    #[test]
    fn an_approval_is_exact_and_ends() {
        let approval = with("version", json!(1));
        let Ok(approval) = approval else {
            assert!(approval.is_ok(), "{approval:?}");
            return;
        };
        let during = at("2027-01-05T00:00:00Z");
        assert!(approval.allows("nebulavisory.com", Purpose::ControlProof, during));
        assert!(approval.allows(
            "www.nebulavisory.com",
            Purpose::Observe(Class::TlsCertificate),
            during
        ));
        for (target, purpose, now) in [
            ("shop.nebulavisory.com", Purpose::ControlProof, during),
            ("com", Purpose::ControlProof, during),
            ("nebulavisory.com.evil.com", Purpose::ControlProof, during),
            ("NEBULAVISORY.COM", Purpose::ControlProof, during),
            (
                "nebulavisory.com",
                Purpose::Observe(Class::SecurityHeaders),
                during,
            ),
            (
                "nebulavisory.com",
                Purpose::ControlProof,
                at("2027-01-03T23:59:59Z"),
            ),
            (
                "nebulavisory.com",
                Purpose::ControlProof,
                at("2027-01-11T00:00:00Z"),
            ),
        ] {
            assert!(
                !approval.allows(target, purpose, now),
                "{target} {purpose:?}"
            );
        }
        assert!(approval.allows(
            "nebulavisory.com",
            Purpose::ControlProof,
            at("2027-01-04T00:00:00Z")
        ));
    }

    #[test]
    fn an_approval_out_of_shape_is_none() {
        let names: Vec<String> = (0..11)
            .map(|n| format!("site{n}.nebulavisory.com"))
            .collect();
        for (field, value) in [
            ("version", json!(2)),
            ("version", json!("1")),
            ("targets", json!([])),
            ("targets", json!(["*.nebulavisory.com"])),
            ("targets", json!([".nebulavisory.com"])),
            ("targets", json!(["nebulavisory.com."])),
            ("targets", json!(["Nebulavisory.com"])),
            ("targets", json!(["nebulavisory.com:443"])),
            ("targets", json!(["https://nebulavisory.com"])),
            ("targets", json!(["1.1.1.1"])),
            ("targets", json!(["localhost"])),
            ("targets", json!(["lab.test"])),
            ("targets", json!(["nebulavisory.com", "nebulavisory.com"])),
            ("targets", json!(names)),
            ("targets", json!("nebulavisory.com")),
            ("purposes", json!([])),
            ("purposes", json!(["*"])),
            ("purposes", json!(["port_scan"])),
            ("purposes", json!(["control_proof", "control_proof"])),
            ("notBefore", json!("2027-01-04")),
            ("notAfter", json!("2027-01-04T00:00:00Z")),
            ("notAfter", json!("2027-01-03T00:00:00Z")),
            ("notAfter", json!("2027-02-03T00:00:01Z")),
            ("dailyReads", json!(0)),
            ("dailyReads", json!(1_001)),
            ("dailyReads", json!(-1)),
            ("approvedBy", json!("  ")),
            ("reference", json!("")),
            ("reference", json!("x".repeat(201))),
            ("origin", json!("")),
            ("anything", json!(true)),
        ] {
            assert!(with(field, value.clone()).is_err(), "{field} {value}");
        }
        assert!(
            with("notAfter", json!("2027-02-03T00:00:00Z")).is_ok(),
            "30 days exactly"
        );
        for missing in [
            "version",
            "origin",
            "targets",
            "purposes",
            "notBefore",
            "notAfter",
            "dailyReads",
            "approvedBy",
            "reference",
        ] {
            let mut all = stated();
            if let Some(fields) = all.as_object_mut() {
                fields.remove(missing);
            }
            assert!(
                serde_json::from_value::<Approval>(all).is_err(),
                "without {missing}"
            );
        }
    }

    #[test]
    fn an_ask_names_a_site_and_a_read_and_nothing_else() {
        let ask = |value: Value| serde_json::from_value::<Ask>(value).is_ok_and(|ask| ask.holds());
        let id = "0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f01";
        for read in [
            json!("dns_challenge"),
            json!({"file_challenge": id}),
            json!("spf"),
            json!("dmarc"),
            json!("page"),
            json!("certificate"),
        ] {
            assert!(
                ask(json!({"host": "nebulavisory.com", "read": read})),
                "{read}"
            );
        }
        for refused in [
            json!({"host": "nebulavisory.com"}),
            json!({"host": "nebulavisory.com", "read": "ports"}),
            json!({"host": "nebulavisory.com", "read": "page", "path": "/admin"}),
            json!({"host": "nebulavisory.com", "read": "page", "port": 8080}),
            json!({"host": "nebulavisory.com/admin", "read": "page"}),
            json!({"host": "nebulavisory.com:8443", "read": "page"}),
            json!({"host": "Nebulavisory.com", "read": "page"}),
            json!({"host": "127.0.0.1", "read": "page"}),
            json!({"host": "localhost", "read": "page"}),
            json!({"host": "metadata.google.internal", "read": "page"}),
            json!({"host": "lab.test", "read": "page"}),
            json!({"host": "nebulavisory.com", "read": {"file_challenge": "../../etc/passwd"}}),
            json!({"host": "nebulavisory.com", "read": {"file_challenge": id.to_uppercase()}}),
            json!({"host": "nebulavisory.com", "read": {"page": "/x"}}),
        ] {
            assert!(!ask(refused.clone()), "{refused}");
        }
    }

    /// Every read is for one purpose, and every purpose has a read: an
    /// approval of a class covers what the class reads and no more.
    #[test]
    fn each_read_has_its_purpose() {
        for (read, purpose) in [
            (Read::DnsChallenge, "control_proof"),
            (Read::FileChallenge(String::new()), "control_proof"),
            (Read::Spf, "dns_email_policy"),
            (Read::Dmarc, "dns_email_policy"),
            (Read::Page, "security_headers"),
            (Read::Certificate, "tls_certificate"),
        ] {
            assert_eq!(read.purpose().as_str(), purpose);
            assert_eq!(Purpose::from_text(purpose), Some(read.purpose()));
        }
    }
}
