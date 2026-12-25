//! The provider contract (ADR-117) held against a second adapter that exists
//! only here: a synthetic provider with its own issuer, permissions, pins,
//! trees, blobs and signed deliveries, beside GitHub's real adapter. What the
//! contract promises a second provider is held: identities never collide,
//! a revision is pinned and an adapter answering for another is refused, a
//! blob is read only as its pinned tree lists it, a delivery is judged by its
//! own adapter only, and no credential crosses from one provider to another.
//!
//! The synthetic provider is a test fixture: no production composition
//! names it (test/native-provider-composition.test.js holds that). Nothing
//! here leaves the machine.

// Each test is one scenario, read top to bottom; the fixture answers from
// memory, so its trait's async reads have nothing to wait on.
#![allow(clippy::too_many_lines, clippy::unused_async_trait_impl)]

use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use nv_authority::connection::{
    self, AccountKind, BranchMove, ConnectionState, Delivery, DeliveryRefusal, EntryKind,
    Installation, Located, PinnedRevision, ProviderEvent, ProviderFailure, RepositoryIdentity,
    Selection, SourceEntry, SourceTree,
};
use nv_authority::session::Instant;
use nv_control_plane::provider::{RepositoryProvider, pinned_tree};
use nv_github::{AppConfig, Base, Github, codec};
use serde_json::Value;

type Failure = Box<dyn std::error::Error + Send + Sync>;
type Outcome = Result<(), Failure>;

const ISSUER: &str = "synthetic-app:1";
const APP: u64 = 42;
const REV_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REV_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SECRET: &[u8] = b"synthetic-webhook-secret-0123456789";
const GITHUB_SECRET: &str = "sim-webhook-secret-0123456789";
const A_BYTES: &[u8] = b"fn a() {}\n";
const B_BYTES: &[u8] = b"fn b() {}\n";
const NOW: Instant = Instant::from_micros(1_800_000_000_000_000);

fn fail<E: std::fmt::Debug>(error: E) -> Failure {
    format!("{error:?}").into()
}

/// A provider of its own: repositories by reference, trees by revision, blobs by content id.
#[derive(Debug, Clone)]
struct Synthetic {
    heads: BTreeMap<String, String>,
    trees: BTreeMap<String, SourceTree>,
    blobs: BTreeMap<String, Vec<u8>>,
    installations: BTreeMap<String, Installation>,
    /// When set, a tree is answered as this revision's: an adapter that lies.
    misreport: Option<String>,
}

fn synthetic() -> Synthetic {
    let (a, b) = (codec::git_blob_id(A_BYTES), codec::git_blob_id(B_BYTES));
    let blob = |path: &str, id: &str, size: usize| SourceEntry {
        path: path.to_owned(),
        kind: EntryKind::Blob,
        blob: Some(id.to_owned()),
        size: u64::try_from(size).ok(),
    };
    Synthetic {
        heads: BTreeMap::from([("main".to_owned(), REV_A.to_owned())]),
        trees: BTreeMap::from([
            (
                REV_A.to_owned(),
                SourceTree {
                    revision: REV_A.to_owned(),
                    entries: vec![
                        blob("src/a.rs", &a, A_BYTES.len()),
                        SourceEntry {
                            path: "link".to_owned(),
                            kind: EntryKind::Symlink,
                            blob: None,
                            size: None,
                        },
                    ],
                    truncated: false,
                },
            ),
            (
                REV_B.to_owned(),
                SourceTree {
                    revision: REV_B.to_owned(),
                    entries: vec![blob("src/b.rs", &b, B_BYTES.len())],
                    truncated: false,
                },
            ),
        ]),
        blobs: BTreeMap::from([(a, A_BYTES.to_vec()), (b, B_BYTES.to_vec())]),
        installations: BTreeMap::from([(
            "7".to_owned(),
            Installation {
                installation_id: 7,
                app_id: 1,
                account_id: 9,
                account_login: "lab".to_owned(),
                account_kind: AccountKind::Organization,
                selection: Selection::Selected,
                permissions: BTreeMap::from([("source".to_owned(), "read".to_owned())]),
                suspended: false,
            },
        )]),
        misreport: None,
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

impl RepositoryProvider for Synthetic {
    /// "Minted" for exactly one identity.
    type Credential = RepositoryIdentity;

    fn provider(&self) -> &'static str {
        "synthetic"
    }

    fn issuer(&self) -> String {
        ISSUER.to_owned()
    }

    fn required_permissions(&self) -> &'static [(&'static str, &'static str)] {
        &[("source", "read")]
    }

    async fn authority(&self, installation: &str) -> Result<Installation, ProviderFailure> {
        self.installations
            .get(installation)
            .cloned()
            .ok_or(ProviderFailure::NotFound)
    }

    async fn credential(
        &self,
        identity: &RepositoryIdentity,
        _now: Instant,
    ) -> Result<RepositoryIdentity, ProviderFailure> {
        if identity.issuer() == self.issuer() {
            Ok(identity.clone())
        } else {
            Err(ProviderFailure::Configuration)
        }
    }

    /// Every repository of it is at `loc`.
    async fn locate(
        &self,
        credential: &RepositoryIdentity,
        identity: &RepositoryIdentity,
        locator: &str,
    ) -> Result<Located, ProviderFailure> {
        if credential != identity {
            return Err(ProviderFailure::Forbidden);
        }
        (locator == "loc")
            .then(|| Located {
                locator: locator.to_owned(),
                branch: "main".to_owned(),
            })
            .ok_or(ProviderFailure::NotFound)
    }

    async fn pin(
        &self,
        credential: &RepositoryIdentity,
        identity: &RepositoryIdentity,
        _locator: &str,
        reference: &str,
    ) -> Result<PinnedRevision, ProviderFailure> {
        if credential != identity {
            return Err(ProviderFailure::Forbidden);
        }
        let revision = self.heads.get(reference).ok_or(ProviderFailure::NotFound)?;
        PinnedRevision::new(identity.clone(), revision).ok_or(ProviderFailure::Malformed)
    }

    async fn read_tree(
        &self,
        credential: &RepositoryIdentity,
        pin: &PinnedRevision,
        _locator: &str,
    ) -> Result<SourceTree, ProviderFailure> {
        if credential != pin.identity() {
            return Err(ProviderFailure::Forbidden);
        }
        let mut tree = self
            .trees
            .get(pin.revision())
            .cloned()
            .ok_or(ProviderFailure::NotFound)?;
        if let Some(other) = &self.misreport {
            tree.revision.clone_from(other);
        }
        Ok(tree)
    }

    async fn read_blob(
        &self,
        credential: &RepositoryIdentity,
        pin: &PinnedRevision,
        _locator: &str,
        blob: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ProviderFailure> {
        if credential != pin.identity() {
            return Err(ProviderFailure::Forbidden);
        }
        let listed = self.trees.get(pin.revision()).is_some_and(|tree| {
            tree.entries
                .iter()
                .any(|entry| entry.blob.as_deref() == Some(blob))
        });
        let bytes = self
            .blobs
            .get(blob)
            .filter(|_| listed)
            .ok_or(ProviderFailure::NotFound)?;
        if bytes.len() > max_bytes {
            return Err(ProviderFailure::TooLarge);
        }
        if codec::git_blob_id(bytes) != blob {
            return Err(ProviderFailure::Malformed);
        }
        Ok(bytes.clone())
    }

    fn delivery(&self, headers: &HeaderMap, body: &[u8]) -> Result<Delivery, DeliveryRefusal> {
        let signed = header(headers, "x-synthetic-signature")
            .is_some_and(|signature| codec::webhook_signature_holds(SECRET, body, signature));
        if !signed {
            return Err(DeliveryRefusal::Unsigned);
        }
        let key = header(headers, "x-synthetic-delivery")
            .filter(|key| !key.is_empty())
            .ok_or(DeliveryRefusal::Malformed)?;
        let value: Value = serde_json::from_slice(body).map_err(|_| DeliveryRefusal::Malformed)?;
        let text = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
        let (kind, action) = (
            text("kind").ok_or(DeliveryRefusal::Malformed)?,
            text("action").ok_or(DeliveryRefusal::Malformed)?,
        );
        let event = match (kind.as_str(), action.as_str()) {
            ("access", "removed") => ProviderEvent::RepositoriesRemoved(
                value
                    .get("repositories")
                    .and_then(Value::as_array)
                    .map_or_else(Vec::new, |ids| {
                        ids.iter().filter_map(Value::as_u64).collect()
                    }),
            ),
            ("line", "advanced") => ProviderEvent::BranchMoved(BranchMove {
                repository: text("project").ok_or(DeliveryRefusal::Malformed)?,
                branch: text("line").ok_or(DeliveryRefusal::Malformed)?,
                before: None,
                after: text("tip").filter(|id| connection::is_object_id(id)),
                occurred_at: None,
            }),
            _ => ProviderEvent::Other,
        };
        Ok(Delivery {
            issuer: self.issuer(),
            key: key.to_owned(),
            kind,
            action,
            installation: text("installation"),
            event,
            digest: codec::sha256_hex(body),
        })
    }
}

/// Headers as a synthetic delivery carries them, signed with `secret`.
fn signed(body: &[u8], secret: &[u8], key: Option<&str>) -> Result<HeaderMap, Failure> {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-synthetic-signature"),
        HeaderValue::from_str(&codec::webhook_signature(secret, body))?,
    );
    if let Some(key) = key {
        headers.insert(
            HeaderName::from_static("x-synthetic-delivery"),
            HeaderValue::from_str(key)?,
        );
    }
    Ok(headers)
}

fn app_key() -> Result<String, Failure> {
    let made = Command::new("openssl")
        .args(["genrsa", "-traditional", "2048"])
        .stderr(Stdio::null())
        .output()?;
    if !made.status.success() {
        return Err("openssl genrsa failed".into());
    }
    Ok(String::from_utf8(made.stdout)?)
}

/// GitHub's real adapter, its addresses leading nowhere: nothing here may reach it.
fn github() -> Result<Github, Failure> {
    let key = app_key()?;
    let nowhere = || Base::parse("http://127.0.0.1:9", true).ok_or("a base");
    let config = AppConfig::new(
        APP,
        "nebulavisory-dev",
        "Iv1simclient",
        "sim-client-secret-0123456789",
        &key,
        GITHUB_SECRET,
        nowhere()?,
        nowhere()?,
    )
    .ok_or("the app's configuration")?;
    Github::new(config, Duration::from_secs(2)).map_err(fail)
}

#[tokio::test]
async fn a_revision_pin_is_enforced() -> Outcome {
    let s = synthetic();
    let mine = s.identity("7", "42").ok_or("an identity")?;
    for revision in [
        "main".to_owned(),
        REV_A.to_uppercase(),
        "a".repeat(39),
        "a".repeat(41),
        "a".repeat(63),
        "g".repeat(40),
    ] {
        assert!(
            PinnedRevision::new(mine.clone(), &revision).is_none(),
            "{revision}"
        );
    }
    for revision in ["a".repeat(40), "a".repeat(64)] {
        assert!(
            PinnedRevision::new(mine.clone(), &revision).is_some(),
            "{revision}"
        );
    }

    let credential = s.credential(&mine, NOW).await.map_err(fail)?;
    // Where it is comes first, then the revision there: another path is another repository's.
    assert_eq!(
        s.locate(&credential, &mine, "elsewhere").await.err(),
        Some(ProviderFailure::NotFound)
    );
    let at = s.locate(&credential, &mine, "loc").await.map_err(fail)?;
    let pin = s
        .pin(&credential, &mine, &at.locator, &at.branch)
        .await
        .map_err(fail)?;
    assert_eq!((pin.revision(), pin.identity()), (REV_A, &mine));
    assert_eq!(
        s.pin(&credential, &mine, "loc", "dev").await.err(),
        Some(ProviderFailure::NotFound)
    );
    let tree = pinned_tree(&s, &credential, &pin, "loc")
        .await
        .map_err(fail)?;
    assert_eq!(tree.revision, REV_A);
    assert_eq!(
        tree.entries
            .iter()
            .map(|entry| entry.kind)
            .collect::<Vec<_>>(),
        [EntryKind::Blob, EntryKind::Symlink]
    );
    assert_eq!(
        (EntryKind::Symlink.as_str(), EntryKind::Unsupported.as_str()),
        ("symlink", "unsupported_entry")
    );

    // An adapter that answers for another revision than the pin's is refused.
    let lying = Synthetic {
        misreport: Some(REV_B.to_owned()),
        ..synthetic()
    };
    assert_eq!(
        pinned_tree(&lying, &credential, &pin, "loc").await.err(),
        Some(ProviderFailure::Malformed)
    );
    let other_tree = s.trees.get(REV_B).ok_or("REV_B's tree")?;
    assert!(!pin.holds(other_tree));
    assert!(pin.holds(&tree));

    // A blob is read only as the pinned tree lists it, whole, and only its own bytes.
    let (a, b) = (codec::git_blob_id(A_BYTES), codec::git_blob_id(B_BYTES));
    assert_eq!(
        s.read_blob(&credential, &pin, "loc", &a, 1024).await,
        Ok(A_BYTES.to_vec())
    );
    assert_eq!(
        s.read_blob(&credential, &pin, "loc", &b, 1024).await,
        Err(ProviderFailure::NotFound),
        "another revision's blob"
    );
    assert_eq!(
        s.read_blob(
            &credential,
            &pin,
            "loc",
            &a,
            A_BYTES.len().saturating_sub(1)
        )
        .await,
        Err(ProviderFailure::TooLarge)
    );
    let mut swapped = synthetic();
    swapped.blobs.insert(a.clone(), B_BYTES.to_vec());
    assert_eq!(
        swapped.read_blob(&credential, &pin, "loc", &a, 1024).await,
        Err(ProviderFailure::Malformed),
        "bytes whose content id is not the blob's"
    );

    // A credential for another repository reads nothing of this one.
    let theirs = s.identity("7", "43").ok_or("an identity")?;
    let their_credential = s.credential(&theirs, NOW).await.map_err(fail)?;
    assert_eq!(
        s.pin(&their_credential, &mine, "loc", "main").await.err(),
        Some(ProviderFailure::Forbidden)
    );
    assert_eq!(
        s.read_tree(&their_credential, &pin, "loc").await.err(),
        Some(ProviderFailure::Forbidden)
    );
    assert_eq!(
        s.read_blob(&their_credential, &pin, "loc", &a, 1024)
            .await
            .err(),
        Some(ProviderFailure::Forbidden)
    );
    assert_eq!(
        s.authority("7")
            .await
            .map(|installation| installation.permissions),
        Ok(BTreeMap::from([("source".to_owned(), "read".to_owned())]))
    );
    assert_eq!(
        s.authority("8").await.err(),
        Some(ProviderFailure::NotFound)
    );
    Ok(())
}

#[tokio::test]
async fn a_delivery_is_judged_by_its_own_adapter_only() -> Outcome {
    let s = synthetic();
    let body = br#"{"installation":"999","kind":"access","action":"removed","repositories":[42]}"#;
    let delivery = s
        .delivery(&signed(body, SECRET, Some("d-1"))?, body)
        .map_err(fail)?;
    assert_eq!(
        delivery,
        Delivery {
            issuer: ISSUER.to_owned(),
            key: "d-1".to_owned(),
            kind: "access".to_owned(),
            action: "removed".to_owned(),
            installation: Some("999".to_owned()),
            event: ProviderEvent::RepositoriesRemoved(vec![42]),
            digest: codec::sha256_hex(body),
        }
    );
    let other = br#"{"installation":"7","kind":"access","action":"added"}"#;
    assert_eq!(
        s.delivery(&signed(other, SECRET, Some("d-2"))?, other)
            .map(|d| d.event),
        Ok(ProviderEvent::Other)
    );

    // In its own words a line advanced: in the contract's, a branch moved, as
    // it is for GitHub's push, and that takes no access from a connection.
    let advanced = format!(
        r#"{{"installation":"7","kind":"line","action":"advanced","project":"42","line":"main","tip":"{REV_B}"}}"#
    );
    let moved = s
        .delivery(
            &signed(advanced.as_bytes(), SECRET, Some("d-4"))?,
            advanced.as_bytes(),
        )
        .map_err(fail)?;
    assert_eq!(
        moved.event,
        ProviderEvent::BranchMoved(BranchMove {
            repository: "42".to_owned(),
            branch: "main".to_owned(),
            before: None,
            after: Some(REV_B.to_owned()),
            occurred_at: None,
        })
    );
    assert_eq!(
        connection::effect(ConnectionState::Verified, &moved.event),
        connection::effect(ConnectionState::Verified, &ProviderEvent::Other)
    );

    assert_eq!(
        s.delivery(&HeaderMap::new(), body),
        Err(DeliveryRefusal::Unsigned)
    );
    assert_eq!(
        s.delivery(&signed(body, GITHUB_SECRET.as_bytes(), Some("d-1"))?, body),
        Err(DeliveryRefusal::Unsigned),
        "another provider's secret"
    );
    assert_eq!(
        s.delivery(&signed(body, SECRET, Some("d-1"))?, br#"{"tampered":true}"#),
        Err(DeliveryRefusal::Unsigned),
        "a body its signature is not over"
    );
    assert_eq!(
        s.delivery(&signed(body, SECRET, None)?, body),
        Err(DeliveryRefusal::Malformed)
    );
    let broken = b"not json";
    assert_eq!(
        s.delivery(&signed(broken, SECRET, Some("d-3"))?, broken),
        Err(DeliveryRefusal::Malformed)
    );

    // GitHub's adapter takes nothing signed the synthetic way, even with its own secret.
    let github = github()?;
    assert_eq!(
        github
            .delivery(&signed(body, SECRET, Some("d-1"))?, body)
            .err(),
        Some(DeliveryRefusal::Unsigned)
    );
    assert_eq!(
        github
            .delivery(&signed(body, GITHUB_SECRET.as_bytes(), Some("d-1"))?, body)
            .err(),
        Some(DeliveryRefusal::Unsigned)
    );
    Ok(())
}

#[tokio::test]
async fn no_credential_crosses_from_one_provider_to_another() -> Outcome {
    let (s, github) = (synthetic(), github()?);
    let mine = s.identity("7", "42").ok_or("a synthetic identity")?;
    let theirs = github.identity("7", "42").ok_or("a GitHub identity")?;
    assert_ne!(mine, theirs, "the same numbers name two repositories");
    assert_ne!(mine.canonical_target(), theirs.canonical_target());
    assert_eq!((mine.provider(), mine.issuer()), ("synthetic", ISSUER));
    assert_eq!(
        (theirs.provider(), theirs.issuer()),
        ("github", connection::issuer_id(APP).as_str())
    );
    assert_eq!(theirs.canonical_target(), connection::canonical_target(42));

    // Each adapter refuses the other's identity before it asks anything of anyone.
    assert_eq!(
        s.credential(&theirs, NOW).await.err(),
        Some(ProviderFailure::Configuration)
    );
    assert_eq!(
        github.credential(&mine, NOW).await.err(),
        Some(ProviderFailure::Configuration)
    );

    // An installation holding GitHub's permissions is not the synthetic provider's, and the converse.
    let base = s.installations.get("7").cloned().ok_or("installation 7")?;
    let held = |permissions: &[(&str, &str)]| Installation {
        permissions: permissions
            .iter()
            .map(|(name, level)| ((*name).to_owned(), (*level).to_owned()))
            .collect(),
        ..base.clone()
    };
    let expected = connection::Expected {
        app_id: 1,
        installation_id: 7,
        account_id: None,
        administrator: None,
    };
    let github_held = held(&[("contents", "read"), ("metadata", "read")]);
    let synthetic_held = held(&[("source", "read")]);
    assert_eq!(
        connection::judge_against(&github_held, &expected, s.required_permissions()),
        Err(connection::Refusal::PermissionsExceed)
    );
    assert_eq!(
        connection::judge_against(&synthetic_held, &expected, s.required_permissions()),
        Ok(())
    );
    assert_eq!(
        connection::judge_against(&synthetic_held, &expected, github.required_permissions()),
        Err(connection::Refusal::PermissionsExceed)
    );
    Ok(())
}
