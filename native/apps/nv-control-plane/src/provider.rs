//! The provider contract (ADR-117): what an adapter supplies before the plane
//! relies on a repository it hosts. GitHub is the first adapter and, in
//! production, the only one: the plane is composed over [`Github`] alone.
//!
//! An adapter supplies five things, each in `nv_authority::connection`'s
//! terms: its installation as the provider describes it to the deployment's
//! registration (the authority proof), and the exact permissions a connected
//! installation must hold in the provider's own words; a credential for one
//! repository's reads and nothing more; where that repository is now, and the
//! immutable revision a reference names there (the pin); the pinned revision's
//! tree and its blobs, each read bounded and checked; and its signed
//! deliveries, verified and normalised, each with the key it applies once
//! under. A delivery that a branch moved is a reason to pin again (ADR-123),
//! never what is read.
//!
//! What is not unified stays the adapter's: how a user connects (GitHub's app
//! installation and PKCE user check), how repositories are listed, account
//! kinds, permission names, token lifetimes and which events mean what. No
//! adapter writes to a provider: there is no method here that could.

use std::future::Future;

use axum::http::HeaderMap;
use nv_authority::connection::{
    self, Delivery, DeliveryRefusal, EntryKind, Installation, Located, PinnedRevision,
    ProviderFailure, RepositoryIdentity, SourceEntry, SourceTree,
};
use nv_authority::session::Instant;
use nv_github::{Github, GithubError, InstallationFacts, InstallationToken, codec};
use serde_json::Value;

/// A provider adapter. Reads only: nothing here creates, changes or deletes
/// anything at the provider.
pub trait RepositoryProvider: Send + Sync {
    /// A credential for one repository's reads. It never leaves the process.
    type Credential: Clone + Send + Sync + 'static;

    /// The provider's name, as its identities carry it.
    fn provider(&self) -> &'static str;

    /// The issuer the deployment's registration with the provider is: the
    /// one trusted to prove what an installation reaches.
    fn issuer(&self) -> String;

    /// The permissions a connected installation holds: exactly these, named
    /// as the provider names them.
    fn required_permissions(&self) -> &'static [(&'static str, &'static str)];

    /// A repository reached through `installation`, under this adapter's own
    /// provider and issuer: an adapter cannot name another's.
    fn identity(&self, installation: &str, repository: &str) -> Option<RepositoryIdentity> {
        RepositoryIdentity::new(self.provider(), &self.issuer(), installation, repository)
    }

    /// The installation, as the provider describes it to the registration.
    fn authority(
        &self,
        installation: &str,
    ) -> impl Future<Output = Result<Installation, ProviderFailure>> + Send;

    /// A credential that reads `identity`'s repository and nothing else,
    /// held to what was asked and usable at `now`.
    fn credential(
        &self,
        identity: &RepositoryIdentity,
        now: Instant,
    ) -> impl Future<Output = Result<Self::Credential, ProviderFailure>> + Send;

    /// Where `identity`'s repository is now, asked for at `locator`, where it
    /// was. [`ProviderFailure::NotFound`] when nothing is there, or another
    /// repository is: a path can be given away, and an id cannot.
    fn locate(
        &self,
        credential: &Self::Credential,
        identity: &RepositoryIdentity,
        locator: &str,
    ) -> impl Future<Output = Result<Located, ProviderFailure>> + Send;

    /// The immutable revision `branch` is at now: the branch's, also where the
    /// repository has a tag of its name. `locator` is the provider's current
    /// path to the repository, shown and never trusted.
    fn pin(
        &self,
        credential: &Self::Credential,
        identity: &RepositoryIdentity,
        locator: &str,
        branch: &str,
    ) -> impl Future<Output = Result<PinnedRevision, ProviderFailure>> + Send;

    /// The pinned revision's tree, as the provider lists it.
    fn read_tree(
        &self,
        credential: &Self::Credential,
        pin: &PinnedRevision,
        locator: &str,
    ) -> impl Future<Output = Result<SourceTree, ProviderFailure>> + Send;

    /// One blob of the pinned revision: at most `max_bytes`, and only bytes
    /// whose content id is `blob`.
    fn read_blob(
        &self,
        credential: &Self::Credential,
        pin: &PinnedRevision,
        locator: &str,
        blob: &str,
        max_bytes: usize,
    ) -> impl Future<Output = Result<Vec<u8>, ProviderFailure>> + Send;

    /// A delivery whose signature holds, normalised; refused otherwise.
    fn delivery(&self, headers: &HeaderMap, body: &[u8]) -> Result<Delivery, DeliveryRefusal>;
}

/// The pinned revision's tree, through `provider`, or a refusal when the
/// adapter answers for another revision than the pin's.
pub async fn pinned_tree<P: RepositoryProvider>(
    provider: &P,
    credential: &P::Credential,
    pin: &PinnedRevision,
    locator: &str,
) -> Result<SourceTree, ProviderFailure> {
    let tree = provider.read_tree(credential, pin, locator).await?;
    if pin.holds(&tree) {
        Ok(tree)
    } else {
        Err(ProviderFailure::Malformed)
    }
}

/// GitHub's failure, as any provider's.
#[must_use]
pub const fn failure_of(error: GithubError) -> ProviderFailure {
    match error {
        GithubError::Configuration => ProviderFailure::Configuration,
        GithubError::Unauthorized => ProviderFailure::Unauthorized,
        GithubError::Forbidden => ProviderFailure::Forbidden,
        GithubError::NotFound => ProviderFailure::NotFound,
        GithubError::Rejected => ProviderFailure::Rejected,
        GithubError::RateLimited => ProviderFailure::RateLimited,
        GithubError::Timeout => ProviderFailure::Timeout,
        GithubError::Unavailable => ProviderFailure::Unavailable,
        GithubError::TooLarge => ProviderFailure::TooLarge,
        GithubError::Malformed => ProviderFailure::Malformed,
    }
}

/// The installation as `nv_authority` reads it, from GitHub's facts.
fn installation_of(facts: &InstallationFacts) -> Option<Installation> {
    Some(Installation {
        installation_id: facts.installation_id,
        app_id: facts.app_id,
        account_id: facts.account_id,
        account_login: facts.account_login.clone(),
        account_kind: match facts.account_kind.as_str() {
            "User" => connection::AccountKind::User,
            "Organization" => connection::AccountKind::Organization,
            _ => return None,
        },
        selection: match facts.repository_selection.as_str() {
            "selected" => connection::Selection::Selected,
            "all" => connection::Selection::All,
            _ => return None,
        },
        permissions: facts.permissions.clone(),
        suspended: facts.suspended,
    })
}

/// GitHub's ids are positive integers; anything else names nothing there.
fn github_id(text: &str) -> Result<u64, ProviderFailure> {
    text.parse::<u64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or(ProviderFailure::Configuration)
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str, max: usize) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|text| (1..=max).contains(&text.len()))
}

impl RepositoryProvider for Github {
    type Credential = InstallationToken;

    fn provider(&self) -> &'static str {
        "github"
    }

    fn issuer(&self) -> String {
        connection::issuer_id(self.config().app_id)
    }

    fn required_permissions(&self) -> &'static [(&'static str, &'static str)] {
        &connection::REQUIRED_PERMISSIONS
    }

    async fn authority(&self, installation: &str) -> Result<Installation, ProviderFailure> {
        let facts = self
            .installation(github_id(installation)?)
            .await
            .map_err(failure_of)?;
        installation_of(&facts).ok_or(ProviderFailure::Malformed)
    }

    /// A token with exactly `contents: read` and `metadata: read` for this
    /// one repository, held to what was asked.
    async fn credential(
        &self,
        identity: &RepositoryIdentity,
        now: Instant,
    ) -> Result<InstallationToken, ProviderFailure> {
        if identity.issuer() != self.issuer() {
            return Err(ProviderFailure::Configuration);
        }
        let repository = github_id(identity.repository())?;
        let token = self
            .installation_token(
                github_id(identity.installation())?,
                &connection::REQUIRED_PERMISSIONS,
                Some(&[repository]),
            )
            .await
            .map_err(failure_of)?;
        let minted = connection::MintedScope {
            permissions: token.scope.permissions.clone(),
            repositories: token.scope.repositories.clone(),
            expires_at: Instant::from_micros(token.scope.expires_at_micros),
        };
        if connection::token_holds(
            &connection::REQUIRED_PERMISSIONS,
            Some(&[repository]),
            &minted,
            now,
        ) {
            Ok(token)
        } else {
            Err(ProviderFailure::Malformed)
        }
    }

    /// GitHub answers a public repository to any token, so its id is held to the identity's.
    async fn locate(
        &self,
        credential: &InstallationToken,
        identity: &RepositoryIdentity,
        locator: &str,
    ) -> Result<Located, ProviderFailure> {
        let found = self
            .repository(credential, locator)
            .await
            .map_err(failure_of)?;
        if found.id == github_id(identity.repository())? {
            Ok(Located {
                locator: found.full_name,
                branch: found.default_branch,
            })
        } else {
            Err(ProviderFailure::NotFound)
        }
    }

    async fn pin(
        &self,
        credential: &InstallationToken,
        identity: &RepositoryIdentity,
        locator: &str,
        branch: &str,
    ) -> Result<PinnedRevision, ProviderFailure> {
        let sha = self
            .commit(credential, locator, &format!("heads/{branch}"))
            .await
            .map_err(failure_of)?;
        PinnedRevision::new(identity.clone(), &sha).ok_or(ProviderFailure::Malformed)
    }

    /// The commit's recursive tree. GitHub names a tree by the commit asked
    /// for, so the tree is the pin's revision; directories are not entries.
    async fn read_tree(
        &self,
        credential: &InstallationToken,
        pin: &PinnedRevision,
        locator: &str,
    ) -> Result<SourceTree, ProviderFailure> {
        let tree = self
            .tree(credential, locator, pin.revision())
            .await
            .map_err(failure_of)?;
        let entries = tree
            .entries
            .into_iter()
            .filter_map(|entry| {
                let kind = match (entry.kind.as_str(), entry.mode.as_str()) {
                    ("blob", "100644" | "100755") if entry.size.is_some() => EntryKind::Blob,
                    ("blob", "120000") => EntryKind::Symlink,
                    ("commit", _) => EntryKind::Submodule,
                    ("tree", _) => return None,
                    _ => EntryKind::Unsupported,
                };
                let blob = kind == EntryKind::Blob;
                Some(SourceEntry {
                    path: entry.path,
                    kind,
                    blob: blob.then_some(entry.sha),
                    size: if blob { entry.size } else { None },
                })
            })
            .collect();
        Ok(SourceTree {
            revision: pin.revision().to_owned(),
            entries,
            truncated: tree.truncated,
        })
    }

    /// The blob by its git id, which the bytes are checked against; the
    /// broker serves only blobs of the pinned revision's recorded tree.
    async fn read_blob(
        &self,
        credential: &InstallationToken,
        _pin: &PinnedRevision,
        locator: &str,
        blob: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ProviderFailure> {
        self.blob(credential, locator, blob, max_bytes)
            .await
            .map_err(failure_of)
    }

    /// The signature is checked on the raw bytes before anything reads them.
    /// The signature does not cover the event header, so a body takes an
    /// effect only when its shape is that event's (`assets::event_of`).
    fn delivery(&self, headers: &HeaderMap, body: &[u8]) -> Result<Delivery, DeliveryRefusal> {
        let signed = header_text(headers, "x-hub-signature-256", 128)
            .is_some_and(|signature| self.config().webhook_holds(body, signature));
        if !signed {
            return Err(DeliveryRefusal::Unsigned);
        }
        let (Some(event), Some(key)) = (
            header_text(headers, "x-github-event", 64),
            header_text(headers, "x-github-delivery", 64),
        ) else {
            return Err(DeliveryRefusal::Malformed);
        };
        let well_formed = event.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let Some(payload) = well_formed
            .then(|| serde_json::from_slice::<Value>(body).ok())
            .flatten()
        else {
            return Err(DeliveryRefusal::Malformed);
        };
        let installation = payload
            .get("installation")
            .and_then(|item| item.get("id"))
            .and_then(Value::as_u64);
        let action: String = payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_lowercase() || *c == '_')
            .take(64)
            .collect();
        Ok(Delivery {
            issuer: self.issuer(),
            key: key.to_owned(),
            kind: event.to_owned(),
            action,
            installation: installation.map(|id| id.to_string()),
            event: crate::assets::event_of(event, &payload),
            digest: codec::sha256_hex(body),
        })
    }
}
