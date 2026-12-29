//! Owners with selected repositories whose finished scans published an
//! inventory, for what is judged of them afterwards. Every row is synthetic.

use std::collections::BTreeMap;

use nv_authority::connection::{ConnectionState, issuer_id};
use nv_authority_pg::advisories::{Covers, EVERY, Feed, Provenance, Snapshot, Source, Taken};
use nv_authority_pg::assets::{AssetStore, Observation, RepositoryFacts};
use serde_json::{Value, json};
use sqlx::Connection;
use sqlx::postgres::PgConnection;

use super::{ASSET_WRITES, Account, Failure, Outcome, PATIENT, Scratch, account};

pub(crate) const APP: u64 = 42;
pub(crate) const CORRELATION: &str = "test:advisory";

pub(crate) fn fail<E: std::fmt::Debug>(error: E) -> Failure {
    format!("{error:?}").into()
}

/// A day of December 2026.
pub(crate) fn day(n: u32) -> String {
    format!("2026-12-{n:02}T00:00:00Z")
}

/// An advisory changed on that day: `name` of npm is affected from the first version, and fixed in `fixed`.
pub(crate) fn advisory(
    id: &str,
    modified: u32,
    name: &str,
    introduced: &str,
    fixed: &str,
) -> Value {
    json!({
        "id": id, "modified": day(modified), "summary": format!("Synthetic: {name}"), "aliases": [format!("CVE-{id}")],
        "database_specific": { "severity": "HIGH" },
        "affected": [{ "package": { "ecosystem": "npm", "name": name },
                       "ranges": [{ "type": "SEMVER", "events": [{ "introduced": introduced }, { "fixed": fixed }] }] }],
    })
}

/// What a feed says of itself that covers every package there is.
#[allow(clippy::unnecessary_wraps)] // as a feed has it
pub(crate) fn of_everything(made_at: &str) -> Option<Provenance> {
    let ecosystems = [
        "cargo",
        "go",
        "maven",
        "npm",
        "nuget",
        "packagist",
        "pypi",
        "rubygems",
    ];
    of_these(made_at, &ecosystems.map(|ecosystem| (ecosystem, EVERY)))
}

/// The same of one that covers these, each an ecosystem and a package's key.
#[allow(clippy::unnecessary_wraps)] // as a feed has it
pub(crate) fn of_these(made_at: &str, covers: &[(&str, &str)]) -> Option<Provenance> {
    let mut ecosystems: Vec<&str> = covers.iter().map(|(ecosystem, _)| *ecosystem).collect();
    ecosystems.sort_unstable();
    ecosystems.dedup();
    let all = Covers {
        complete: true,
        shares: 0,
    };
    let covers = covers.iter().map(|(ecosystem, name)| {
        let package = ((*ecosystem).to_owned(), (*name).to_owned());
        (package, all)
    });
    let snapshots = ecosystems.iter().map(|ecosystem| Snapshot {
        ecosystem: (*ecosystem).to_owned(),
        as_of: made_at.to_owned(),
        sha256: format!("{:0>64}", ecosystem.len()),
        bytes: 1,
        records: 1,
        left_out: 0,
        index: Some("1".repeat(64)),
        complete: true,
        absent: 0,
    });
    Some(Provenance {
        made_at: made_at.to_owned(),
        list: None,
        cut: None,
        sources: vec![Source {
            id: "synthetic".to_owned(),
            snapshots: snapshots.collect(),
            covers: covers.collect(),
            advisories: Vec::new(),
            lacks: BTreeMap::new(),
        }],
    })
}

/// The same, as the word of another source.
#[allow(dead_code)] // not every program that has this world has two sources
pub(crate) fn by(source: &str, mut from: Provenance) -> Provenance {
    for one in &mut from.sources {
        source.clone_into(&mut one.id);
    }
    from
}

/// What an inventory states: a package's name, its version, and how that is known.
pub(crate) type States<'a> = (&'a str, &'a str, &'a str);

/// The coverage of a scan that read everything, inventoried every manifest, and
/// listed what the repository waives, as every scan does since NX-9.
pub(crate) fn whole_coverage() -> Value {
    json!({ "complete": true, "treeTruncated": false, "inventoryComplete": true, "limits": [], "waived": "listed" })
}

pub(crate) struct World {
    pub(crate) scratch: Scratch,
    pub(crate) store: AssetStore,
    pub(crate) owner: PgConnection,
}

impl World {
    pub(crate) async fn new() -> Result<Self, Failure> {
        let mut scratch = Scratch::new().await?;
        let address = scratch.role(&ASSET_WRITES).await?;
        let store = AssetStore::connect_lazy_in(&address, "public", PATIENT).map_err(fail)?;
        store.verify_role().await.map_err(fail)?;
        store
            .register_issuer(APP, "nebulavisory-dev")
            .await
            .map_err(fail)?;
        let owner = scratch.owner().await?;
        Ok(Self {
            scratch,
            store,
            owner,
        })
    }

    pub(crate) async fn end(self) -> Outcome {
        self.owner.close().await?;
        self.scratch.drop().await
    }

    /// Hands in a feed as an operator does: its advisories are those of its
    /// source, where it names one, and what covers packages by their names was
    /// made for a list of what is named here by now.
    pub(crate) async fn hand_in(&self, mut feed: Feed) -> Result<Taken, Failure> {
        if let Some(from) = &mut feed.provenance {
            let mut covers = from.sources.iter().flat_map(|one| one.covers.keys());
            if from.list.is_none() && covers.any(|(_, name)| name != EVERY) {
                from.list = Some(self.store.packages(50_000).await.map_err(fail)?.list);
            }
            if let Some(first) = from.sources.first_mut() {
                first.advisories.append(&mut feed.advisories);
            }
        }
        self.store.take_feed(feed).await.map_err(fail)
    }

    /// An owner of their own, and as many repositories of theirs, selected.
    pub(crate) async fn owner_of(
        &mut self,
        installation: u64,
        repositories: u64,
    ) -> Result<(Account, Vec<String>), Failure> {
        let who = account(&mut self.owner).await?;
        let (p, w) = (&who.principal, &who.workspace);
        let seen = Observation {
            installation_id: installation,
            account_id: 900_u64.saturating_add(installation),
            account_login: format!("octo-{installation}"),
            account_kind: "user",
            repository_selection: "selected",
            permissions: r#"{"contents": "read", "metadata": "read"}"#.to_owned(),
            state: ConnectionState::Verified,
            reason: "verified",
            provider_user: None,
            repositories: Some(
                (1..=repositories)
                    .map(|n| RepositoryFacts {
                        provider_repository_id: installation.saturating_mul(100).saturating_add(n),
                        full_name: format!("octo-{installation}/repo-{n}"),
                        default_branch: "main".to_owned(),
                        private: true,
                    })
                    .collect(),
            ),
            source: "connect",
        };
        let issuer = issuer_id(APP);
        self.store
            .bind(p, w, &issuer, None, seen, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let mut listed = self
            .store
            .overview(p, w)
            .await
            .map_err(fail)?
            .map_err(fail)?
            .repositories;
        listed.sort_by(|one, other| one.full_name.cmp(&other.full_name));
        let assets: Vec<String> = listed.into_iter().map(|one| one.asset_id).collect();
        for asset in &assets {
            self.store
                .select(p, w, asset, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
        }
        Ok((who, assets))
    }

    /// A scan of the asset, finished on that day, and the inventory it published, with every manifest in it or not.
    pub(crate) async fn scan(
        &mut self,
        who: &Account,
        asset: &str,
        n: u32,
        whole: bool,
        states: &[States<'_>],
    ) -> Outcome {
        let mut coverage = whole_coverage();
        if let Some(said) = coverage.get_mut("inventoryComplete") {
            *said = whole.into();
        }
        self.scan_saying(who, asset, n, &coverage, Some(states.len()), states)
            .await
    }

    /// The same, saying this of its coverage and that it listed so many packages, or publishing no inventory.
    pub(crate) async fn scan_saying(
        &mut self,
        who: &Account,
        asset: &str,
        n: u32,
        coverage: &Value,
        listed: Option<usize>,
        states: &[States<'_>],
    ) -> Outcome {
        let (names, versions): (Vec<&str>, Vec<&str>) = states
            .iter()
            .map(|(name, version, _)| (*name, *version))
            .unzip();
        let sources: Vec<&str> = states.iter().map(|(_, _, source)| *source).collect();
        sqlx::query(
            "WITH s AS (
               INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine,
                                         engine_version, ruleset, state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds,
                                         requested_at, started_at, claimed_at, finished_at, coverage, finding_count)
               SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, $2::uuid, 'advisory-' || $3 || '-' || left($1, 8), $4, 'uranus',
                      '3.0.0', 'test', 'succeeded', 'published', 'finished', 1, 3, 10, 1000, 60, $5::timestamptz, $5::timestamptz, $5::timestamptz,
                      $5::timestamptz, $6::jsonb, 0
                 FROM nv_asset_grants g WHERE g.asset_id = $1::uuid AND g.state = 'verified'
               RETURNING scan_id, workspace_id),
             told AS (
               UPDATE nv_asset_repositories SET head_branch = default_branch, head_sha = $4, head_checked_at = $5::timestamptz WHERE asset_id = $1::uuid),
             i AS (
               INSERT INTO nv_code_scan_inventories(scan_id, workspace_id, attempt, listed, kept)
               SELECT scan_id, workspace_id, 1, $10, cardinality($7::text[]) FROM s WHERE $10::int IS NOT NULL RETURNING scan_id)
             INSERT INTO nv_code_scan_components(scan_id, workspace_id, attempt, ordinal, ecosystem, name, version, source, direct, dev, path)
             SELECT s.scan_id, s.workspace_id, 1, c.place - 1, 'npm', c.name, c.version, c.source, true, false, 'package-lock.json'
               FROM s JOIN i USING (scan_id), unnest($7::text[], $8::text[], $9::text[]) WITH ORDINALITY AS c(name, version, source, place)",
        )
        .bind(asset)
        .bind(&who.principal)
        .bind(i32::try_from(n)?)
        .bind(format!("{n:040x}"))
        .bind(day(n))
        .bind(coverage.to_string())
        .bind(names)
        .bind(versions)
        .bind(sources)
        .bind(listed.map(i32::try_from).transpose()?)
        .execute(&mut self.owner)
        .await?;
        Ok(())
    }
}
