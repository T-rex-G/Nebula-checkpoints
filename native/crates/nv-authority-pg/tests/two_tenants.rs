//! What a workspace can learn of another by the feed of advisories (NX-9,
//! ADR-125 and ADR-129): nothing, against PostgreSQL.
//!
//! A feed is made for the packages that somebody here names. So each scenario
//! is lived through twice, in two worlds that differ only in what another
//! workspace has, and everything that the first workspace is told has to be the
//! same, word for word, but for the ids and the times of now.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::time::Duration;

use nv_authority::connection::{ConnectionState, issuer_id};
use nv_authority::site::Class;
use nv_authority_pg::Limits;
use nv_authority_pg::activity::{Cursor, Page};
use nv_authority_pg::advisories::{Feed, MOST_NAMED, Taken};
use nv_authority_pg::assets::{AssetStore, Observation};
use nv_authority_pg::dependencies::Quotas;
use nv_authority_pg::investigation::Start;
use nv_authority_pg::period::Days;
use nv_manifests::advisory::Advisory;
use serde::Serialize;

mod common;

use common::lived::{Lived, PRIVATE, WEAK, advisory, and_of_others, apart, plain};
use common::scanned::{APP, CORRELATION, States, fail};
use common::{ASSET_WRITES, Account, Failure, Outcome, PATIENT, role_name};

const QUOTAS: Quotas = Quotas {
    osv_query: 1,
    licence: 1,
    registry: 1,
};

fn shown<T: Serialize, E: std::fmt::Debug>(read: Result<T, E>) -> Result<String, Failure> {
    Ok(match read {
        Ok(read) => plain(&serde_json::to_string_pretty(&read)?),
        Err(refused) => format!("refused: {refused:?}"),
    })
}

impl Lived {
    /// Takes a file of the operator's own, which does not say where it is from.
    async fn says(&mut self, records: &[serde_json::Value]) -> Outcome {
        self.feeds = self.feeds.saturating_add(1);
        let read = records
            .iter()
            .map(|record| Some((Advisory::read(record)?, record.to_string())));
        let feed = Feed {
            name: "The operator's own".to_owned(),
            as_of: self.ago(60_u32.saturating_sub(self.feeds)).await?,
            provenance: None,
            digest: format!("{:064x}", self.feeds),
            advisories: read.collect::<Option<_>>().ok_or("advisories")?,
        };
        let taken = self.world.hand_in(feed).await?;
        assert!(matches!(taken, Taken::New { .. }), "{taken:?}");
        self.settle().await
    }

    /// Everything that the workspace is told, by the page that tells it.
    async fn told(&self) -> Result<BTreeMap<String, String>, Failure> {
        let (p, w, asset) = (&self.who.principal, &self.who.workspace, &self.asset);
        let store = &self.world.store;
        let mut all = BTreeMap::new();
        let read = store
            .dependencies(p, w, asset, QUOTAS)
            .await
            .map_err(fail)?;
        all.insert("dependencies".to_owned(), shown(read)?);
        let read = store.findings(p, w, None).await.map_err(fail)?;
        all.insert("findings".to_owned(), shown(read)?);
        for of in [None, Some(asset.as_str())] {
            let read = store.assurance(p, w, of).await.map_err(fail)?;
            all.insert(format!("assurance of {}", of.is_some()), shown(read)?);
            let read = store.posture(p, w, of, 30).await.map_err(fail)?;
            all.insert(format!("posture of {}", of.is_some()), shown(read)?);
            let days = Days::read(None, None, None).ok_or("the usual days")?;
            let read = store.trends(p, w, &days, [of, None]).await.map_err(fail)?;
            all.insert(format!("trends of {}", of.is_some()), shown(read)?);
            let by_text = Page {
                asset_id: of.map(str::to_owned),
                text: Some("acme".to_owned()),
                ..Page::default()
            };
            for page in [Page::default(), by_text] {
                let read = store.activity_days(p, w, &days, page.clone()).await;
                let text = page.text.is_some();
                let what = format!("activity by day of {}, by text {text}", of.is_some());
                all.insert(what, shown(read.map_err(fail)?)?);
            }
            for id in [WEAK, &format!("CVE-{WEAK}"), "GHSA-of-nobody"] {
                let start = Start::Advisory { id, asset: of };
                let read = store.investigation(p, w, start).await.map_err(fail)?;
                all.insert(format!("{id} of {}", of.is_some()), shown(read)?);
            }
        }
        let read = store.activity(p, w).await.map_err(fail)?;
        all.insert("activity".to_owned(), shown(read)?);
        let read = store.overview(p, w).await.map_err(fail)?;
        all.insert("overview".to_owned(), shown(read)?);
        let read = store.scans(p, w, asset).await.map_err(fail)?;
        all.insert("scans".to_owned(), shown(read)?);
        let read = store.relationships(p, w, asset).await.map_err(fail)?;
        all.insert("relationships".to_owned(), shown(read)?);
        let read = store.tree_changes(p, w, asset, None).await.map_err(fail)?;
        all.insert("changes".to_owned(), shown(read)?);
        self.told_of_one(&mut all).await?;
        Ok(all)
    }

    /// The same of what is asked about one scan, one repository or one site, and
    /// of the activity as it is asked for word by word and followed.
    async fn told_of_one(&self, all: &mut BTreeMap<String, String>) -> Outcome {
        let (p, w, asset) = (&self.who.principal, &self.who.workspace, &self.asset);
        let store = &self.world.store;
        let scans = store
            .scans(p, w, asset)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let scan = scans.first().map_or(asset, |one| &one.scan_id);
        let read = store.scan(p, w, scan).await.map_err(fail)?;
        all.insert("one scan".to_owned(), shown(read)?);
        let read = store.findings(p, w, Some(asset)).await.map_err(fail)?;
        all.insert("findings of one".to_owned(), shown(read)?);
        let read = store
            .decisions(p, w, asset, &"f".repeat(64))
            .await
            .map_err(fail)?;
        all.insert("what was decided".to_owned(), shown(read)?);
        let read = store.recent_head(p, w, asset).await.map_err(fail)?;
        all.insert("where the branch is".to_owned(), shown(read)?);
        let read = store.watches(p, w).await.map_err(fail)?;
        all.insert("watches".to_owned(), shown(read)?);
        let read = store.watch_events(p, w, asset).await.map_err(fail)?;
        all.insert("what a watch learned".to_owned(), shown(read)?);
        let read = store.sites(p, w).await.map_err(fail)?;
        all.insert("sites".to_owned(), shown(read)?);
        let history = store.site_history(p, w, asset, Class::TlsCertificate, None, None);
        all.insert(
            "a site's history".to_owned(),
            shown(history.await.map_err(fail)?)?,
        );
        let of_one = Page {
            limit: Some(3),
            stage: Some("assurance".to_owned()),
            asset_id: Some(asset.clone()),
            ..Page::default()
        };
        let read = store.activity_page(p, w, of_one).await.map_err(fail)?;
        all.insert("activity by a word".to_owned(), shown(read)?);
        let from = Cursor {
            micros: 0,
            event_id: "00000000-0000-0000-0000-000000000000".to_owned(),
        };
        let read = store.activity_since(p, w, from).await.map_err(fail)?;
        all.insert("activity from the first on".to_owned(), shown(read)?);
        Ok(())
    }

    /// What is answered to who hands in a record that is not taken, since it is of
    /// tomorrow: by itself, and in the envelope that the builder of this
    /// repository signed. Everything else is looked at before that is said.
    async fn told_of_a_record(&mut self) -> Result<BTreeMap<String, String>, Failure> {
        let (who, asset) = (self.who.clone(), self.asset.clone());
        let built = std::mem::take(&mut self.built);
        let tomorrow = "SELECT to_char(now() + interval '1 day', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')";
        let tomorrow = sqlx::query_scalar(tomorrow);
        self.built = tomorrow.fetch_one(&mut self.world.owner).await?;
        let signed = self.sign((&who, &asset), "our-parser").await?;
        let stated = self.build("our-parser").await;
        self.built = built;
        Ok(BTreeMap::from([
            ("a signed record".to_owned(), format!("{signed:?}")),
            ("a stated record".to_owned(), format!("{stated:?}")),
        ]))
    }

    /// Has the connection that everything comes by verified once more, and ends it.
    async fn renews_and_disconnects(&self) -> Outcome {
        let (p, w) = (&self.who.principal, &self.who.workspace);
        let store = &self.world.store;
        let facts = store.connection_for_asset(p, w, &self.asset).await;
        let facts = facts.map_err(fail)?.map_err(fail)?;
        let seen = Observation {
            installation_id: facts.installation_id,
            account_id: facts.account_id,
            account_login: "octo-again".to_owned(),
            account_kind: "user",
            repository_selection: "selected",
            permissions: r#"{"contents": "read", "metadata": "read"}"#.to_owned(),
            state: ConnectionState::Verified,
            reason: "verified",
            provider_user: None,
            repositories: None,
            source: "verify",
        };
        let (id, issuer) = (&facts.connection_id, issuer_id(APP));
        let renewed =
            store.record_verification(Some((p, w)), id, facts.revision, &issuer, seen, CORRELATION);
        renewed.await.map_err(fail)?.map_err(fail)?;
        let ended = store.disconnect(p, w, id, CORRELATION).await;
        ended.map_err(fail)?.map_err(fail)
    }

    /// Each signed record of the other workspaces is there so many times more,
    /// with its parts, its claims, and what those rest on.
    async fn of_others_more(&mut self, times: i32) -> Outcome {
        let more = "CROSS JOIN generate_series(1, $2::int) k WHERE r.workspace_id <> $1::uuid AND r.envelope IS NOT NULL";
        let id = |of: &str| format!("md5({of}::text || ' ' || k)::uuid");
        let (record, claim) = (id("r.record_id"), id("o.claim_id"));
        for one in [
            format!("INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, policy_id, policy_version, observed_at, submitted_by, document, envelope)
                     SELECT {record}, r.workspace_id, r.asset_id, encode(sha256(convert_to(r.digest || ' ' || k, 'UTF8')), 'hex'), r.name, r.revision, r.policy_id, r.policy_version,
                            r.observed_at - k * interval '1 minute', r.submitted_by, r.document, r.envelope FROM nv_assurance_records r {more} ON CONFLICT DO NOTHING"),
            format!("INSERT INTO nv_assurance_components(record_id, workspace_id, asset_id, layer, kind, name, version, found_in)
                     SELECT {record}, o.workspace_id, o.asset_id, o.layer, o.kind, o.name, o.version, o.found_in FROM nv_assurance_components o JOIN nv_assurance_records r USING (record_id) {more}"),
            format!("INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, observed_at, fresh_until, signed)
                     SELECT {claim}, o.workspace_id, o.asset_id, o.key, o.title, o.scope, o.outcome, {record}, o.revision, o.engine, o.observed_at - k * interval '1 minute', o.fresh_until, true
                       FROM nv_assurance_claims o JOIN nv_assurance_records r USING (record_id) {more}"),
            format!("INSERT INTO nv_assurance_needs(claim_id, workspace_id, record_id, layer, kind, name)
                     SELECT {claim}, o.workspace_id, {record}, o.layer, o.kind, o.name FROM nv_assurance_needs o JOIN nv_assurance_records r USING (record_id) {more}"),
            format!("INSERT INTO nv_assurance_signatures(record_id, key_id, workspace_id, asset_id, signer, sig, received_at)
                     SELECT {record}, o.key_id, o.workspace_id, o.asset_id, o.signer, o.sig, o.received_at FROM nv_assurance_signatures o JOIN nv_assurance_records r USING (record_id) {more}"),
            format!("INSERT INTO nv_assurance_signature_standings(record_id, key_id, workspace_id, standing, since)
                     SELECT {record}, o.key_id, o.workspace_id, o.standing, o.since FROM nv_assurance_signature_standings o JOIN nv_assurance_records r USING (record_id) {more}"),
        ] {
            let one = sqlx::query(sqlx::AssertSqlSafe(one));
            let one = one.bind(&self.who.workspace).bind(times);
            one.execute(&mut self.world.owner).await?;
        }
        Ok(())
    }

    /// Reads by a store of its own from here on, which has one connection.
    async fn read_alone(&mut self) -> Result<String, Failure> {
        let address = self.world.scratch.role(&ASSET_WRITES).await?;
        let alone = Limits {
            max_connections: 1,
            ..PATIENT
        };
        let store = AssetStore::connect_lazy_in(&address, "public", alone);
        self.world.store = store.map_err(fail)?;
        role_name(&address)
    }

    /// How much was read of each table: rows by going through it from its
    /// beginning, and entries of its indexes. What a connection read is counted
    /// once it is gone.
    async fn read_so_far(&mut self) -> Result<BTreeMap<String, [i64; 2]>, Failure> {
        let open = "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()";
        for _ in 0..100 {
            let owner = &mut self.world.owner;
            let open: i64 = sqlx::query_scalar(open).fetch_one(owner).await?;
            if open == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // What this connection read itself is counted at the end of a statement, and else only some time later.
        for one in [
            "SELECT pg_stat_force_next_flush()",
            "SELECT pg_stat_clear_snapshot()",
        ] {
            sqlx::raw_sql(one).execute(&mut self.world.owner).await?;
        }
        let read = "SELECT s.relname::text, s.seq_tup_read::int8,
                           (SELECT COALESCE(sum(i.idx_tup_read), 0)::int8 FROM pg_stat_user_indexes i WHERE i.relid = s.relid) FROM pg_stat_user_tables s";
        let read: Vec<(String, i64, i64)> = sqlx::query_as(read)
            .fetch_all(&mut self.world.owner)
            .await?;
        let read = read.into_iter();
        Ok(read
            .map(|(table, rows, found)| (table, [rows, found]))
            .collect())
    }

    /// How much an investigation of this advisory reads of the results, of what
    /// made them doubtful, and of how they stand: by a store of its own, which
    /// plans each statement anew, by what the tables hold now.
    async fn read_of_results(&mut self, id: &str) -> Result<BTreeMap<String, [i64; 2]>, Failure> {
        sqlx::raw_sql("VACUUM ANALYZE")
            .execute(&mut self.world.owner)
            .await?;
        self.read_alone().await?;
        let before = self.read_so_far().await?;
        let (p, w) = (&self.who.principal, &self.who.workspace);
        let start = Start::Advisory { id, asset: None };
        let told = self.world.store.investigation(p, w, start).await;
        let told = told.map_err(fail)?.map_err(fail)?;
        assert!(
            told.nodes.iter().any(|node| node.kind == "claim"),
            "it is followed to a result"
        );
        self.read_alone().await?;
        let mut read = since(&self.read_so_far().await?, &before);
        let of = [
            "nv_assurance_claims",
            "nv_assurance_doubts",
            "nv_assurance_standings",
        ];
        read.retain(|table, _| of.contains(&table.as_str()));
        assert_eq!(read.len(), of.len(), "each of them is counted");
        assert!(read.values().flatten().sum::<i64>() > 0, "{read:?}");
        Ok(read)
    }
}

/// A row for each scan or repository there is, those of the one that asks among
/// them, in each table that `beside` leaves empty and whose policy runs its
/// function for every row; and in those of what is followed, whose pages go on
/// from there to such a table.
const OF_EVERY_KIND: &str = "INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
       SELECT scan_id, workspace_id, 'every/package.json', 'blob', repeat('c', 40), 1 FROM nv_code_scans;
     INSERT INTO nv_code_scan_manifests(scan_id, workspace_id, attempt, path, blob_sha, names, versions)
       SELECT scan_id, workspace_id, 1, 'every/package.json', repeat('c', 40), '{}', '{}' FROM nv_code_scans;
     INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict, title, why, fix)
       SELECT scan_id, workspace_id, 'f-every', asset_id, commit_sha, engine_version, ruleset, 'DEP-001', 'dependencies', 'serious', 'confirmed', 'Synthetic', '', '' FROM nv_code_scans;
     INSERT INTO nv_code_scan_finding_advisories(scan_id, workspace_id, finding_id, advisory_id) SELECT scan_id, workspace_id, 'f-every', 'GHSA-of-every' FROM nv_code_scans;
     INSERT INTO nv_code_scan_lookups(lookup_id, scan_id, workspace_id, attempt, kind, source, request_key, subjects, status, from_cache, fetched_at, http_status, body_sha256)
       SELECT gen_random_uuid(), scan_id, workspace_id, 1, 'licence', 'deps_dev', encode(sha256(convert_to(scan_id::text, 'UTF8')), 'hex'), ARRAY['npm/our-parser@1.0.0'], 'checked', false, now(), 200,
              repeat('d', 64) FROM nv_code_scans;
     INSERT INTO nv_dependency_lookup_cache(workspace_id, source, request_key, fetched_at, expires_at, http_status, body, body_sha256)
       SELECT workspace_id, source, request_key, fetched_at, now() + interval '1 hour', 200, '{}', body_sha256 FROM nv_code_scan_lookups WHERE subjects = ARRAY['npm/our-parser@1.0.0'];
     INSERT INTO nv_code_finding_decisions(decision_id, workspace_id, asset_id, finding_id, disposition, reason, decided_by, idempotency_key)
       SELECT gen_random_uuid(), workspace_id, asset_id, 'f-every', 'false_positive', 'Synthetic', principal_id, 'every-' || asset_id FROM nv_asset_repositories JOIN nv_account_workspace_members USING (workspace_id);
     INSERT INTO nv_asset_dependency_consents(consent_id, workspace_id, asset_id, sources, registry, decided_by)
       SELECT gen_random_uuid(), workspace_id, asset_id, '{}', false, principal_id FROM nv_asset_repositories JOIN nv_account_workspace_members USING (workspace_id);
     INSERT INTO nv_asset_watches(watch_id, workspace_id, asset_id, approved_by, on_push, expires_at)
       SELECT gen_random_uuid(), workspace_id, asset_id, principal_id, true, now() + interval '30 days' FROM nv_asset_repositories JOIN nv_account_workspace_members USING (workspace_id);
     INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source, kind, branch, after_sha, state)
       SELECT gen_random_uuid(), 1, w.workspace_id, w.asset_id, w.watch_id, g.authority_id, g.epoch, g.proof_issuer, 'look', 'branch_moved', 'main', repeat('b', 40), 'pending' FROM nv_asset_watches w JOIN nv_asset_grants g USING (asset_id);
     INSERT INTO nv_asset_sites(asset_id, workspace_id, kind, target, state, registered_by)
       SELECT gen_random_uuid(), workspace_id, 'host', 'every-' || substr(workspace_id::text, 1, 8) || '.example.test', 'pending', principal_id FROM nv_account_workspace_members;
     INSERT INTO nv_asset_site_policies(policy_id, workspace_id, asset_id, classes, interval_seconds, daily_budget, approved_by, expires_at)
       SELECT gen_random_uuid(), workspace_id, asset_id, ARRAY['tls_certificate'], 86400, 1, registered_by, now() + interval '30 days' FROM nv_asset_sites;
     INSERT INTO nv_asset_site_suspensions(workspace_id, target, reason) SELECT workspace_id, target, 'Synthetic' FROM nv_asset_sites;
     INSERT INTO nv_asset_connect_states(state_digest, flow, issuer_id, principal_id, workspace_id, session_binding, expires_at)
       SELECT encode(sha256(convert_to(workspace_id::text, 'UTF8')), 'hex'), 'install', (SELECT issuer_id FROM nv_asset_issuers LIMIT 1), principal_id, workspace_id, repeat('e', 64), now() + interval '9 minutes'
         FROM nv_account_workspace_members";

/// A workspace beside another that uses so many packages with an advisory of
/// each, and so many more that have two repositories each, and of each of these
/// so many builds that somebody signed. The one that asks has one as well.
async fn beside(packages: usize, workspaces: u64, builds: i32) -> Result<Lived, Failure> {
    let theirs: Vec<String> = (0..packages)
        .map(|n| format!("acme-private-{n:04}"))
        .collect();
    let names: Vec<&str> = theirs.iter().map(String::as_str).collect();
    let mut lived = Lived::new(&names).await?;
    lived.built = lived.ago(90).await?;
    let mut others: Vec<(Account, String)> = Vec::new();
    for nth in 0..workspaces {
        let (who, assets) = lived.world.owner_of(nth.saturating_add(3), 2).await?;
        for asset in assets {
            let states: [States<'_>; 1] = [("lodash", "4.17.20", "lock")];
            lived.world.scan(&who, &asset, 1, true, &states).await?;
            others.push((who.clone(), asset));
        }
    }
    let (who, asset) = (lived.who.clone(), lived.asset.clone());
    others.push((who, asset));
    let every: Vec<&str> = others.iter().map(|one| one.1.as_str()).collect();
    lived.trust(&every).await?;
    for (who, asset) in &others {
        lived
            .sign((who, asset), "our-parser")
            .await?
            .map_err(fail)?;
    }
    lived.of_others_more(builds.saturating_sub(1)).await?;
    let of = |id: &str, name: &str| {
        advisory(id, 1, "Synthetic: of a package", "HIGH", &[(name, "2.0.0")])
    };
    let mut archive = vec![of(WEAK, "our-parser")];
    let each = names.iter().enumerate();
    archive.extend(each.map(|(n, name)| of(&format!("GHSA-theirs-{n:04}"), name)));
    lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
    lived.build("our-parser").await?;
    lived.import(&archive).await?;
    sqlx::raw_sql("VACUUM ANALYZE")
        .execute(&mut lived.world.owner)
        .await?;
    Ok(lived)
}

/// What the pages of an owner read of each table, and then what is read where a
/// record is handed in, beside so many packages and workspaces of others.
async fn read_for_the_pages(
    packages: usize,
    workspaces: u64,
) -> Result<[BTreeMap<String, [i64; 2]>; 2], Failure> {
    let mut lived = beside(packages, workspaces, 10).await?;
    // The store that judged is let go of, and what it read is counted before anything is asked.
    lived.read_alone().await?;
    let before = lived.read_so_far().await?;
    let pages = lived.told().await?;
    assert!(pages.values().any(|one| one.contains(WEAK)));
    let signed = |one: &String| one.contains("\"signer\": \"Builder ");
    assert!(pages.values().any(signed), "whose word it is is told");
    lived.read_alone().await?;
    let between = lived.read_so_far().await?;
    let answered = lived.told_of_a_record().await?;
    assert!(
        answered.values().all(|one| one.contains("RecordAhead")),
        "{answered:?}"
    );
    lived.read_alone().await?;
    let after = lived.read_so_far().await?;
    lived.world.end().await?;
    Ok([since(&between, &before), since(&after, &between)])
}

/// What was read of each table between two counts.
fn since(
    now: &BTreeMap<String, [i64; 2]>,
    then: &BTreeMap<String, [i64; 2]>,
) -> BTreeMap<String, [i64; 2]> {
    let read = now.iter().map(|(table, [rows, found])| {
        let [rows_then, found_then] = then.get(table).copied().unwrap_or_default();
        let read = [
            rows.saturating_sub(rows_then),
            found.saturating_sub(found_then),
        ];
        (table.clone(), read)
    });
    read.collect()
}

/// Both worlds, and what may be told in each: the same.
struct Both([Lived; 2]);

impl Both {
    /// In the first the other workspace uses the private package, the runtime,
    /// and a package of `PyPI`. So the feed has another source there, another
    /// ecosystem, and the date of an archive that stood still.
    async fn new() -> Result<Self, Failure> {
        let theirs = [PRIVATE, "node"];
        let mut both = Self::of([&theirs, &["left-pad", "right-pad", "third-pad"]]).await?;
        let [with, _] = &mut both.0;
        with.beside = and_of_others;
        let own = "UPDATE nv_code_scan_components SET ecosystem = 'pypi', name = 'acme-billing' WHERE name = 'node'";
        let once_more = "INSERT INTO nv_code_scan_components(scan_id, workspace_id, attempt, ordinal, ecosystem, name, version, source, direct, dev, path)
                         SELECT scan_id, workspace_id, attempt, ordinal + 100, ecosystem, 'npm-node', version, source, direct, dev, path
                           FROM nv_code_scan_components WHERE name = 'node'";
        let of_npm = "UPDATE nv_code_scan_components SET name = 'node' WHERE name = 'npm-node'";
        for one in [once_more, own, of_npm] {
            sqlx::query(one).execute(&mut with.world.owner).await?;
        }
        // And a build of its own that its builder signed, whom the operator names there alone.
        let (other, theirs) = with.other.clone();
        let ours = with.asset.clone();
        with.trust(&[&ours, &theirs]).await?;
        with.sign((&other, &theirs), PRIVATE).await?.map_err(fail)?;
        let [_, without] = &mut both.0;
        let ours = without.asset.clone();
        without.trust(&[&ours]).await?;
        Ok(both)
    }

    /// Both, where the other workspace uses these packages of npm in each.
    async fn of([with, without]: [&[&str]; 2]) -> Result<Self, Failure> {
        let [mut with, mut without] = [Lived::new(with).await?, Lived::new(without).await?];
        with.built = with.ago(90).await?;
        without.built.clone_from(&with.built);
        Ok(Self([with, without]))
    }

    async fn agree(&self, when: &str) -> Outcome {
        let [with, without] = &self.0;
        let (with, without) = (with.told().await?, without.told().await?);
        let mut told = Vec::new();
        for (page, one) in &with {
            let other = without.get(page).map_or("", String::as_str);
            told.extend(apart(one, other).map(|line| format!("{page} {line}")));
        }
        assert_eq!(told, Vec::<String>::new(), "{when}");
        Ok(())
    }

    /// And what is answered to who hands in a record, in each.
    async fn answer(&mut self, when: &str) -> Outcome {
        let [with, without] = &mut self.0;
        let (with, without) = (
            with.told_of_a_record().await?,
            without.told_of_a_record().await?,
        );
        assert_eq!(with, without, "{when}");
        Ok(())
    }

    async fn end(self) -> Outcome {
        let [with, without] = self.0;
        with.world.end().await?;
        without.world.end().await
    }
}

/// A name that is guessed after the feed was made is as unknown as any other,
/// whether or not somebody else had it named by then: in an inventory, and in a
/// record of a build. And so is an advisory about it.
#[tokio::test]
async fn a_guessed_package_is_as_unknown_as_any_other() -> Outcome {
    let archive = [
        advisory(
            WEAK,
            1,
            "Synthetic: the billing core",
            "CRITICAL",
            &[(PRIVATE, "2.0.0")],
        ),
        advisory(
            "GHSA-lodash0",
            1,
            "Synthetic: lodash",
            "HIGH",
            &[("lodash", "4.17.21")],
        ),
    ];
    let mut both = Both::new().await?;
    for lived in &mut both.0 {
        lived.scan(1, &[("lodash", "4.17.20", "lock")]).await?;
        lived.import(&archive).await?;
    }
    both.agree("before anything is guessed").await?;
    for lived in &mut both.0 {
        let guessed = [("lodash", "4.17.20", "lock"), (PRIVATE, "1.0.0", "lock")];
        lived.scan(2, &guessed).await?;
        lived.settle().await?;
    }
    both.agree("guessed in a lockfile").await?;
    both.end().await?;

    let mut both = Both::new().await?;
    for lived in &mut both.0 {
        lived.scan(1, &[("lodash", "4.17.20", "lock")]).await?;
        lived.import(&archive).await?;
        lived.build(PRIVATE).await?;
        lived.settle().await?;
    }
    both.agree("guessed in a record of a build").await?;
    // From the next feed on it is asked about for this workspace too, and both hear of it.
    for lived in &mut both.0 {
        lived.import(&archive).await?;
        let told = lived.told().await?;
        let assured = told.get("assurance of true").ok_or("a page")?;
        assert!(assured.contains(WEAK), "{assured}");
    }
    both.agree("asked for by its own workspace").await?;
    both.end().await
}

/// Whom the operator trusts to speak for another workspace, what was signed for
/// that, and that its key is taken back, are felt nowhere here: a result that was
/// signed for this workspace goes on standing, and nobody asks about it again.
#[tokio::test]
async fn a_builder_of_another_s_is_felt_nowhere_here() -> Outcome {
    let mut both = Both::new().await?;
    for lived in &mut both.0 {
        lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
        let (who, asset) = (lived.who.clone(), lived.asset.clone());
        lived
            .sign((&who, &asset), "our-parser")
            .await?
            .map_err(fail)?;
        lived.import(&[]).await?;
    }
    both.agree("each with a signed build of its own").await?;
    both.answer("each with a signed build of its own").await?;
    let [with, _] = &mut both.0;
    let before = with.told().await?;
    assert!(
        before
            .get("assurance of true")
            .is_some_and(|one| one.contains("\"signature\": {"))
    );
    // The operator names the other builder no more, and names it once more. Nobody has asked about anything since.
    let (ours, theirs) = (with.asset.clone(), with.other.1.clone());
    for named in [&[&*ours][..], &[&*ours, &*theirs][..]] {
        with.trust(named).await?;
        assert_eq!(with.told().await?, before);
        let due = with
            .world
            .store
            .to_review(Vec::new(), 100)
            .await
            .map_err(fail)?;
        assert!(!due.contains(&ours), "{due:?}");
        let review = with.world.store.review(&theirs, CORRELATION).await;
        review.map_err(fail)?;
    }
    both.agree("after the operator's file changed for the other")
        .await?;
    both.end().await
}

/// An advisory that named a package of this workspace once, and names one of
/// another workspace alone since: what was told stays, in the words it was told
/// in, and that the feed still has it is not told, nor what became of it.
#[tokio::test]
async fn an_advisory_corrected_to_name_another_s_package_is_over_here() -> Outcome {
    let mut both = Both::new().await?;
    let ours = [("our-parser", "1.0.0", "lock")];
    let first = advisory(
        WEAK,
        1,
        "Synthetic: of the parser",
        "MODERATE",
        &[("our-parser", "2.0.0")],
    );
    for lived in &mut both.0 {
        lived.scan(1, &ours).await?;
        lived.build("our-parser").await?;
        lived.import(std::slice::from_ref(&first)).await?;
        let told = lived.told().await?;
        let known = told.get("dependencies").ok_or("a page")?;
        assert!(known.contains("Synthetic: of the parser"), "{known}");
    }
    both.agree("while it names ours").await?;

    let corrected = advisory(
        WEAK,
        2,
        "Synthetic: of the billing core after all",
        "CRITICAL",
        &[(PRIVATE, "3.0.0")],
    );
    for lived in &mut both.0 {
        lived.import(std::slice::from_ref(&corrected)).await?;
    }
    both.agree("corrected to name another's").await?;

    let mut withdrawn = corrected;
    if let Some(fields) = withdrawn.as_object_mut() {
        fields.insert("withdrawn".to_owned(), "2020-01-03T00:00:00Z".into());
        fields.insert("modified".to_owned(), "2020-01-03T00:00:00Z".into());
    }
    for lived in &mut both.0 {
        lived.import(std::slice::from_ref(&withdrawn)).await?;
    }
    both.agree("and then withdrawn").await?;

    // What was told before is in the words of then, and nothing of it is of the other workspace.
    for lived in &both.0 {
        for (page, one) in lived.told().await? {
            assert!(!one.contains("billing"), "{page}: {one}");
        }
    }
    // The access ends, and what is told of the repository is of before that.
    for lived in &both.0 {
        lived.give_up().await?;
    }
    both.agree("with no access any more").await?;
    both.end().await
}

/// A file of the operator's own is their word to everybody, and a source's text
/// of the same record is in the feed for whoever has its package in the list. In
/// whatever order the two come, and whichever is the later text, nobody can tell
/// by it what somebody else names: not who guesses the package, nor who was told
/// of the record before it was corrected to name that package alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operators_own_file_tells_of_nobody_beside_a_source() -> Outcome {
    let text = |day: u32, says: &str, name: &str| {
        advisory(
            WEAK,
            day,
            &format!("Synthetic: {says}"),
            "HIGH",
            &[(name, "2.0.0")],
        )
    };
    let theirs: [&[&str]; 2] = [&[PRIVATE], &["left-pad"]];
    for (own_first, own_is_later) in [(true, false), (true, true), (false, false), (false, true)] {
        let when = format!("own first: {own_first}, own is later: {own_is_later}");
        let (own, of_source) = if own_is_later { (3, 2) } else { (2, 3) };
        let mut both = Both::of(theirs).await?;
        for lived in &mut both.0 {
            lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
            lived.build("our-parser").await?;
            lived
                .import(&[text(1, "of the parser", "our-parser")])
                .await?;
            for is_own in [own_first, !own_first] {
                if is_own {
                    lived.says(&[text(own, "by hand", PRIVATE)]).await?;
                } else {
                    let archive = [text(of_source, "of the source", PRIVATE)];
                    lived.import(&archive).await?;
                }
            }
        }
        both.agree(&format!("corrected, {when}")).await?;
        for lived in &mut both.0 {
            let guess = [("our-parser", "1.0.1", "lock"), (PRIVATE, "1.0.0", "lock")];
            lived.scan(2, &guess).await?;
            lived.settle().await?;
        }
        both.agree(&format!("guessed, {when}")).await?;
        for lived in &mut both.0 {
            let archive = [text(of_source, "of the source", PRIVATE)];
            lived.import(&archive).await?;
        }
        both.agree(&format!("asked for by both, {when}")).await?;
        both.end().await?;
    }
    Ok(())
}

/// A source may go back to an earlier text of a record, with its list. Whoever
/// was told the later one goes on by it where the earlier one names a package of
/// theirs. Where it names another workspace's alone, that it is in the feed says
/// that somebody has that package: so nothing is told of it.
#[tokio::test]
async fn that_a_source_went_back_to_name_another_s_package_is_told_to_nobody() -> Outcome {
    let of = |day: u32, says: &str, names: &[(&str, &str)]| {
        advisory(WEAK, day, &format!("Synthetic: {says}"), "HIGH", names)
    };
    let later = of(3, "of the parser", &[("our-parser", "2.0.0")]);
    let theirs = of(2, "of another's", &[(PRIVATE, "2.0.0")]);
    let mut both = Both::new().await?;
    for lived in &mut both.0 {
        lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
        lived.build("our-parser").await?;
        lived.import(std::slice::from_ref(&later)).await?;
        lived.import(std::slice::from_ref(&theirs)).await?;
    }
    both.agree("gone back to name another's").await?;
    // It names a package of each of the two by now, and the one of here is another than was told of.
    let one_of_each = [("our-reader", "2.0.0"), (PRIVATE, "2.0.0")];
    let of_both = of(2, "of another's", &one_of_each);
    for lived in &mut both.0 {
        let ours = ["our-parser", "our-reader"].map(|name| (name, "1.0.0", "lock"));
        lived.import(std::slice::from_ref(&later)).await?;
        lived.scan(2, &ours).await?;
        lived.import(std::slice::from_ref(&later)).await?;
        lived.import(std::slice::from_ref(&of_both)).await?;
    }
    both.agree("gone back to name one of each").await?;
    for lived in &both.0 {
        let told = lived.told().await?;
        let known = told.get("dependencies").ok_or("a page")?;
        assert!(known.contains("Synthetic: of the parser"), "{known}");
        assert!(!known.contains("of another's"), "{known}");
    }
    both.end().await
}

/// Where a list has no room for all that is named, where it ends says how much
/// that is. A package that is guessed, and that another workspace has too, is
/// counted for both: so the end is where it is if that one has another package.
#[tokio::test]
async fn where_a_list_ends_does_not_tell_that_another_has_a_package_too() -> Outcome {
    let mut both = Both::of([&[PRIVATE], &["acme-billing-corf"]]).await?;
    let ours: [States<'_>; 6] =
        ["aaa", PRIVATE, "bbb", "ccc", "ddd", "eee"].map(|name| (name, "1.0.0", "lock"));
    let archive = [advisory(
        "GHSA-lodash0",
        1,
        "Synthetic: lodash",
        "HIGH",
        &[("lodash", "4.17.21")],
    )];
    for lived in &mut both.0 {
        lived.scan(1, &ours).await?;
        lived.import_into(&archive, 6, None).await?;
        // Two of the first turn, two of the second, and one of each after: the fifth has no room.
        let uncovered =
            "SELECT uncovered FROM nv_asset_advisory_judgements WHERE asset_id = $1::uuid";
        let uncovered = sqlx::query_scalar(uncovered).bind(&lived.asset);
        let uncovered: Vec<i32> = uncovered.fetch_one(&mut lived.world.owner).await?;
        assert_eq!(uncovered, [4, 5]);
    }
    both.agree("where the list had room for six").await?;
    both.end().await
}

/// Where a feed has no room for all that is named, whether one of a workspace's
/// packages is in it depends on how much is named, and on nothing that says by
/// whom: a package that another workspace has at an earlier turn is in the feed,
/// and is no more covered here than one that nobody else has. It is so whether
/// the feed had no room for it or the list that it was made for.
#[tokio::test]
async fn that_a_package_had_room_is_not_told_for_another_s_sake() -> Outcome {
    let archive = [
        advisory(
            WEAK,
            1,
            "Synthetic: the billing core",
            "CRITICAL",
            &[(PRIVATE, "2.0.0")],
        ),
        advisory(
            "GHSA-lodash0",
            1,
            "Synthetic: lodash",
            "HIGH",
            &[("lodash", "4.17.21")],
        ),
    ];
    let mut both = Both::new().await?;
    // The names of an inventory stand in their order. So the private one is second here, and the first of the other
    // workspace, where that has it.
    let ours: [States<'_>; 3] = [
        ("aaa", "1.0.0", "lock"),
        (PRIVATE, "1.0.0", "lock"),
        ("lodash", "4.17.20", "lock"),
    ];
    for lived in &mut both.0 {
        lived.scan(1, &ours).await?;
    }
    for (most, cut) in [(MOST_NAMED, Some(2)), (3, None)] {
        for (lived, has) in both.0.iter_mut().zip([1_i64, 0]) {
            lived.import_into(&archive, most, cut).await?;
            let held = "SELECT count(*) FROM nv_advisory_packages WHERE name = $1";
            let held = sqlx::query_scalar(held).bind(PRIVATE);
            let held: i64 = held.fetch_one(&mut lived.world.owner).await?;
            assert_eq!(held, has, "the feed has it in one of the worlds");
        }
        both.agree("where there is room for the first of each")
            .await?;
    }
    for lived in &mut both.0 {
        lived.import(&archive).await?;
        let told = lived.told().await?;
        let known = told.get("dependencies").ok_or("a page")?;
        assert!(
            known.contains(WEAK),
            "with room for all it is told: {known}"
        );
    }
    both.agree("where there is room for all").await?;
    both.end().await
}

/// A page of an owner looks up what is its own, and goes through no table and no
/// index with the rows of the others: how much they have is then no part of the
/// work that an answer takes. Forty workspaces more have eighty repositories,
/// each with a scan and its results. A page that went through one of their
/// tables even once would read that many rows more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_s_pages_go_through_no_rows_of_others() -> Outcome {
    let ([few, few_in], [many, many_in]) = (
        read_for_the_pages(1, 40).await?,
        read_for_the_pages(2_000, 80).await?,
    );
    let all = |read: &[i64; 2]| read.iter().sum::<i64>();
    // Handing in a record in an envelope goes through every signer of the operator's file (ADR-127, second addendum, Limits).
    // And who is a member of what is all in one page of the disk here: to read that takes less than to look it up.
    let known = |table: &str, handed_in: bool| {
        handed_in && ["nv_provenance_signers", "nv_account_workspace_members"].contains(&table)
    };
    for (few, many, handed_in) in [(&few, &many, false), (&few_in, &many_in, true)] {
        let grown: Vec<_> = many
            .iter()
            .map(|(table, read)| (table, few.get(table).map_or(0, all), all(read)))
            .filter(|(table, few, many)| {
                many.saturating_sub(*few) >= 80 && !known(table, handed_in)
            })
            .collect();
        assert_eq!(
            grown,
            [],
            "by table, with the fewer others and the more; a record handed in: {handed_in}"
        );
    }
    // Of what is there for each repository, all pages together read less than one pass goes through.
    let of_each = ["nv_asset_advisory_judgements", "nv_assurance_reviews"];
    for table in of_each {
        let read = many.get(table).map(all).ok_or("the table is counted")?;
        assert!((1..160).contains(&read), "{table}: {read}");
    }
    Ok(())
}

/// Where a table is small, to go through all of it is planned as the shortest
/// way, and the few rows of others are gone through as well. That takes no time
/// that could be told, but where the policy of the table runs its function for
/// each: some tens of microseconds a row. So every lookup in such a table names
/// the workspace too. That is compared first, and the function is only ever
/// asked about a row of the one that asks, for a page, for a record that is
/// handed in, and where a connection is verified again or ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_s_pages_ask_about_no_row_of_others() -> Outcome {
    for (workspaces, builds) in [(0, 1), (2, 2)] {
        let mut lived = beside(1, workspaces, builds).await?;
        sqlx::raw_sql(OF_EVERY_KIND)
            .execute(&mut lived.world.owner)
            .await?;
        // A table in which the others have nothing would show no fault: so each whose policy runs the function has a row of theirs,
        // and a new one has to be given some.
        let by_function: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT p.polrelid::regclass::text FROM pg_policy p WHERE p.polcmd IN ('*', 'r') AND pg_get_expr(p.polqual, p.polrelid) LIKE '%nv_asset_scope(%'",
        )
        .fetch_all(&mut lived.world.owner)
        .await?;
        assert!(by_function.len() > 9, "{by_function:?}");
        for table in by_function {
            let theirs = format!("SELECT count(*) FROM {table} WHERE workspace_id <> $1::uuid");
            let theirs = sqlx::query_scalar(sqlx::AssertSqlSafe(theirs));
            let theirs: i64 = theirs
                .bind(&lived.who.workspace)
                .fetch_one(&mut lived.world.owner)
                .await?;
            assert!(theirs > 0, "{table}");
        }
        // Which way is the shortest is next to a tie here, and falls out one way or the other. Without a single index there is
        // one way left, through all of every table: whatever is planned elsewhere asks about no more than this does. Whoever
        // acts for nobody is the plane itself, and may read everything.
        sqlx::raw_sql(
            "UPDATE pg_index SET indisvalid = false WHERE indrelid IN (SELECT oid FROM pg_class WHERE relname LIKE 'nv\\_%');
             CREATE OR REPLACE FUNCTION nv_asset_scope(workspace uuid) RETURNS boolean LANGUAGE plpgsql STABLE AS $$ BEGIN
               IF current_setting('nv.asset_scope', true) = 'system'
                  OR EXISTS (SELECT 1 FROM nv_account_workspace_members m WHERE m.workspace_id = workspace AND m.principal_id = nv_request_principal())
               THEN RETURN true; END IF;
               RAISE EXCEPTION 'asked about a row of another workspace'; END $$",
        )
        .execute(&mut lived.world.owner)
        .await?;
        let pages = lived.told().await?;
        assert!(pages.values().any(|one| one.contains(WEAK)));
        let answered = lived.told_of_a_record().await?;
        assert!(
            answered.values().all(|one| one.contains("RecordAhead")),
            "{answered:?}"
        );
        lived.renews_and_disconnects().await?;
        lived.world.end().await?;
    }
    Ok(())
}

/// Which lookup of a statement goes first is planned by the rows of all
/// workspaces together, and so by what another one has. What an investigation
/// asks about results in doubt was planned one way beside a build that somebody
/// else had signed, and another way without it: the answer was the same, and
/// took more reading in the one world. So the order is written into those
/// statements, and as much is read in both of the results, of what made them
/// doubtful, and of how they stand. Other tables are left out: of the few rows
/// that they have here all are read where that is as short, a few more or less.
#[tokio::test]
async fn an_investigation_reads_as_much_of_results_whatever_others_have() -> Outcome {
    let mut both = Both::new().await?;
    let ours = [("our-parser", "1.0.0", "lock")];
    let of = |day, name| {
        let named = [(name, "2.0.0")];
        advisory(WEAK, day, "Synthetic: of a package", "MODERATE", &named)
    };
    let mut read = Vec::new();
    for lived in &mut both.0 {
        lived.scan(1, &ours).await?;
        lived.build("our-parser").await?;
        let (who, asset) = (lived.who.clone(), lived.asset.clone());
        let signed = lived.sign((&who, &asset), "our-parser").await?;
        signed.map_err(fail)?;
        lived.import(&[of(1, "our-parser")]).await?;
        lived.import(&[of(2, PRIVATE)]).await?;
        read.push(lived.read_of_results(WEAK).await?);
    }
    // And where the other has forty times the builds, all in doubt because of the same advisory.
    let [with, _] = &mut both.0;
    with.of_others_more(40).await?;
    let in_doubt = "INSERT INTO nv_assurance_doubts(workspace_id, advisory_id, claim_id, asset_id)
         SELECT workspace_id, $2, claim_id, asset_id FROM nv_assurance_claims WHERE workspace_id <> $1::uuid ON CONFLICT DO NOTHING";
    let in_doubt = sqlx::query(in_doubt).bind(&with.who.workspace).bind(WEAK);
    let in_doubt = in_doubt.execute(&mut with.world.owner).await?;
    assert!(in_doubt.rows_affected() > 40, "there are more of them");
    read.push(with.read_of_results(WEAK).await?);
    let [with, without, with_more] = read.as_slice() else {
        return Err("three of them".into());
    };
    assert_eq!(with, without, "with another's build and without");
    assert_eq!(with, with_more, "with one and with many");
    both.end().await
}

/// Nor is a long history of one's own gone through for its newest part: of
/// twenty thousand events a page has two hundred, and reads about as many. They
/// lie in no order and are of as many scans, as those of many repositories are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_newest_events_are_told_without_going_through_all_of_them() -> Outcome {
    let mut lived = Lived::new(&[PRIVATE]).await?;
    lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
    let made = "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, asset_id, job_id)
                SELECT gen_random_uuid(), s.workspace_id, now() - n * interval '1 minute', 'scan', 'record', 'progress', 'made', s.asset_id, gen_random_uuid()
                  FROM nv_code_scans s, generate_series(10, 20009) n WHERE s.asset_id = $1::uuid ORDER BY md5(n::text)";
    let made = sqlx::query(made).bind(&lived.asset);
    let made = made.execute(&mut lived.world.owner).await?;
    assert_eq!(made.rows_affected(), 20_000);
    sqlx::raw_sql("VACUUM ANALYZE")
        .execute(&mut lived.world.owner)
        .await?;
    lived.read_alone().await?;
    let before = lived.read_so_far().await?;
    let (p, w) = (&lived.who.principal, &lived.who.workspace);
    let newest = lived.world.store.activity(p, w).await.map_err(fail)?;
    let newest = newest.map_err(|refused| format!("{refused:?}"))?;
    assert!(newest.truncated);
    lived.read_alone().await?;
    let after = lived.read_so_far().await?;
    let of = |read: &BTreeMap<String, [i64; 2]>| {
        read.get("nv_asset_audit")
            .map_or(0, |one| one.iter().sum::<i64>())
    };
    let read = of(&after).saturating_sub(of(&before));
    let told = i64::try_from(newest.events.len())?;
    assert!((told..told + 100).contains(&read), "{told}: {read}");
    lived.world.end().await
}

/// Each statement of a page is planned as `assets.rs` says: by one plan, by
/// indexes, and priced as in memory; and the lists that take any choice of
/// filters by the values asked for. Each of these is held by itself here, since
/// what a page goes through hardly shows it when one of them is missing.
#[tokio::test]
async fn an_owner_s_pages_are_planned_as_is_said() -> Outcome {
    let mut lived = Lived::new(&[PRIVATE]).await?;
    lived.built = lived.ago(90).await?;
    lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
    lived.build("our-parser").await?;
    // Every row that a page reads of these tables asks how the statement is planned, and refuses it where it is otherwise.
    let expects = async |lived: &mut Lived, modes: &str| {
        let how = format!(
            "CREATE OR REPLACE FUNCTION nv_test_planned() RETURNS boolean LANGUAGE plpgsql STABLE AS $$ BEGIN
               IF current_setting('enable_seqscan') <> 'off' OR current_setting('random_page_cost') <> '1.1'
                  OR current_setting('plan_cache_mode') NOT IN ({modes}) THEN RAISE EXCEPTION 'planned otherwise'; END IF;
               RETURN true; END $$"
        );
        let how = sqlx::raw_sql(sqlx::AssertSqlSafe(how));
        how.execute(&mut lived.world.owner).await
    };
    let (once, by_values) = ("'force_generic_plan'", "'force_custom_plan'");
    expects(&mut lived, &format!("{once}, {by_values}")).await?;
    for table in ["nv_code_scans", "nv_asset_audit", "nv_assurance_claims"] {
        let policy = format!(
            "CREATE POLICY nv_test_planned ON {table} AS RESTRICTIVE FOR SELECT USING (nv_test_planned())"
        );
        let policy = sqlx::raw_sql(sqlx::AssertSqlSafe(policy));
        policy.execute(&mut lived.world.owner).await?;
    }
    lived.told().await?;

    let (p, w) = (lived.who.principal.clone(), lived.who.workspace.clone());
    expects(&mut lived, by_values).await?;
    let store = lived.world.store.clone();
    assert!(store.findings(&p, &w, None).await.map_err(fail)?.is_ok());
    assert!(store.activity(&p, &w).await.map_err(fail)?.is_ok());
    let otherwise = store.assurance(&p, &w, None).await;
    assert!(otherwise.is_err(), "and what is planned once is not");
    expects(&mut lived, once).await?;
    assert!(store.assurance(&p, &w, None).await.map_err(fail)?.is_ok());
    assert!(store.overview(&p, &w).await.map_err(fail)?.is_ok());
    assert!(store.activity(&p, &w).await.is_err());
    lived.world.end().await
}

/// No page of an owner reads the feed itself, or what it is made for: with the
/// right to it taken away every page says what it said. So none of them can
/// tell of it, by its words or by how long it takes.
#[tokio::test]
async fn an_owner_s_pages_need_nothing_of_the_feed() -> Outcome {
    let mut lived = Lived::new(&[PRIVATE]).await?;
    lived.built = lived.ago(90).await?;
    let of = |name: &str, day| {
        advisory(
            WEAK,
            day,
            "Synthetic: of the parser",
            "HIGH",
            &[(name, "2.0.0")],
        )
    };
    lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
    lived.build("our-parser").await?;
    lived.import(&[of("our-parser", 1)]).await?;
    // By one connection and no other: a new one is refused where its role lacks a right.
    let role = lived.read_alone().await?;
    let before = lived.told().await?;
    let feed = [
        "nv_advisories",
        "nv_advisory_packages",
        "nv_advisory_coverage",
        "nv_advisory_lacks",
        "nv_advisory_snapshots",
        "nv_advisory_lists",
        "nv_advisory_list_names",
        "nv_advisory_feed_history",
    ];
    let taken_away = format!("REVOKE SELECT ON {} FROM \"{role}\"", feed.join(", "));
    sqlx::raw_sql(sqlx::AssertSqlSafe(taken_away))
        .execute(&mut lived.world.owner)
        .await?;
    assert_eq!(lived.told().await?, before);
    let refused = lived.world.store.packages(1).await.is_err();
    assert!(refused, "the right is gone");
    lived.world.end().await
}
