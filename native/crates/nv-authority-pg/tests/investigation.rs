//! One question followed through a workspace's records (NX-8, ADR-129)
//! against PostgreSQL: what an advisory and a finding are joined to, that each
//! record is told as its own page tells it, from when until when it was so,
//! what is not known, and that nothing of another workspace is in any of it.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};

use nv_authority_pg::Limits;
use nv_authority_pg::advisories::{Feed, Provenance};
use nv_authority_pg::assets::{AssetStore, Refused};
use nv_authority_pg::assurance::Record;
use nv_authority_pg::dependencies::Quotas;
use nv_authority_pg::findings::Decide;
use nv_authority_pg::investigation::{
    Edge, FOLLOWED, Investigation, MATCHES, Node, RECORDED_WITH, REPOSITORIES, SPELLED_WITH, Start,
};
use nv_authority_pg::relationships::Basis;
use nv_manifests::advisory::Advisory;
use serde_json::{Value, json};

mod common;

use common::scanned::{
    CORRELATION, States, World, advisory, by, fail, of_everything, of_these, whole_coverage,
};
use common::{ASSET_WRITES, Account, Failure, Outcome};

const RULES: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const RUNTIME: &str = "GHSA-runtime0";
const QUOTAS: Quotas = Quotas {
    osv_query: 1,
    licence: 1,
    registry: 1,
};

/// A finding of a result: its id, what it is about, and whether it names the
/// runtime's advisory.
struct Seen {
    id: &'static str,
    evidence: Value,
    cites: bool,
}

fn of_code(id: &'static str) -> Seen {
    let step = |line: i32, role: &str, note: &str| json!({ "path": "src/a.js", "line": line, "role": role, "note": note });
    let trace = [
        step(3, "source", "what the caller sent"),
        step(5, "step", ""),
        step(8, "sink", "is run"),
    ];
    Seen {
        id,
        evidence: json!({ "v": 1, "kind": "flow", "trace": trace }),
        cites: false,
    }
}

fn of_package(id: &'static str, cites: bool) -> Seen {
    let subject = json!({ "ecosystem": "npm", "package": "node", "version": "26.15.0" });
    Seen {
        id,
        evidence: json!({ "v": 1, "kind": "manifest", "subject": subject }),
        cites,
    }
}

/// One that cites the runtime's advisory by name alone: it is about another package.
fn cites_it_for(package: &str) -> Seen {
    let subject = json!({ "ecosystem": "npm", "package": package, "version": "1.0.0" });
    Seen {
        id: "cites-it",
        evidence: json!({ "v": 1, "kind": "manifest", "subject": subject }),
        cites: true,
    }
}

/// How many rows of each a question read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Read {
    answers: i64,
    parts: i64,
    grants: i64,
}

/// One build of a server on that runtime: two checks, of which one rests on it.
fn build(observed_at: &str, node: &str) -> Value {
    let part = |kind: &str, name: &str, version: &str| json!({ "layer": "installed", "kind": kind, "name": name, "version": version, "foundIn": "a synthetic build" });
    let check = |key: &str, kind: &str, name: &str| {
        json!({
            "key": key, "title": format!("Synthetic: {key}"), "scope": "All of it.", "outcome": "pass",
            "engine": { "name": "node", "version": "26.15.0", "digest": null }, "freshDays": 30,
            "restsOn": [{ "layer": "installed", "kind": kind, "name": name }],
        })
    };
    json!({
        "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": format!("sha256:{}", "b".repeat(64)),
        "observedAt": observed_at, "policy": { "id": "release-gate", "version": 1 },
        "components": [part("npm", "node", node), part("toolchain", "rust", "1.95.0")],
        "claims": [check("server.tests", "npm", "node"), check("native.tests", "toolchain", "rust")],
    })
}

/// The runtime's advisory, changed on that day and fixed in that version.
fn runtime(modified: u32, fixed: &str) -> Value {
    advisory(RUNTIME, modified, "node", "26.0.0", fixed)
}

impl World {
    async fn ago(&mut self, minutes: i32) -> Result<String, Failure> {
        let at = sqlx::query_scalar(
            "SELECT to_char((now() - $1 * interval '1 minute') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
        );
        Ok(at.bind(minutes).fetch_one(&mut self.owner).await?)
    }

    /// The `n`th feed, each a minute later than the one before, that states these and covers every package.
    async fn feed(&mut self, n: u32, records: &[Value]) -> Outcome {
        self.feed_saying(n, records, of_everything).await
    }

    /// The same, saying this of where it is from and what it covers.
    async fn feed_saying(
        &mut self,
        n: u32,
        records: &[Value],
        says: impl FnOnce(&str) -> Option<Provenance>,
    ) -> Outcome {
        let as_of = self.ago(60_i32.saturating_sub(i32::try_from(n)?)).await?;
        let advisories = records
            .iter()
            .map(|record| Some((Advisory::read(record)?, record.to_string())))
            .collect::<Option<_>>()
            .ok_or("every record is an advisory")?;
        let feed = Feed {
            name: "Synthetic feed".to_owned(),
            provenance: says(&as_of),
            as_of,
            digest: format!("{n:064x}"),
            advisories,
        };
        self.hand_in(feed).await?;
        Ok(())
    }

    /// Everything is judged and asked about again that waits for it.
    async fn settle(&self) -> Outcome {
        for asset in self.store.to_judge(Vec::new(), 100).await.map_err(fail)? {
            self.store.judge(&asset, CORRELATION).await.map_err(fail)?;
        }
        let due = self.store.to_review(Vec::new(), 100).await;
        for asset in due.map_err(fail)? {
            self.store.review(&asset, CORRELATION).await.map_err(fail)?;
        }
        Ok(())
    }

    /// From now on each row of these that a statement reads takes a lock of its
    /// own: an earlier answer, a part that a build states, and a grant of
    /// access. The connection keeps it, also where a refusal rolls back what
    /// was asked.
    async fn count_reads(&mut self) -> Outcome {
        sqlx::raw_sql(
            "CREATE FUNCTION is_counted(kind int) RETURNS boolean LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_advisory_lock_shared(kind, (random() * 2000000000)::int); RETURN true; END $$;
             CREATE POLICY is_counted ON nv_assurance_changes AS RESTRICTIVE FOR SELECT USING (is_counted(701));
             CREATE POLICY is_counted ON nv_assurance_components AS RESTRICTIVE FOR SELECT USING (is_counted(702));
             CREATE POLICY is_counted ON nv_asset_grants AS RESTRICTIVE FOR SELECT USING (is_counted(703))",
        )
        .execute(&mut self.owner)
        .await?;
        Ok(())
    }

    async fn reads(&mut self) -> Result<(i64, i64, i64), Failure> {
        let locks = "SELECT count(*) FILTER (WHERE classid = 701), count(*) FILTER (WHERE classid = 702), count(*) FILTER (WHERE classid = 703)
                       FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
        Ok(sqlx::query_as(locks).fetch_one(&mut self.owner).await?)
    }

    /// What a question is told, and how much of each it read.
    async fn counted(
        &mut self,
        who: &Account,
        start: Start<'_>,
    ) -> Result<(Result<Investigation, Refused>, Read), Failure> {
        let before = self.reads().await?;
        let told = self.asked(who, start).await?;
        let after = self.reads().await?;
        let read = Read {
            answers: after.0.saturating_sub(before.0),
            parts: after.1.saturating_sub(before.1),
            grants: after.2.saturating_sub(before.2),
        };
        Ok((told, read))
    }

    /// What an advisory named, and what was answered, up to now was an hour earlier.
    async fn an_hour_goes_by(&mut self) -> Outcome {
        let earlier = "UPDATE nv_asset_advisories SET since = since - interval '1 hour', ended_at = ended_at - interval '1 hour';
             UPDATE nv_assurance_changes SET at = at - interval '1 hour'";
        sqlx::raw_sql(earlier).execute(&mut self.owner).await?;
        Ok(())
    }

    /// A result of so many hours ago that read everything, stated these packages and found these.
    async fn publish(
        &mut self,
        who: &Account,
        asset: &str,
        n: u32,
        hours: i32,
        states: &[States<'_>],
        found: &[Seen],
    ) -> Outcome {
        self.scan_saying(who, asset, n, &whole_coverage(), Some(states.len()), states)
            .await?;
        let ids: Vec<&str> = found.iter().map(|one| one.id).collect();
        let kept: Vec<String> = found.iter().map(|one| one.evidence.to_string()).collect();
        let cites: Vec<bool> = found.iter().map(|one| one.cites).collect();
        sqlx::query(
            "WITH s AS (
               UPDATE nv_code_scans SET requested_at = now() - $3 * interval '1 hour', started_at = now() - $3 * interval '1 hour',
                      claimed_at = now() - $3 * interval '1 hour', finished_at = now() - $3 * interval '1 hour', ruleset_digest = $4,
                      finding_count = cardinality($5::text[])
                WHERE asset_id = $1::uuid AND commit_sha = $2 RETURNING *),
             told AS (UPDATE nv_asset_repositories SET head_checked_at = now() - $3 * interval '1 hour' WHERE asset_id = $1::uuid)
             INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict,
                                               title, why, fix, path, line, evidence)
             SELECT s.scan_id, s.workspace_id, f.id, s.asset_id, s.commit_sha, s.engine_version, s.ruleset, 'SEC-001', 'security', 'serious', 'proven',
                    'Synthetic: ' || f.id, 'why', 'fix', 'src/a.js', 8, f.kept::jsonb
               FROM s, unnest($5::text[], $6::text[]) AS f(id, kept)",
        )
        .bind(asset)
        .bind(format!("{n:040x}"))
        .bind(hours)
        .bind(RULES)
        .bind(&ids)
        .bind(&kept)
        .execute(&mut self.owner)
        .await?;
        sqlx::query(
            "INSERT INTO nv_code_scan_finding_advisories(scan_id, workspace_id, finding_id, advisory_id, cve)
             SELECT s.scan_id, s.workspace_id, f.id, $5, NULL FROM nv_code_scans s, unnest($3::text[], $4::bool[]) AS f(id, cites)
              WHERE s.asset_id = $1::uuid AND s.commit_sha = $2 AND f.cites",
        )
        .bind(asset)
        .bind(format!("{n:040x}"))
        .bind(&ids)
        .bind(&cites)
        .bind(format!("CVE-{RUNTIME}"))
        .execute(&mut self.owner)
        .await?;
        Ok(())
    }

    async fn state(&self, who: &Account, asset: &str, document: &Value) -> Outcome {
        let record = Record::read(document)?;
        let (p, w) = (&who.principal, &who.workspace);
        let taken = self
            .store
            .take_record(p, w, asset, record, CORRELATION)
            .await;
        taken.map_err(fail)?.map_err(fail)?;
        Ok(())
    }

    async fn asked(
        &self,
        who: &Account,
        start: Start<'_>,
    ) -> Result<Result<Investigation, Refused>, Failure> {
        let read = self
            .store
            .investigation(&who.principal, &who.workspace, start);
        read.await.map_err(fail)
    }

    async fn followed(
        &self,
        who: &Account,
        id: &str,
        asset: Option<&str>,
    ) -> Result<Investigation, Failure> {
        let read = self.asked(who, Start::Advisory { id, asset }).await?;
        read.map_err(fail)
    }

    async fn decide(
        &self,
        who: &Account,
        asset: &str,
        finding: &str,
        disposition: &str,
        until: Option<&str>,
    ) -> Outcome {
        let decide = Decide {
            asset_id: asset,
            finding_id: finding,
            disposition,
            reason: "Synthetic.",
            expires_at: until,
            idempotency_key: &format!("investigation-{finding}-{disposition}"),
        };
        let done = self
            .store
            .decide_finding(&who.principal, &who.workspace, decide, CORRELATION);
        done.await.map_err(fail)?.map_err(fail)?;
        Ok(())
    }

    /// Every claim, version and finding of a repository that was followed, as the page of its own has it.
    async fn agrees(&self, who: &Account, asset: &str, told: &Investigation) -> Outcome {
        let (p, w) = (&who.principal, &who.workspace);
        let of =
            |node: &&Node, kind: &str| node.kind == kind && node.asset_id.as_deref() == Some(asset);
        let shown = |kind: &str| -> BTreeMap<String, &Node> {
            let nodes = told.nodes.iter().filter(|node| of(node, kind));
            nodes.map(|node| (node.id.clone(), node)).collect()
        };
        let assurance = self.store.assurance(p, w, Some(asset)).await;
        let assured = assurance.map_err(fail)?.map_err(fail)?;
        let claims: Vec<_> = assured.assets.iter().flat_map(|one| &one.claims).collect();
        let mut seen = shown("claim");
        for claim in &claims {
            let node = seen.remove(&format!("claim:{}", claim.claim_id));
            let Some(node) = node else {
                assert!(claim.replaced_by.is_some(), "{} is not told", claim.title);
                continue;
            };
            let state = claim.state.as_deref().unwrap_or("unasked");
            assert_eq!(node.state.as_deref(), Some(state), "{}", claim.title);
            assert_eq!(node.label, claim.title);
            assert_eq!(fact(node, "outcome"), claim.outcome);
        }
        assert!(seen.is_empty(), "each claim is one of the assurance page");

        let known = self.store.dependencies(p, w, asset, QUOTAS).await;
        let known = known
            .map_err(fail)?
            .map_err(fail)?
            .known
            .ok_or("a result")?;
        let of_it =
            |one: &&nv_authority_pg::advisories::Found| told.root.ends_with(&one.advisory_id);
        let named = known.found.iter().chain(&known.ended).filter(of_it);
        let named: BTreeSet<_> = named
            .map(|one| {
                let version = format!("{}@{}", one.name, one.version);
                (version, one.since.clone(), one.ended_at.clone())
            })
            .collect();
        let nodes: BTreeSet<_> = shown("dependency")
            .into_values()
            .map(|node| {
                let since = node.at.clone().unwrap_or_default();
                (node.label.clone(), since, node.until.clone())
            })
            .collect();
        assert_eq!(
            nodes, named,
            "each version is as the dependencies' page has it"
        );

        let findings = self.store.findings(p, w, Some(asset)).await;
        let standing = findings.map_err(fail)?.map_err(fail)?;
        for node in shown("finding").into_values() {
            let id = node.id.rsplit('/').next().unwrap_or_default();
            let tracked = standing
                .tracked
                .iter()
                .find(|one| one.finding.finding_id == id);
            if let Some(one) = tracked {
                let held = one.disposition.as_ref().filter(|one| !one.lapsed);
                let state = held.map_or("open", |one| one.state.as_str());
                assert_eq!(node.state.as_deref(), Some(state));
                assert_eq!(node.at.as_deref(), Some(one.first_seen.as_str()));
            } else {
                let gone = standing.resolved.iter().find(|one| one.finding_id == id);
                let gone = gone.ok_or("a finding is on the findings page")?;
                assert_eq!(node.state.as_deref(), Some(gone.state.as_str()));
                assert_eq!(node.at.as_deref(), Some(gone.first_seen.as_str()));
                assert_eq!(node.until, gone.not_found_at);
            }
        }
        Ok(())
    }
}

fn fact<'a>(node: &'a Node, name: &str) -> &'a str {
    node.facts.get(name).and_then(Value::as_str).unwrap_or("-")
}

fn flag(node: &Node, name: &str) -> Option<bool> {
    node.facts.get(name).and_then(Value::as_bool)
}

/// `kind label`, by which a test names a record.
fn name(told: &Investigation, id: &str) -> String {
    let node = told.nodes.iter().find(|node| node.id == id);
    node.map_or_else(
        || format!("nothing of the document: {id}"),
        |node| format!("{} {}", node.kind, node.label),
    )
}

/// The relations of one kind, as `source > target`.
fn joined(told: &Investigation, relation: &str) -> Vec<String> {
    let of = |edge: &&Edge| edge.relation == relation;
    let mut lines: Vec<String> = told
        .edges
        .iter()
        .filter(of)
        .map(|edge| {
            let [source, target] = [&edge.source, &edge.target].map(|id| name(told, id));
            format!("{source} > {target}")
        })
        .collect();
    lines.sort();
    lines
}

/// What became of the claim of that key, the first answer first: each with
/// whether the advisory is among its reasons.
fn became(told: &Investigation, title: &str) -> Vec<String> {
    let nodes = told.nodes.iter();
    let of = nodes.filter(|node| node.kind == "standing" && fact(node, "claim") == title);
    of.map(|node| {
        let because = if flag(node, "namesIt") == Some(true) {
            " by it"
        } else {
            ""
        };
        format!("{}{because}", node.label)
    })
    .collect()
}

fn kinds(told: &Investigation) -> BTreeMap<&'static str, usize> {
    let mut counts = BTreeMap::new();
    for node in &told.nodes {
        let count: &mut usize = counts.entry(node.kind).or_default();
        *count = count.saturating_add(1);
    }
    counts
}

fn claim<'a>(told: &'a Investigation, title: &str) -> Result<&'a Node, Failure> {
    let mut nodes = told.nodes.iter();
    let node = nodes.find(|node| node.kind == "claim" && node.label == title);
    node.ok_or_else(|| format!("no claim {title}").into())
}

fn gaps(told: &Investigation) -> BTreeSet<(&'static str, &'static str)> {
    let of = told.unknown.iter();
    of.map(|one| (one.part, one.reason)).collect()
}

/// What holds of every document: each relation joins two records that are in
/// it, once, says which record it is by, and is inferred only by a rule.
fn sound(told: &Investigation) {
    let ids: BTreeSet<&str> = told.nodes.iter().map(|node| node.id.as_str()).collect();
    assert_eq!(ids.len(), told.nodes.len(), "each record once");
    assert!(ids.contains(told.root.as_str()));
    let edges: BTreeSet<&str> = told.edges.iter().map(|edge| edge.id.as_str()).collect();
    assert_eq!(edges.len(), told.edges.len(), "each relation once");
    for edge in &told.edges {
        assert!(ids.contains(edge.source.as_str()) && ids.contains(edge.target.as_str()));
        assert!(!edge.evidence.key.is_empty() && edge.evidence.path.starts_with("/api/"));
        assert_eq!(edge.basis == Basis::Inferred, edge.rule.is_some());
    }
    let whens = told.nodes.iter().map(|node| (&node.at, &node.until));
    for (at, until) in whens.chain(told.edges.iter().map(|edge| (&edge.at, &edge.until))) {
        if let (Some(at), Some(until)) = (at, until) {
            assert!(at <= until, "{at} until {until}");
        }
        for one in [at, until].into_iter().flatten() {
            assert!(*one <= told.as_of, "{one} is after {}", told.as_of);
        }
    }
}

/// An advisory is followed to the versions it names, the results and findings
/// those are of, and the claims that it put in doubt. What it did not touch is
/// told as that. When it is corrected the claims are given back, and what was
/// so before stays, with its times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_advisory_is_followed_to_what_it_put_in_doubt_and_no_further() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let (bob, his) = world.owner_of(8, 2).await?;
    let [a, c] = [0, 1].map(|n| hers.get(n).cloned().unwrap_or_default());
    let [b, e] = [0, 1].map(|n| his.get(n).cloned().unwrap_or_default());
    let plane = "00000000-0000-4000-8000-000000000001";
    let rules = world
        .store
        .rules_in_force(plane, true, "3.0.0", Some(RULES));
    rules.await.map_err(fail)?;
    world.feed(1, &[]).await?;
    let node: States<'_> = ("node", "26.15.0", "lock");
    let lodash: States<'_> = ("lodash", "4.17.21", "lock");
    let found = [
        of_package("names-it", true),
        of_package("about-it", false),
        of_code("of-the-code"),
    ];
    world.publish(&alice, &a, 1, 30, &[lodash], &[]).await?;
    world
        .publish(&alice, &a, 2, 20, &[node, lodash], &found)
        .await?;
    world.publish(&alice, &c, 1, 20, &[lodash], &[]).await?;
    world.publish(&bob, &b, 1, 20, &[node], &[]).await?;
    let observed = world.ago(72 * 60).await?;
    world
        .state(&alice, &a, &build(&observed, "26.15.0"))
        .await?;
    world.settle().await?;

    let ask = |asset| Start::Advisory { id: RUNTIME, asset };
    // An advisory that only a finding names is one of this workspace, though no feed has it.
    let alias = format!("CVE-{RUNTIME}");
    let told = world.followed(&alice, &alias, None).await?;
    sound(&told);
    assert_eq!(told.root, format!("advisory:{alias}"));
    assert!(gaps(&told).contains(&("advisory", "not_in_feed")));
    assert_eq!(
        joined(&told, "cites"),
        [format!("finding Synthetic: names-it > advisory {alias}")]
    );
    assert_eq!(world.asked(&bob, ask(None)).await?, Err(Refused::Unknown));

    world.feed(2, &[runtime(2, "26.15.1")]).await?;
    world.settle().await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    world.agrees(&alice, &a, &told).await?;
    let repo = "repository octo-7/repo-1";
    assert_eq!(
        joined(&told, "names"),
        [
            "advisory GHSA-runtime0 > dependency node@26.15.0",
            "advisory GHSA-runtime0 > part node@26.15.0",
        ]
    );
    assert_eq!(
        joined(&told, "states"),
        [format!("{repo} > dependency node@26.15.0")]
    );
    let second = format!("{:040x}", 2);
    assert_eq!(
        joined(&told, "listed"),
        [format!("scan {second} > dependency node@26.15.0")]
    );
    assert_eq!(
        joined(&told, "read"),
        [format!("scan {second} > revision {second}")]
    );
    assert_eq!(
        joined(&told, "about")
            .into_iter()
            .filter(|line| line.starts_with("finding"))
            .collect::<Vec<_>>(),
        [
            "finding Synthetic: about-it > dependency node@26.15.0",
            "finding Synthetic: names-it > dependency node@26.15.0",
        ],
        "what is of the code alone is not told of"
    );
    let server = "Synthetic: server.tests";
    let native = "Synthetic: native.tests";
    let node = claim(&told, server)?;
    assert_eq!(node.state.as_deref(), Some("stale"));
    assert_eq!(
        (fact(node, "touched"), flag(node, "stated")),
        ("now", Some(true))
    );
    assert_eq!(fact(node, "restsOn"), "node 26.15.0 (installed)");
    assert_eq!(became(&told, server), ["current", "stale by it"]);
    let untouched = claim(&told, native)?;
    assert_eq!(untouched.state.as_deref(), Some("current"));
    assert_eq!(fact(untouched, "touched"), "never");
    assert_eq!(became(&told, native), Vec::<String>::new());
    let rests = joined(&told, "rests_on");
    assert!(
        rests.contains(&format!("claim {server} > part node@26.15.0")),
        "{rests:?}"
    );
    assert!(!rests.iter().any(|line| line.contains(native)), "{rests:?}");
    assert_eq!(joined(&told, "because").len(), rests.len());
    // That an advisory names a version is not that its fault can be reached: nothing here is called so.
    let whole = serde_json::to_string(&told)?;
    for word in ["exploit", "attack", "reachable", "vulnerab"] {
        assert!(!whole.contains(word), "{word}");
    }
    // What the activity recorded of it is joined by a rule, which it states; every other relation is a record's.
    let inferred: BTreeSet<_> = told
        .edges
        .iter()
        .filter(|edge| edge.basis == Basis::Inferred)
        .map(|edge| (edge.relation, edge.rule))
        .collect();
    assert_eq!(
        inferred,
        BTreeSet::from([
            ("recorded_with", Some(RECORDED_WITH)),
            ("rests_on", Some(SPELLED_WITH)),
        ])
    );
    // And what a reason says is held by the answer that has the reason.
    let held: BTreeSet<_> = told
        .edges
        .iter()
        .filter(|edge| edge.rule == Some(SPELLED_WITH) || edge.target.starts_with("part:"))
        .map(|edge| (edge.relation, edge.evidence.record))
        .collect();
    assert_eq!(
        held,
        BTreeSet::from([
            ("names", "nv_assurance_changes"),
            ("rests_on", "nv_assurance_changes"),
            ("rests_on", "nv_assurance_needs"),
        ])
    );
    // Not the answer before, which had been replaced when that was recorded; nor the record's own arrival.
    assert_eq!(
        joined(&told, "recorded_with"),
        [
            "event advisory:advisory_changed > dependency node@26.15.0",
            "event assurance:claims_changed > standing stale",
            "event assurance:claims_changed > standing stale",
        ]
    );
    let of_scan = claim(&told, "No critical or serious finding in the code")?;
    assert!(
        of_scan.at.as_deref() > Some(fact(of_scan, "observedAt")),
        "a result is asked about after it was published, and not told of before"
    );
    let known = gaps(&told);
    assert!(known.contains(&("deployed", "no_collector")), "{known:?}");

    // By another id it goes by it is the same question.
    let again = world.followed(&alice, &alias, None).await?;
    let ids = |told: &Investigation| -> Vec<String> {
        told.nodes.iter().map(|node| node.id.clone()).collect()
    };
    assert_eq!(
        (again.root.clone(), ids(&again)),
        (told.root.clone(), ids(&told))
    );
    // Of one repository that nothing joins to it, it is unknown, as one that no feed has.
    let only = world.asked(&alice, ask(Some(&c))).await?;
    assert_eq!(only, Err(Refused::Unknown));

    // It is corrected: the version is named no longer, the claim is given back, and what was so stays with its times.
    world.feed(3, &[runtime(3, "26.15.0")]).await?;
    world.settle().await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    world.agrees(&alice, &a, &told).await?;
    let version = told.nodes.iter().find(|node| node.kind == "dependency");
    let version = version.ok_or("the version that was named")?;
    assert_eq!(version.state.as_deref(), Some("ended"));
    assert_eq!(fact(version, "endedReason"), "corrected");
    assert_eq!(became(&told, server), ["current", "stale by it", "current"]);
    let node = claim(&told, server)?;
    assert_eq!(node.state.as_deref(), Some("current"));
    assert_eq!(fact(node, "touched"), "before");
    let standings: Vec<&Node> = told
        .nodes
        .iter()
        .filter(|node| node.kind == "standing" && fact(node, "claim") == server)
        .collect();
    for pair in standings.windows(2) {
        let [one, next] = pair else {
            continue;
        };
        assert_eq!(one.until, next.at, "each until the next");
    }
    let stale = standings.get(1).ok_or("three answers")?;
    let named = told
        .edges
        .iter()
        .find(|edge| edge.relation == "names" && edge.target.starts_with("part:"));
    let named = named.ok_or("the part that it named")?;
    assert_eq!((&named.at, &named.until), (&stale.at, &stale.until));

    // Of all this Bob is told nothing: his own repository is named once, and nothing of hers is anywhere in it.
    let of_bob = world.followed(&bob, RUNTIME, None).await?;
    sound(&of_bob);
    world.agrees(&bob, &b, &of_bob).await?;
    let repositories: Vec<&str> = of_bob
        .nodes
        .iter()
        .filter(|node| node.kind == "repository")
        .map(|node| node.label.as_str())
        .collect();
    assert_eq!(repositories, ["octo-8/repo-1"]);
    let whole = serde_json::to_string(&of_bob)?;
    let mut others = vec![
        a.clone(),
        c.clone(),
        alice.principal.clone(),
        alice.workspace.clone(),
    ];
    others.push("octo-7".to_owned());
    for node in told.nodes.iter().filter(|node| node.asset_id.is_some()) {
        others.extend(node.id.split([':', '/']).nth(1).map(str::to_owned));
    }
    for other in others.iter().filter(|one| !one.is_empty()) {
        assert!(!whole.contains(other.as_str()), "{other} is not Bob's");
    }
    for (who, asset) in [(&bob, &a), (&alice, &b), (&alice, &e)] {
        assert_eq!(
            world.asked(who, ask(Some(asset))).await?,
            Err(Refused::Unknown)
        );
    }
    let never = Start::Advisory {
        id: "GHSA-nobody",
        asset: None,
    };
    assert_eq!(world.asked(&alice, never).await?, Err(Refused::Unknown));
    let mixed = Account {
        principal: bob.principal.clone(),
        workspace: alice.workspace.clone(),
    };
    assert_eq!(
        world.asked(&mixed, ask(None)).await?,
        Err(Refused::NotOwner)
    );
    world.end().await
}

/// A finding is followed to every result that was asked about it, to each step
/// of where it was seen, to what was decided of it, and to what was claimed
/// from those results; and stands as its own page says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finding_is_followed_to_where_it_was_seen_and_what_was_decided() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let (bob, _) = world.owner_of(8, 1).await?;
    let [a, c] = [0, 1].map(|n| hers.get(n).cloned().unwrap_or_default());
    let plane = "00000000-0000-4000-8000-000000000001";
    let rules = world
        .store
        .rules_in_force(plane, true, "3.0.0", Some(RULES));
    rules.await.map_err(fail)?;
    world.feed(1, &[]).await?;
    let flow = [of_code("flow"), of_package("names-it", true)];
    world.publish(&alice, &a, 1, 72, &[], &flow).await?;
    world.publish(&alice, &a, 2, 48, &[], &[]).await?;
    world.publish(&alice, &a, 3, 24, &[], &flow).await?;
    world.publish(&alice, &c, 1, 24, &[], &[]).await?;
    world.settle().await?;
    let day =
        sqlx::query_scalar("SELECT to_char((now() AT TIME ZONE 'UTC')::date + 30, 'YYYY-MM-DD')");
    let day: String = day.fetch_one(&mut world.owner).await?;
    world
        .decide(&alice, &a, "flow", "accepted_risk", Some(&day))
        .await?;

    let start = Start::Finding {
        asset: &a,
        finding: "flow",
    };
    let told = world.asked(&alice, start).await?.map_err(fail)?;
    sound(&told);
    world.agrees(&alice, &a, &told).await?;
    assert_eq!(told.root, format!("finding:{a}/flow"));
    let root = |told: &Investigation| {
        let node = told.nodes.iter().find(|node| node.id == told.root);
        node.cloned().ok_or("the finding")
    };
    assert_eq!(root(&told)?.state.as_deref(), Some("accepted_risk"));
    assert_eq!(fact(&root(&told)?, "trend"), "returned");
    let scans = told.nodes.iter().filter(|node| node.kind == "scan");
    let had: Vec<_> = scans.map(|node| flag(node, "hasIt")).collect();
    assert_eq!(
        had,
        [Some(true), Some(false), Some(true)],
        "the latest first"
    );
    assert_eq!(joined(&told, "found").len(), 2);
    let places: Vec<_> = told
        .nodes
        .iter()
        .filter(|node| node.kind == "place")
        .map(|node| (node.label.as_str(), fact(node, "role"), fact(node, "note")))
        .collect();
    assert_eq!(
        places,
        [
            ("src/a.js:3", "source", "what the caller sent"),
            ("src/a.js:5", "step", "-"),
            ("src/a.js:8", "sink", "is run"),
        ]
    );
    assert_eq!(
        joined(&told, "shown_by"),
        ["finding Synthetic: flow > place src/a.js:3"]
    );
    assert_eq!(
        joined(&told, "then"),
        [
            "place src/a.js:3 > place src/a.js:5",
            "place src/a.js:5 > place src/a.js:8",
        ]
    );
    assert_eq!(
        joined(&told, "decided"),
        ["finding Synthetic: flow > decision accepted_risk"]
    );
    assert_eq!(
        joined(&told, "recorded_with"),
        ["event triage:accepted_risk > decision accepted_risk"]
    );
    // What a scan claims was made from the latest result, or from one before.
    assert!(
        joined(&told, "made_from")
            .iter()
            .any(|line| line.starts_with("claim "))
    );
    assert_eq!(kinds(&told).get("standing"), None);

    // It is opened again, and then a result that looked for it does not have it.
    world.decide(&alice, &a, "flow", "open", None).await?;
    let told = world.asked(&alice, start).await?.map_err(fail)?;
    world.agrees(&alice, &a, &told).await?;
    assert_eq!(
        joined(&told, "recorded_with"),
        [
            "event triage:accepted_risk > decision accepted_risk",
            "event triage:open > decision open",
        ],
        "each by its own record, though both were made within a second"
    );
    let decided: Vec<_> = told
        .nodes
        .iter()
        .filter(|node| node.kind == "decision")
        .map(|node| (node.label.as_str(), node.until.is_some()))
        .collect();
    assert_eq!(decided, [("open", false), ("accepted_risk", true)]);
    world.publish(&alice, &a, 4, 1, &[], &[]).await?;
    let told = world.asked(&alice, start).await?.map_err(fail)?;
    sound(&told);
    world.agrees(&alice, &a, &told).await?;
    assert_eq!(root(&told)?.state.as_deref(), Some("no_longer_found"));
    assert_eq!(
        kinds(&told).get("place"),
        Some(&3),
        "as the last result that has it"
    );

    // An advisory that it names is told of, though no feed has it; one that is not of the code has one place.
    let start = |asset, finding| Start::Finding { asset, finding };
    let told = world
        .asked(&alice, start(&a, "names-it"))
        .await?
        .map_err(fail)?;
    sound(&told);
    let alias = format!("CVE-{RUNTIME}");
    assert_eq!(
        joined(&told, "cites"),
        [format!("finding Synthetic: names-it > advisory {alias}")]
    );
    assert_eq!(kinds(&told).get("place"), Some(&1));
    assert!(gaps(&told).contains(&("advisory", "as_told_last")));

    // Among more that are gone than the findings' page tells of it is found by its id.
    world.publish(&alice, &a, 5, 0, &[], &[]).await?;
    sqlx::query(
        "INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity, verdict,
                                           title, why, fix, path, line, evidence)
         SELECT s.scan_id, s.workspace_id, 'other-' || n, s.asset_id, s.commit_sha, s.engine_version, s.ruleset, 'SEC-001', 'security', 'critical', 'proven',
                'Synthetic', 'why', 'fix', 'src/a.js', 8, NULL
           FROM nv_code_scans s, generate_series(1, 1001) AS n WHERE s.asset_id = $1::uuid AND s.commit_sha = $2",
    )
    .bind(&a)
    .bind(format!("{:040x}", 4))
    .execute(&mut world.owner)
    .await?;
    let told = world.asked(&alice, start(&a, "flow")).await?;
    let told = told.map_err(fail)?;
    assert_eq!(root(&told)?.state.as_deref(), Some("no_longer_found"));

    for (who, asset, finding) in [
        (&bob, &a, "flow"),
        (&alice, &c, "flow"),
        (&alice, &a, "never"),
    ] {
        let read = world.asked(who, start(asset, finding)).await?;
        assert_eq!(read, Err(Refused::Unknown), "{finding}");
    }
    world.end().await
}

/// Of many repositories the first few are followed, the others are named, and
/// one that is asked for alone is followed. Within the time a plane has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_past_a_bound_is_said_and_can_be_asked_for() -> Outcome {
    let mut world = World::new().await?;
    let many = REPOSITORIES.saturating_add(3);
    let (alice, hers) = world.owner_of(7, u64::try_from(many)?).await?;
    world.feed(1, &[runtime(1, "26.15.1")]).await?;
    for asset in &hers {
        let states = [("node", "26.15.0", "lock")];
        let found = [of_package("names-it", true)];
        world.publish(&alice, asset, 1, 20, &states, &found).await?;
    }
    world.settle().await?;
    let address = world.scratch.role(&ASSET_WRITES).await?;
    world.store = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT).map_err(fail)?;

    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    let repositories: Vec<&Node> = told
        .nodes
        .iter()
        .filter(|node| node.kind == "repository")
        .collect();
    assert_eq!(repositories.len(), REPOSITORIES);
    let followed = |yes: bool| {
        let of = repositories
            .iter()
            .filter(move |node| flag(node, "followed") == Some(yes));
        of.count()
    };
    assert_eq!(
        (followed(true), followed(false)),
        (FOLLOWED, REPOSITORIES.saturating_sub(FOLLOWED))
    );
    let bounds: BTreeMap<&str, (usize, bool)> = told
        .limits
        .iter()
        .map(|one| (one.part, (one.read, one.truncated)))
        .collect();
    assert_eq!(bounds.get("matches"), Some(&(many, false)));
    assert_eq!(bounds.get("repositories"), Some(&(REPOSITORIES, true)));
    assert_eq!(bounds.get("followed"), Some(&(FOLLOWED, true)));

    // Where all of that would be too much for one answer the last of them are named alone, and the first never is.
    let whole = serde_json::to_vec(&told)?.len();
    let less = whole.saturating_sub(1);
    for (limit, left) in [
        (whole, FOLLOWED),
        (less, FOLLOWED.saturating_sub(1)),
        (1, 1),
    ] {
        let cut = told.clone().within(limit);
        sound(&cut);
        let of = |kind: &'static str| cut.nodes.iter().filter(move |node| node.kind == kind);
        assert_eq!(
            (of("repository").count(), of("dependency").count()),
            (REPOSITORIES, REPOSITORIES)
        );
        let followed = of("repository").filter(|node| flag(node, "followed") == Some(true));
        let names: Vec<&str> = followed.map(|node| node.label.as_str()).collect();
        assert_eq!(names.first(), Some(&"octo-7/repo-1"));
        let count = |part: &str| {
            cut.limits
                .iter()
                .find(|one| one.part == part)
                .map(|one| one.read)
        };
        assert_eq!(count("followed"), Some(names.len()));
        for (part, kind) in [
            ("claims", "claim"),
            ("standings", "standing"),
            ("findings", "finding"),
        ] {
            assert_eq!(
                count(part).unwrap_or_default(),
                of(kind).count(),
                "{part} of {}",
                names.len()
            );
        }
        assert_eq!(names.len(), left, "{names:?}");
        assert!(limit == 1 || serde_json::to_vec(&cut)?.len() <= limit);
    }

    let left = repositories
        .iter()
        .find(|node| flag(node, "followed") == Some(false));
    let left = left
        .and_then(|node| node.asset_id.as_deref())
        .ok_or("one that is named alone")?;
    let of_it = |told: &Investigation| {
        let nodes = told.nodes.iter();
        nodes
            .filter(|node| node.asset_id.as_deref() == Some(left))
            .count()
    };
    let alone = world.followed(&alice, RUNTIME, Some(left)).await?;
    sound(&alone);
    world.agrees(&alice, left, &alone).await?;
    assert_eq!(of_it(&told), 2, "itself, and the version it states");
    assert!(of_it(&alone) > 4);
    assert_eq!(kinds(&alone).get("repository"), Some(&1));

    // It states that version until a result no longer lists it, and then what was so is told with its end.
    let stated = |told: &Investigation| {
        let mut edges = told.edges.iter();
        let edge = edges.find(|edge| edge.relation == "states");
        edge.map(|edge| (edge.at.clone(), edge.until.clone()))
    };
    assert_eq!(stated(&alone), Some((None, None)));
    let others = [("lodash", "4.17.21", "lock")];
    world.publish(&alice, left, 2, 1, &others, &[]).await?;
    world.settle().await?;
    let later = world.followed(&alice, RUNTIME, Some(left)).await?;
    sound(&later);
    world.agrees(&alice, left, &later).await?;
    let version = later.nodes.iter().find(|node| node.kind == "dependency");
    let version = version.ok_or("the version that was stated")?;
    assert_eq!(fact(version, "endedReason"), "not_declared");
    assert_eq!(stated(&later), Some((None, version.until.clone())));
    in_doubt_once(&mut world, &alice, &hers).await?;
    world.end().await
}

/// Each of so many repositories had a result in doubt once because of an
/// advisory that no feed has any more. The last by its name is past the bound,
/// and is told of where it is asked for alone.
async fn in_doubt_once(world: &mut World, who: &Account, all: &[String]) -> Outcome {
    let reason = json!([{ "why": "advisory_affects", "layer": "resolved", "kind": "npm", "name": "node", "then": "26.15.0", "advisory": "GHSA-once" }]);
    sqlx::query("UPDATE nv_assurance_changes SET because = $1::jsonb")
        .bind(reason.to_string())
        .execute(&mut world.owner)
        .await?;
    // Of one from before what was told was kept, its id is known and nothing that it said.
    sqlx::raw_sql(
        "INSERT INTO nv_workspace_advisories(workspace_id, advisory_id, known_since) SELECT workspace_id, 'GHSA-once', min(at) FROM nv_assurance_changes GROUP BY 1;
         INSERT INTO nv_assurance_doubts(workspace_id, advisory_id, claim_id, asset_id) SELECT DISTINCT workspace_id, 'GHSA-once', claim_id, asset_id FROM nv_assurance_changes",
    )
    .execute(&mut world.owner)
    .await?;
    let told = world.followed(who, "GHSA-once", None).await?;
    let named = repositories(&told);
    assert_eq!(named.len(), REPOSITORIES);
    let past = named.iter().all(|one| one.0 != "octo-7/repo-9");
    assert!(past, "{named:?}");
    let last = all.last().ok_or("they are in the order of their names")?;
    let alone = world.followed(who, "GHSA-once", Some(last)).await?;
    sound(&alone);
    assert_eq!(repositories(&alone), [("octo-7/repo-9", true)]);
    Ok(())
}

/// The names of the repositories that a document tells of, in its order, and
/// of each whether it is followed.
fn repositories(told: &Investigation) -> Vec<(&str, bool)> {
    let of = told.nodes.iter().filter(|node| node.kind == "repository");
    of.map(|node| (node.label.as_str(), flag(node, "followed") == Some(true)))
        .collect()
}

/// The times of each relation of that kind to a record of that kind, in their order.
fn times<'a>(told: &'a Investigation, relation: &str, target: &str) -> Vec<[Option<&'a str>; 2]> {
    let of = |edge: &&Edge| edge.relation == relation && edge.target.starts_with(target);
    let edges = told.edges.iter().filter(of);
    edges
        .map(|edge| [edge.at.as_deref(), edge.until.as_deref()])
        .collect()
}

/// That the feed has an advisory says that somebody here names its package. So
/// for whoever does not it is unknown, as one that no feed has; and of several
/// that go by one id only those are told that something here is joined to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_advisory_of_what_others_use_is_unknown_here() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [a, c] = [0, 1].map(|n| hers.get(n).cloned().unwrap_or_default());
    let b = his.first().cloned().unwrap_or_default();
    // Four records of one weakness, each about another package.
    let shared = "CVE-2026-90001";
    let one_of = |id: &str, package: &str, changed: u32| {
        let mut record = advisory(id, changed, package, "0", "9.0.0");
        if let Some(aliases) = record.get_mut("aliases") {
            *aliases = json!([shared]);
        }
        record
    };
    let records = [
        one_of("GHSA-aaaa", "left-pad", 1),
        one_of("GHSA-bbbb", "lodash", 1),
        one_of("GHSA-cccc", "minimist", 1),
        one_of("GHSA-dddd", "request", 1),
    ];
    world.feed(1, &records).await?;
    let [lodash, minimist, left_pad]: [States<'_>; 3] =
        ["lodash", "minimist", "left-pad"].map(|name| (name, "1.0.0", "lock"));
    world
        .publish(&alice, &a, 1, 20, &[lodash, minimist], &[])
        .await?;
    world.publish(&alice, &c, 1, 20, &[minimist], &[]).await?;
    world.publish(&bob, &b, 1, 20, &[left_pad], &[]).await?;
    world.settle().await?;

    let told = world.followed(&alice, shared, None).await?;
    sound(&told);
    assert_eq!(
        told.root, "advisory:GHSA-bbbb",
        "the first that names something of hers"
    );
    assert_eq!(
        joined(&told, "goes_by"),
        ["advisory GHSA-bbbb > advisory GHSA-cccc"]
    );
    assert!(gaps(&told).contains(&("advisory", "others_go_by_it")));
    let whole = serde_json::to_string(&told)?;
    for other in ["GHSA-aaaa", "GHSA-dddd", "left-pad", "request"] {
        assert!(!whole.contains(other), "{other} says what others use");
    }
    let of_one = world.followed(&alice, shared, Some(&c)).await?;
    assert_eq!(
        of_one.root, "advisory:GHSA-cccc",
        "of one repository, the first that names something of it"
    );
    assert_eq!(joined(&of_one, "goes_by"), [""; 0]);
    let of_bob = world.followed(&bob, shared, None).await?;
    assert_eq!(of_bob.root, "advisory:GHSA-aaaa");
    assert!(!gaps(&of_bob).contains(&("advisory", "others_go_by_it")));
    for (who, id, asset) in [
        (&alice, "GHSA-aaaa", None),
        (&alice, "GHSA-nobody", None),
        (&bob, "GHSA-bbbb", None),
        (&bob, "GHSA-dddd", None),
        (&alice, "GHSA-bbbb", Some(c.as_str())),
    ] {
        let read = world.asked(who, Start::Advisory { id, asset }).await?;
        assert_eq!(read, Err(Refused::Unknown), "{id}");
    }

    // One that is withdrawn comes after one that stands, and is told beside it.
    let mut gone = one_of("GHSA-bbbb", "lodash", 2);
    if let Some(record) = gone.as_object_mut() {
        record.insert("withdrawn".to_owned(), json!("2026-12-02T00:00:00Z"));
    }
    world.feed(2, &[gone]).await?;
    world.settle().await?;
    let told = world.followed(&alice, shared, None).await?;
    sound(&told);
    assert_eq!(told.root, "advisory:GHSA-cccc");
    assert_eq!(
        joined(&told, "goes_by"),
        ["advisory GHSA-cccc > advisory GHSA-bbbb"]
    );
    world.end().await
}

/// The advisory, going by that name as well.
fn going_by(record: Value, name: &str) -> Value {
    going_by_each(record, &[name])
}

fn going_by_each(mut record: Value, names: &[&str]) -> Value {
    if let Some(aliases) = record.get_mut("aliases") {
        *aliases = json!(names);
    }
    record
}

/// A record that names nothing of hers is in the feed for what others use. So
/// where a finding of hers cites a name that it goes by, she is told what she
/// would be if the feed had none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_record_says_of_what_others_use_is_not_told() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [a, b] = [hers, his].map(|of| of.into_iter().next().unwrap_or_default());
    let [lodash, left_pad]: [States<'_>; 2] =
        ["lodash", "left-pad"].map(|name| (name, "1.0.0", "lock"));
    let found = [cites_it_for("JSONStream")];
    world.publish(&alice, &a, 1, 20, &[lodash], &found).await?;
    world.publish(&bob, &b, 1, 20, &[left_pad], &[]).await?;
    let of_his = |id: &str, changed: u32| advisory(id, changed, "left-pad", "0", "9.0.0");
    world.count_reads().await?;

    // What each is told, and how much was read for it.
    let mut before: Option<Vec<(Investigation, Read)>> = None;
    let cited = format!("CVE-{RUNTIME}");
    let record = going_by(of_his("PYSEC-2026-7", 1), &cited);
    for (n, records) in [(1, vec![]), (2, vec![record])] {
        world.feed(n, &records).await?;
        let told = world.followed(&alice, &cited, None).await?;
        assert!(gaps(&told).contains(&("repositories", "not_compared")));
        world.settle().await?;
        let mut answers = Vec::new();
        for start in [
            Start::Advisory {
                id: &cited,
                asset: None,
            },
            Start::Advisory {
                id: &cited,
                asset: Some(&a),
            },
            Start::Finding {
                asset: &a,
                finding: "cites-it",
            },
        ] {
            let (told, read) = world.counted(&alice, start).await?;
            let mut told = told.map_err(fail)?;
            sound(&told);
            told.as_of = String::new();
            answers.push((told, read));
        }
        if let Some(before) = &before {
            assert_eq!(before, &answers, "as if the feed had none");
        }
        before = Some(answers);
    }
    let of_bob = world.followed(&bob, &cited, None).await?;
    assert_eq!(of_bob.root, "advisory:PYSEC-2026-7");

    // One about the package that her finding is about goes by the same name: she is told of that, though it names no
    // version of hers. An advisory has another spelling of the package than the file that was read.
    let of_hers = advisory(RUNTIME, 1, "jsonstream", "0", "9.0.0");
    world.feed(3, &[of_hers]).await?;
    world.settle().await?;
    for start in [
        Start::Advisory {
            id: &cited,
            asset: None,
        },
        Start::Finding {
            asset: &a,
            finding: "cites-it",
        },
    ] {
        let told = world.asked(&alice, start).await?.map_err(fail)?;
        sound(&told);
        let one = told.nodes.iter().find(|node| node.kind == "advisory");
        let one = one.ok_or("the advisory that is cited")?;
        assert_eq!(one.state.as_deref(), Some("in_feed"));
        assert_eq!(fact(one, "summary"), "Synthetic: jsonstream");
    }
    world.end().await
}

/// What an advisory did here is told by each name that it goes by, and of one
/// repository as of all, once it was corrected to name another package alone.
/// And asked for by its own id it is the one that is followed, though another
/// that goes by that id names a version here now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_advisory_did_here_is_told_by_each_of_its_names() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 4).await?;
    let [a, b, c, d] = [0, 1, 2, 3].map(|n| hers.get(n).cloned().unwrap_or_default());
    let (id, name) = ("GHSA-moved", "CVE-2026-90003");
    let lodash = [("lodash", "1.0.0", "lock")];
    // A version that the first repository lists, and a part that a record of the second states.
    world.publish(&alice, &a, 1, 20, &lodash, &[]).await?;
    let at = world.ago(90).await?;
    world.state(&alice, &b, &build(&at, "26.15.0")).await?;
    for (n, packages) in [(1, ["lodash", "node"]), (2, ["request", "request"])] {
        let [first, second] = packages;
        let moved = going_by(advisory(id, n, first, "0", "99.0.0"), name);
        let records = [moved, advisory(RUNTIME, n, second, "0", "99.0.0")];
        world.feed(n, &records).await?;
        world.settle().await?;
    }
    let runtime_name = format!("CVE-{RUNTIME}");
    for (asked, own, asset, called) in [
        (id, id, &a, "octo-7/repo-1"),
        (name, id, &a, "octo-7/repo-1"),
        (RUNTIME, RUNTIME, &b, "octo-7/repo-2"),
        (&runtime_name, RUNTIME, &b, "octo-7/repo-2"),
    ] {
        for of in [None, Some(asset.as_str())] {
            let told = world.followed(&alice, asked, of).await?;
            sound(&told);
            assert_eq!(told.root, format!("advisory:{own}"), "{asked} {of:?}");
            assert_eq!(repositories(&told), [(called, true)], "{asked} {of:?}");
        }
    }
    let told = world.followed(&alice, &runtime_name, None).await?;
    let answers = became(&told, "Synthetic: server.tests");
    assert!(answers.contains(&"stale by it".to_owned()), "{answers:?}");

    // In the third a finding alone cites it, by its CVE, and the other names a version there as well; in the fourth
    // the other alone does.
    let found = [of_package("cites-it", true)];
    world.publish(&alice, &c, 1, 10, &lodash, &found).await?;
    world.publish(&alice, &d, 1, 10, &lodash, &[]).await?;
    sqlx::query("UPDATE nv_code_scan_finding_advisories SET cve = $1")
        .bind(name)
        .execute(&mut world.owner)
        .await?;
    let [other, another] = [("PYSEC-2026-5", id), ("PYSEC-2026-6", RUNTIME)]
        .map(|(own, of)| going_by(advisory(own, 3, "lodash", "0", "99.0.0"), of));
    world.feed(3, &[other, another]).await?;
    world.settle().await?;
    // Nothing of now joins the second to a repository: an answer of before does.
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    assert_eq!(told.root, format!("advisory:{RUNTIME}"));
    for of in [None, Some(a.as_str()), Some(c.as_str())] {
        let told = world.followed(&alice, id, of).await?;
        sound(&told);
        assert_eq!(told.root, format!("advisory:{id}"), "{of:?}");
        let beside = ["advisory GHSA-moved > advisory PYSEC-2026-5"];
        assert_eq!(joined(&told, "goes_by"), beside, "{of:?}");
    }
    let told = world.followed(&alice, id, Some(&d)).await?;
    sound(&told);
    assert_eq!(told.root, "advisory:PYSEC-2026-5");
    assert_eq!(joined(&told, "goes_by"), [""; 0]);
    world.end().await
}

/// Of two that go by one name each did something in a repository of its own,
/// and both were corrected since to name another package. Asked by that name,
/// each repository is told of the one that did something there, and the
/// workspace of both: first of the one that named a version. So it is
/// whichever of them comes first by its id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_by_one_name_each_is_told_where_it_did_something() -> Outcome {
    for id in ["GHSA-moved", "GHSA-version"] {
        each_where_it_did_something(id).await?;
    }
    Ok(())
}

async fn each_where_it_did_something(id: &str) -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 5).await?;
    let [lists, builds, cites, last, builds_too] = hers.as_slice() else {
        return Err("five of them".into());
    };
    let shared = "CVE-2026-90004";
    let lodash = [("lodash", "1.0.0", "lock")];
    world.publish(&alice, lists, 1, 20, &lodash, &[]).await?;
    let at = world.ago(90).await?;
    for asset in [builds, builds_too] {
        world.state(&alice, asset, &build(&at, "26.15.0")).await?;
    }
    for (n, packages) in [(1, ["lodash", "node"]), (2, ["request", "request"])] {
        let [first, second] = packages;
        let records = [(id, first), (RUNTIME, second)]
            .map(|(id, package)| going_by(advisory(id, n, package, "0", "99.0.0"), shared));
        world.feed(n, &records).await?;
        world.settle().await?;
    }
    for (asset, own, called) in [
        (lists, id, "octo-7/repo-1"),
        (builds, RUNTIME, "octo-7/repo-2"),
    ] {
        let told = world.followed(&alice, shared, Some(asset)).await?;
        sound(&told);
        assert_eq!(told.root, format!("advisory:{own}"));
        assert_eq!(repositories(&told), [(called, true)]);
        assert_eq!(joined(&told, "goes_by"), [""; 0]);
    }
    let told = world.followed(&alice, shared, None).await?;
    sound(&told);
    assert_eq!(told.root, format!("advisory:{id}"));
    let beside = [format!("advisory {id} > advisory {RUNTIME}")];
    assert_eq!(joined(&told, "goes_by"), beside);
    assert!(gaps(&told).contains(&("advisory", "others_go_by_it")));

    // In the third a finding cites that name, of a package that neither is about. It is told there of the one that the
    // whole workspace is told of, by that name as by the id that the page goes on with; and what she was told of each
    // is told there as it is of the workspace, though only an answer in another repository joins one to it. What the
    // feed says of them now is about a package that nobody names here, and is not told: neither here nor there.
    for (asset, package) in [(cites, "JSONStream"), (last, "express")] {
        let found = [cites_it_for(package)];
        world.publish(&alice, asset, 1, 10, &[], &found).await?;
    }
    sqlx::query("UPDATE nv_code_scan_finding_advisories SET advisory_id = $1")
        .bind(shared)
        .execute(&mut world.owner)
        .await?;
    world.settle().await?;
    for (asked, own) in [(shared, id), (id, id), (RUNTIME, RUNTIME)] {
        for of in [None, Some(cites.as_str())] {
            let told = world.followed(&alice, asked, of).await?;
            sound(&told);
            assert_eq!(told.root, format!("advisory:{own}"), "{asked} {of:?}");
            assert!(repositories(&told).contains(&("octo-7/repo-3", true)));
            let of_feed = told.nodes.iter().filter(|node| node.kind == "advisory");
            let known: Vec<_> = of_feed.map(|node| node.state.as_deref()).collect();
            let as_many = known.len();
            let before = vec![Some("told_before"); as_many];
            assert_eq!(known, before, "{asked} {of:?}");
            assert!(!serde_json::to_string(&told)?.contains("request"));
        }
    }

    // One more goes by that name, of the package that this finding is about. Nothing but the finding joins it to her:
    // it is followed there alone, though it comes first by its id. The workspace, and the last repository whose finding
    // is about none of these, are told of the one that named a version.
    let another = advisory("GHSA-cited", 3, "jsonstream", "0", "9.0.0");
    world.feed(3, &[going_by(another, shared)]).await?;
    world.settle().await?;
    let two = [RUNTIME, "GHSA-cited"].map(|other| format!("advisory {id} > advisory {other}"));
    for (of, own, beside) in [
        (Some(cites.as_str()), "GHSA-cited", &[][..]),
        (Some(last.as_str()), id, &[]),
        (None, id, &two),
    ] {
        let told = world.followed(&alice, shared, of).await?;
        sound(&told);
        assert_eq!(told.root, format!("advisory:{own}"), "{of:?}");
        let goes_by: BTreeSet<String> = joined(&told, "goes_by").into_iter().collect();
        assert_eq!(goes_by, beside.iter().cloned().collect(), "{of:?}");
    }
    let start = Start::Finding {
        asset: cites,
        finding: "cites-it",
    };
    let of_it = world.asked(&alice, start).await?.map_err(fail)?;
    sound(&of_it);
    let named = of_it.nodes.iter().find(|node| node.kind == "advisory");
    let named = named.ok_or("what the finding cites")?;
    assert_eq!(fact(named, "summary"), "Synthetic: jsonstream");
    world.end().await
}

/// How long an answer takes would tell her as well what others use. So as much
/// is read for an id that no feed has as for one that the feed has for others,
/// whether one goes by it or twelve; and as much for one of hers whether those
/// go by its names or not, asked by a name or by its own id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_work_of_an_answer_says_nothing_of_what_others_use() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [a, c, d] = [0, 1, 2].map(|n| hers.get(n).cloned().unwrap_or_default());
    let b = his.first().cloned().unwrap_or_default();
    let [lodash, minimist] = ["lodash", "minimist"].map(|name| [(name, "1.0.0", "lock")]);
    for (asset, states) in [(&a, &lodash), (&c, &lodash), (&d, &minimist)] {
        world.publish(&alice, asset, 1, 20, states, &[]).await?;
    }
    let at = world.ago(90).await?;
    world.state(&alice, &d, &build(&at, "26.15.0")).await?;
    let his = ["left-pad", "request", "express"].map(|name| (name, "1.0.0", "lock"));
    world.publish(&bob, &b, 1, 20, &his, &[]).await?;
    let one = |id: &str, package: &str, name: &str| {
        going_by(advisory(id, 1, package, "0", "9.0.0"), name)
    };
    let (of_others, alone, beside) = ("CVE-2026-90005", "CVE-2026-90006", "CVE-2026-90007");
    let (of_many, behind) = ("CVE-2026-90008", "CVE-2026-90009");
    let mut records = vec![
        one("GHSA-aaaa", "left-pad", of_others),
        one("GHSA-bbbb", "request", of_others),
        one("GHSA-cccc", "express", of_others),
        // Of hers, one that no other shares a name with, and one that two of others go by the names of.
        one("GHSA-hhhh", "lodash", alone),
        one("GHSA-iiii", "lodash", beside),
        one("PYSEC-2026-8", "left-pad", beside),
        one("PYSEC-2026-9", "request", "GHSA-iiii"),
        one("GHSA-zzzz", "lodash", behind),
    ];
    // Twelve of others that come before that last one, and go by its name.
    records.extend((0..12).map(|n| {
        let record = advisory(&format!("GHSA-{n:04}"), 1, "left-pad", "0", "9.0.0");
        going_by_each(record, &[of_many, behind])
    }));
    world.feed(1, &records).await?;
    world.settle().await?;
    let answers = "SELECT count(*) FROM nv_assurance_changes WHERE workspace_id = $1::uuid";
    let answers = sqlx::query_scalar(answers).bind(&alice.workspace);
    let answers: i64 = answers.fetch_one(&mut world.owner).await?;
    assert!(answers > 0, "there are some to look through");
    world.count_reads().await?;

    for asset in [None, Some(a.as_str())] {
        let mut read = Vec::new();
        for (ids, is_told) in [
            (&["GHSA-nobody", "GHSA-aaaa", of_others, of_many][..], false),
            (&[alone, beside, behind], true),
            (&["GHSA-hhhh", "GHSA-iiii", "GHSA-zzzz"], true),
        ] {
            let mut each = BTreeSet::new();
            for id in ids {
                let start = Start::Advisory { id, asset };
                let (told, one) = world.counted(&alice, start).await?;
                assert_eq!(told.is_ok(), is_told, "{id}");
                each.insert(one);
            }
            assert_eq!(each.len(), 1, "of {ids:?} in {asset:?}: {each:?}");
            read.extend(each);
        }
        let [unknown, by_name, by_id] = read.as_slice() else {
            return Err("three of them".into());
        };
        // Which claims an advisory was among the reasons of is kept by its id: no earlier answer is looked through.
        assert_eq!((unknown.answers, unknown.parts), (0, 0));
        assert_eq!(by_name, by_id);
    }
    // So it is where it names something of hers, and nothing of the repository that is asked about: what that one's
    // builds state is looked up by the packages that she was told it is about, and is hers.
    let mut each = BTreeSet::new();
    for id in ["GHSA-hhhh", "GHSA-iiii", "GHSA-zzzz", alone, beside, behind] {
        let asset = Some(d.as_str());
        let (told, read) = world.counted(&alice, Start::Advisory { id, asset }).await?;
        assert_eq!(told, Err(Refused::Unknown), "{id}");
        each.insert(read);
    }
    assert_eq!(each.len(), 1, "{each:?}");
    assert!(each.iter().all(|read| read.answers == 0), "{each:?}");

    // However many answers name it, whether she may read a repository is worked out once for each.
    let by_name = Start::Advisory {
        id: alone,
        asset: None,
    };
    let mut read = Vec::new();
    for more in [1, 20] {
        let named = "INSERT INTO nv_assurance_changes(claim_id, seq, workspace_id, asset_id, at, state, because)
             SELECT claim_id, seq + 1000 * n, workspace_id, asset_id, at - n * interval '1 minute', 'stale', jsonb_build_array(jsonb_build_object('why', 'advisory_affects', 'advisory', 'GHSA-hhhh'))
               FROM nv_assurance_changes, generate_series(1, $1) n WHERE seq < 1000 ON CONFLICT DO NOTHING";
        sqlx::query(named)
            .bind(more)
            .execute(&mut world.owner)
            .await?;
        read.push(world.counted(&alice, by_name).await?.1);
    }
    let [few, many] = read.as_slice() else {
        return Err("two of them".into());
    };
    assert!(many.answers > few.answers.saturating_mul(5), "{read:?}");
    assert_eq!(many.grants, few.grants, "{read:?}");
    world.end().await
}

/// Whether a build states a package that an advisory is about is looked up by
/// the package's name. Where the name could not be taken to the index, each of
/// the packages went through every part of every build: over two thousand
/// repositories that took nine seconds and more, and a statement has two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_of_a_build_is_looked_up_by_its_name() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let asset = hers.first().ok_or("a repository of hers")?;
    let names: Vec<String> = (0..12).map(|n| format!("package-{n:02}")).collect();
    let states: Vec<States<'_>> = names
        .iter()
        .map(|name| (name.as_str(), "1.0.0", "lock"))
        .collect();
    world.publish(&alice, asset, 1, 20, &states, &[]).await?;
    let mut made = build(&world.ago(90).await?, "26.15.0");
    let parts = made.get_mut("components").and_then(Value::as_array_mut);
    parts.ok_or("its parts")?.extend((0..100).map(|n| {
        json!({ "layer": "installed", "kind": "npm", "name": format!("part-{n:03}"), "version": "1.0.0", "foundIn": "a synthetic build" })
    }));
    world.state(&alice, asset, &made).await?;
    let mut record = advisory("GHSA-of-twelve", 1, "package-00", "0", "9.0.0");
    let affected = record.get_mut("affected").and_then(Value::as_array_mut);
    let affected = affected.ok_or("what it is about")?;
    let one = affected.first().cloned().ok_or("a package")?;
    for name in names.iter().skip(1) {
        let mut other = one.clone();
        let package = other.get_mut("package").and_then(Value::as_object_mut);
        let package = package.ok_or("its package")?;
        package.insert("name".to_owned(), name.as_str().into());
        affected.push(other);
    }
    world.feed(1, &[record]).await?;
    world.settle().await?;
    world.count_reads().await?;
    let start = Start::Advisory {
        id: "GHSA-of-twelve",
        asset: None,
    };
    let (told, read) = world.counted(&alice, start).await?;
    let told = told.map_err(fail)?;
    let matched = joined(&told, "names").len();
    assert_eq!(matched, names.len(), "each package is one of hers");
    // What the build is made of is listed twice. By each of the packages it would be some twenty-six times.
    let passes = read.parts / 102;
    assert!(passes <= 2, "however many packages it has: {read:?}");
    world.end().await
}

/// Where only a few are followed it is those that tell the most: of those a
/// record joins to the advisory, one with a result in doubt before one whose
/// result was replaced, and that before the others; and one that may not be
/// read any more after all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_that_are_followed_are_those_in_doubt_and_still_read() -> Outcome {
    let mut world = World::new().await?;
    let many = FOLLOWED.saturating_add(3);
    let (alice, hers) = world.owner_of(7, u64::try_from(many)?).await?;
    let [.., replaced, doubted] = hers.as_slice() else {
        return Err("more than two".into());
    };
    world.feed(1, &[]).await?;
    let observed = world.ago(72 * 60).await?;
    for asset in &hers {
        let node = if [replaced, doubted].contains(&asset) {
            "26.15.0"
        } else {
            "26.15.1"
        };
        world.state(&alice, asset, &build(&observed, node)).await?;
    }
    world.settle().await?;
    world.feed(2, &[runtime(2, "26.15.1")]).await?;
    world.settle().await?;
    let later = world.ago(60).await?;
    world
        .state(&alice, replaced, &build(&later, "26.15.1"))
        .await?;
    world.settle().await?;

    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    let names = repositories(&told);
    let first: Vec<_> = names.iter().take(3).copied().collect();
    assert_eq!(
        first,
        [
            ("octo-7/repo-9", true),
            ("octo-7/repo-8", true),
            ("octo-7/repo-1", true)
        ]
    );
    assert_eq!(
        (names.len(), names.iter().filter(|(_, is)| *is).count()),
        (many, FOLLOWED)
    );
    let server = "Synthetic: server.tests";
    assert_eq!(
        became(&told, server),
        [
            "current",
            "stale by it",
            "current",
            "stale by it",
            "replaced by it"
        ]
    );

    // Given up, it is told of last, as what it was last known to be, though of no other a version is named now; and it is
    // followed when it is asked for alone.
    let states = [("node", "26.15.0", "lock")];
    world.publish(&alice, doubted, 1, 1, &states, &[]).await?;
    world.settle().await?;
    let (p, w) = (&alice.principal, &alice.workspace);
    let ended = world.store.deselect(p, w, doubted, CORRELATION).await;
    ended.map_err(fail)?.map_err(fail)?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    assert_eq!(repositories(&told).last(), Some(&("octo-7/repo-9", false)));
    assert_eq!(
        joined(&told, "names").first().map(String::as_str),
        Some("advisory GHSA-runtime0 > dependency node@26.15.0")
    );
    let ended = |told: &Investigation| {
        let mut of = told.unknown.iter().filter(|one| one.part == "access");
        of.next().and_then(|one| one.asset_id.clone())
    };
    assert_eq!(ended(&told).as_ref(), Some(doubted));
    let alone = world.followed(&alice, RUNTIME, Some(doubted)).await?;
    sound(&alone);
    assert_eq!(repositories(&alone), [("octo-7/repo-9", true)]);
    assert_eq!(ended(&alone).as_ref(), Some(doubted));
    world.end().await
}

/// What was so once is told where nothing of now says it: a finding that the
/// latest result has no more, by its advisory's own id or by its CVE; and a
/// result that an advisory had put in doubt which names another package by
/// now. One that names a part again is told for each time, and a doubt that
/// many later answers have followed is not denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_so_once_is_not_denied() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let [a, c] = [0, 1].map(|n| hers.get(n).cloned().unwrap_or_default());
    let found = [of_package("names-it", true)];
    world.publish(&alice, &a, 1, 40, &[], &found).await?;
    let states = [("node", "26.15.0", "lock")];
    world.publish(&alice, &a, 2, 20, &states, &[]).await?;
    sqlx::query("UPDATE nv_code_scan_finding_advisories SET cve = 'CVE-2026-90002'")
        .execute(&mut world.owner)
        .await?;
    for id in [format!("CVE-{RUNTIME}"), "CVE-2026-90002".to_owned()] {
        for asset in [None, Some(a.as_str())] {
            let told = world.followed(&alice, &id, asset).await?;
            sound(&told);
            assert_eq!(repositories(&told), [("octo-7/repo-1", true)], "{id}");
            assert!(gaps(&told).contains(&("findings", "none_names_it")));
        }
    }

    // A record alone says what this one runs on.
    let server = "Synthetic: server.tests";
    let observed = world.ago(72 * 60).await?;
    world
        .state(&alice, &c, &build(&observed, "26.15.0"))
        .await?;
    world.feed(1, &[]).await?;
    world.settle().await?;
    world.feed(2, &[runtime(2, "26.15.1")]).await?;
    world.settle().await?;
    world.an_hour_goes_by().await?;
    let elsewhere = advisory(RUNTIME, 3, "another", "0", "1.0.0");
    world.feed(3, &[elsewhere]).await?;
    world.settle().await?;
    world.an_hour_goes_by().await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    assert_eq!(
        repositories(&told),
        [("octo-7/repo-1", true), ("octo-7/repo-2", true)],
        "the one with the older finding, and the one with the result"
    );
    assert_eq!(became(&told, server), ["current", "stale by it", "current"]);
    let once = ("repositories", "once_not_looked_for");
    assert!(!gaps(&told).contains(&once), "{:?}", gaps(&told));

    // Named again, it is told for each time, and each ends where an answer no longer says so. Another that names the same
    // changes the answer, and it is the same time all the same.
    let again = runtime(4, "26.15.1");
    world.feed(4, std::slice::from_ref(&again)).await?;
    world.settle().await?;
    world.an_hour_goes_by().await?;
    let other = advisory("GHSA-other000", 5, "node", "26.0.0", "26.15.1");
    world.feed(5, &[again, other]).await?;
    world.settle().await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    let whens: Vec<_> = told
        .nodes
        .iter()
        .filter(|node| flag(node, "namesIt") == Some(true) && fact(node, "claim") == server)
        .map(|node| [node.at.as_deref(), node.until.as_deref()])
        .collect();
    let [first, second, third] = whens.as_slice() else {
        return Err(format!("three answers say so: {whens:?}").into());
    };
    let [begun, _] = second;
    assert_eq!((second.last(), third.last()), (third.first(), Some(&None)));
    assert_eq!(times(&told, "names", "part:"), [*first, [*begun, None]]);
    // A scan's result rested on the version as it was named at the time, and not on what was named before or since.
    let ended = |id: &str| {
        told.nodes
            .iter()
            .any(|node| node.id == id && node.until.is_some())
    };
    let rests: Vec<_> = told
        .edges
        .iter()
        .filter(|edge| edge.relation == "rests_on" && edge.target.starts_with("dependency:"))
        .map(|edge| (edge.until.is_some(), ended(&edge.target)))
        .collect();
    assert_eq!(rests, [(true, true), (false, false)]);
    // A version is named now: what was so only once in another is not looked for, which is said where that is asked.
    let alone = world.followed(&alice, RUNTIME, Some(&a)).await?;
    assert!(gaps(&told).contains(&once) && !gaps(&alone).contains(&once));

    // Corrected, and then asked about more often than is told of one result.
    world.feed(6, &[runtime(6, "26.15.0")]).await?;
    world.settle().await?;
    for _ in 0..11 {
        for read in ["now() - interval '6 minutes'", "now()"] {
            let read = format!("UPDATE nv_advisory_feed SET read_at = {read}");
            sqlx::raw_sql(sqlx::AssertSqlSafe(read))
                .execute(&mut world.owner)
                .await?;
            world.store.review(&c, CORRELATION).await.map_err(fail)?;
        }
    }
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    let answers = became(&told, server);
    assert_eq!(answers.len(), 20);
    assert!(
        !answers.iter().any(|one| one.ends_with("by it")),
        "{answers:?}"
    );
    assert_eq!(fact(claim(&told, server)?, "touched"), "before");
    let cut = told.limits.iter().find(|one| one.part == "standings");
    assert_eq!(cut.map(|one| one.truncated), Some(true));
    world.end().await
}

/// What is said of whose word the advisory is: its state, the feed that has it
/// so now, and why there is none.
fn word(told: &Investigation) -> Result<(String, String, Option<&'static str>), Failure> {
    let root = told.nodes.iter().find(|node| node.id == told.root);
    let root = root.ok_or("the advisory")?;
    let [name, as_of] = [fact(root, "feedName"), fact(root, "feedAsOf")];
    let said = [
        "told_before",
        "to_compare",
        "of_unnamed_source",
        "id_only",
        "not_in_feed",
    ];
    let mut said = said
        .into_iter()
        .filter(|reason| gaps(told).contains(&("advisory", *reason)));
    let why = said.next();
    assert_eq!(said.next(), None, "one reason, and no other");
    assert_eq!(name == "-", why.is_some(), "named, or said why not");
    let undated = matches!(why, Some("of_unnamed_source" | "id_only" | "not_in_feed"));
    assert_eq!(as_of == "-", undated, "of what date a source's word is");
    Ok((root.state.clone().unwrap_or_default(), name.to_owned(), why))
}

/// The earlier texts that are told of the advisory, the latest first: what each
/// said, how grave it was, and whether it began when the one before it ended.
fn earlier(told: &Investigation) -> Vec<(String, String, bool)> {
    let of = told
        .edges
        .iter()
        .filter(|one| one.relation == "said_before");
    let of = of.filter_map(|one| told.nodes.iter().find(|node| node.id == one.target));
    let texts: Vec<&Node> = of.collect();
    let before = texts.iter().skip(1).map(Some).chain([None]);
    let each = texts.iter().zip(before).map(|(one, before)| {
        let grave = one.severity.clone().unwrap_or_default();
        let follows = before.is_some_and(|before| before.until == one.at);
        (fact(one, "summary").to_owned(), grave, follows)
    });
    each.collect()
}

/// The advisory, with one of its fields said otherwise.
fn saying(mut record: Value, field: &str, said: Value) -> Value {
    if let Some(fields) = record.as_object_mut() {
        fields.insert(field.to_owned(), said);
    }
    record
}

/// A feed's word on another package alone.
fn of_left_pad(made_at: &str) -> Option<Provenance> {
    of_these(made_at, &[("npm", "left-pad")])
}

fn of_another(made_at: &str) -> Option<Provenance> {
    of_everything(made_at).map(|own| by("another", own))
}

/// The word of a source stands while the feed in place is made from another,
/// or does not cover what the advisory names here, and is said to be of before;
/// and so it is once its own source leaves it out, which ends what it named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whose_word_an_advisory_is_is_told() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let [a] = [0].map(|n| hers.get(n).cloned().unwrap_or_default());
    let states = [("node", "26.15.0", "lock")];
    world.publish(&alice, &a, 1, 20, &states, &[]).await?;
    let named = [runtime(1, "26.15.1")];
    let withdrawn = json!("2026-12-02T00:00:00Z");
    let taken_back = [saying(runtime(2, "26.15.1"), "withdrawn", withdrawn)];
    let own: fn(&str) -> Option<Provenance> = of_everything;
    let unnamed: fn(&str) -> Option<Provenance> = |_| None;
    let (feed, before) = ("Synthetic feed", "told_before");
    for (n, records, says, state, dated, why, ended) in [
        (1, named.as_slice(), own, "in_feed", feed, None, false),
        (2, &[], of_another, before, "-", Some(before), false),
        (3, &[], of_left_pad, before, "-", Some(before), false),
        (4, &[], own, before, "-", Some(before), true),
        // Withdrawn by its own source, and that word is no other feed's either.
        (5, &taken_back, own, "withdrawn", feed, None, true),
        (6, &[], of_another, "withdrawn", "-", Some(before), true),
        // Left out since by its own source, whose word of it is an earlier one's.
        (7, &[], own, "withdrawn", "-", Some(before), true),
        (8, &[], unnamed, "withdrawn", "-", Some(before), true),
    ] {
        world.feed_saying(n, records, says).await?;
        if n > 1 {
            // What the feed before covered is no word of this one. What this one says is not known yet, nor that it is silent.
            let told = world.followed(&alice, RUNTIME, None).await?;
            let (_, dated, why) = word(&told)?;
            let waits = ("-", Some("to_compare"));
            assert_eq!((dated.as_str(), why), waits, "feed {n}, not compared yet");
        }
        world.settle().await?;
        let told = world.followed(&alice, RUNTIME, None).await?;
        sound(&told);
        let expected = (state.to_owned(), dated.to_owned(), why);
        assert_eq!(word(&told)?, expected, "feed {n}");
        let mut versions = told.nodes.iter().filter(|node| node.kind == "dependency");
        let version = versions.next().ok_or("the version that it named")?;
        assert_eq!(version.until.is_some(), ended, "feed {n}");
    }
    world.end().await
}

/// A feed that does not say where it is from dates no word: not its own, since
/// what it leaves out stays all the same, and not that of a later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_word_of_a_feed_that_names_no_source_is_not_dated() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let [a] = [0].map(|n| hers.get(n).cloned().unwrap_or_default());
    let states = [("node", "26.15.0", "lock")];
    world.publish(&alice, &a, 1, 20, &states, &[]).await?;
    let named = [runtime(1, "26.15.1")];
    let unnamed: fn(&str) -> Option<Provenance> = |_| None;
    let undated = ("in_feed".to_owned(), "-".to_owned(), "of_unnamed_source");
    for (n, records, says) in [
        (1, named.as_slice(), unnamed),
        (2, &[], unnamed),
        (3, &[], of_everything),
    ] {
        world.feed_saying(n, records, says).await?;
        world.settle().await?;
        let told = world.followed(&alice, RUNTIME, None).await?;
        let (state, dated, why) = word(&told)?;
        assert_eq!((state, dated, why.unwrap_or("-")), undated, "feed {n}");
    }
    world.end().await
}

/// Where a record alone states what the advisory names, its result says
/// whether the feed as it is now covers that; and what the advisory named, or
/// a finding cites, is dated by no feed that this workspace does not know to
/// hold it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_records_part_says_whether_the_feed_covers_it() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 4).await?;
    let [a, b, c, d] = [0, 1, 2, 3].map(|n| hers.get(n).cloned().unwrap_or_default());
    // The later one takes the place of the first, whose reasons are of before.
    for minutes in [120, 90] {
        let at = world.ago(minutes).await?;
        world.state(&alice, &a, &build(&at, "26.15.0")).await?;
    }
    let named = [runtime(1, "26.15.1")];
    let own: fn(&str) -> Option<Provenance> = of_everything;
    for (n, records, says, dated, why) in [
        (1, named.as_slice(), own, "Synthetic feed", None),
        (2, &[], of_left_pad, "-", Some("told_before")),
        (3, named.as_slice(), own, "Synthetic feed", None),
    ] {
        world.feed_saying(n, records, says).await?;
        world.settle().await?;
        let told = world.followed(&alice, RUNTIME, None).await?;
        sound(&told);
        let expected = (why.unwrap_or("in_feed").to_owned(), dated.to_owned(), why);
        assert_eq!(word(&told)?, expected, "feed {n}");
    }
    // Between a feed and the look at the results it is not known what it covers of them.
    world.feed_saying(4, &named, own).await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    let (_, dated, why) = word(&told)?;
    assert_eq!((dated.as_str(), why), ("-", Some("to_compare")));
    // What the workspace was told for one repository is its own to know of another, whatever came of the check there.
    let at = world.ago(80).await?;
    let failed = build(&at, "26.15.0").to_string();
    let failed = failed.replace(r#""outcome":"pass""#, r#""outcome":"fail""#);
    let unseen = build(&at, "26.15.0").to_string();
    let [seen, none] = [r#""26.15.0""#, "null"]
        .map(|version| format!(r#""layer":"installed","name":"node","version":{version}"#));
    let unseen = unseen.replace(&seen, &none);
    assert!(failed.contains(r#""outcome":"fail""#) && unseen.contains(&none));
    for (asset, document) in [(&c, failed), (&d, unseen)] {
        let document: Value = serde_json::from_str(&document)?;
        world.state(&alice, asset, &document).await?;
        world.settle().await?;
        let told = world.followed(&alice, RUNTIME, Some(asset)).await?;
        assert_eq!(word(&told)?.1, "Synthetic feed", "{document}");
    }
    // A finding that cites it says nothing of the feed: whether that has it is told, and since when is not.
    world.settle().await?;
    let seen = [of_package("cites-it", true)];
    let states = [("left-pad", "1.0.0", "lock")];
    world.publish(&alice, &b, 1, 10, &states, &seen).await?;
    let ask = Start::Finding {
        asset: &b,
        finding: "cites-it",
    };
    let told = world.asked(&alice, ask).await?.map_err(fail)?;
    let cited = told.nodes.iter().find(|node| node.kind == "advisory");
    let cited = cited.ok_or("the advisory that it cites")?;
    let said = (cited.state.as_deref(), fact(cited, "feedName"));
    assert_eq!(said, (Some("in_feed"), "-"));
    world.end().await
}

/// That a feed covers a package is not that it states an advisory. One that
/// covers another of the packages that an advisory named is silent of this one;
/// and what was changed after the feed's own date may be left out for that.
/// Neither is said to be of that feed, and what it named stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_feed_covers_and_does_not_state_is_not_its_word() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let a = hers.into_iter().next().unwrap_or_default();
    // An advisory has another spelling of the first than the lockfile.
    let states: [States<'_>; 2] = ["JSONStream", "left-pad"].map(|name| (name, "1.0.0", "lock"));
    world.publish(&alice, &a, 1, 20, &states, &[]).await?;
    let one = advisory(RUNTIME, 1, "jsonstream", "0", "9.0.0");
    let affected = [&one, &advisory(RUNTIME, 1, "left-pad", "0", "9.0.0")]
        .map(|of| of.get("affected").and_then(Value::as_array).cloned());
    let affected: Vec<Value> = affected.into_iter().flatten().flatten().collect();
    assert_eq!(affected.len(), 2);
    let both = saying(one, "affected", Value::from(affected));
    // The date of every feed here is of half an hour ago or more.
    let just_now = world.ago(1).await?;
    let changed_since = saying(both.clone(), "modified", json!(just_now));
    let own: fn(&str) -> Option<Provenance> = of_everything;
    let of_the_first: fn(&str) -> Option<Provenance> =
        |made_at| of_these(made_at, &[("npm", "jsonstream")]);
    for (n, records, says, dated, why) in [
        (1, vec![both], of_the_first, "Synthetic feed", None),
        (2, vec![], of_left_pad, "-", Some("told_before")),
        (3, vec![changed_since], own, "Synthetic feed", None),
        (4, vec![], own, "-", Some("told_before")),
    ] {
        world.feed_saying(n, &records, says).await?;
        world.settle().await?;
        let told = world.followed(&alice, RUNTIME, None).await?;
        sound(&told);
        let expected = (why.unwrap_or("in_feed").to_owned(), dated.to_owned(), why);
        assert_eq!(word(&told)?, expected, "feed {n}");
        let mut versions = told.nodes.iter().filter(|node| node.kind == "dependency");
        assert!(versions.all(|one| one.until.is_none()), "feed {n}");
    }
    world.end().await
}

/// A feed of another source may state an advisory in an older text than the one
/// that is kept. It covers the package and states that id, and the text is not
/// its own all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_text_is_not_the_word_of_a_source_that_states_an_older_one() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let a = hers.into_iter().next().unwrap_or_default();
    let states = [("node", "26.15.0", "lock")];
    world.publish(&alice, &a, 1, 20, &states, &[]).await?;
    let own: fn(&str) -> Option<Provenance> = of_everything;
    let feed = "Synthetic feed";
    for (n, record, says, dated, why) in [
        (1, runtime(3, "26.15.1"), own, feed, None),
        (
            2,
            runtime(1, "26.14.0"),
            of_another,
            "-",
            Some("told_before"),
        ),
        (3, runtime(3, "26.15.1"), own, feed, None),
    ] {
        world.feed_saying(n, &[record], says).await?;
        world.settle().await?;
        let told = world.followed(&alice, RUNTIME, None).await?;
        sound(&told);
        let expected = (why.unwrap_or("in_feed").to_owned(), dated.to_owned(), why);
        assert_eq!(word(&told)?, expected, "feed {n}");
        assert_eq!(earlier(&told), [], "it was told in one text all along");
    }
    world.end().await
}

/// Of a result that has more reasons than are kept the last are not told. So
/// that a part is not among them says nothing of whether the feed covers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_cut_off_a_results_reasons_is_not_taken_for_covered() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let a = hers.into_iter().next().unwrap_or_default();
    let names: Vec<String> = (10..60).map(|n| format!("part-{n}")).collect();
    let need = |name: &String| json!({ "layer": "installed", "kind": "npm", "name": name });
    let part = |name: &String| {
        saying(
            saying(need(name), "version", json!("1.0.0")),
            "foundIn",
            json!("a synthetic build"),
        )
    };
    let at = world.ago(90).await?;
    let document = build(&at, "26.15.0");
    let first = document.pointer("/claims/0").cloned().ok_or("a check")?;
    let needs: Vec<Value> = names.iter().map(need).collect();
    let check = saying(first, "restsOn", Value::from(needs));
    let parts: Vec<Value> = names.iter().map(part).collect();
    let document = saying(document, "components", Value::from(parts));
    let document = saying(document, "claims", json!([check]));
    world.state(&alice, &a, &document).await?;
    let last = names.last().ok_or("the last of them")?;
    let about = vec![advisory(RUNTIME, 1, last, "0", "9.0.0")];
    let own: fn(&str) -> Option<Provenance> = of_everything;
    for (n, records, says, dated, why) in [
        (1, about, own, "Synthetic feed", None),
        (2, vec![], of_left_pad, "-", Some("told_before")),
    ] {
        world.feed_saying(n, &records, says).await?;
        world.settle().await?;
        let told = world.followed(&alice, RUNTIME, None).await?;
        sound(&told);
        let expected = (why.unwrap_or("in_feed").to_owned(), dated.to_owned(), why);
        assert_eq!(word(&told)?, expected, "feed {n}");
    }
    world.end().await
}

/// What the workspace was told that an advisory says is kept when it is told
/// something else, with when it was told: each text from when the one before it
/// ended. What was told before that was kept is said to be missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_advisory_said_before_is_told_with_when_it_was_told() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let a = hers.into_iter().next().unwrap_or_default();
    let states = [("node", "26.15.0", "lock")];
    world.publish(&alice, &a, 1, 20, &states, &[]).await?;
    let said = |day: u32, says: &str, severity: &str| {
        let one = saying(runtime(day, "26.15.1"), "summary", json!(says));
        saying(one, "database_specific", json!({ "severity": severity }))
    };
    let first = said(1, "Synthetic: may hang", "LOW");
    let again = said(2, "Synthetic: runs what it is sent", "CRITICAL");
    let withdrawn = saying(
        said(3, "Synthetic: no fault", "LOW"),
        "withdrawn",
        json!("2026-12-03T00:00:00Z"),
    );
    let hangs = ("Synthetic: may hang".to_owned(), "low".to_owned());
    let runs = (
        "Synthetic: runs what it is sent".to_owned(),
        "critical".to_owned(),
    );
    for (n, record, state, before) in [
        (1, &first, "in_feed", vec![]),
        // In the same words again it is no other text.
        (2, &first, "in_feed", vec![]),
        (3, &again, "in_feed", vec![(&hangs, false)]),
        (
            4,
            &withdrawn,
            "withdrawn",
            vec![(&runs, true), (&hangs, false)],
        ),
    ] {
        world.feed(n, std::slice::from_ref(record)).await?;
        world.settle().await?;
        let told = world.followed(&alice, RUNTIME, None).await?;
        sound(&told);
        assert_eq!(word(&told)?.0, state, "feed {n}");
        let before: Vec<_> = before
            .into_iter()
            .map(|((says, severity), follows)| (says.clone(), severity.clone(), follows))
            .collect();
        assert_eq!(earlier(&told), before, "feed {n}");
        let missing = ("advisory", "texts_not_kept");
        assert!(!gaps(&told).contains(&missing), "feed {n}");
    }
    // Of one that was known here before its texts were kept, that is said.
    sqlx::raw_sql(
        "UPDATE nv_workspace_advisories SET known_since = known_since - interval '1 day'",
    )
    .execute(&mut world.owner)
    .await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    assert!(gaps(&told).contains(&("advisory", "texts_not_kept")));
    // Of one of which only the id was kept, it is not said that nothing was told of it here.
    sqlx::raw_sql(
        "UPDATE nv_workspace_advisories SET revision = NULL, modified = NULL, withdrawn = NULL, severity = NULL, summary = '', aliases = '{}', source = NULL,
                told_seq = 0, told_as_of = NULL, since = NULL",
    )
    .execute(&mut world.owner)
    .await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    let known = ("not_in_feed".to_owned(), "-".to_owned(), Some("id_only"));
    assert_eq!(word(&told)?, known);
    world.end().await
}

/// Asked by a name that the records of two databases go by, the one that
/// stands is followed, though the other comes first by its own id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_that_go_by_one_name_the_one_that_stands_is_followed() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 1).await?;
    let [a] = [0].map(|n| hers.get(n).cloned().unwrap_or_default());
    let states = [("node", "26.15.0", "lock")];
    world.publish(&alice, &a, 1, 20, &states, &[]).await?;
    let name = "CVE-2026-99001";
    let [gone, stands] = ["GHSA-aaaa0", "PYSEC-2026-1"].map(|id| {
        let one = advisory(id, 1, "node", "26.0.0", "26.15.1");
        saying(one, "aliases", json!([name]))
    });
    world.feed(1, &[gone, stands.clone()]).await?;
    world.settle().await?;
    // By a covering feed of its own source the first is taken back without a word.
    world.feed(2, &[stands]).await?;
    world.settle().await?;
    let told = world.followed(&alice, name, None).await?;
    sound(&told);
    assert_eq!(told.root, "advisory:PYSEC-2026-1");
    let beside: Vec<&str> = told
        .edges
        .iter()
        .filter(|edge| edge.relation == "goes_by")
        .map(|edge| edge.target.as_str())
        .collect();
    assert_eq!(beside, ["advisory:GHSA-aaaa0"]);
    world.end().await
}

/// What is still to be compared is not said to be unnamed; what may be is not
/// said to be; and nothing is dated before it was known. That a part of what
/// is named was cut off is said of the repositories too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_not_known_yet_is_not_said() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 3).await?;
    let [a, b, c] = [0, 1, 2].map(|n| hers.get(n).cloned().unwrap_or_default());
    let node = |version, how| -> States<'_> { ("node", version, how) };
    world.feed(1, &[runtime(1, "26.15.1")]).await?;
    let before = [of_package("names-it", false)];
    let states = [node("26.15.0", "lock")];
    world.publish(&alice, &a, 1, 40, &states, &before).await?;
    let ask = Start::Advisory {
        id: RUNTIME,
        asset: None,
    };
    assert_eq!(world.asked(&alice, ask).await?, Err(Refused::Unknown));
    world.settle().await?;
    let known = [of_package("names-it", true)];
    world.publish(&alice, &a, 2, 20, &states, &known).await?;
    let ranged = [node("26.0.0", "range")];
    world.publish(&alice, &b, 1, 20, &ranged, &[]).await?;
    let waits = ("repositories", "not_compared");
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    assert!(gaps(&told).contains(&waits), "{:?}", gaps(&told));
    world.settle().await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    assert!(!gaps(&told).contains(&waits), "{:?}", gaps(&told));
    assert_eq!(
        (joined(&told, "names"), joined(&told, "may_name")),
        (
            vec!["advisory GHSA-runtime0 > dependency node@26.15.0".to_owned()],
            vec!["advisory GHSA-runtime0 > dependency node@26.0.0".to_owned()],
        )
    );
    // It was found from the first result on, and names the advisory in the second.
    let second = format!("scan {:040x}", 2);
    let scan = told
        .nodes
        .iter()
        .find(|node| name(&told, &node.id) == second && node.asset_id.as_deref() == Some(&a));
    let done = scan.and_then(|node| node.at.as_deref());
    let finding = told.nodes.iter().find(|node| node.kind == "finding");
    let first = finding.and_then(|node| node.at.as_deref());
    assert!(first < done);
    assert_eq!(times(&told, "found", "finding:"), [[done, None]]);
    assert_eq!(times(&told, "cites", "advisory:"), [[done, None]]);
    let about = told
        .edges
        .iter()
        .find(|edge| edge.relation == "about" && edge.source.starts_with("finding:"));
    assert_eq!(about.and_then(|edge| edge.at.as_deref()), first);
    // A finding's own document says the same, from the result that has it.
    let start = Start::Finding {
        asset: &a,
        finding: "names-it",
    };
    let of_it = world.asked(&alice, start).await?.map_err(fail)?;
    assert_eq!(times(&of_it, "cites", "advisory:"), [[done, None]]);

    // So many versions of one that no other is reached.
    let cap = usize::try_from(MATCHES)?;
    let versions: Vec<String> = (1..=cap.saturating_add(1))
        .map(|n| format!("26.1.{n}"))
        .collect();
    let states: Vec<States<'_>> = versions.iter().map(|one| node(one, "lock")).collect();
    world.publish(&alice, &a, 3, 1, &states, &[]).await?;
    world
        .publish(&alice, &c, 1, 1, &[node("26.15.0", "lock")], &[])
        .await?;
    world.settle().await?;
    let told = world.followed(&alice, RUNTIME, None).await?;
    sound(&told);
    let cut = |told: &Investigation, part: &str| {
        let one = told.limits.iter().find(|one| one.part == part);
        one.map(|one| one.truncated)
    };
    assert_eq!(repositories(&told).len(), 1);
    assert_eq!(
        (
            cut(&told, "matches"),
            cut(&told, "repositories"),
            cut(&told, "followed")
        ),
        (Some(true), Some(true), Some(true))
    );
    let alone = world.followed(&alice, RUNTIME, Some(&a)).await?;
    assert_eq!(
        (cut(&alone, "matches"), cut(&alone, "repositories")),
        (Some(true), Some(false)),
        "nobody asked about another"
    );
    world.end().await
}

/// A result is followed to what it was made from, to every answer about it with
/// the advisory and the part that each gives as a reason, and to the one that
/// took its place; and of what is not hers, or nobody's, she is told that it is
/// unknown, before anything of it is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_is_followed_to_what_it_rests_on_and_what_became_of_it() -> Outcome {
    let mut world = World::new().await?;
    let (alice, hers) = world.owner_of(7, 2).await?;
    let (bob, his) = world.owner_of(8, 1).await?;
    let [a, c] = [0, 1].map(|n| hers.get(n).cloned().unwrap_or_default());
    let b = his.first().cloned().unwrap_or_default();
    let plane = "00000000-0000-4000-8000-000000000001";
    let rules = world
        .store
        .rules_in_force(plane, true, "3.0.0", Some(RULES));
    rules.await.map_err(fail)?;
    world.feed(1, &[]).await?;
    let node: States<'_> = ("node", "26.15.0", "lock");
    world.publish(&alice, &a, 1, 20, &[node], &[]).await?;
    world.publish(&bob, &b, 1, 20, &[node], &[]).await?;
    let observed = world.ago(72 * 60).await?;
    for (who, asset) in [(&alice, &a), (&bob, &b)] {
        world
            .state(who, asset, &build(&observed, "26.15.0"))
            .await?;
    }
    world.settle().await?;
    world.feed(2, &[runtime(2, "26.15.1")]).await?;
    world.settle().await?;

    let server = "Synthetic: server.tests";
    let of = |told: &Investigation, title: &str| -> Result<String, Failure> {
        Ok(claim(told, title)?.id.replace("claim:", ""))
    };
    let named = world.followed(&alice, RUNTIME, None).await?;
    let stated = of(&named, server)?;
    let ask = |asset, claim| Start::Claim { asset, claim };
    let told = world.asked(&alice, ask(&a, &stated)).await?.map_err(fail)?;
    sound(&told);
    assert_eq!(told.root, format!("claim:{stated}"));
    assert_eq!(
        kinds(&told),
        BTreeMap::from([
            ("advisory", 1),
            ("claim", 1),
            ("event", 1),
            ("part", 1),
            ("record", 1),
            ("repository", 1),
            ("standing", 2),
        ]),
        "and none of the other results of its record"
    );
    let root = claim(&told, server)?;
    assert_eq!(
        root,
        claim(&named, server)
            .map(|one| {
                let mut one = one.clone();
                one.facts.remove("touched");
                one
            })
            .as_ref()
            .map_err(ToString::to_string)?,
        "what is said of it is what is said beside an advisory"
    );
    assert_eq!(became(&told, server), ["current", "stale"]);
    assert!(
        told.nodes
            .iter()
            .all(|node| flag(node, "namesIt").is_none()),
        "no advisory is asked about"
    );
    assert_eq!(
        joined(&told, "because"),
        [format!("standing stale > advisory {RUNTIME}")]
    );
    assert_eq!(
        joined(&told, "rests_on"),
        [format!("claim {server} > part node@26.15.0")]
    );
    assert_eq!(
        joined(&told, "made_from"),
        [format!("claim {server} > record Release gate")]
    );
    assert_eq!(
        gaps(&told),
        BTreeSet::from([("advisory", "as_told_last"), ("deployed", "no_collector")])
    );

    // One that a scan made: its scan and commit, and the version that the advisory names.
    let made = "No advisory of the feed names a version in its inventory";
    let of_scan = of(&named, made)?;
    let told = world
        .asked(&alice, ask(&a, &of_scan))
        .await?
        .map_err(fail)?;
    sound(&told);
    let first = format!("{:040x}", 1);
    assert_eq!(
        joined(&told, "made_from"),
        [format!("claim {made} > scan {first}")]
    );
    assert_eq!(
        joined(&told, "rests_on"),
        [format!("claim {made} > dependency node@26.15.0")]
    );
    assert_eq!(
        joined(&told, "names"),
        [format!("advisory {RUNTIME} > dependency node@26.15.0")]
    );

    // A newer record takes its place: each of the two leads to the other, and what became of the first stays.
    let observed = world.ago(60).await?;
    world
        .state(&alice, &a, &build(&observed, "26.15.1"))
        .await?;
    world.settle().await?;
    let told = world.asked(&alice, ask(&a, &stated)).await?.map_err(fail)?;
    sound(&told);
    let replaced = joined(&told, "replaced_by");
    assert_eq!(replaced, [format!("claim {server} > claim {server}")]);
    assert_eq!(became(&told, server), ["current", "stale", "replaced"]);
    let edge = told
        .edges
        .iter()
        .find(|edge| edge.relation == "replaced_by");
    let newer = edge.ok_or("the newer one")?.target.replace("claim:", "");
    let told = world.asked(&alice, ask(&a, &newer)).await?.map_err(fail)?;
    sound(&told);
    assert_eq!(joined(&told, "replaced_by"), replaced);
    assert_eq!(became(&told, server), ["current"]);

    // What is another's, what is nobody's, and what is of another repository of hers is the same to her: unknown.
    let bobs = world.followed(&bob, RUNTIME, None).await?;
    let bobs = of(&bobs, server)?;
    let nobodys = "76543210-89ab-4cde-8f01-23456789abcd";
    for (asset, id) in [
        (&a, bobs.as_str()),
        (&a, nobodys),
        (&b, bobs.as_str()),
        (&b, stated.as_str()),
        (&c, stated.as_str()),
    ] {
        assert_eq!(
            world.asked(&alice, ask(asset, id)).await?,
            Err(Refused::Unknown)
        );
    }
    // Of a repository that is not hers nothing is read, whichever result is asked for; and of one that is, a guess reads what a hit does.
    world.count_reads().await?;
    for id in [bobs.as_str(), nobodys] {
        let (told, read) = world.counted(&alice, ask(&b, id)).await?;
        assert_eq!(told, Err(Refused::Unknown));
        assert_eq!((read.answers, read.parts), (0, 0));
    }
    let (_, guessed) = world.counted(&alice, ask(&a, bobs.as_str())).await?;
    let (_, unheld) = world.counted(&alice, ask(&a, nobodys)).await?;
    assert_eq!(
        (guessed.answers, guessed.parts, guessed.grants),
        (unheld.answers, unheld.parts, unheld.grants)
    );
    let mixed = Account {
        principal: bob.principal.clone(),
        workspace: alice.workspace.clone(),
    };
    assert_eq!(
        world.asked(&mixed, ask(&a, &stated)).await?,
        Err(Refused::NotOwner)
    );
    world.end().await
}
