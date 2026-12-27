//! One question followed through a workspace's records (NX-8, ADR-129)
//! against PostgreSQL: what an advisory and a finding are joined to, that each
//! record is told as its own page tells it, from when until when it was so,
//! what is not known, and that nothing of another workspace is in any of it.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet};

use nv_authority_pg::Limits;
use nv_authority_pg::advisories::Feed;
use nv_authority_pg::assets::{AssetStore, Refused};
use nv_authority_pg::assurance::Record;
use nv_authority_pg::dependencies::Quotas;
use nv_authority_pg::findings::Decide;
use nv_authority_pg::investigation::{
    Edge, FOLLOWED, Investigation, Node, RECORDED_WITH, REPOSITORIES, Start,
};
use nv_authority_pg::relationships::Basis;
use nv_manifests::advisory::Advisory;
use serde_json::{Value, json};

mod common;

use common::scanned::{CORRELATION, States, World, advisory, fail, whole_coverage};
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

    /// The `n`th feed, each a minute later than the one before, that states these.
    async fn feed(&mut self, n: u32, records: &[Value]) -> Outcome {
        let as_of = self.ago(60_i32.saturating_sub(i32::try_from(n)?)).await?;
        let advisories = records
            .iter()
            .map(|record| Some((Advisory::read(record)?, record.to_string())))
            .collect::<Option<_>>()
            .ok_or("every record is an advisory")?;
        let feed = Feed {
            name: "Synthetic feed".to_owned(),
            as_of,
            digest: format!("{n:064x}"),
            advisories,
        };
        self.store.take_feed(feed).await.map_err(fail)?;
        Ok(())
    }

    /// Everything is judged and asked about again that waits for it.
    async fn settle(&self) -> Outcome {
        for asset in self.store.to_judge(100).await.map_err(fail)? {
            self.store.judge(&asset, CORRELATION).await.map_err(fail)?;
        }
        let due = self.store.to_review(Vec::new(), 100).await;
        for asset in due.map_err(fail)? {
            self.store.review(&asset, CORRELATION).await.map_err(fail)?;
        }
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
        BTreeSet::from([("recorded_with", Some(RECORDED_WITH))])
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
    assert!(
        known.contains(&("advisory", "kept_as_it_is_now")),
        "{known:?}"
    );

    // By another id it goes by it is the same question, and of one repository that it does not name it says so.
    let again = world.followed(&alice, &alias, None).await?;
    let ids = |told: &Investigation| -> Vec<String> {
        told.nodes.iter().map(|node| node.id.clone()).collect()
    };
    assert_eq!(
        (again.root.clone(), ids(&again)),
        (told.root.clone(), ids(&told))
    );
    let only = world.followed(&alice, RUNTIME, Some(&c)).await?;
    assert_eq!(kinds(&only), BTreeMap::from([("advisory", 1)]));
    assert!(gaps(&only).contains(&("repositories", "none_named")));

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
    world.end().await
}
