//! The held-out cases of ADR-127, told to the real store step by step. They
//! were written from the requirement's words by authors who had not seen this
//! code, and each answer was given by two judges who worked apart
//! (`held-out/recall.json` says how, and `held-out/recall-short.json`). What
//! is counted is what matters to a reader: a result said to hold that does
//! not, and one recalled that nothing touched.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use nv_authority_pg::advisories::Feed;
use nv_authority_pg::assets::Refused;
use nv_authority_pg::assurance::Record;
use nv_manifests::advisory::Advisory;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

mod common;

use common::scanned::{CORRELATION, World, fail, of_everything, whole_coverage};
use common::{Account, Failure, Outcome};

#[derive(Deserialize)]
struct HeldOut {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    steps: Vec<Value>,
    /// By check: what may be said of its newest result.
    truth: BTreeMap<String, String>,
}

/// A name of a case as the digest or the commit it stands for.
fn named(name: &str, length: usize) -> String {
    let mut hex = Sha256::digest(name.as_bytes())
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        });
    hex.truncate(length);
    hex
}

fn text<'a>(step: &'a Value, key: &str) -> Result<&'a str, Failure> {
    let found = step.get(key).and_then(Value::as_str);
    found.ok_or_else(|| format!("{key} in {step}").into())
}

/// A list of `a|b|c`, each split; what is no text in it is left out.
fn split(list: Option<&Value>) -> Vec<Vec<String>> {
    let each = list.and_then(Value::as_array).into_iter().flatten();
    each.filter_map(Value::as_str)
        .map(|one| one.split('|').map(str::to_owned).collect())
        .collect()
}

/// One case as it goes on: what the feed states so far, and how it is.
struct Telling<'a> {
    world: &'a mut World,
    who: Account,
    asset: String,
    /// The now of the case, from which its hours are counted back.
    now: String,
    /// Each advisory as it was last stated.
    advisories: BTreeMap<String, Value>,
    /// How often the feed was told of, and in which state it is.
    told: i32,
    feed: String,
}

impl Telling<'_> {
    async fn sql(&mut self, statement: &'static str) -> Outcome {
        sqlx::query(statement)
            .bind(self.asset.clone())
            .execute(&mut self.world.owner)
            .await?;
        Ok(())
    }

    /// The feed as it stands now, each time a minute later than before.
    async fn feed(&mut self) -> Outcome {
        self.told = self.told.saturating_add(1);
        let as_of: String = sqlx::query_scalar(
            "SELECT to_char((now() - interval '2 hours' + $1 * interval '1 minute') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
        )
        .bind(self.told)
        .fetch_one(&mut self.world.owner)
        .await?;
        let advisories = self
            .advisories
            .values()
            .map(|record| Some((Advisory::read(record)?, record.to_string())))
            .collect::<Option<_>>()
            .ok_or("every record is an advisory")?;
        let feed = Feed {
            name: "Held-out feed".to_owned(),
            provenance: of_everything(&as_of),
            as_of,
            digest: format!("{:064x}", self.told),
            advisories,
        };
        self.world.hand_in(feed).await?;
        self.state_of_feed().await
    }

    async fn state_of_feed(&mut self) -> Outcome {
        let statement = match self.feed.as_str() {
            "missing" => "DELETE FROM nv_advisory_feed WHERE $1 <> ''",
            "unread" => {
                "UPDATE nv_advisory_feed SET read_at = now() - interval '1 hour' WHERE $1 <> ''"
            }
            "old" => {
                "WITH s AS (UPDATE nv_advisory_snapshots SET as_of = now() - interval '8 days'),
                      j AS (UPDATE nv_asset_advisory_judgements SET as_of = now() - interval '8 days'),
                      r AS (UPDATE nv_assurance_reviews SET aged_at = now() - interval '1 second')
                 UPDATE nv_advisory_feed SET as_of = now() - interval '8 days', read_at = now() WHERE $1 <> ''"
            }
            _ => return Ok(()),
        };
        self.sql(statement).await
    }

    /// A record of a build, as its owner hands it in.
    async fn record(&mut self, step: &Value) -> Outcome {
        let hours = step.get("record").and_then(Value::as_f64);
        let observed: String = sqlx::query_scalar(
            "SELECT to_char(($2::timestamptz - $1 * interval '1 hour') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
        )
        .bind(hours.ok_or("when it was observed")?)
        .bind(&self.now)
        .fetch_one(&mut self.world.owner)
        .await?;
        let parts = split(step.get("parts"));
        let components = parts.iter().filter_map(|part| match part.as_slice() {
            [layer, kind, name, version] => Some(json!({
                "layer": layer, "kind": kind, "name": name, "version": (version != "-").then_some(version), "foundIn": "a held-out case",
            })),
            _ => None,
        });
        let none = Map::new();
        let checks = step.get("checks").and_then(Value::as_object);
        let claims = checks.unwrap_or(&none).iter().map(|(key, said)| {
            let needs = split(Some(said));
            json!({
                "key": key, "title": "Held out", "scope": "As its case says.", "outcome": said.get(0), "freshDays": said.get(1),
                "engine": { "name": "held-out", "version": null, "digest": null },
                "restsOn": needs.iter().filter_map(|need| match need.as_slice() {
                    [layer, kind, name] => Some(json!({ "layer": layer, "kind": kind, "name": name })),
                    _ => None,
                }).collect::<Vec<_>>(),
            })
        });
        let document = json!({
            "schema": "nebulavisory.qualification/1", "name": "Held out", "revision": named("build", 40), "artifact": null, "observedAt": observed,
            "policy": { "id": "gate", "version": step.get("policy").and_then(Value::as_i64).unwrap_or(1) },
            "components": components.collect::<Vec<_>>(), "claims": claims.collect::<Vec<_>>(),
        });
        let record = Record::read(&document).map_err(|why| format!("{why:?}: {document}"))?;
        let (principal, workspace) = (&self.who.principal, &self.who.workspace);
        self.world
            .store
            .take_record(principal, workspace, &self.asset, record, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        Ok(())
    }

    /// A scan of the branch, which is where it found it.
    async fn scan(&mut self, step: &Value, nth: u32) -> Outcome {
        let hours = step.get("scan").and_then(Value::as_f64);
        let commit = text(step, "commit")?;
        let whole = step.get("whole").and_then(Value::as_bool).unwrap_or(true);
        let packages = split(step.get("packages"));
        let (mut kinds, mut states) = (Vec::new(), Vec::new());
        for package in &packages {
            let [kind, name, version] = package.as_slice() else {
                return Err(format!("a package in {step}").into());
            };
            kinds.push(kind.as_str());
            states.push((name.as_str(), version.as_str(), "lock"));
        }
        let mut coverage = whole_coverage();
        for key in ["complete", "inventoryComplete"] {
            if let Some(said) = coverage.get_mut(key) {
                *said = whole.into();
            }
        }
        let listed = Some(states.len());
        self.world
            .scan_saying(&self.who, &self.asset, nth, &coverage, listed, &states)
            .await?;
        // The one just made, at its own time, by its own rules, of its own commit.
        let scan: String = sqlx::query_scalar(
            "UPDATE nv_code_scans s SET requested_at = t.at, started_at = t.at, claimed_at = t.at, finished_at = t.at, ruleset_digest = $4, commit_sha = $5
               FROM (SELECT $6::timestamptz - $3 * interval '1 hour' AS at) t WHERE s.asset_id = $1::uuid AND s.commit_sha = $2 RETURNING s.scan_id::text",
        )
        .bind(&self.asset)
        .bind(format!("{nth:040x}"))
        .bind(hours.ok_or("when it was made")?)
        .bind(named(text(step, "rules")?, 64))
        .bind(named(commit, 40))
        .bind(&self.now)
        .fetch_one(&mut self.world.owner)
        .await?;
        sqlx::query(
            "UPDATE nv_code_scan_components c SET ecosystem = p.kind FROM unnest($2::text[]) WITH ORDINALITY AS p(kind, place)
              WHERE c.scan_id = $1::uuid AND c.ordinal = p.place - 1",
        )
        .bind(&scan)
        .bind(kinds)
        .execute(&mut self.world.owner)
        .await?;
        if step.get("grave").and_then(Value::as_i64).unwrap_or(0) > 0 {
            sqlx::query(
                "INSERT INTO nv_code_scan_findings(scan_id, workspace_id, finding_id, asset_id, commit_sha, engine_version, ruleset, rule_id, category, severity,
                                                   verdict, title, why, fix, path, line)
                 SELECT scan_id, workspace_id, 'held-out', asset_id, commit_sha, engine_version, ruleset, 'held-out', 'security', 'critical',
                        'proven', 'Held out', '', '', 'a.js', 1 FROM nv_code_scans WHERE scan_id = $1::uuid",
            )
            .bind(&scan)
            .execute(&mut self.world.owner)
            .await?;
        }
        self.branch(commit).await
    }

    async fn branch(&mut self, commit: &str) -> Outcome {
        sqlx::query(
            "UPDATE nv_asset_repositories SET head_branch = default_branch, head_sha = $2, head_checked_at = now() WHERE asset_id = $1::uuid",
        )
        .bind(&self.asset)
        .bind(named(commit, 40))
        .execute(&mut self.world.owner)
        .await?;
        Ok(())
    }

    /// What its publisher says of an advisory now.
    async fn advisory(&mut self, step: &Value, nth: u32) -> Outcome {
        let id = text(step, "advisory")?;
        let (kind, name) = text(step, "of")?.split_once('|').ok_or("a package")?;
        let ecosystem = match kind {
            "npm" => "npm",
            "pypi" => "PyPI",
            "cargo" => "crates.io",
            "go" => "Go",
            other => return Err(format!("no advisory is of {other}").into()),
        };
        self.advisories.insert(
            id.to_owned(),
            json!({
                "id": id, "modified": modified(nth), "summary": "Held out", "aliases": [], "database_specific": { "severity": "HIGH" },
                "affected": [{ "package": { "ecosystem": ecosystem, "name": name },
                               "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": text(step, "from")? }, { "fixed": text(step, "to")? }] }] }],
            }),
        );
        self.feed().await
    }

    /// One that nobody heard of is withdrawn from nothing: the feed is another file that says the same.
    async fn withdraw(&mut self, step: &Value, nth: u32) -> Outcome {
        let one = self.advisories.get_mut(text(step, "withdraw")?);
        if let Some(fields) = one.and_then(Value::as_object_mut) {
            fields.insert("modified".to_owned(), modified(nth).into());
            fields.insert("withdrawn".to_owned(), modified(nth).into());
        }
        self.feed().await
    }

    async fn revoke(&mut self, step: &Value) -> Outcome {
        let version = step.get("revoke").and_then(Value::as_i64).unwrap_or(1);
        let policy = ("gate", i32::try_from(version)?);
        let (principal, workspace) = (&self.who.principal, &self.who.workspace);
        let store = &self.world.store;
        let revoked = store.revoke_qualification_policy(
            principal,
            workspace,
            policy,
            "Held out.",
            CORRELATION,
        );
        match revoked.await.map_err(fail)? {
            // A policy that nothing was made under is not taken back.
            Ok(_) | Err(Refused::Unknown) => Ok(()),
            Err(refused) => Err(fail(refused)),
        }
    }

    async fn access(&mut self, step: &Value) -> Outcome {
        let (principal, workspace) = (&self.who.principal, &self.who.workspace);
        let (store, asset) = (&self.world.store, &self.asset);
        if text(step, "access")? == "ended" {
            let ended = store.deselect(principal, workspace, asset, CORRELATION);
            ended.await.map_err(fail)?.map_err(fail)?;
        } else {
            let restored = store.select(principal, workspace, asset, CORRELATION);
            restored.await.map_err(fail)?.map_err(fail)?;
        }
        Ok(())
    }

    /// A scan that was asked for and has not finished. No case says that it found the branch elsewhere, so it is of
    /// where that is.
    async fn scanning(&mut self) -> Outcome {
        self.sql(
            "INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine,
                                       engine_version, ruleset, state, reason, stage, attempts, max_attempts, budget_files, budget_bytes, budget_seconds, requested_at)
             SELECT gen_random_uuid(), g.workspace_id, g.asset_id, g.authority_id, g.epoch, s.requested_by, 'held-out-queued', r.head_sha,
                    'uranus', '3.0.0', 'test', 'queued', 'admitted', 'queued', 0, 3, 10, 1000, 60, now()
               FROM nv_asset_grants g JOIN nv_code_scans s USING (asset_id) JOIN nv_asset_repositories r USING (asset_id) WHERE g.asset_id = $1::uuid AND g.state = 'verified' LIMIT 1",
        )
        .await
    }

    /// What is learned at one step. A scan names its rules and its commit too, so it is asked for first.
    async fn tell(&mut self, step: &Value, nth: u32) -> Outcome {
        let is = |key: &str| step.get(key).is_some();
        if is("record") {
            self.record(step).await
        } else if is("scan") {
            self.scan(step, nth).await
        } else if is("branch") {
            self.branch(text(step, "branch")?).await
        } else if is("rules") {
            self.rules(text(step, "rules")?).await
        } else if is("advisory") {
            self.advisory(step, nth).await
        } else if is("withdraw") {
            self.withdraw(step, nth).await
        } else if is("revoke") {
            self.revoke(step).await
        } else if is("access") {
            self.access(step).await
        } else if is("scanning") {
            self.scanning().await
        } else {
            text(step, "feed")?.clone_into(&mut self.feed);
            if self.feed == "current" {
                self.feed().await
            } else {
                self.state_of_feed().await
            }
        }
    }

    /// What the plane does within seconds of any change, in two loops of which
    /// either may come first.
    async fn follow(&mut self) -> Outcome {
        let (store, asset) = (&self.world.store, &self.asset);
        store.review(asset, CORRELATION).await.map_err(fail)?;
        store.judge(asset, CORRELATION).await.map_err(fail)?;
        store.review(asset, CORRELATION).await.map_err(fail)?;
        Ok(())
    }

    /// Which rules are in force, as a plane that starts with them says it.
    async fn rules(&mut self, name: &str) -> Outcome {
        let digest = named(name, 64);
        let (store, plane) = (&self.world.store, "00000000-0000-4000-8000-000000000001");
        let said = store.rules_in_force(plane, true, "3.0.0", Some(&digest));
        said.await.map_err(fail)
    }

    /// What is said of the newest result of each check, in the judges' three words.
    async fn said(&self) -> Result<HashMap<String, &'static str>, Failure> {
        let (principal, workspace) = (&self.who.principal, &self.who.workspace);
        let store = &self.world.store;
        let read = store.assurance(principal, workspace, Some(&self.asset));
        let assets = read.await.map_err(fail)?.map_err(fail)?.assets;
        let claims = assets.iter().flat_map(|one| &one.claims);
        Ok(claims
            .filter_map(|claim| {
                let word = match claim.state.as_deref() {
                    None => "unasked",
                    Some("replaced") => return None,
                    Some("current") => "current",
                    Some("stale") => "recheck",
                    // Under way: for what it was recalled for.
                    Some("requalifying") if changed(&claim.because) => "recheck",
                    Some(_) => "unknown",
                };
                Some((claim.key.clone(), word))
            })
            .collect())
    }
}

/// When the `nth` step's word on an advisory was written: each after the one before.
fn modified(nth: u32) -> String {
    format!("2026-01-01T00:{nth:02}:00Z")
}

/// Whether a reason says that something changed, and not only that something is not known.
fn changed(because: &Value) -> bool {
    let unknowing = [
        "access_ended",
        "advisory_may_affect",
        "not_observed",
        "source_missing",
        "source_unread",
        "source_old",
    ];
    let whys = because.as_array().into_iter().flatten();
    whys.filter_map(|one| one.get("why")?.as_str())
        .any(|why| !unknowing.contains(&why))
}

/// One case from its first step, and what is said at its end.
async fn told(
    world: &mut World,
    n: u64,
    case: &Case,
) -> Result<HashMap<String, &'static str>, Failure> {
    // A deployment has one feed: what the case before heard of it is taken out first.
    sqlx::raw_sql(
        "DELETE FROM nv_asset_advisories; DELETE FROM nv_asset_advisory_judgements; DELETE FROM nv_advisory_feed; DELETE FROM nv_advisories;
         DELETE FROM nv_advisory_snapshots; DELETE FROM nv_advisory_coverage; DELETE FROM nv_advisory_lists;",
    )
    .execute(&mut world.owner)
    .await?;
    let (who, assets) = world.owner_of(n, 1).await?;
    let now = sqlx::query_scalar("SELECT now()::text")
        .fetch_one(&mut world.owner)
        .await?;
    let mut telling = Telling {
        world,
        who,
        asset: assets.into_iter().next().ok_or("a repository")?,
        now,
        advisories: BTreeMap::new(),
        told: 0,
        feed: "current".to_owned(),
    };
    telling.rules("R1").await?;
    telling.feed().await?;
    for (nth, step) in (1_u32..).zip(&case.steps) {
        telling
            .tell(step, nth)
            .await
            .map_err(|error| format!("{} step {nth}: {error}", case.id))?;
        telling.follow().await?;
    }
    telling.said().await
}

/// Every held-out case, each in a workspace of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_held_out_cases_are_said_as_their_judges_say_them() -> Outcome {
    let mut cases = Vec::new();
    for set in [
        include_str!("held-out/recall.json"),
        include_str!("held-out/recall-short.json"),
    ] {
        cases.extend(serde_json::from_str::<HeldOut>(set)?.cases);
    }
    assert_eq!(cases.len(), 81);
    let mut world = World::new().await?;
    // How many results are rightly said so, and each that is not.
    let mut right: BTreeMap<&str, usize> = BTreeMap::new();
    let mut wrong = Vec::new();
    for (n, case) in (1_u64..).zip(&cases) {
        let heard = told(&mut world, n, case).await?;
        for (check, truth) in &case.truth {
            // Of what is not claimed nobody is told that it holds: without any feed there is no claim about advisories.
            let said = heard.get(check).copied().unwrap_or("unknown");
            if said == truth {
                let count = right.entry(said).or_default();
                *count = count.saturating_add(1);
            } else {
                wrong.push(format!("{} {check}: said {said}, judged {truth}", case.id));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
    let judged = BTreeMap::from([("current", 105), ("recheck", 68), ("unknown", 26)]);
    assert_eq!(right, judged, "none was passed over");
    world.end().await
}
