//! A followed repository (NX-7, ADR-123) against PostgreSQL: what a push may
//! do, what a look may, and what stops either. The races are forced, each held
//! open at the point it is about, and not left to luck.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::mpsc;
use std::time::Duration;

use nv_authority::asset::{Action, Stage};
use nv_authority::connection::{
    BranchMove, ConnectionState, Effect, Revoke, ScanFacts, ScanVerdict, issuer_id, judge_scan,
};
use nv_authority::session::Instant;
use nv_authority_pg::assets::{AssetStore, Authorised, Observation, Refused, RepositoryFacts};
use nv_authority_pg::scans::{Admitted, Budget};
use nv_authority_pg::watch::{
    AUTOMATIC_LIVE, Due, Every, Head, Look, Offer, Push, Settled, Taken, Tidied,
    WATCHES_PER_WORKSPACE, WatchView, Wish,
};
use sqlx::{AssertSqlSafe, Connection};

mod common;

use common::{ASSET_WRITES, Account, Failure, Outcome, PATIENT, Scratch, account, someone_waits};

const APP: u64 = 42;
const SEVEN: u64 = 7;
const CORRELATION: &str = "test:watch";
const PUSHES: Wish = Wish {
    on_push: true,
    every: None,
};
const DAILY: Wish = Wish {
    on_push: false,
    every: Some(Every::Day),
};
const BOTH: Wish = Wish {
    on_push: true,
    ..DAILY
};
/// The asset's live approval, by its id.
const LIVE: &str =
    "SELECT w.watch_id FROM nv_asset_watches w WHERE w.asset_id = q.asset AND w.ended_at IS NULL";
/// A day passes for the schedule of the asset.
const A_DAY_ON: &str = "UPDATE nv_asset_watches SET last_scheduled_at = last_scheduled_at - interval '1 day' WHERE asset_id = $1::uuid";
/// Ninety-one days pass for the asset's approval.
const EXPIRES: &str = "UPDATE nv_asset_watches SET approved_at = approved_at - interval '91 days', expires_at = expires_at - interval '91 days'
                        WHERE asset_id = $1::uuid AND ended_at IS NULL";

fn fail<E: std::fmt::Debug>(error: E) -> Failure {
    format!("{error:?}").into()
}

/// A commit's id, one for each letter.
fn sha(letter: char) -> String {
    letter.to_string().repeat(40)
}

/// A digest that differs with the body.
fn digest(body: &str) -> String {
    body.bytes()
        .cycle()
        .take(32)
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn head(letter: char) -> Head {
    Head {
        branch: "main".to_owned(),
        sha: sha(letter),
    }
}

fn moved(id: u64, branch: &str, from: char, to: char) -> BranchMove {
    BranchMove {
        repository: id.to_string(),
        branch: branch.to_owned(),
        before: Some(sha(from)),
        after: Some(sha(to)),
        occurred_at: Some(Instant::from_micros(1_766_534_400_000_000)),
    }
}

/// The control plane's own judgement of an admission (`nv-control-plane` `allows`).
fn judging(
    look: &Look,
    offer: &Offer,
) -> impl FnOnce(Option<&Authorised>) -> Result<(), &'static str> + Send + 'static + use<> {
    let (workspace, asset, owner) = (
        look.workspace_id.clone(),
        look.asset_id.clone(),
        look.approved_by.clone(),
    );
    let (authority, epoch) = (offer.authority_id.clone(), offer.authority_epoch);
    move |now| {
        let issuer = issuer_id(APP);
        let clock = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| i64::try_from(since.as_micros()).unwrap_or(0));
        let facts = ScanFacts {
            stage: Stage::Admission,
            action: Action::RunAnalysis,
            workspace_id: &workspace,
            asset_id: &asset,
            requester: &owner,
            role: Some("owner"),
            authority: now.map(|found| &found.grant),
            current_epoch: now.map_or(0, |found| found.current_epoch),
            admitted_authority: &authority,
            admitted_epoch: epoch,
            cancel_requested: false,
            out_of_time: false,
            issuer: &issuer,
            now: Instant::from_micros(clock),
        };
        match judge_scan(&facts) {
            ScanVerdict::Go => Ok(()),
            ScanVerdict::Fenced(reason) => Err(reason),
            ScanVerdict::Cancelled | ScanVerdict::OutOfTime => Err("refused"),
        }
    }
}

fn seen(ids: &[u64], source: &'static str) -> Observation {
    Observation {
        installation_id: SEVEN,
        account_id: 900,
        account_login: "octo".to_owned(),
        account_kind: "user",
        repository_selection: "selected",
        permissions: r#"{"contents": "read", "metadata": "read"}"#.to_owned(),
        state: ConnectionState::Verified,
        reason: "verified",
        provider_user: None,
        repositories: Some(
            ids.iter()
                .map(|id| RepositoryFacts {
                    provider_repository_id: *id,
                    full_name: format!("octo/repo-{id:03}"),
                    default_branch: "main".to_owned(),
                    private: true,
                })
                .collect(),
        ),
        source,
    }
}

/// A store as the plane has it, one owner, and an installation that lists
/// `octo/repo-<id>` for each id, the first selected.
struct World {
    scratch: Scratch,
    store: AssetStore,
    alice: Account,
    connection: String,
    /// The assets, in the ids' order.
    assets: Vec<String>,
}

impl World {
    async fn new(ids: &[u64]) -> Result<Self, Failure> {
        let mut scratch = Scratch::new().await?;
        let address = scratch.role(&ASSET_WRITES).await?;
        let store = AssetStore::connect_lazy_in(&address, "public", PATIENT).map_err(fail)?;
        store.verify_role().await.map_err(fail)?;
        store
            .register_issuer(APP, "nebulavisory-dev")
            .await
            .map_err(fail)?;
        let mut owner = scratch.owner().await?;
        let alice = account(&mut owner).await?;
        owner.close().await?;
        let connection = store
            .bind(
                &alice.principal,
                &alice.workspace,
                &issuer_id(APP),
                None,
                seen(ids, "connect"),
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let mut listed = store
            .overview(&alice.principal, &alice.workspace)
            .await
            .map_err(fail)?
            .map_err(fail)?
            .repositories;
        listed.sort_by(|one, other| one.full_name.cmp(&other.full_name));
        let assets = listed.iter().map(|one| one.asset_id.clone()).collect();
        let world = Self {
            scratch,
            store,
            alice,
            connection,
            assets,
        };
        world.select(world.asset(0)?).await?;
        Ok(world)
    }

    fn asset(&self, at: usize) -> Result<&str, Failure> {
        Ok(self.assets.get(at).ok_or("an asset")?)
    }

    async fn select(&self, asset: &str) -> Outcome {
        let (p, w) = (&self.alice.principal, &self.alice.workspace);
        self.store
            .select(p, w, asset, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        Ok(())
    }

    async fn follow(&self, asset: &str, wish: Wish) -> Result<Result<(), Refused>, Failure> {
        let (p, w) = (&self.alice.principal, &self.alice.workspace);
        self.store
            .set_watch(p, w, asset, wish, CORRELATION)
            .await
            .map_err(fail)
    }

    async fn pause(&self, asset: &str, paused: bool) -> Result<Result<(), Refused>, Failure> {
        let (p, w) = (&self.alice.principal, &self.alice.workspace);
        self.store
            .pause_watch(p, w, asset, paused, CORRELATION)
            .await
            .map_err(fail)
    }

    async fn unfollow(&self, asset: &str) -> Result<Result<(), Refused>, Failure> {
        let (p, w) = (&self.alice.principal, &self.alice.workspace);
        self.store
            .end_watch(p, w, asset, CORRELATION)
            .await
            .map_err(fail)
    }

    /// Runs `statement` as the database's owner, `$1` the asset.
    async fn sql(&self, statement: &'static str, asset: &str) -> Outcome {
        let mut owner = self.scratch.owner().await?;
        sqlx::query(statement)
            .bind(asset)
            .execute(&mut owner)
            .await?;
        owner.close().await?;
        Ok(())
    }

    /// One text the database gives, of the asset `q.asset`: null is `-`.
    async fn text(&self, expression: &str, asset: &str) -> Result<String, Failure> {
        let mut owner = self.scratch.owner().await?;
        let found: String = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT COALESCE(({expression})::text, '-') FROM (SELECT $1::uuid AS asset) q"
        )))
        .bind(asset)
        .fetch_one(&mut owner)
        .await?;
        owner.close().await?;
        Ok(found)
    }

    async fn view(&self, asset: &str) -> Result<WatchView, Failure> {
        self.store
            .watches(&self.alice.principal, &self.alice.workspace)
            .await
            .map_err(fail)?
            .map_err(fail)?
            .into_iter()
            .find(|one| one.asset_id == asset)
            .ok_or_else(|| "a watch".into())
    }

    /// The asset's events, oldest first, as `source:before>after=state/outcome`.
    async fn events(&self, asset: &str) -> Result<Vec<String>, Failure> {
        let (p, w) = (&self.alice.principal, &self.alice.workspace);
        let events = self
            .store
            .watch_events(p, w, asset)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let letter = |id: &Option<String>| {
            id.as_deref()
                .and_then(|id| id.get(..1))
                .unwrap_or("-")
                .to_owned()
        };
        Ok(events
            .iter()
            .rev()
            .map(|one| {
                format!(
                    "{}:{}>{}={}/{}",
                    one.source,
                    letter(&one.before),
                    letter(&one.after),
                    one.state,
                    one.outcome.as_deref().unwrap_or("-")
                )
            })
            .collect())
    }

    /// What the audit says of the asset's watch, oldest first; `+` where somebody did it.
    async fn audit(&self, asset: &str) -> Result<String, Failure> {
        self.text(
            "SELECT string_agg(a.stage || ':' || a.reason || CASE WHEN a.actor_principal_id IS NULL THEN '' ELSE '+' END, ' ' ORDER BY a.at)
               FROM nv_asset_audit a WHERE a.asset_id = q.asset AND (a.stage = 'watch' OR a.reason LIKE 'admitted%')",
            asset,
        )
        .await
    }

    /// Makes the asset's look due, whatever it waits for.
    async fn hasten(&self, asset: &str) -> Outcome {
        self.sql(
            "UPDATE nv_asset_watches SET next_look_at = now() - interval '1 second', not_before = now() - interval '1 second'
              WHERE asset_id = $1::uuid AND ended_at IS NULL",
            asset,
        )
        .await
    }

    async fn tidy(&self) -> Result<Tidied, Failure> {
        self.store.tidy_watches(CORRELATION).await.map_err(fail)
    }

    /// The asset's look, when it is the one due in its workspace.
    async fn due(&self, asset: &str) -> Result<Option<Due>, Failure> {
        let due = self.store.due_looks(100).await.map_err(fail)?;
        Ok(due
            .map_err(fail)?
            .into_iter()
            .find(|due| due.asset_id == asset))
    }

    async fn begin(&self, due: &Due, ticket: u8) -> Result<Option<Look>, Failure> {
        self.store
            .begin_look(due, &format!("{ticket:064x}"), CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)
    }

    /// A look at the asset now, reserved.
    async fn look(&self, asset: &str, ticket: u8) -> Result<Look, Failure> {
        self.hasten(asset).await?;
        let due = self.due(asset).await?.ok_or("a look that is due")?;
        self.begin(&due, ticket)
            .await?
            .ok_or_else(|| "a look reserved".into())
    }

    async fn offer(&self, asset: &str) -> Result<Offer, Failure> {
        let found = self
            .store
            .authority(None, &self.alice.workspace, asset)
            .await
            .map_err(fail)?
            .map_err(fail)?
            .ok_or("an authority")?;
        Ok(Offer {
            authority_id: found.grant.authority_id,
            authority_epoch: found.grant.epoch,
            engine_version: "3.0.0",
            ruleset: "uranus-3.0.0",
            ruleset_digest: None,
            budget: Budget::DEFAULT,
        })
    }

    /// Settles `look` with the branch at `letter`'s commit.
    async fn settle(
        &self,
        look: Look,
        asset: &str,
        letter: char,
    ) -> Result<Result<Settled, Refused>, Failure> {
        let offer = self.offer(asset).await?;
        self.settle_on(look, letter, offer).await
    }

    /// Settles `look` so, by the engine and the rules of `offer`.
    async fn settle_on(
        &self,
        look: Look,
        letter: char,
        offer: Offer,
    ) -> Result<Result<Settled, Refused>, Failure> {
        let judge = judging(&look, &offer);
        self.store
            .settle_look(look, head(letter), offer, judge, CORRELATION)
            .await
            .map_err(fail)
    }

    /// A look that is due and is not begun: it was put off, and to when, in minutes from now.
    async fn put_off(&self, asset: &str, ticket: u8) -> Result<String, Failure> {
        self.hasten(asset).await?;
        let due = self.due(asset).await?.ok_or("a look that is due")?;
        assert!(self.begin(&due, ticket).await?.is_none(), "it is put off");
        self.text(
            "SELECT round(extract(epoch FROM w.next_look_at - now()) / 60)::int FROM nv_asset_watches w WHERE w.asset_id = q.asset AND w.ended_at IS NULL",
            asset,
        )
        .await
    }

    /// A person asks for a scan of `letter`'s commit: what that scan says it exists for.
    async fn asks(&self, asset: &str, letter: char) -> Result<String, Failure> {
        let (offer, commit) = (self.offer(asset).await?, sha(letter));
        let admitted = Admitted {
            asset_id: asset,
            authority_id: &offer.authority_id,
            authority_epoch: offer.authority_epoch,
            idempotency_key: "a-person-asked",
            branch: "main",
            commit_sha: &commit,
            asked: std::time::Instant::now(),
            engine_version: "3.0.0",
            ruleset: "uranus-3.0.0",
            budget: Budget::DEFAULT,
        };
        let (p, w) = (&self.alice.principal, &self.alice.workspace);
        let asked = self
            .store
            .enqueue_scan(p, w, &admitted, |_| Ok(()), CORRELATION)
            .await;
        Ok(asked.map_err(fail)?.map_err(fail)?.trigger)
    }

    /// A whole look: the branch is at `letter`'s commit.
    async fn looks(&self, asset: &str, ticket: u8, letter: char) -> Result<Settled, Failure> {
        let look = self.look(asset, ticket).await?;
        self.settle(look, asset, letter).await?.map_err(fail)
    }

    /// A whole look that must queue a scan.
    async fn scans(&self, asset: &str, ticket: u8, letter: char) -> Result<String, Failure> {
        match self.looks(asset, ticket, letter).await? {
            Settled::Scan(scan) => Ok(scan),
            other => Err(format!("a scan of {letter} is queued: {other:?}").into()),
        }
    }

    /// The asset's live scan ends so, as if asked for ten minutes earlier.
    async fn scan_ends(&self, asset: &str, state: &'static str, reason: &'static str) -> Outcome {
        let mut owner = self.scratch.owner().await?;
        let ended = sqlx::query(
            "UPDATE nv_code_scans SET state = $2, reason = $3, stage = 'finished', finished_at = clock_timestamp(),
                    coverage = CASE WHEN $2 = 'succeeded' THEN '{\"waived\": \"listed\"}'::jsonb END, finding_count = CASE WHEN $2 = 'succeeded' THEN 0 END,
                    requested_at = requested_at - interval '10 minutes'
              WHERE asset_id = $1::uuid AND state IN ('queued', 'running')",
        )
        .bind(asset)
        .bind(state)
        .bind(reason)
        .execute(&mut owner)
        .await?
        .rows_affected();
        owner.close().await?;
        assert_eq!(ended, 1, "one live scan ends");
        Ok(())
    }

    async fn push(&self, id: u64, delivery: &str, from: char, to: char) -> Result<Taken, Failure> {
        let change = moved(id, "main", from, to);
        self.pushed((&issuer_id(APP), SEVEN), delivery, delivery, &change)
            .await
    }

    async fn pushed(
        &self,
        (issuer, installation): (&str, u64),
        delivery: &str,
        body: &str,
        moved: &BranchMove,
    ) -> Result<Taken, Failure> {
        let push = Push {
            issuer,
            installation,
            delivery,
            digest: &digest(body),
            moved,
        };
        self.store.take_push(&push).await.map_err(fail)
    }

    /// The connection is verified and passes, by its owner or by no one.
    async fn verify(&self, by: Option<&Account>, source: &'static str) -> Outcome {
        let facts = self
            .store
            .connection_by_system(&self.connection)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        self.store
            .record_verification(
                by.map(|one| (one.principal.as_str(), one.workspace.as_str())),
                &self.connection,
                facts.revision,
                &issuer_id(APP),
                seen(&[101, 102, 103], source),
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)
    }
}

/// A push is written down once, for the one branch an owner has followed, and
/// otherwise leaves no trace; it never touches the connection.
#[tokio::test]
async fn a_push_is_taken_once_and_only_where_it_is_followed() -> Outcome {
    let world = World::new(&[101, 102]).await?;
    let asset = world.asset(0)?;
    let revision = "SELECT revision FROM nv_asset_connections LIMIT 1";
    let before = world.text(revision, asset).await?;
    assert_eq!(world.push(101, "d-0", 'a', 'b').await?, Taken::Unwatched);

    assert_eq!(world.follow(asset, PUSHES).await?, Ok(()));
    let issuer = issuer_id(APP);
    let ours = (issuer.as_str(), SEVEN);
    let main = moved(101, "main", 'a', 'b');
    let deleted = BranchMove {
        after: None,
        ..main.clone()
    };
    let foreign = BranchMove {
        repository: "group/project".to_owned(),
        ..main.clone()
    };
    for (what, from, change) in [
        ("another repository", ours, moved(102, "main", 'a', 'b')),
        ("another branch", ours, moved(101, "dev", 'a', 'b')),
        ("another installation", (ours.0, 8), main.clone()),
        (
            "another provider's",
            ("synthetic-app:1", SEVEN),
            main.clone(),
        ),
        ("a deleted branch", ours, deleted),
        ("an id of another form", ours, foreign),
    ] {
        let taken = world.pushed(from, "d-1", "one", &change).await?;
        assert_eq!(taken, Taken::Unwatched, "{what}");
    }
    assert_eq!(world.events(asset).await?, Vec::<String>::new());

    let fresh = world.pushed(ours, "d-1", "one", &main).await?;
    assert_eq!(fresh, Taken::Fresh);
    // The signature does not cover the delivery's id: the same bytes are the
    // same event under any, and an id already used names what it named.
    for (delivery, body) in [("d-1", "one"), ("d-2", "one"), ("d-1", "two")] {
        let again = world.pushed(ours, delivery, body, &main).await?;
        assert_eq!(again, Taken::Duplicate, "{delivery} {body}");
    }
    assert_eq!(world.events(asset).await?, ["delivery:a>b=pending/-"]);
    let view = world.view(asset).await?;
    assert_eq!((view.pending, view.last_delivery_at.is_some()), (1, true));

    assert_eq!(world.pause(asset, true).await?, Ok(()));
    assert_eq!(world.push(101, "d-3", 'b', 'c').await?, Taken::Unwatched);
    assert_eq!(world.pause(asset, false).await?, Ok(()));
    assert_eq!(world.follow(asset, DAILY).await?, Ok(()));
    assert_eq!(world.push(101, "d-4", 'b', 'c').await?, Taken::Unwatched);
    assert_eq!(world.text(revision, asset).await?, before);
    let recorded = "SELECT count(*) FROM nv_asset_webhook_deliveries";
    assert_eq!(world.text(recorded, asset).await?, "0");
    world.scratch.drop().await
}

/// Pushes that come twice, late or in the wrong order lead to one look, whose
/// answer is where the branch is now; the scan it queues reads that commit,
/// says why it exists, and was asked for by nobody.
#[tokio::test]
async fn pushes_in_any_order_lead_to_the_commit_the_branch_is_at() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    assert_eq!(world.push(101, "d-2", 'b', 'c').await?, Taken::Fresh);
    assert_eq!(world.push(101, "d-1", 'a', 'b').await?, Taken::Fresh);
    assert_eq!(world.push(101, "d-2", 'b', 'c').await?, Taken::Duplicate);

    let scan = world.scans(asset, 1, 'c').await?;
    assert_eq!(
        world.events(asset).await?,
        [
            "delivery:b>c=settled/scan_queued",
            "delivery:a>b=settled/scan_queued"
        ]
    );
    let queued = "SELECT s.commit_sha || ' ' || s.trigger || ' ' || s.state || ' ' || s.reason FROM nv_code_scans s WHERE s.asset_id = q.asset";
    assert_eq!(
        world.text(queued, asset).await?,
        format!("{} push queued admitted", sha('c'))
    );
    let leads = "SELECT count(*) FROM nv_asset_events e WHERE e.asset_id = q.asset AND e.scan_id IS NOT NULL";
    assert_eq!(world.text(leads, asset).await?, "2");
    assert_eq!(
        world.audit(asset).await?,
        "watch:watch_set+ admission:admitted_push"
    );
    let view = world.view(asset).await?;
    assert_eq!(
        (
            view.live_scan_id,
            view.last_outcome.as_deref(),
            view.next_look_at
        ),
        (Some(scan), Some("scan_queued"), None)
    );
    assert_eq!((view.failures, view.pending), (0, 0));

    // While it is under way nothing is asked, and what is pushed waits.
    assert_eq!(world.push(101, "d-3", 'c', 'd').await?, Taken::Fresh);
    world.hasten(asset).await?;
    assert_eq!(world.due(asset).await?, None);
    world.scan_ends(asset, "succeeded", "published").await?;
    // Late: the branch went back to what was read. There is nothing new.
    let settled = world.looks(asset, 2, 'c').await?;
    assert_eq!(settled, Settled::Nothing("no_new_commit"));
    assert_eq!(
        world.events(asset).await?.last().map(String::as_str),
        Some("delivery:c>d=settled/no_new_commit")
    );
    world.scratch.drop().await
}

/// No push told: the hourly look finds that the branch moved, writes down what
/// was missed, and has it scanned. The first look of all has nothing to
/// compare with, and invents no event.
#[tokio::test]
async fn a_missed_push_is_found_and_written_down() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.scans(asset, 1, 'a').await?;
    world.scan_ends(asset, "succeeded", "published").await?;
    assert_eq!(world.events(asset).await?, Vec::<String>::new());

    let settled = world.looks(asset, 2, 'a').await?;
    assert_eq!(settled, Settled::Nothing("no_new_commit"));
    let hourly = "SELECT w.next_look_at BETWEEN now() + interval '50 minutes' AND now() + interval '70 minutes'
                    FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    assert_eq!(world.text(hourly, asset).await?, "true");

    world.scans(asset, 3, 'b').await?;
    assert_eq!(world.events(asset).await?, ["look:a>b=settled/scan_queued"]);
    let triggers =
        "SELECT string_agg(s.trigger, ' ') FROM nv_code_scans s WHERE s.asset_id = q.asset";
    assert_eq!(world.text(triggers, asset).await?, "catch_up catch_up");
    world.scan_ends(asset, "succeeded", "published").await?;

    // Neither a page that asked where the branch is, nor an approval given
    // again, nor a look that had to wait hides what the next look finds.
    world
        .sql(
            "UPDATE nv_asset_repositories SET head_sha = repeat('c', 40) WHERE asset_id = $1::uuid",
            asset,
        )
        .await?;
    world.follow(asset, BOTH).await?.map_err(fail)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    let look = world.look(asset, 4).await?;
    assert_eq!(world.asks(asset, 'b').await?, "person");
    let settled = world.settle(look, asset, 'c').await?;
    assert_eq!(settled, Ok(Settled::Later("scan_under_way")));
    assert_eq!(world.events(asset).await?.len(), 1);
    world.scan_ends(asset, "succeeded", "published").await?;
    world.scans(asset, 5, 'c').await?;
    assert_eq!(
        world.events(asset).await?.last().map(String::as_str),
        Some("look:b>c=settled/scan_queued")
    );
    world.scan_ends(asset, "failed", "worker_failed").await?;

    // What a push told is not said to have been missed: the look at 'd' answers
    // the push that came before it, and one that arrives late is not found twice.
    world.push(101, "d-1", 'c', 'd').await?;
    world.scans(asset, 6, 'd').await?;
    world.scan_ends(asset, "failed", "worker_failed").await?;
    let told = world.events(asset).await?;
    world.scans(asset, 7, 'd').await?;
    assert_eq!(world.events(asset).await?, told);
    world.scratch.drop().await
}

/// What a scan's end says of its commit, and what it does not: only a reason
/// of the commit's own, or a person's, leaves it unread; otherwise it is tried
/// again, three times a day at most, and what is pushed then is answered so. Of
/// another engine none of it says anything.
#[tokio::test]
async fn a_commit_is_tried_again_unless_the_reason_is_its_own() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-1", 'a', 'b').await?;
    for (ticket, state, reason) in [
        (1, "fenced", "authority_changed"),
        (2, "failed", "worker_failed"),
        (3, "failed", "source_unavailable"),
    ] {
        world.scans(asset, ticket, 'b').await?;
        world.scan_ends(asset, state, reason).await?;
    }
    world.push(101, "d-2", 'a', 'b').await?;
    let settled = world.looks(asset, 4, 'b').await?;
    assert_eq!(settled, Settled::Nothing("tried_too_often"));
    assert_eq!(
        world.events(asset).await?.last().map(String::as_str),
        Some("delivery:a>b=settled/tried_too_often")
    );
    // Another commit is another matter, and is looked at as soon as it is
    // pushed, until a person stops its scan.
    world.push(101, "d-3", 'b', 'c').await?;
    let soon = "SELECT w.next_look_at <= now() + interval '61 seconds' FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    assert_eq!(world.text(soon, asset).await?, "true");
    for (ticket, letter, state, reason, left) in [
        (5, 'c', "cancelled", "cancelled", "cancelled"),
        (7, 'd', "failed", "budget_exceeded", "cannot_be_scanned"),
    ] {
        world.scans(asset, ticket, letter).await?;
        world.scan_ends(asset, state, reason).await?;
        let settled = world.looks(asset, ticket + 1, letter).await?;
        assert_eq!(settled, Settled::Nothing(left), "{reason}");
    }
    // The next engine reads what this one could not, and what this one had tried
    // too often, counts its own tries, and says for itself when it has read it;
    // and other rules are another reading.
    let (next, rules) = ("3.1.0", "uranus-3.1.0");
    for (ticket, letter, engine_version, ruleset, ends) in [
        (9, 'd', next, rules, Some(("succeeded", "published"))),
        (10, 'b', next, rules, Some(("failed", "worker_failed"))),
        (11, 'b', next, rules, Some(("succeeded", "published"))),
        (12, 'b', next, rules, None),
        (
            13,
            'b',
            next,
            "uranus-3.1.1",
            Some(("succeeded", "published")),
        ),
        (14, 'b', "3.1.1", rules, Some(("succeeded", "published"))),
    ] {
        let offer = Offer {
            engine_version,
            ruleset,
            ..world.offer(asset).await?
        };
        let look = world.look(asset, ticket).await?;
        let settled = world.settle_on(look, letter, offer).await?.map_err(fail)?;
        if let Some((state, reason)) = ends {
            assert!(matches!(settled, Settled::Scan(_)), "{ticket}: {settled:?}");
            world.scan_ends(asset, state, reason).await?;
        } else {
            assert_eq!(settled, Settled::Nothing("no_new_commit"), "{ticket}");
        }
    }
    world.scratch.drop().await
}

/// Other rules come into force: what a scan claimed by the ones before is not
/// relied on, and where its owner has pushes followed, the repository is looked
/// at as soon as the pause after the last look is over, and its commit read
/// again, though it did not move. Paused by its owner, it waits.
#[tokio::test]
async fn other_rules_have_a_commit_read_again() -> Outcome {
    const BEFORE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const NOW: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    let world = World::new(&[101, 102]).await?;
    let (asset, paused) = (world.asset(0)?, world.asset(1)?);
    world.select(paused).await?;
    let review = async |asset: &str, rules: &str| {
        let plane = "00000000-0000-4000-8000-000000000001";
        let said = world
            .store
            .rules_in_force(plane, true, "3.0.0", Some(rules));
        said.await.map_err(fail)?;
        let review = world.store.review(asset, CORRELATION).await;
        let one = review.map_err(fail)?.ok_or("a review that is due")?;
        Ok::<_, Failure>((one.recalled, one.restored))
    };
    let by = "UPDATE nv_code_scans SET ruleset_digest = COALESCE(ruleset_digest, repeat('1', 64)) WHERE asset_id = $1::uuid";
    for (ticket, asset) in [(1, asset), (4, paused)] {
        world.follow(asset, PUSHES).await?.map_err(fail)?;
        world.scans(asset, ticket, 'a').await?;
        world.scan_ends(asset, "succeeded", "published").await?;
        world.sql(by, asset).await?;
        assert_eq!(review(asset, BEFORE).await?, (0, 0));
        assert!(world.due(asset).await?.is_none(), "not for an hour");
    }
    world.pause(paused, true).await?.map_err(fail)?;
    for asset in [asset, paused] {
        // What it found in the code, and what it found of its packages.
        assert_eq!(review(asset, NOW).await?, (2, 0));
    }
    assert!(world.due(asset).await?.is_none(), "it was just looked at");
    let next = "SELECT (w.next_look_at = w.not_before)::text FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    assert_eq!(world.text(next, asset).await?, "true");
    let over = "UPDATE nv_asset_watches SET not_before = now(), next_look_at = LEAST(next_look_at, now()) WHERE asset_id = $1::uuid AND next_look_at = not_before";
    for asset in [asset, paused] {
        world.sql(over, asset).await?;
    }
    assert!(world.due(paused).await?.is_none(), "it is paused");
    let due = world.due(asset).await?.ok_or("it is due")?;
    let look = world.begin(&due, 2).await?.ok_or("a look reserved")?;
    let offer = Offer {
        ruleset_digest: Some(NOW.to_owned()),
        ..world.offer(asset).await?
    };
    let settled = world.settle_on(look, 'a', offer).await?.map_err(fail)?;
    assert!(matches!(settled, Settled::Scan(_)), "{settled:?}");
    // It is said to be under way, and is not asked for again meanwhile.
    let state = "SELECT string_agg(DISTINCT t.state, ' ') FROM nv_assurance_standings t WHERE t.asset_id = q.asset AND t.state <> 'replaced'";
    assert_eq!(review(asset, NOW).await?, (0, 0));
    assert_eq!(world.text(state, asset).await?, "requalifying");
    world.scan_ends(asset, "succeeded", "published").await?;
    world
        .sql(
            "UPDATE nv_code_scans SET ruleset_digest = COALESCE(ruleset_digest, repeat('2', 64)) WHERE asset_id = $1::uuid",
            asset,
        )
        .await?;
    // It stands, and does not hold again: this scan says nothing of what it read, so it never passed.
    assert_eq!(review(asset, NOW).await?, (0, 0));
    assert_eq!(world.text(state, asset).await?, "current");
    // Read by the rules in force, the commit is known again.
    let look = world.look(asset, 3).await?;
    let offer = Offer {
        ruleset_digest: Some(NOW.to_owned()),
        ..world.offer(asset).await?
    };
    let settled = world.settle_on(look, 'a', offer).await?;
    assert_eq!(settled, Ok(Settled::Nothing("no_new_commit")));
    // By the same digest, and from before a scan listed what the repository waives: it is read once more, however often it was.
    let unlisted = "WITH one AS (UPDATE nv_code_scans SET coverage = coverage - 'waived' WHERE asset_id = $1::uuid AND state = 'succeeded' RETURNING *)
         INSERT INTO nv_code_scans
         SELECT (jsonb_populate_record(NULL::nv_code_scans, to_jsonb(s) || jsonb_build_object('scan_id', gen_random_uuid(), 'idempotency_key', 'as-before-' || gen_random_uuid()))).*
           FROM (SELECT * FROM one ORDER BY requested_at DESC LIMIT 1) s, generate_series(1, 4)";
    world.sql(unlisted, asset).await?;
    let look = world.look(asset, 5).await?;
    let offer = Offer {
        ruleset_digest: Some(NOW.to_owned()),
        ..world.offer(asset).await?
    };
    let settled = world.settle_on(look, 'a', offer).await?.map_err(fail)?;
    assert!(matches!(settled, Settled::Scan(_)), "{settled:?}");
    // But not every hour, where a worker of before is left running and says nothing of it either.
    world.scan_ends(asset, "succeeded", "published").await?;
    world.sql(unlisted, asset).await?;
    let look = world.look(asset, 6).await?;
    let offer = Offer {
        ruleset_digest: Some(NOW.to_owned()),
        ..world.offer(asset).await?
    };
    let settled = world.settle_on(look, 'a', offer).await?;
    assert_eq!(settled, Ok(Settled::Nothing("tried_too_often")));
    world.scratch.drop().await
}

/// A push is its sender's word that the branch moved. Until somebody has looked,
/// which may be a while where there is no room, what was found of the commit
/// before is not said to stand, nor that it fell; one that tells of nothing new
/// changes nothing.
#[tokio::test]
async fn a_push_that_nobody_looked_after_leaves_open_what_stood() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    let review = async || {
        let review = world.store.review(asset, CORRELATION).await;
        Ok::<_, Failure>(review.map_err(fail)?.map(|one| (one.recalled, one.changed)))
    };
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.scans(asset, 1, 'a').await?;
    world.scan_ends(asset, "succeeded", "published").await?;
    assert_eq!(review().await?, Some((0, 0)));
    assert_eq!(world.text(SAID, asset).await?, "current");

    // One that came late and names the commit that was read, then one that names another, and one more that came late.
    assert_eq!(world.push(101, "d-1", 'b', 'a').await?, Taken::Fresh);
    assert_eq!(review().await?, None);
    assert_eq!(world.push(101, "d-2", 'a', 'c').await?, Taken::Fresh);
    assert_eq!(review().await?, Some((2, 2)));
    assert_eq!(world.push(101, "d-3", 'd', 'a').await?, Taken::Fresh);
    assert_eq!(review().await?, None);
    assert_eq!(world.text(SAID, asset).await?, "unknown push_told c");

    // Looked after, it is where the branch is, and is scanned.
    world.scans(asset, 2, 'c').await?;
    assert_eq!(review().await?, Some((0, 0)));
    assert_eq!(
        world.text(SAID, asset).await?,
        "requalifying revision_moved c"
    );
    world.scratch.drop().await
}

/// What is said of the asset's results, with the gravest reason and the first character of what is there now.
const SAID: &str = "SELECT string_agg(DISTINCT concat_ws(' ', t.state, t.because -> 0 ->> 'why', left(t.because -> 0 ->> 'now', 1)), ', ')
                      FROM nv_assurance_standings t WHERE t.asset_id = q.asset AND t.state <> 'replaced'";

/// Where a branch is, is known as of when GitHub was asked, whoever asked and
/// whatever became of it: what was pushed while it answered is not in the
/// answer, nor does it go away with the watch it came for.
#[tokio::test]
async fn a_branch_is_known_as_of_when_it_was_asked_for() -> Outcome {
    let begun = std::time::Instant::now();
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    let said = async || {
        let review = world.store.review(asset, CORRELATION).await;
        review.map_err(fail)?;
        world.text(SAID, asset).await
    };
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-1", 'a', 'b').await?;
    let look = world.look(asset, 1).await?;
    world.push(101, "d-2", 'b', 'c').await?;
    let settled = world.settle(look, asset, 'b').await?;
    assert!(matches!(settled, Ok(Settled::Scan(_))), "{settled:?}");
    world.scan_ends(asset, "succeeded", "published").await?;
    assert_eq!(said().await?, "unknown push_told c");
    world.unfollow(asset).await?.map_err(fail)?;
    assert_eq!(said().await?, "unknown push_told c");

    // A person asks for a scan, and while it goes for another: that is answered with the first, and yet GitHub was asked.
    world.asks(asset, 'c').await?;
    assert_eq!(said().await?, "requalifying revision_moved c");
    world.asks(asset, 'd').await?;
    world.scan_ends(asset, "succeeded", "published").await?;
    assert_eq!(said().await?, "stale revision_moved d");

    // An answer to a question from before is no news of the branch, however late it comes.
    let offer = world.offer(asset).await?;
    let (p, w) = (&world.alice.principal, &world.alice.workspace);
    let stands = (offer.authority_id.as_str(), offer.authority_epoch);
    let answers = async |branch: &'static str, letter: char, asked| {
        let commit = sha(letter);
        let kept = world
            .store
            .record_head(p, w, asset, stands, (branch, &commit), asked);
        let kept = kept.await.map_err(fail)?.map_err(fail)?;
        Ok::<_, Failure>((kept.branch, kept.sha.get(..1).map(str::to_owned)))
    };
    let at = |branch: &str, letter: &str| (branch.to_owned(), Some(letter.to_owned()));
    let now = std::time::Instant::now;
    assert_eq!(answers("main", 'c', now()).await?, at("main", "c"));
    assert_eq!(said().await?, "current");
    assert_eq!(answers("main", 'd', begun).await?, at("main", "c"));
    assert_eq!(said().await?, "current");

    // Another branch is the default one, as a listing of the connection says, and nobody looked there yet.
    let renamed =
        "UPDATE nv_asset_repositories SET default_branch = 'develop' WHERE asset_id = $1::uuid";
    world.sql(renamed, asset).await?;
    assert_eq!(said().await?, "unknown branch_changed d");
    assert_eq!(answers("develop", 'c', now()).await?, at("develop", "c"));
    assert_eq!(said().await?, "current");
    world.scratch.drop().await
}

/// A schedule scans when its interval has passed, though the commit was read
/// before, and not sooner, nor for a branch that moved: followed so alone, it
/// asks GitHub nothing until then. A new approval counts from the scan just made.
#[tokio::test]
async fn a_schedule_scans_when_it_is_time_and_not_before() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, DAILY).await?.map_err(fail)?;
    world.scans(asset, 1, 'a').await?;
    world.scan_ends(asset, "succeeded", "published").await?;
    // What is told of the next is when it is time, and not the hour in which the
    // service asks itself whether that scan has to be made again.
    let due = "SELECT to_char((w.last_scheduled_at + interval '1 day') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    let told = world.view(asset).await?.next_look_at;
    assert_eq!(told, Some(world.text(due, asset).await?));
    assert_eq!(world.put_off(asset, 2).await?, "1440");
    world.sql(A_DAY_ON, asset).await?;
    world.scans(asset, 3, 'a').await?;
    world.scan_ends(asset, "succeeded", "published").await?;

    let weekly = Wish {
        every: Some(Every::Week),
        ..DAILY
    };
    world.follow(asset, weekly).await?.map_err(fail)?;
    assert_eq!(world.put_off(asset, 4).await?, "10080");
    world.unfollow(asset).await?.map_err(fail)?;
    world.follow(asset, weekly).await?.map_err(fail)?;
    assert_eq!(world.put_off(asset, 5).await?, "10080");

    // What was pushed while pushes counted is no reason once they do not: it
    // waits for the schedule too.
    world.follow(asset, BOTH).await?.map_err(fail)?;
    world.push(101, "d-0", 'a', 'b').await?;
    world.follow(asset, DAILY).await?.map_err(fail)?;
    assert_eq!(world.put_off(asset, 5).await?, "1440");
    // With pushes too, the schedule's scan is made when it is time, and answers
    // what was pushed: a branch that never rests does not put it off for ever.
    world.follow(asset, BOTH).await?.map_err(fail)?;
    world.sql(A_DAY_ON, asset).await?;
    world.push(101, "d-1", 'a', 'b').await?;
    world.scans(asset, 6, 'b').await?;
    world.scan_ends(asset, "succeeded", "published").await?;
    world.push(101, "d-2", 'b', 'c').await?;
    world.scans(asset, 7, 'c').await?;
    world.scan_ends(asset, "succeeded", "published").await?;
    let triggers = "SELECT string_agg(s.trigger, ' ' ORDER BY s.finished_at) FROM nv_code_scans s WHERE s.asset_id = q.asset";
    assert_eq!(
        world.text(triggers, asset).await?,
        "schedule schedule schedule push"
    );
    assert_eq!(
        world.events(asset).await?,
        [
            "delivery:a>b=settled/scan_queued",
            "delivery:a>b=settled/scan_queued",
            "delivery:b>c=settled/scan_queued"
        ]
    );
    world.scratch.drop().await
}

/// A schedule's scan that failed for no reason of its commit's is owed still:
/// it is made again within the hour, three times a day at most.
#[tokio::test]
async fn a_schedules_scan_that_was_lost_is_made_again() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, DAILY).await?.map_err(fail)?;
    let within = "SELECT round(extract(epoch FROM w.next_look_at - w.last_look_at) / 3600)::int FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    for ticket in 1..=3 {
        world.scans(asset, ticket, 'a').await?;
        world.scan_ends(asset, "failed", "worker_failed").await?;
        assert_eq!(world.text(within, asset).await?, "1");
        // Its owner is told so while it is owed, and after the third the next day's.
        let told = world.view(asset).await?.next_look_at;
        let hour = "SELECT to_char(w.next_look_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') FROM nv_asset_watches w WHERE w.asset_id = q.asset";
        assert_eq!(told == Some(world.text(hour, asset).await?), ticket < 3);
    }
    assert_eq!(world.put_off(asset, 4).await?, "1440");
    // One that its commit is the reason of is not made again, nor one that a scan since has read.
    let two_days = "UPDATE nv_code_scans SET requested_at = requested_at - interval '2 days' WHERE asset_id = $1::uuid";
    for (ticket, state, reason) in [
        (5, "failed", "budget_exceeded"),
        (7, "cancelled", "cancelled"),
    ] {
        world.sql(two_days, asset).await?;
        world.sql(A_DAY_ON, asset).await?;
        world.scans(asset, ticket, 'a').await?;
        world.scan_ends(asset, state, reason).await?;
        assert_eq!(world.put_off(asset, ticket + 1).await?, "1440", "{reason}");
    }
    world.sql(two_days, asset).await?;
    world.sql(A_DAY_ON, asset).await?;
    world.scans(asset, 9, 'a').await?;
    world.scan_ends(asset, "failed", "worker_failed").await?;
    assert_eq!(world.asks(asset, 'a').await?, "person");
    world.scan_ends(asset, "succeeded", "published").await?;
    world
        .sql(
            "UPDATE nv_code_scans SET requested_at = now() WHERE asset_id = $1::uuid AND trigger = 'person'",
            asset,
        )
        .await?;
    assert_eq!(world.put_off(asset, 10).await?, "1440");
    world.scratch.drop().await
}

/// A look lost with its process: it was charged as it began, is not made twice
/// at once, is made again once its reservation lapses, and what the lost one
/// brings back late changes nothing.
#[tokio::test]
async fn a_look_that_is_lost_is_made_again_and_settles_nothing_late() -> Outcome {
    let world = World::new(&[101, 102]).await?;
    let (asset, other) = (world.asset(0)?, world.asset(1)?);
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-1", 'a', 'b').await?;
    world.hasten(asset).await?;
    let due = world.due(asset).await?.ok_or("due")?;
    let lost = world.begin(&due, 1).await?.ok_or("reserved")?;
    assert!(world.begin(&due, 2).await?.is_none(), "one look at a time");
    // The workspace's other repository waits for it.
    world.select(other).await?;
    world.follow(other, PUSHES).await?.map_err(fail)?;
    assert_eq!(world.due(other).await?, None);
    // Also where another plane had read that it was due before this look began.
    let read_before = Due {
        asset_id: other.to_owned(),
        watch_id: world.text(LIVE, other).await?,
        ..due.clone()
    };
    assert!(world.begin(&read_before, 2).await?.is_none());
    // One under way has not failed, and has said nothing yet.
    let view = world.view(asset).await?;
    assert_eq!(
        (view.failures, view.last_look_at, view.last_outcome),
        (0, None, None)
    );

    world
        .sql(
            "UPDATE nv_asset_watches SET look_until = now() - interval '1 second' WHERE asset_id = $1::uuid",
            asset,
        )
        .await?;
    // Waited out like one that failed, told of as lost, and no longer in the other's way.
    let view = world.view(asset).await?;
    assert_eq!(
        (view.failures, view.last_outcome.as_deref()),
        (1, Some("look_lost"))
    );
    assert_eq!(world.due(asset).await?, None);
    assert!(world.due(other).await?.is_some());
    world.unfollow(other).await?.map_err(fail)?;
    let again = world.look(asset, 3).await?;
    let view = world.view(asset).await?;
    assert_eq!(
        (view.failures, view.last_outcome.as_deref()),
        (1, Some("look_lost"))
    );
    assert!(view.last_look_at.is_some());
    let late = world.settle(lost, asset, 'b').await?;
    assert_eq!(late, Err(Refused::Changed));
    let scans = "SELECT count(*) FROM nv_code_scans s WHERE s.asset_id = q.asset";
    assert_eq!(world.text(scans, asset).await?, "0");
    let settled = world.settle(again, asset, 'b').await?;
    assert!(matches!(settled, Ok(Settled::Scan(_))), "{settled:?}");
    assert_eq!(world.view(asset).await?.failures, 0);
    assert_eq!(
        world.events(asset).await?,
        ["delivery:a>b=settled/scan_queued"]
    );
    world.scratch.drop().await
}

/// A look that keeps failing is made less often, is one line of the activity
/// for each reason and not for each look, and is made at once after somebody
/// verified the connection, though not after another look did.
#[tokio::test]
async fn a_look_that_fails_waits_longer_and_says_so_once() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    let wait = "SELECT round(extract(epoch FROM w.not_before - w.last_look_at))::int FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    // Whether each may have the connection verified, and whether it did.
    for (ticket, reason, seconds, may, did) in [
        (1, "provider_unavailable", "60", true, false),
        (2, "provider_unavailable", "120", true, true),
        (3, "provider_rate_limited", "240", false, false),
        (4, "provider_rate_limited", "480", false, false),
    ] {
        let look = world.look(asset, ticket).await?;
        assert_eq!(look.may_verify, may, "look {ticket}");
        world
            .store
            .fail_look(look, reason, did, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(world.text(wait, asset).await?, seconds, "look {ticket}");
    }
    assert_eq!(
        world.audit(asset).await?,
        "watch:watch_set+ watch:provider_unavailable watch:provider_rate_limited"
    );
    // A push does not bring it sooner than its wait, nor does approving it again.
    world.push(101, "d-1", 'a', 'b').await?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    assert_eq!(world.due(asset).await?, None);
    let day = "UPDATE nv_asset_watches SET verified_at = verified_at - interval '25 hours' WHERE asset_id = $1::uuid";
    world.sql(day, asset).await?;
    let look = world.look(asset, 5).await?;
    assert!(look.may_verify, "a day after the last");
    let failed = world
        .store
        .fail_look(look, "no_authority", true, CORRELATION);
    failed.await.map_err(fail)?.map_err(fail)?;
    // One that somebody verified is looked at a minute after its last look, and no sooner.
    let soon = "SELECT w.next_look_at BETWEEN w.last_look_at + interval '1 minute' AND now() + interval '1 minute' FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    for (by, source, failures) in [
        (None, "admission", 5),
        (None, "verify", 0),
        (Some(&world.alice), "admission", 0),
    ] {
        world.verify(by, source).await?;
        assert_eq!(world.view(asset).await?.failures, failures, "{source}");
        let kept = "SELECT w.failures || ' ' || (w.look_digest IS NULL) FROM nv_asset_watches w WHERE w.asset_id = q.asset";
        assert_eq!(
            world.text(kept, asset).await?,
            format!("{failures} true"),
            "{source}"
        );
        assert_eq!(
            world.text(soon, asset).await?,
            (failures == 0).to_string(),
            "{source}"
        );
        // The next is lost with its plane, which is a failure too.
        if source == "verify" {
            world.look(asset, 6).await?;
            world
                .sql(
                    "UPDATE nv_asset_watches SET look_until = now() - interval '1 second' WHERE asset_id = $1::uuid",
                    asset,
                )
                .await?;
        }
    }
    world.look(asset, 7).await?;
    world.verify(None, "verify").await?;
    let under_way = "SELECT count(*) FROM nv_asset_watches w WHERE w.asset_id = q.asset AND w.look_until > now()";
    assert_eq!(
        world.text(under_way, asset).await?,
        "1",
        "one under way goes on"
    );
    world.scratch.drop().await
}

/// A verification nobody asked for keeps the authority of what is followed
/// alive, within what its owner approved, and nothing else's; an authority
/// that is over is its owner's alone to renew.
#[tokio::test]
async fn only_an_owner_renews_an_authority_that_is_over() -> Outcome {
    let world = World::new(&[101, 102, 103]).await?;
    let (followed, only_selected, over) = (world.asset(0)?, world.asset(1)?, world.asset(2)?);
    world.select(only_selected).await?;
    world.select(over).await?;
    world.follow(followed, PUSHES).await?.map_err(fail)?;
    world.follow(over, PUSHES).await?.map_err(fail)?;
    world
        .sql(
            "UPDATE nv_asset_grants SET proof_verified_at = now() - interval '25 days', issued_at = now() - interval '25 days',
                    expires_at = CASE WHEN asset_id = $1::uuid THEN now() - interval '1 minute' ELSE now() + interval '5 days' END",
            over,
        )
        .await?;

    let left = "SELECT round(extract(epoch FROM g.expires_at - now()) / 86400)::int || CASE WHEN g.proof_verified_at > now() - interval '1 minute' THEN ' proven' ELSE ' old' END
                  FROM nv_asset_grants g WHERE g.asset_id = q.asset";
    let two_days = "UPDATE nv_asset_grants SET expires_at = now() + interval '2 days' WHERE asset_id = $1::uuid";
    world.verify(None, "admission").await?;
    assert_eq!(world.text(left, followed).await?, "30 proven");
    assert_eq!(world.text(left, only_selected).await?, "5 proven");
    assert_eq!(world.text(left, over).await?, "0 old");
    // No longer than the approval, and not while it is paused.
    for (change, days) in [
        (
            "UPDATE nv_asset_watches SET approved_at = approved_at - interval '80 days', expires_at = expires_at - interval '80 days' WHERE asset_id = $1::uuid",
            "10 proven",
        ),
        (
            "UPDATE nv_asset_watches SET paused_at = now() WHERE asset_id = $1::uuid",
            "2 proven",
        ),
    ] {
        world.sql(change, followed).await?;
        world.sql(two_days, followed).await?;
        world.verify(None, "verify").await?;
        assert_eq!(world.text(left, followed).await?, days);
    }
    world.verify(Some(&world.alice), "verify").await?;
    for asset in [followed, only_selected, over] {
        assert_eq!(world.text(left, asset).await?, "30 proven");
    }
    world.scratch.drop().await
}

/// Automatic scans take half of a workspace's places at most, one repository's
/// follow one another with time between, and a day has a bound: what does not
/// fit waits, without a question to GitHub, and a person's request still finds
/// a place.
#[tokio::test]
async fn automatic_scans_leave_room_and_wait_for_theirs() -> Outcome {
    let world = World::new(&(101..=107).collect::<Vec<u64>>()).await?;
    for asset in world.assets.iter().skip(1) {
        world.select(asset).await?;
    }
    let places = usize::try_from(AUTOMATIC_LIVE)?;
    let (first, sixth, seventh) = (world.asset(0)?, world.asset(places)?, world.asset(6)?);
    for (ticket, asset) in (1_u8..).zip(world.assets.iter().take(places)) {
        world.follow(asset, PUSHES).await?.map_err(fail)?;
        world.scans(asset, ticket, 'a').await?;
    }
    world.follow(sixth, PUSHES).await?.map_err(fail)?;
    let due = world.due(sixth).await?.ok_or("due")?;
    assert!(world.begin(&due, 60).await?.is_none(), "no place for it");
    let view = world.view(sixth).await?;
    assert_eq!(
        (view.last_outcome.as_deref(), view.failures),
        (Some("no_room"), 0)
    );
    assert!(world.due(sixth).await?.is_none(), "it waits");
    // The place taken between the look and its answer: what was found waits too.
    world.scan_ends(first, "succeeded", "published").await?;
    let look = world.look(sixth, 61).await?;
    world
        .sql(
            "UPDATE nv_code_scans SET state = 'queued', stage = 'queued', reason = 'admitted', finished_at = NULL, coverage = NULL, finding_count = NULL
              WHERE asset_id = $1::uuid",
            first,
        )
        .await?;
    let settled = world.settle(look, sixth, 'a').await?;
    assert_eq!(settled, Ok(Settled::Later("no_room")));

    // A person asks: there is room.
    assert_eq!(world.asks(seventh, 'a').await?, "person");

    // Five minutes between two of one repository, and as many as a day allows.
    world.scan_ends(first, "succeeded", "published").await?;
    let frees = "SELECT round(extract(epoch FROM w.next_look_at - now()) / 60)::int FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    for (ticket, change, minutes) in [
        (
            62,
            "UPDATE nv_code_scans SET requested_at = now() - interval '1 minute' WHERE asset_id = $1::uuid",
            "4",
        ),
        // The twenty-fourth latest is twenty-two hours and a half old.
        (
            63,
            "WITH one AS (UPDATE nv_code_scans SET requested_at = now() - interval '10 minutes' WHERE asset_id = $1::uuid RETURNING *)
             INSERT INTO nv_code_scans(scan_id, workspace_id, asset_id, authority_id, authority_epoch, requested_by, idempotency_key, commit_sha, engine,
                                       engine_version, ruleset, state, reason, max_attempts, budget_files, budget_bytes, budget_seconds, stage, finished_at,
                                       coverage, finding_count, requested_at, trigger, watch_id)
             SELECT gen_random_uuid(), s.workspace_id, s.asset_id, s.authority_id, s.authority_epoch, s.requested_by, 'many-scans-' || n, s.commit_sha, s.engine,
                    s.engine_version, s.ruleset, s.state, s.reason, s.max_attempts, s.budget_files, s.budget_bytes, s.budget_seconds, s.stage, s.finished_at,
                    s.coverage, s.finding_count, now() - n * interval '1 hour' + interval '30 minutes', s.trigger, s.watch_id
               FROM one s, generate_series(1, 23) n",
            "90",
        ),
    ] {
        world.sql(change, first).await?;
        world.hasten(first).await?;
        let due = world.due(first).await?.ok_or("due")?;
        assert!(world.begin(&due, ticket).await?.is_none(), "{ticket}");
        assert_eq!(world.text(frees, first).await?, minutes, "{ticket}");
    }
    world.scratch.drop().await
}

/// The files automatic scans read through one connection in an hour have a
/// bound, of which a scan that has only been queued takes what its repository's
/// last one read; one repository larger than the bound is still read, alone.
#[tokio::test]
async fn one_connections_scans_read_so_many_files_an_hour() -> Outcome {
    let world = World::new(&[101, 102]).await?;
    let (large, small) = (world.asset(0)?, world.asset(1)?);
    world.select(small).await?;
    world.follow(large, PUSHES).await?.map_err(fail)?;
    // It read 2,100 files the day before, and is queued again: with the 500 of
    // one that none has read yet, that is over.
    world.scans(large, 1, 'a').await?;
    world.scan_ends(large, "succeeded", "published").await?;
    let read = "UPDATE nv_code_scans SET files_served = 2100, requested_at = now() - interval '1 day', claimed_at = now() - interval '1 day', started_at = now() - interval '1 day',
                       finished_at = now() - interval '1 day' WHERE asset_id = $1::uuid";
    world.sql(read, large).await?;
    world.scans(large, 2, 'b').await?;
    world.follow(small, PUSHES).await?.map_err(fail)?;
    assert_eq!(world.put_off(small, 3).await?, "1");
    let said = world.view(small).await?.last_outcome;
    assert_eq!(said.as_deref(), Some("no_room"));
    // Read within the hour, it counts what it read; after it, nothing.
    world.scan_ends(large, "succeeded", "published").await?;
    for (change, minutes) in [
        (
            "UPDATE nv_code_scans SET files_served = 2100, claimed_at = now() - interval '50 minutes', started_at = now() - interval '50 minutes' WHERE asset_id = $1::uuid AND commit_sha = repeat('b', 40)",
            Some("10"),
        ),
        (
            "UPDATE nv_code_scans SET files_served = 2000 WHERE asset_id = $1::uuid AND commit_sha = repeat('b', 40)",
            None,
        ),
    ] {
        world.sql(change, large).await?;
        match minutes {
            Some(minutes) => assert_eq!(world.put_off(small, 4).await?, minutes),
            None => {
                world.scans(small, 5, 'a').await?;
            }
        }
    }
    world.scan_ends(small, "succeeded", "published").await?;
    // Larger than the whole bound, it is read when nothing else was in the hour.
    // Others that fit are read meanwhile, but not for ever: it waits an hour at
    // most before they wait for it.
    let hours_ago = "UPDATE nv_code_scans SET claimed_at = now() - interval '2 hours', started_at = now() - interval '2 hours' WHERE asset_id = $1::uuid AND started_at IS NOT NULL";
    let reads_400 = "UPDATE nv_code_scans SET files_served = 400, claimed_at = now(), started_at = now() WHERE asset_id = $1::uuid";
    world
        .sql(
            "UPDATE nv_code_scans SET files_served = 4000 WHERE asset_id = $1::uuid AND started_at IS NOT NULL",
            large,
        )
        .await?;
    world.sql(hours_ago, large).await?;
    world.sql(reads_400, small).await?;
    assert_eq!(world.put_off(large, 6).await?, "10");
    world.scans(small, 7, 'b').await?;
    world.scan_ends(small, "succeeded", "published").await?;
    world.sql(reads_400, small).await?;
    assert_eq!(world.put_off(large, 8).await?, "10");
    world
        .sql(
            "UPDATE nv_asset_watches SET files_wait_since = files_wait_since - interval '61 minutes' WHERE asset_id = $1::uuid AND files_wait_since IS NOT NULL",
            large,
        )
        .await?;
    assert_eq!(world.put_off(small, 9).await?, "10");
    world.sql(hours_ago, small).await?;
    assert_eq!(
        world.put_off(small, 10).await?,
        "10",
        "it has waited for less long"
    );
    // Both have waited over an hour: the one that has longer goes, and neither holds the other for ever.
    world
        .sql(
            "UPDATE nv_asset_watches SET files_wait_since = files_wait_since - interval '61 minutes' WHERE asset_id = $1::uuid AND files_wait_since IS NOT NULL",
            small,
        )
        .await?;
    world.scans(large, 11, 'c').await?;
    world.scan_ends(large, "succeeded", "published").await?;
    world.scans(small, 12, 'c').await?;
    world.scratch.drop().await
}

/// Who has been due longest is looked at first, in a workspace as between
/// them: one put off goes behind those that wait, whoever was never seen.
#[tokio::test]
async fn who_is_put_off_goes_behind_who_waits() -> Outcome {
    let world = World::new(&[101, 102]).await?;
    let (never_seen, waits) = (world.asset(0)?, world.asset(1)?);
    world.select(waits).await?;
    world.follow(never_seen, PUSHES).await?.map_err(fail)?;
    world.follow(waits, PUSHES).await?.map_err(fail)?;
    for (statement, asset) in [
        (
            "UPDATE nv_asset_watches SET next_look_at = now() - interval '1 second' WHERE asset_id = $1::uuid",
            never_seen,
        ),
        (
            "UPDATE nv_asset_watches SET next_look_at = now() - interval '1 minute', last_look_at = now() - interval '1 hour' WHERE asset_id = $1::uuid",
            waits,
        ),
    ] {
        world.sql(statement, asset).await?;
    }
    assert!(world.due(waits).await?.is_some());
    assert!(world.due(never_seen).await?.is_none());
    world.scratch.drop().await
}

/// A watch ends with the access it stands on, however that ends, settles what
/// was waiting, and does not come back when the repository is selected again.
#[tokio::test]
async fn a_watch_ends_with_the_access_it_stands_on() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    let (p, w) = (&world.alice.principal, &world.alice.workspace);
    for (ticket, how) in (1_u8..).zip(["deselected", "removed", "disconnected"]) {
        world.follow(asset, PUSHES).await?.map_err(fail)?;
        world.push(101, how, 'a', 'b').await?;
        let look = world.look(asset, ticket).await?;
        let offer = world.offer(asset).await?;
        let store = &world.store;
        match how {
            "deselected" => store
                .deselect(p, w, asset, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?,
            "removed" => {
                let gone = Effect {
                    state: None,
                    fence: false,
                    reverify: false,
                    revoke: Revoke::Repositories(vec![101]),
                };
                store
                    .apply_event(
                        "removal-1",
                        &issuer_id(APP),
                        "installation_repositories",
                        "removed",
                        Some(SEVEN),
                        &digest(how),
                        gone,
                        CORRELATION,
                    )
                    .await
                    .map_err(fail)?;
            }
            _ => store
                .disconnect(p, w, &world.connection, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?,
        }
        let view = world.view(asset).await?;
        assert_eq!(
            (view.state, view.ended_reason.as_deref(), view.pending),
            ("ended", Some("access_ended"), 0),
            "{how}"
        );
        assert_eq!(
            world.events(asset).await?.last().map(String::as_str),
            Some("delivery:a>b=settled/watch_ended"),
            "{how}"
        );
        let judge = judging(&look, &offer);
        let late = store
            .settle_look(look, head('b'), offer, judge, CORRELATION)
            .await
            .map_err(fail)?;
        assert_eq!(late, Err(Refused::Changed), "{how}");
        assert_eq!(world.push(101, "after", 'b', 'c').await?, Taken::Unwatched);
        let again = world.follow(asset, PUSHES).await?;
        assert_eq!(again, Err(Refused::NotSelected), "{how}");
        if how != "disconnected" {
            world.verify(Some(&world.alice), "verify").await?;
            world.select(asset).await?;
            assert_eq!(world.view(asset).await?.state, "ended", "{how}");
        }
    }
    assert_eq!(
        world
            .text("SELECT count(*) FROM nv_code_scans", asset)
            .await?,
        "0"
    );
    world.scratch.drop().await
}

/// Its owner pauses, changes, renews or ends it, and each is what it says and no
/// more; it is over after its time; and it does not outlast its approver's
/// ownership.
#[tokio::test]
async fn an_approval_is_its_owners_and_does_not_outlast_them() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    assert_eq!(world.pause(asset, true).await?, Err(Refused::NotWatched));
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-0", 'a', 'b').await?;
    let approved = world.text(LIVE, asset).await?;
    let days = "SELECT round(extract(epoch FROM w.expires_at - now()) / 86400)::int FROM nv_asset_watches w WHERE w.asset_id = q.asset AND w.ended_at IS NULL";
    let ten_days_on = "UPDATE nv_asset_watches SET approved_at = approved_at - interval '10 days', expires_at = expires_at - interval '10 days' WHERE asset_id = $1::uuid AND ended_at IS NULL";
    world.sql(ten_days_on, asset).await?;
    // Pausing keeps the approval's dates, and once is as good as twice.
    for paused in [true, true] {
        assert_eq!(world.pause(asset, paused).await?, Ok(()));
    }
    assert_eq!(world.view(asset).await?.state, "paused");
    world.hasten(asset).await?;
    assert_eq!(world.due(asset).await?, None);
    // Approved again or otherwise, it is the same one for ninety days more: still
    // paused until it is resumed, and what was pushed still waits.
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    assert_eq!(world.text(days, asset).await?, "90");
    world.sql(ten_days_on, asset).await?;
    world.follow(asset, BOTH).await?.map_err(fail)?;
    let view = world.view(asset).await?;
    assert_eq!(
        (view.state, view.every, view.pending),
        ("paused", Some("day"), 1)
    );
    world.sql(ten_days_on, asset).await?;
    world.pause(asset, false).await?.map_err(fail)?;
    assert_eq!(world.text(days, asset).await?, "80");
    assert_eq!(world.text(LIVE, asset).await?, approved);
    assert!(
        world.due(asset).await?.is_some(),
        "resumed, it is looked at"
    );
    // Paused while a look is under way: that look settles nothing, and is held
    // against nobody, nor the hour it would have waited out after six that failed.
    let six = "UPDATE nv_asset_watches SET failures = 6 WHERE asset_id = $1::uuid";
    world.sql(six, asset).await?;
    let look = world.look(asset, 9).await?;
    world.pause(asset, true).await?.map_err(fail)?;
    assert_eq!(world.settle(look, asset, 'b').await?, Err(Refused::Changed));
    assert_eq!(world.view(asset).await?.failures, 6);
    world.pause(asset, false).await?.map_err(fail)?;
    let wait = "SELECT round(extract(epoch FROM w.next_look_at - w.last_look_at))::int FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    assert_eq!(world.text(wait, asset).await?, "60");
    for _ in 0..2 {
        assert_eq!(world.unfollow(asset).await?, Ok(()));
    }
    let view = world.view(asset).await?;
    assert_eq!(view.ended_reason.as_deref(), Some("owner"));
    assert_eq!(world.pause(asset, true).await?, Err(Refused::NotWatched));

    // Ninety days on it is over before anything is asked, and is shown so at once.
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.sql(EXPIRES, asset).await?;
    assert_eq!(world.pause(asset, true).await?, Err(Refused::NotWatched));
    let view = world.view(asset).await?;
    assert_eq!(
        (view.state, view.ended_reason.as_deref()),
        ("ended", Some("expired"))
    );
    assert_eq!(world.push(101, "d-1", 'a', 'b').await?, Taken::Unwatched);
    let due = world.due(asset).await?.ok_or("due")?;
    assert!(world.begin(&due, 1).await?.is_none());

    world.follow(asset, PUSHES).await?.map_err(fail)?;
    let suspend = "UPDATE nv_identity_principals SET status = 'suspended'
                    WHERE principal_id = (SELECT approved_by FROM nv_asset_watches WHERE asset_id = $1::uuid LIMIT 1)";
    world.sql(suspend, asset).await?;
    let due = world.due(asset).await?.ok_or("due")?;
    assert!(world.begin(&due, 2).await?.is_none());
    let back = "UPDATE nv_identity_principals SET status = 'active'
                 WHERE principal_id = (SELECT approved_by FROM nv_asset_watches WHERE asset_id = $1::uuid LIMIT 1)";
    world.sql(back, asset).await?;
    let view = world.view(asset).await?;
    assert_eq!(view.ended_reason.as_deref(), Some("approver_not_owner"));
    // Nobody comes to look at one that is paused: it is over all the same, and says so.
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.pause(asset, true).await?.map_err(fail)?;
    assert_eq!(world.tidy().await?.gone, 0);
    assert_eq!(world.view(asset).await?.state, "paused");
    world.sql(suspend, asset).await?;
    world.tidy().await?;
    world.sql(back, asset).await?;
    let view = world.view(asset).await?;
    assert_eq!(view.ended_reason.as_deref(), Some("approver_not_owner"));
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.pause(asset, true).await?.map_err(fail)?;
    world.sql(EXPIRES, asset).await?;
    world.tidy().await?;
    assert_eq!(world.text(LIVE, asset).await?, "-");
    assert_eq!(
        world.audit(asset).await?,
        "watch:watch_set+ watch:watch_paused+ watch:watch_renewed+ watch:watch_changed+ watch:watch_resumed+ \
         watch:watch_paused+ watch:watch_resumed+ watch:watch_ended+ \
         watch:watch_set+ watch:watch_expired watch:watch_set+ watch:watch_approver_not_owner \
         watch:watch_set+ watch:watch_paused+ watch:watch_approver_not_owner \
         watch:watch_set+ watch:watch_paused+ watch:watch_expired"
    );
    world.scratch.drop().await
}

/// Another workspace sees none of it and changes none of it.
#[tokio::test]
async fn another_workspace_neither_sees_nor_moves_it() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-1", 'a', 'b').await?;
    world.hasten(asset).await?;
    let due = world.due(asset).await?.ok_or("due")?;
    let mut owner = world.scratch.owner().await?;
    let mallory = account(&mut owner).await?;
    owner.close().await?;
    let all = "SELECT string_agg(to_jsonb(w)::text, '') FROM nv_asset_watches w";
    let before = world.text(all, asset).await?;

    let (store, p) = (&world.store, &mallory.principal);
    let theirs = store.watches(p, &mallory.workspace).await.map_err(fail)?;
    assert_eq!(theirs, Ok(Vec::new()));
    let events = store.watch_events(p, &mallory.workspace, asset).await;
    assert_eq!(events.map_err(fail)?, Err(Refused::Unknown));
    // By its id from their own workspace it is not one of theirs; in ours they are nobody.
    let nobody = Refused::NotOwner;
    for (workspace, set, paused, ended) in [
        (
            &mallory.workspace,
            Refused::NotSelected,
            Refused::NotWatched,
            Refused::Unknown,
        ),
        (&world.alice.workspace, nobody, nobody, nobody),
    ] {
        let answer = store.pause_watch(p, workspace, asset, true, CORRELATION);
        assert_eq!(answer.await.map_err(fail)?, Err(paused));
        let answer = store
            .set_watch(p, workspace, asset, DAILY, CORRELATION)
            .await;
        assert_eq!(answer.map_err(fail)?, Err(set));
        let answer = store.end_watch(p, workspace, asset, CORRELATION).await;
        assert_eq!(answer.map_err(fail)?, Err(ended));
    }
    let listed = store
        .watches(p, &world.alice.workspace)
        .await
        .map_err(fail)?;
    assert_eq!(listed, Err(Refused::NotOwner));
    let events = store.watch_events(p, &world.alice.workspace, asset).await;
    assert_eq!(events.map_err(fail)?, Err(Refused::NotOwner));
    // A look named for another workspace is no look.
    let crossed = Due {
        workspace_id: mallory.workspace.clone(),
        ..due
    };
    assert!(world.begin(&crossed, 1).await?.is_none());
    assert_eq!(world.text(all, asset).await?, before);
    world.scratch.drop().await
}

type Judge = Box<dyn FnOnce(Option<&Authorised>) -> Result<(), &'static str> + Send>;

/// A judge that says it was reached, then waits to be let go before it judges.
fn held<J>(judge: J) -> (Judge, mpsc::Receiver<()>, mpsc::Sender<()>)
where
    J: FnOnce(Option<&Authorised>) -> Result<(), &'static str> + Send + 'static,
{
    let (reached, on_reached) = mpsc::channel();
    let (release, on_release) = mpsc::channel::<()>();
    let wrapped: Judge = Box::new(move |now| {
        let _ = reached.send(());
        // The worker thread waits here: its other work goes to another thread.
        tokio::task::block_in_place(|| {
            let _ = on_release.recv_timeout(Duration::from_secs(20));
        });
        judge(now)
    });
    (wrapped, on_reached, release)
}

async fn arrived(on_reached: mpsc::Receiver<()>) -> Outcome {
    tokio::task::spawn_blocking(move || on_reached.recv_timeout(Duration::from_secs(10)))
        .await
        .map_err(fail)?
        .map_err(|_| "the look reached its judge".into())
}

/// An end of the access that came first is what the look reads: it settles
/// nothing and queues nothing. One that comes while a look is about to queue
/// its scan waits for it, and then ends what it queued on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_and_a_look_follow_one_another() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?.to_owned();
    let scans = "SELECT string_agg(s.state, ' ') FROM nv_code_scans s WHERE s.asset_id = q.asset";

    world.follow(&asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-1", 'a', 'b').await?;
    let look = world.look(&asset, 1).await?;
    let offer = world.offer(&asset).await?;
    let mut owner = world.scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    for statement in [
        "UPDATE nv_asset_grants SET state = 'revoked', revoked_at = now(), revoked_reason = 'deselected' WHERE asset_id = $1::uuid AND state = 'verified'",
        "UPDATE nv_asset_watches SET ended_at = now(), ended_reason = 'access_ended', look_digest = NULL, look_until = NULL WHERE asset_id = $1::uuid",
    ] {
        sqlx::query(statement)
            .bind(&asset)
            .execute(&mut owner)
            .await?;
    }
    let settling = {
        let (store, judge) = (world.store.clone(), judging(&look, &offer));
        tokio::spawn(async move {
            store
                .settle_look(look, head('b'), offer, judge, CORRELATION)
                .await
        })
    };
    assert!(someone_waits(&world.scratch).await? && !settling.is_finished());
    sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
    owner.close().await?;
    let settled = settling.await.map_err(fail)?.map_err(fail)?;
    assert_eq!(settled, Err(Refused::Changed));
    assert_eq!(world.text(scans, &asset).await?, "-");

    world.select(&asset).await?;
    world.follow(&asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-2", 'b', 'c').await?;
    let look = world.look(&asset, 2).await?;
    let offer = world.offer(&asset).await?;
    let (judge, reached, release) = held(judging(&look, &offer));
    let settling = {
        let store = world.store.clone();
        tokio::spawn(async move {
            store
                .settle_look(look, head('c'), offer, judge, CORRELATION)
                .await
        })
    };
    arrived(reached).await?;
    let ending = {
        let (store, alice, asset) = (world.store.clone(), world.alice.clone(), asset.clone());
        tokio::spawn(async move {
            store
                .deselect(&alice.principal, &alice.workspace, &asset, CORRELATION)
                .await
        })
    };
    assert!(someone_waits(&world.scratch).await? && !ending.is_finished());
    release.send(()).map_err(fail)?;
    let settled = settling.await.map_err(fail)?.map_err(fail)?;
    assert!(matches!(settled, Ok(Settled::Scan(_))), "{settled:?}");
    ending.await.map_err(fail)?.map_err(fail)?.map_err(fail)?;
    // Queued under an authority that is now over: no step of it is let through (ADR-113).
    assert_eq!(world.text(scans, &asset).await?, "queued");
    let claimed = world
        .store
        .claim_scan(
            "watch-test",
            "lease-0123456789abcdef0123456789abcdef",
            60,
            &sha('a').repeat(2)[..64],
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .ok_or("a claim")?;
    let step = world
        .store
        .heartbeat(
            &claimed.scan_id,
            "lease-0123456789abcdef0123456789abcdef",
            60,
            None,
            |step| {
                let live = step
                    .authority
                    .as_ref()
                    .is_some_and(|found| !found.grant.revoked);
                assert!(!live, "the step reads that it was revoked");
                nv_authority_pg::scans::Verdict::Stop(
                    nv_authority_pg::scans::Ending::Fenced,
                    "revoked",
                )
            },
            CORRELATION,
        )
        .await;
    step.map_err(fail)?.map_err(fail)?;
    assert_eq!(world.text(scans, &asset).await?, "fenced");
    let view = world.view(&asset).await?;
    assert_eq!(view.ended_reason.as_deref(), Some("access_ended"));
    world.scratch.drop().await
}

/// A push that arrives while a look is under way is not that look's to answer:
/// it is written down, stays pending, and brings the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_push_during_a_look_is_the_next_looks() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-1", 'a', 'b').await?;
    let look = world.look(asset, 1).await?;
    // After the look began, and before GitHub answered it.
    world.push(101, "d-2", 'b', 'c').await?;
    let offer = world.offer(asset).await?;
    let (judge, reached, release) = held(judging(&look, &offer));
    let settling = {
        let store = world.store.clone();
        tokio::spawn(async move {
            store
                .settle_look(look, head('b'), offer, judge, CORRELATION)
                .await
        })
    };
    arrived(reached).await?;
    // While it is settled.
    let pushing = {
        let store = world.store.clone();
        tokio::spawn(async move {
            let push = Push {
                issuer: &issuer_id(APP),
                installation: SEVEN,
                delivery: "d-3",
                digest: &digest("d-3"),
                moved: &moved(101, "main", 'c', 'd'),
            };
            store.take_push(&push).await
        })
    };
    assert!(someone_waits(&world.scratch).await? && !pushing.is_finished());
    release.send(()).map_err(fail)?;
    let settled = settling.await.map_err(fail)?.map_err(fail)?;
    assert!(matches!(settled, Ok(Settled::Scan(_))), "{settled:?}");
    assert_eq!(pushing.await.map_err(fail)?.map_err(fail)?, Taken::Fresh);
    assert_eq!(
        world.events(asset).await?,
        [
            "delivery:a>b=settled/scan_queued",
            "delivery:b>c=pending/-",
            "delivery:c>d=pending/-"
        ]
    );
    let soon = "SELECT w.next_look_at <= now() + interval '61 seconds' FROM nv_asset_watches w WHERE w.asset_id = q.asset";
    assert_eq!(world.text(soon, asset).await?, "true");
    world.scan_ends(asset, "succeeded", "published").await?;
    world.scans(asset, 2, 'd').await?;
    world.scratch.drop().await
}

/// The approver suspended while GitHub was asked: the look leaves nothing, the
/// scan it was about to queue included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_look_settles_nothing_for_an_approver_suspended_meanwhile() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-1", 'a', 'b').await?;
    let look = world.look(asset, 1).await?;
    let offer = world.offer(asset).await?;
    let mut owner = world.scratch.owner().await?;
    sqlx::raw_sql("BEGIN").execute(&mut owner).await?;
    sqlx::query(
        "UPDATE nv_identity_principals SET status = 'suspended' WHERE principal_id = $1::uuid",
    )
    .bind(&world.alice.principal)
    .execute(&mut owner)
    .await?;
    let settling = {
        let (store, judge) = (world.store.clone(), judging(&look, &offer));
        tokio::spawn(async move {
            store
                .settle_look(look, head('b'), offer, judge, CORRELATION)
                .await
        })
    };
    assert!(someone_waits(&world.scratch).await? && !settling.is_finished());
    sqlx::raw_sql("COMMIT").execute(&mut owner).await?;
    owner.close().await?;
    let settled = settling.await.map_err(fail)?.map_err(fail)?;
    assert_eq!(settled, Err(Refused::NotOwner));
    let left = "SELECT (SELECT count(*) FROM nv_code_scans) || ' ' || (SELECT count(*) FROM nv_asset_events WHERE state = 'pending')";
    assert_eq!(world.text(left, asset).await?, "0 1");
    world.scratch.drop().await
}

/// Pushes, looks, an owner's changes and verifications at once, again and
/// again: each ends by its own answer, and none by a deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everything_at_once_never_deadlocks() -> Outcome {
    let world = World::new(&[101, 102, 103]).await?;
    for (at, asset) in world.assets.iter().enumerate() {
        if at > 0 {
            world.select(asset).await?;
        }
        world.follow(asset, PUSHES).await?.map_err(fail)?;
    }
    let mut answers = BTreeSet::new();
    for round in 0_usize..12 {
        let mut work = tokio::task::JoinSet::new();
        for (id, asset) in (101_u64..).zip(world.assets.iter()) {
            world.hasten(asset).await?;
            let (store, name) = (world.store.clone(), format!("d-{round}-{id}"));
            work.spawn(async move {
                let push = Push {
                    issuer: &issuer_id(APP),
                    installation: SEVEN,
                    delivery: &name,
                    digest: &digest(&name),
                    moved: &moved(id, "main", 'a', 'b'),
                };
                store
                    .take_push(&push)
                    .await
                    .map(|taken| format!("{taken:?}"))
            });
            // Whichever is due in the workspace, under any of their authorities:
            // each is of the one connection, at the one epoch.
            let store = world.store.clone();
            let mut offer = world.offer(asset).await?;
            work.spawn(async move {
                let due = store.due_looks(10).await?.unwrap_or_default();
                let Some(due) = due.into_iter().next() else {
                    return Ok("nothing due".to_owned());
                };
                let now = store.authority(None, &due.workspace_id, &due.asset_id);
                let Ok(Some(found)) = now.await? else {
                    return Ok("no authority".to_owned());
                };
                offer.authority_id = found.grant.authority_id;
                let ticket = format!("{round:032x}{id:032x}");
                let Ok(Some(look)) = store.begin_look(&due, &ticket, CORRELATION).await? else {
                    return Ok("nothing begun".to_owned());
                };
                let judge = judging(&look, &offer);
                store
                    .settle_look(look, head('b'), offer, judge, CORRELATION)
                    .await
                    .map(|settled| match settled {
                        Ok(Settled::Scan(_)) => "a scan".to_owned(),
                        other => format!("{other:?}"),
                    })
            });
        }
        let changed = world.assets.get(round % 3).ok_or("an asset")?.clone();
        let (store, alice) = (world.store.clone(), world.alice.clone());
        work.spawn(async move {
            let (p, w) = (&alice.principal, &alice.workspace);
            let paused = store.pause_watch(p, w, &changed, true, CORRELATION).await?;
            let resumed = store
                .pause_watch(p, w, &changed, false, CORRELATION)
                .await?;
            store
                .set_watch(p, w, &changed, PUSHES, CORRELATION)
                .await
                .map(|set| format!("set {paused:?} {resumed:?} {set:?}"))
        });
        let (store, connection) = (world.store.clone(), world.connection.clone());
        work.spawn(async move {
            let Ok(facts) = store.connection_by_system(&connection).await? else {
                return Ok("no connection".to_owned());
            };
            let (issuer, again) = (issuer_id(APP), seen(&[101, 102, 103], "verify"));
            store
                .record_verification(
                    None,
                    &connection,
                    facts.revision,
                    &issuer,
                    again,
                    CORRELATION,
                )
                .await
                .map(|verified| format!("verified {verified:?}"))
        });
        let store = world.store.clone();
        work.spawn(async move {
            store
                .tidy_watches(CORRELATION)
                .await
                .map(|_| "tidied".to_owned())
        });
        while let Some(done) = work.join_next().await {
            answers.insert(done.map_err(fail)?.map_err(fail)?);
        }
        let mut owner = world.scratch.owner().await?;
        sqlx::query(
            "UPDATE nv_code_scans SET state = 'failed', reason = 'worker_failed', stage = 'finished', finished_at = now(),
                    requested_at = requested_at - interval '2 days' WHERE state = 'queued'",
        )
        .execute(&mut owner)
        .await?;
        owner.close().await?;
    }
    assert!(
        answers.contains("a scan") && answers.contains("Fresh"),
        "{answers:?}"
    );
    let deadlocks = "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()";
    assert_eq!(world.text(deadlocks, world.asset(0)?).await?, "0");
    world.scratch.drop().await
}

/// What is kept for a time only goes: events after ninety days, and the
/// listing of an automatic scan once two later ones succeeded, which the
/// comparison then says it has not; a person's scan keeps its own.
#[tokio::test]
async fn what_is_past_its_time_is_let_go_of() -> Outcome {
    let world = World::new(&[101]).await?;
    let asset = world.asset(0)?;
    world.follow(asset, PUSHES).await?.map_err(fail)?;
    world.push(101, "d-old", 'a', 'b').await?;
    world
        .sql(
            "UPDATE nv_asset_events SET received_at = now() - interval '91 days' WHERE asset_id = $1::uuid",
            asset,
        )
        .await?;
    for (ticket, letter) in (1_u8..).zip(['a', 'b', 'c', 'd']) {
        world.scans(asset, ticket, letter).await?;
        world
            .sql(
                "WITH one AS (UPDATE nv_code_scans SET listed_at = now(), tree_truncated = false WHERE asset_id = $1::uuid AND state = 'queued' RETURNING *)
                 INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
                 SELECT s.scan_id, s.workspace_id, 'f-' || n, 'blob', s.commit_sha, 1 FROM one s, generate_series(1, 3) n",
                asset,
            )
            .await?;
        world.scan_ends(asset, "succeeded", "published").await?;
    }
    // The first was a person's.
    world
        .sql(
            "UPDATE nv_code_scans SET trigger = 'person', watch_id = NULL WHERE asset_id = $1::uuid AND commit_sha = repeat('a', 40)",
            asset,
        )
        .await?;
    // One of the second's files more than one call lets go of: it says that it is
    // going, and says that it is gone when it is.
    world
        .sql(
            "INSERT INTO nv_code_scan_files(scan_id, workspace_id, path, kind, blob_sha, size)
             SELECT s.scan_id, s.workspace_id, 'm-' || n, 'blob', s.commit_sha, 1 FROM nv_code_scans s, generate_series(1, 4998) n
              WHERE s.asset_id = $1::uuid AND s.commit_sha = repeat('b', 40)",
            asset,
        )
        .await?;
    let listing = "SELECT s.listing FROM nv_code_scans s WHERE s.asset_id = q.asset AND s.commit_sha = repeat('b', 40)";
    for (gone, more, says) in [
        (5_001, true, "dropping"),
        (1, false, "dropped"),
        (0, false, "dropped"),
    ] {
        assert_eq!(world.tidy().await?, Tidied { gone, more });
        assert_eq!(world.text(listing, asset).await?, says);
    }
    world
        .sql(
            "INSERT INTO nv_asset_events(event_id, version, workspace_id, asset_id, watch_id, authority_id, authority_epoch, issuer_id, source, kind, branch,
                                         after_sha, received_at, state, outcome, settled_at)
             SELECT gen_random_uuid(), 1, e.workspace_id, e.asset_id, e.watch_id, e.authority_id, e.authority_epoch, e.issuer_id, 'look', e.kind, e.branch,
                    e.after_sha, now() - interval '91 days', 'settled', e.outcome, now()
               FROM (SELECT * FROM nv_asset_events WHERE asset_id = $1::uuid LIMIT 1) e, generate_series(1, 501)",
            asset,
        )
        .await?;
    for (gone, more) in [(500, true), (1, false)] {
        assert_eq!(world.tidy().await?, Tidied { gone, more });
    }
    let kept = "SELECT string_agg(left(s.commit_sha, 1) || ':' || s.listing || ':' || (SELECT count(*) FROM nv_code_scan_files f WHERE f.scan_id = s.scan_id), ' ' ORDER BY s.commit_sha)
                  FROM nv_code_scans s WHERE s.asset_id = q.asset";
    assert_eq!(
        world.text(kept, asset).await?,
        "a:kept:3 b:dropped:0 c:kept:3 d:kept:3"
    );
    // Those the looks wrote down are younger; the first push had told of the second's commit.
    assert_eq!(
        world.events(asset).await?,
        [
            "look:b>c=settled/scan_queued",
            "look:c>d=settled/scan_queued"
        ]
    );

    let (p, w) = (&world.alice.principal, &world.alice.workspace);
    let changes = world.store.tree_changes(p, w, asset, None).await;
    assert_eq!(changes.map_err(fail)?.map_err(fail)?.status, "compared");
    let dropped = "SELECT s.scan_id FROM nv_code_scans s WHERE s.asset_id = q.asset AND s.listing = 'dropped'";
    let dropped = world.text(dropped, asset).await?;
    let changes = world.store.tree_changes(p, w, asset, Some(&dropped)).await;
    let changes = changes.map_err(fail)?.map_err(fail)?;
    assert_eq!(changes.reason, Some("listing_missing"));
    let from = changes.from.ok_or("the earlier side")?;
    assert_eq!((from.listed_at, from.tree_truncated), (None, None));
    world.scratch.drop().await
}

/// A workspace follows so many repositories and no more; what it already
/// follows can still be changed, and one at a time is looked at.
#[tokio::test]
async fn a_workspace_follows_so_many_and_no_more() -> Outcome {
    let most = usize::try_from(WATCHES_PER_WORKSPACE)?;
    let ids: Vec<u64> = (101..).take(most.saturating_add(1)).collect();
    let world = World::new(&ids).await?;
    for (at, asset) in world.assets.iter().enumerate() {
        if at > 0 {
            world.select(asset).await?;
        }
        let set = world.follow(asset, PUSHES).await?;
        let full = at >= most;
        assert_eq!(set.is_err(), full, "{at}: {set:?}");
    }
    let (first, last) = (world.asset(0)?, world.asset(most)?);
    assert_eq!(world.follow(last, PUSHES).await?, Err(Refused::WatchesFull));
    assert_eq!(world.follow(first, DAILY).await?, Ok(()));
    // One that is over takes no place, whether or not that was written down yet.
    world.sql(EXPIRES, first).await?;
    assert_eq!(world.follow(last, PUSHES).await?, Ok(()));
    assert_eq!(
        world.follow(first, PUSHES).await?,
        Err(Refused::WatchesFull)
    );
    let due = world.store.due_looks(4).await.map_err(fail)?;
    assert_eq!(due.map_err(fail)?.len(), 1);
    world.scratch.drop().await
}
