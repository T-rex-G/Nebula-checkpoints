//! What was claimed of a repository, asked about again when something it rests
//! on changes (NX-7, ADR-127).
//!
//! `GET .../assurance` and `GET .../assets/{asset}/assurance`: what a workspace
//! may rely on, for its owner, with every reason and, of one repository, all
//! that became of each claim. `POST .../assets/{asset}/assurance/records`: a
//! qualification record its owner hands in, read whole or not at all: by
//! itself, or in an envelope that its builder signed ([`crate::envelope`]).
//! `POST .../assurance/policies/revoke`: the owner takes a policy back.
//!
//! The loop asks the database every few seconds which repositories' facts are
//! other than when their claims were last asked about, and asks again of those
//! alone. It reads nothing else and asks nobody: an advisory comes by the
//! operator's file (ADR-125), a commit by a scan, a build by its record, and
//! whose signature on that counts by another file of the operator's. What
//! could not be asked again is not said to stand meanwhile: the store sees to
//! that when it is read, whether this loop runs or not.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::StoreError;
use nv_authority_pg::assets::{AssetStore, Outcome, Refused};
use nv_authority_pg::assurance::{Record, Taken};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{AcquireError, Notify, OwnedSemaphorePermit, Semaphore, SemaphorePermit};

use crate::advisory_feed::EVERY;
use crate::assets::{Assets, Caller, caller, finish, refuse, refused, unavailable};
use crate::envelope::{Envelope, Why};
use crate::mint_correlation_id;
use crate::scans::{ENGINE_VERSION, PREFIX, STANDING_BYTES};

/// How long a repository that could not be asked about, or judged by the feed of
/// advisories, is left before it is tried again: a minute, twice as long each
/// time after, and about an hour at the most.
pub(crate) const AGAIN: Duration = Duration::from_secs(60);
const DOUBLED_AT_MOST: u32 = 6;
/// How long it is remembered that one failed: longer than it is ever left.
const FORGOTTEN: Duration = Duration::from_hours(3);
/// How many repositories are asked for at once, and for how long they are asked
/// about before it is looked anew at what is due: what came meanwhile has its
/// turn then, whatever is left of another's many.
const AT_ONCE: i64 = 100;
const ROUND: Duration = Duration::from_secs(5);
/// How often a plane that runs says again which rules are in force.
const SAID_EVERY: Duration = Duration::from_secs(60);
/// The longest that the first round waits for the first look at each file.
const FIRST_LOOK: Duration = Duration::from_secs(60);
/// The longest reason a policy is taken back for.
const LONGEST_REASON: usize = 500;
/// The most that is handed in, which is what the account's server passes on: an
/// envelope says more than the record in it, and has all of it in base64.
const MOST_HANDED_IN: usize = 64 << 10;
/// How long a caller waits for a place among the answers that are read.
const PATIENT: Duration = Duration::from_secs(2);
/// Whoever waits has one of the places that the plane has for all of its
/// answers. So of one workspace no more than these are let wait or read, and
/// one more is told at once to come again.
const IN_LINE: usize = 4;
/// And of all of them together no more than half of the plane's places: what
/// changed for many at once is asked about by many at once, and the scan
/// workers, GitHub's deliveries and the activity are answered meanwhile.
const ALL_IN_LINE: usize = 8;

/// The way of one workspace to its answers.
struct Lane {
    line: Arc<Semaphore>,
    reads: Arc<Semaphore>,
}

/// The way of all of them to one kind of answer.
pub(crate) struct Queue {
    reads: Semaphore,
    line: Semaphore,
    /// The last places of the line, for whoever has nothing under way: two that
    /// ask often would else keep every other one out.
    for_others: usize,
    /// Each for as long as an answer of its workspace is under way.
    lanes: Mutex<BTreeMap<String, Weak<Lane>>>,
}

/// What is true now, two answers at once. Of these one workspace has one at the
/// most: whoever asks often waits for themself.
static NOW: Queue = Queue::new(2, ALL_IN_LINE);
/// How it was, over days. That takes longest, and has a line of its own so that
/// nobody waits for it who asks how it is. Both together read on fewer
/// connections than the store has, and leave a quarter of the plane's places.
pub(crate) static OVER_TIME: Queue = Queue::new(1, ALL_IN_LINE / 2);

/// A place among the answers that are read, until it is dropped.
pub(crate) struct Place {
    _own: [OwnedSemaphorePermit; 2],
    _all: [SemaphorePermit<'static>; 2],
    _lane: Arc<Lane>,
}

impl Queue {
    /// So many are read at once, and so many wait or are read.
    const fn new(reads: usize, places: usize) -> Self {
        Self {
            reads: Semaphore::const_new(reads),
            line: Semaphore::const_new(places),
            for_others: places / 2,
            lanes: Mutex::new(BTreeMap::new()),
        }
    }

    /// The lane of a workspace, which it shares with no other: whether it has
    /// something under way is said of it alone.
    fn lane(&self, workspace: &str) -> Arc<Lane> {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        lanes.retain(|_, lane| lane.strong_count() > 0);
        let known = lanes.get(workspace).and_then(Weak::upgrade);
        known.unwrap_or_else(|| {
            let lane = Arc::new(Lane {
                line: Arc::new(Semaphore::new(IN_LINE)),
                reads: Arc::new(Semaphore::new(1)),
            });
            lanes.insert(workspace.to_owned(), Arc::downgrade(&lane));
            lane
        })
    }

    /// A place in the lane of a workspace, and then one among the answers that are
    /// read; none where its line or that of all is full, or nobody made way in time.
    pub(crate) async fn place_for(&'static self, workspace: &str) -> Option<Place> {
        let lane = self.lane(workspace);
        let is_first = lane.line.available_permits() == IN_LINE;
        if !is_first && self.line.available_permits() <= self.for_others {
            return None;
        }
        let waits = Arc::clone(&lane.line).try_acquire_owned().ok()?;
        let all = self.line.try_acquire().ok()?;
        let turn = async {
            let own = Arc::clone(&lane.reads).acquire_owned().await?;
            Ok::<_, AcquireError>((own, self.reads.acquire().await?))
        };
        let (own, read) = tokio::time::timeout(PATIENT, turn).await.ok()?.ok()?;
        Some(Place {
            _own: [waits, own],
            _all: [all, read],
            _lane: lane,
        })
    }
}

/// A place among the answers of what is true now.
pub(crate) async fn place_for(workspace: &str) -> Option<Place> {
    NOW.place_for(workspace).await
}

/// The repositories that could not be asked about: when last, and how often in a row.
pub type Failed = HashMap<String, (Instant, u32)>;

/// Those that are left still, each for `again` after it first failed. How often
/// one failed is forgotten some time after.
pub(crate) fn aside(failed: &mut Failed, again: Duration) -> Vec<String> {
    failed.retain(|_, (at, _)| at.elapsed() < FORGOTTEN);
    let left_for =
        |times: u32| again.saturating_mul(2_u32.pow(times.saturating_sub(1).min(DOUBLED_AT_MOST)));
    let still = failed.iter();
    let still = still.filter(|(_, (at, times))| at.elapsed() < left_for(*times));
    still.map(|(asset, _)| asset.clone()).collect()
}

/// Counts that this one failed, now and once more.
pub(crate) fn fails(failed: &mut Failed, asset: String) {
    let (at, times) = failed.entry(asset).or_insert((Instant::now(), 0));
    (*at, *times) = (Instant::now(), times.saturating_add(1));
}

/// Asks about what is due for as long as it is let run. Where the deployment
/// has a feed, or a file of trusted builders, `looked` tells of the first look
/// at each: before that it has not been read for as long as the plane was down,
/// and every claim that goes by it would be recalled for nothing.
pub async fn run(assets: Assets, looked: Vec<Arc<Notify>>) {
    for one in looked {
        let _ = tokio::time::timeout(FIRST_LOOK, one.notified()).await;
    }
    attend(&assets.store, assets.ruleset_pin.as_deref()).await;
}

/// Says which rules are in force, `pin` or any, for as long as it runs, and
/// asks about what is due by them.
pub async fn attend(store: &AssetStore, pin: Option<&str>) {
    let plane = mint_correlation_id();
    let say = async |starts| {
        let said = store.rules_in_force(&plane, starts, ENGINE_VERSION, pin);
        let said = said.await;
        if let Err(error) = &said {
            tracing::warn!(?error, "the rules in force could not be written down");
        }
        said.is_ok()
    };
    while !say(true).await {
        tokio::time::sleep(EVERY).await;
    }
    let (mut said, mut failed) = (Instant::now(), Failed::new());
    loop {
        if said.elapsed() >= SAID_EVERY && say(false).await {
            said = Instant::now();
        }
        if !round(store, &mut failed, ROUND).await {
            tokio::time::sleep(EVERY).await;
        }
    }
}

/// Asks about the repositories that are due for as long as `most`, and says
/// whether more are due already. One that cannot be asked about is left for a
/// while, and holds up no other.
pub async fn round(store: &AssetStore, failed: &mut Failed, most: Duration) -> bool {
    let begun = Instant::now();
    let due = match store.to_review(aside(failed, AGAIN), AT_ONCE).await {
        Ok(due) => due,
        Err(error) => {
            tracing::warn!(
                ?error,
                "which claims are to be asked about again is not known"
            );
            return false;
        }
    };
    let listed = i64::try_from(due.len()).unwrap_or(i64::MAX);
    let (mut asked, mut more) = (false, false);
    for asset in due {
        if begun.elapsed() >= most {
            return true;
        }
        match store.review(&asset, &mint_correlation_id()).await {
            Ok(Some(one)) => {
                asked = true;
                more |= one.more;
                failed.remove(&asset);
                if one.changed > 0 {
                    tracing::info!(
                        recalled = one.recalled,
                        restored = one.restored,
                        changed = one.changed,
                        "a repository's claims were asked about again"
                    );
                }
            }
            // Asked about by another plane, or no longer due.
            Ok(None) => {
                failed.remove(&asset);
            }
            Err(error @ (StoreError::Migrating | StoreError::Schema(_))) => {
                tracing::warn!(?error, "no claim is asked about on another schema");
                return false;
            }
            Err(error) => {
                tracing::warn!(
                    ?error,
                    asset,
                    "a repository's claims could not be asked about"
                );
                fails(failed, asset);
            }
        }
    }
    more || (listed >= AT_ONCE && asked)
}

/// What the workspace, or one repository of it, may rely on.
async fn told(assets: &Assets, headers: &HeaderMap, asset_id: Option<&str>) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(assets, headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if asset_id.is_some_and(|id| !is_lower_uuid(id)) {
        return refused(Refused::Unknown, &correlation);
    }
    let Some(_place) = place_for(&who.workspace).await else {
        return unavailable(&correlation);
    };
    let read = assets
        .store
        .assurance(&who.principal, &who.workspace, asset_id);
    match read.await {
        Ok(Ok(read)) => finish(
            Json(read.within(STANDING_BYTES)).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

async fn all(State(assets): State<Assets>, headers: HeaderMap) -> Response {
    told(&assets, &headers, None).await
}

async fn one(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    told(&assets, &headers, Some(&asset_id)).await
}

/// Why a record is not taken, in words for whoever wrote it.
pub(crate) fn unread(reason: &str) -> &'static str {
    match reason {
        "record_too_large" => "The record is longer than 32 KiB.",
        "record_repeats" => {
            "The record names a part, a claim, or what a claim rests on more than once."
        }
        "record_rests_on_nothing_named" => {
            "A claim rests on a part that the record does not name among its components."
        }
        _ => "This is not a qualification record in the form that is read here.",
    }
}

/// By whose signatures a record was taken, and what each other one on it is
/// worth nothing for, as the code of that.
#[derive(Serialize)]
struct Vouched {
    by: Vec<Vouching>,
    others: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Vouching {
    signer: String,
    key_id: String,
}

/// What became of a record that was handed in.
#[derive(Serialize)]
struct Answer {
    #[serde(flatten)]
    taken: Taken,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed: Option<Vouched>,
}

fn answered(taken: Outcome<Taken>, signed: Option<Vouched>, correlation: &str) -> Response {
    match taken {
        Ok(Ok(taken)) => {
            let status = if taken.again {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            finish(
                (status, Json(Answer { taken, signed })).into_response(),
                correlation,
            )
        }
        Ok(Err(refusal)) => refused(refusal, correlation),
        Err(_) => unavailable(correlation),
    }
}

async fn take(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    if !is_lower_uuid(&asset_id) {
        return refused(Refused::Unknown, &correlation);
    }
    let Ok(body) = body else {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "ASSURANCE_RECORD_TOO_LARGE",
            "What is handed in is longer than 64 KiB.",
            &correlation,
        );
    };
    let document = serde_json::from_slice::<Value>(&body).map_err(|_| "record_unreadable");
    if document.as_ref().is_ok_and(Envelope::is_meant) {
        return take_signed(&assets, &who, &asset_id, &body, &correlation).await;
    }
    let record = match document.and_then(|document| Record::read(&document)) {
        Ok(record) => record,
        Err(reason) => {
            let (status, code) = (StatusCode::BAD_REQUEST, "ASSURANCE_RECORD_INVALID");
            return refuse(status, code, unread(reason), &correlation);
        }
    };
    let (p, w) = (&who.principal, &who.workspace);
    let taken = assets
        .store
        .take_record(p, w, &asset_id, record, &correlation)
        .await;
    answered(taken, None, &correlation)
}

/// Takes a record in the envelope that its builder signed, by those of its
/// signatures that count for this repository now. One that has none is refused,
/// and not kept as something less.
async fn take_signed(
    assets: &Assets,
    who: &Caller,
    asset_id: &str,
    envelope: &[u8],
    correlation: &str,
) -> Response {
    let not_taken = |why: Why| {
        let (status, code, message) = why.answer();
        refuse(status, code, message, correlation)
    };
    let envelope = match Envelope::read(envelope) {
        Ok(envelope) => envelope,
        Err(why) => return not_taken(why),
    };
    let (p, w) = (&who.principal, &who.workspace);
    let trusted = match assets.store.trusted(p, w, asset_id).await {
        Ok(Ok(Some(trusted))) => trusted,
        Ok(Ok(None)) => return not_taken(Why::NoTrust),
        Ok(Err(refusal)) => return refused(refusal, correlation),
        Err(_) => return unavailable(correlation),
    };
    let opened = match envelope.open_aside(trusted).await {
        Some(Ok(opened)) => opened,
        Some(Err(why)) => return not_taken(why),
        None => return unavailable(correlation),
    };
    let by = opened.signed.signatures.iter().map(|one| Vouching {
        signer: one.signer.clone(),
        key_id: one.key_id.clone(),
    });
    let others = opened.others.into_iter().map(|why| why.answer().1);
    let vouched = Vouched {
        by: by.collect(),
        others: others.collect(),
    };
    let taken = assets
        .store
        .take_signed(p, w, asset_id, opened.record, opened.signed, correlation)
        .await;
    answered(taken, Some(vouched), correlation)
}

/// Words to be shown: something, no longer than it may be, on one line.
pub(crate) fn said(text: &str, longest: usize) -> bool {
    text.trim() == text
        && (1..=longest).contains(&text.chars().count())
        && !text.chars().any(char::is_control)
}

/// A policy in one version, and why it is taken back.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Revoked {
    policy_id: String,
    policy_version: i32,
    reason: String,
}

async fn revoke(State(assets): State<Assets>, headers: HeaderMap, body: Bytes) -> Response {
    let correlation = mint_correlation_id();
    let who = match caller(&assets, &headers, &correlation).await {
        Ok(who) => who,
        Err(response) => return response,
    };
    let asked = serde_json::from_slice::<Revoked>(&body).ok();
    let Some(asked) = asked.filter(|one| said(&one.reason, LONGEST_REASON)) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "ASSURANCE_POLICY_INVALID",
            "Name the policy, its version, and why it is taken back.",
            &correlation,
        );
    };
    let (p, w) = (&who.principal, &who.workspace);
    let policy = (asked.policy_id.as_str(), asked.policy_version);
    let revoked = assets
        .store
        .revoke_qualification_policy(p, w, policy, &asked.reason, &correlation)
        .await;
    match revoked {
        Ok(Ok(done)) => finish(
            Json(json!({ "revoked": true, "again": !done })).into_response(),
            &correlation,
        ),
        Ok(Err(refusal)) => refused(refusal, &correlation),
        Err(_) => unavailable(&correlation),
    }
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(&format!("{PREFIX}/assurance"), get(all))
        .route(&format!("{PREFIX}/assets/{{asset_id}}/assurance"), get(one))
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/assurance/records"),
            post(take).layer(DefaultBodyLimit::max(MOST_HANDED_IN)),
        )
        .route(
            &format!("{PREFIX}/assurance/policies/revoke"),
            post(revoke).layer(DefaultBodyLimit::max(4096)),
        )
        .with_state(assets)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whoever asks how it was takes no place of one who asks how it is.
    #[tokio::test]
    async fn the_figures_over_time_have_a_line_of_their_own() -> Result<(), &'static str> {
        static NOW: Queue = Queue::new(2, 8);
        static THEN: Queue = Queue::new(1, 4);
        let reading = THEN.place_for("one").await.ok_or("a place")?;
        let more = tokio::spawn(THEN.place_for("one"));
        tokio::task::yield_now().await;
        // Its own line is full for whoever has something under way, and no other is.
        assert!(THEN.place_for("one").await.is_none());
        let begun = Instant::now();
        assert!(NOW.place_for("one").await.is_some());
        assert!(begun.elapsed() < PATIENT / 2, "it did not wait");
        drop(reading);
        assert!(more.await.map_err(|_| "it ended")?.is_some());
        Ok(())
    }

    /// One workspace that asks many times at once has one read, a few that wait,
    /// and for the rest an answer at once; another has its own way meanwhile.
    /// Many that ask at once have half of the plane's places, and no more.
    #[tokio::test]
    async fn a_workspace_that_asks_often_waits_for_itself() -> Result<(), &'static str> {
        let own = place_for("one").await.ok_or("a place")?;
        let waiting: Vec<_> = (1..IN_LINE)
            .map(|_| tokio::spawn(async { place_for("one").await.map(drop).is_some() }))
            .collect();
        tokio::task::yield_now().await;
        let begun = Instant::now();
        assert!(place_for("one").await.is_none());
        // Whatever another is called, it has a way of its own.
        for other in (0..64).map(|n| format!("another {n}")) {
            assert!(place_for(&other).await.is_some(), "{other}");
        }
        assert!(begun.elapsed() < PATIENT / 2, "neither waited");
        drop(own);
        for one in waiting {
            assert!(one.await.map_err(|_| "it ended")?, "each had its turn");
        }
        assert!(place_for("one").await.is_some());

        let many: Vec<String> = (0..=ALL_IN_LINE).map(|n| format!("many {n}")).collect();
        let (some, rest) = many.split_at_checked(ALL_IN_LINE).ok_or("names")?;
        let asked: Vec<_> = some
            .iter()
            .cloned()
            .map(|name| tokio::spawn(async move { place_for(&name).await }))
            .collect();
        tokio::task::yield_now().await;
        let begun = Instant::now();
        assert!(place_for(rest.first().ok_or("one more")?).await.is_none());
        assert!(begun.elapsed() < PATIENT / 2, "told at once");
        let mut answered = 0;
        for one in asked {
            answered += usize::from(one.await.map_err(|_| "it ended")?.is_some());
        }
        assert_eq!(answered, ALL_IN_LINE, "each had its turn");
        assert!(place_for(rest.first().ok_or("one more")?).await.is_some());

        // Two that ask as often as they are let keep no third out.
        let mut names = many.into_iter();
        let mut next = || names.next().ok_or("a lane");
        let (often, too, seldom) = (next()?, next()?, next()?);
        let reading = [place_for(&often).await, place_for(&too).await];
        assert!(reading.iter().all(Option::is_some));
        let again = [often, too].map(|name| vec![name; IN_LINE]).concat();
        let more: Vec<_> = again
            .into_iter()
            .map(|name| tokio::spawn(async move { place_for(&name).await.is_some() }))
            .collect();
        tokio::task::yield_now().await;
        let third = tokio::spawn(async move { place_for(&seldom).await.is_some() });
        tokio::task::yield_now().await;
        drop(reading);
        assert!(third.await.map_err(|_| "it ended")?, "it had its turn");
        for one in more {
            one.await.map_err(|_| "it ended")?;
        }
        Ok(())
    }
}
