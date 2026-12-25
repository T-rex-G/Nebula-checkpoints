//! The reads of sites that nobody asks for one by one (mission section 5, C3;
//! ADR-122): what an owner's policy allows, made when its interval has passed,
//! and the look for a proof that ends soon.
//!
//! The authority is the policy its owner approved to be read on its own, and
//! not a session: each read is admitted in the store like one the owner asks
//! for, on the owner's standing at that moment, the proof, the approval's
//! dates, the same budgets, and the operator's suspensions and approval
//! ([`crate::probe::SiteProbe::approval`]). Nothing is queued, so whatever ends
//! one of those leaves nothing to run. A read already sent may still come back,
//! within the probe's deadline: it is refused as stale, or, where only a
//! suspension came between, kept as the last one made.
//!
//! One turn follows another, and one read another within it: at the probe's
//! deadline each, that is still more in a day than the deployment may make. A
//! read cut short by a stop stays admitted, is counted, and is read back as
//! abandoned; it is made again when its interval has passed.

use std::time::Duration;

use nv_authority::public_read::Purpose;
use nv_authority_pg::StoreError;
use nv_authority_pg::assets::Refused;
use nv_authority_pg::sites::{Due, Renewal};
use nv_github::codec;

use crate::mint_correlation_id;
use crate::probe;
use crate::sites::SitePlane;

/// How long the plane waits after one turn before the next.
pub const EVERY: Duration = Duration::from_secs(15);

/// The most of each kind one turn takes on.
const BATCH: i64 = 20;

/// Takes a turn every [`EVERY`] for as long as it is let run, or returns at
/// once where the deployment reads no site.
pub async fn run(plane: SitePlane) {
    if !plane.sites.probe.reads() {
        return;
    }
    loop {
        tokio::time::sleep(EVERY).await;
        let made = turn(&plane).await;
        if made > 0 {
            tracing::info!(made, "sites were read on their schedule");
        }
    }
}

/// Looks for the proofs that end soon, then reads what is due: how many reads
/// were made. It stops early while owners' own reads hold every place.
pub async fn turn(plane: &SitePlane) -> usize {
    let mut made = 0usize;
    // Listed only if this deployment may read it: what it passed over would be
    // listed again at every turn, and leave no room for what it may.
    let approved = plane.sites.approved();
    let (proofs, checks) = approved.map_or((None, None), |approved| {
        let (proofs, checks): (Vec<_>, Vec<_>) = approved
            .into_iter()
            .partition(|(_, purpose)| *purpose == Purpose::ControlProof);
        let checks = checks
            .into_iter()
            .filter_map(|(target, purpose)| match purpose {
                Purpose::Observe(class) => Some((target, class)),
                Purpose::ControlProof => None,
            });
        let proofs = proofs.into_iter().map(|(target, _)| target);
        (
            Some(proofs.collect::<Vec<_>>()),
            Some(checks.collect::<Vec<_>>()),
        )
    });
    let store = &plane.store;
    let renewals = store.renewals_due(BATCH, proofs.as_deref()).await;
    for renewal in given(renewals, "what is to be renewed").unwrap_or_default() {
        let Some(read) = renew(plane, &renewal).await else {
            return made;
        };
        made = made.saturating_add(usize::from(read));
    }
    let due = store.due_observations(BATCH, checks.as_deref()).await;
    for due in given(due, "what is due").unwrap_or_default() {
        let Some(read) = observe(plane, &due).await else {
            return made;
        };
        made = made.saturating_add(usize::from(read));
    }
    made
}

/// What the store gave for `asked`, or `None`: refused since it was listed, by
/// a change, another plane or a bound, or not answered, which is logged. The
/// next turn asks again.
pub(crate) fn given<T>(
    answer: Result<Result<T, Refused>, StoreError>,
    asked: &'static str,
) -> Option<T> {
    match answer {
        Ok(Ok(given)) => Some(given),
        Ok(Err(refused)) => {
            tracing::debug!(asked, reason = refused.reason(), "the store refused");
            None
        }
        Err(error) => {
            tracing::warn!(asked, ?error, "the store did not answer");
            None
        }
    }
}

/// Whether the proof was looked for; `None` when no place is free.
async fn renew(plane: &SitePlane, renewal: &Renewal) -> Option<bool> {
    if !plane.sites.permits(&renewal.target, Purpose::ControlProof) {
        return Some(false);
    }
    let _place = plane.sites.place()?;
    let correlation = mint_correlation_id();
    let store = &plane.store;
    let reserved = store.reserve_renewal(renewal, &correlation).await;
    let Some(look) = given(reserved, "a look for a proof") else {
        return Some(false);
    };
    let evidence = probe::challenge(
        plane.sites.probe.as_ref(),
        renewal.method,
        &renewal.target,
        &renewal.challenge_id,
    )
    .await;
    if let Err(error) = store.settle_renewal(look, &evidence, &correlation).await {
        tracing::warn!(?error, "a look for a proof was not recorded");
    }
    Some(true)
}

/// Whether the observation was made; `None` when no place is free.
async fn observe(plane: &SitePlane, due: &Due) -> Option<bool> {
    if !plane
        .sites
        .permits(&due.target, Purpose::Observe(due.class))
    {
        return Some(false);
    }
    let _place = plane.sites.place()?;
    let correlation = mint_correlation_id();
    let store = &plane.store;
    let Some(ticket) = codec::random_value(32) else {
        return Some(false);
    };
    let admitted = store.admit_due(due, &ticket, &correlation).await;
    let Some(admitted) = given(admitted, "a scheduled observation") else {
        return Some(false);
    };
    let observed = probe::observe(plane.sites.probe.as_ref(), due.class, &admitted.target).await;
    if let Err(error) = store
        .record_observation(&ticket, &observed, &correlation)
        .await
    {
        tracing::warn!(?error, "a scheduled observation was not recorded");
    }
    Some(true)
}
