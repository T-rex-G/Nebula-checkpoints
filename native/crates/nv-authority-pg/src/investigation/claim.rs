//! An investigation that starts at one claim: what it was made from, every
//! answer to whether it stands, the advisories and the parts that those give as
//! a reason, what the activity recorded of each, and the claims of the same
//! check that it took the place of or that took its place.
//!
//! What may be said of it is what Assurance says, since it is read by the same
//! function; one that Assurance does not list is not known here either.

use super::joined::records_of;
use super::rows::{self, MatchRow};
use super::{Advised, CITED, Graph, Investigation, RECORDED_WITH, claims, nodes};
use crate::assets::Refused;
use crate::assurance::ClaimView;
use crate::assurance_view;

pub(super) async fn from(
    c: &mut sqlx::PgConnection,
    who: [&str; 2],
    asset: &str,
    id: &str,
) -> Result<Result<Investigation, Refused>, sqlx::Error> {
    let [workspace, principal] = who;
    // A repository of another workspace is refused before anything is read of it.
    let held = rows::repositories(c, workspace, &[asset.to_owned()]).await?;
    let Some(repository) = held.get(asset) else {
        return Ok(Err(Refused::Unknown));
    };
    let Ok(assurance) = assurance_view::read(c, who, Some(asset)).await? else {
        return Ok(Err(Refused::Unknown));
    };
    let told = assurance.assets.iter().find_map(|of| {
        let one = of.claims.iter().find(|one| one.claim_id == id);
        one.map(|one| (of, one))
    });
    let Some((of, one)) = told else {
        return Ok(Err(Refused::Unknown));
    };
    // Itself, the one that took its place, and those whose place it took.
    let beside = |other: &&ClaimView| {
        other.replaced_by.as_deref() == Some(id)
            || one.replaced_by.as_ref() == Some(&other.claim_id)
    };
    let all: Vec<&ClaimView> = std::iter::once(one)
        .chain(of.claims.iter().filter(beside))
        .collect();

    let mut g = Graph::default();
    nodes::repository(&mut g, repository, true);
    let scans: Vec<String> = all
        .iter()
        .filter_map(|one| one.evidence.scan_id.clone())
        .collect();
    let scans = rows::scans(c, [workspace, asset], &scans).await?;
    nodes::scans(&mut g, asset, &scans, false);
    let ids: Vec<&str> = all.iter().map(|one| one.claim_id.as_str()).collect();
    let written = rows::written(c, &ids).await?;
    for one in &all {
        claims::by_itself(&mut g, asset, one, &written);
    }
    for one in &all {
        claims::replaced(&mut g, asset, one);
    }

    // The advisories that its answers name, in the words this workspace was told each in last.
    let (mut cited, subjects) = claims::behind(one);
    let more = cited.len() > CITED;
    cited.truncate(CITED);
    let mut advisories: Vec<(String, String, Vec<MatchRow>)> = Vec::with_capacity(cited.len());
    if !cited.is_empty() {
        g.unknown("advisory", "as_told_last", None);
        g.limit("cited", Some(asset), [cited.len(), CITED], more);
        let records = records_of(c, workspace, &cited, Some(asset)).await?;
        for (id, (known, _)) in cited.iter().zip(records) {
            // A reason names it by its own id: one that only goes by that is another.
            let known = known.filter(|known| known.id == *id);
            let node = nodes::advisory(&mut g, id, known.as_ref(), None);
            let (mut matches, _) = rows::matches(c, workspace, id, Some(asset)).await?;
            matches.retain(|one| subjects.contains(&one.subject()));
            advisories.push(((*id).to_owned(), node, matches));
        }
    }
    let from_a_scan = one.evidence.scan_id.is_some();
    for (_, node, matches) in advisories.iter().filter(|_| from_a_scan) {
        for one in matches {
            nodes::dependency(&mut g, node, one);
        }
    }
    let advised: Vec<Advised<'_>> = advisories
        .iter()
        .map(|(id, node, _)| Advised { node, id, ids: &[] })
        .collect();
    let matches: Vec<&MatchRow> = advisories.iter().flat_map(|(_, _, of)| of).collect();
    let moments = claims::standings(&mut g, asset, &advised, one, &matches, false);
    claims::answers(&mut g, asset, one);
    let events = rows::recorded(c, [workspace, principal, asset], &moments, None).await?;
    nodes::events(&mut g, asset, &events, RECORDED_WITH);

    if !of.asked {
        g.unknown("claims", "not_asked", Some(asset));
    }
    if of.uncompared {
        g.unknown("claims", "not_compared", Some(asset));
    }
    g.unknown("deployed", "no_collector", None);
    let as_of = rows::moment(c).await?;
    Ok(Ok(g.done(format!("claim:{id}"), as_of)))
}
