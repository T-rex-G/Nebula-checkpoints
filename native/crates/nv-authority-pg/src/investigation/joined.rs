//! Which of the advisories that a workspace was told of a question is about
//! (ADR-129).
//!
//! Each of them is a record of the workspace's own (`told`). What the feed has
//! for others is not looked at here, so nothing that is answered, and nothing
//! of how long it takes, depends on it.

use std::collections::HashMap;

use super::rows::{self, AdvisoryRow, Citation, Joined};

/// The advisory that is followed, and the others that go by the same id.
pub(super) type Records = (Option<AdvisoryRow>, Vec<AdvisoryRow>);

/// What joins some advisories to what was asked about: the workspace, or one
/// repository of it.
struct To {
    joined: HashMap<String, Joined>,
    /// The findings there that cite one, by any of its names.
    cited: Vec<Citation>,
}

impl To {
    /// Whether that is so of the one that is told.
    fn has(&self, one: &AdvisoryRow, is: impl Fn(&Joined) -> bool) -> bool {
        self.joined.get(&one.id).is_some_and(is)
    }

    /// Whether one of these findings cites it for a package that it is about.
    /// The name alone does not join them: two databases may each have a record
    /// of one weakness, and this one may be about another package.
    fn is_cited_for(&self, one: &AdvisoryRow, of: &Joined) -> bool {
        let mut cited = self.cited.iter().filter(|by| by.is_of(one));
        cited.any(|by| by.about.as_ref().is_some_and(|it| of.about.contains(it)))
    }

    /// Whether anything there is joined to it, now or before.
    fn is_joined(&self, one: &AdvisoryRow) -> bool {
        self.has(one, |of| {
            of.names || of.is_of_a_part || of.doubted || self.is_cited_for(one, of)
        })
    }

    /// Where among these the one is that a question for `asked` is about here.
    ///
    /// The one of that very id is, wherever something here is joined to it,
    /// and be it that a finding cites it by name alone. Else it is the first
    /// that names, or named, a version here, then the first that is about a
    /// part that a record states, and then the first that is joined to it in
    /// another way.
    fn place(&self, asked: &str, all: &[AdvisoryRow]) -> Option<usize> {
        let own = |one: &AdvisoryRow| {
            let cited = || self.cited.iter().any(|by| by.is_of(one));
            one.id == asked && (self.is_joined(one) || cited())
        };
        let first = |is: &dyn Fn(&AdvisoryRow) -> bool| all.iter().position(is);
        first(&own)
            .or_else(|| first(&|one| self.has(one, |of| of.names)))
            .or_else(|| first(&|one| self.has(one, |of| of.is_of_a_part)))
            .or_else(|| first(&|one| self.is_joined(one)))
    }
}

/// What the workspace was told of each of these ids, in their order.
pub(super) async fn records_of(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asked: &[&str],
    asset: Option<&str>,
) -> Result<Vec<Records>, sqlx::Error> {
    let mut all: Vec<Vec<AdvisoryRow>> = Vec::with_capacity(asked.len());
    for one in asked {
        all.push(rows::advisories(c, workspace, one).await?);
    }
    let found = || all.iter().flatten();
    let ids: Vec<&str> = found().map(|one| one.id.as_str()).collect();
    let names = found().flat_map(AdvisoryRow::names);
    let names: Vec<&str> = names.chain(asked.iter().copied()).collect();
    let here = To {
        joined: rows::joined(c, workspace, asset, &ids).await?,
        cited: rows::citing(c, workspace, asset, &names).await?,
    };
    let mut records: Vec<Records> = Vec::with_capacity(asked.len());
    for (asked, mut all) in asked.iter().zip(all) {
        let mut place = here.place(asked, &all);
        // One repository that has nothing to do with any of them is told of the one that its whole workspace is.
        if place.is_none() && asset.is_some() && all.len() > 1 {
            let ids: Vec<&str> = all.iter().map(|one| one.id.as_str()).collect();
            let workspace = To {
                joined: rows::joined(c, workspace, None, &ids).await?,
                cited: Vec::new(),
            };
            place = workspace.place(asked, &all);
        }
        let followed = (!all.is_empty()).then(|| all.remove(place.unwrap_or_default()));
        all.retain(|one| here.is_joined(one));
        records.push((followed, all));
    }
    Ok(records)
}
