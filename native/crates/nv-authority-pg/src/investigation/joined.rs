//! What joins a workspace to advisories of the feed, and so which of them it
//! may be told of (ADR-129).
//!
//! A feed is made for the packages that somebody here names, so that it has an
//! advisory says something of what others use. Only such are told as something
//! of the workspace is joined to: a version that it names or named, a part of
//! a record, a finding that cites it for a package that it names, or an answer
//! that had it among its reasons.
//!
//! **Nor does the time say it.** The earlier answers are what it takes long to
//! look through. That is done once, for all the records that go by what was
//! asked for together, and also where the feed has none; and whether it is
//! done is decided by what is the workspace's own.

use std::collections::HashSet;

use nv_manifests::name_key;

use super::rows::{self, AdvisoryRow, Answered, Citation, GOES_BY};

/// The advisory that is followed, and the others that go by the same id.
pub(super) type Records = (Option<AdvisoryRow>, Vec<AdvisoryRow>);

/// What joins a workspace, and the one repository of it that was asked about,
/// to some advisories.
struct Joined<'a> {
    asset: Option<&'a str>,
    /// Those that name or named a version, or name a part of a record: of the
    /// workspace, and of that repository.
    ours: HashSet<String>,
    here: HashSet<String>,
    /// The findings that cite one, by any of its names, likewise.
    cited: Vec<Citation>,
    cited_here: Vec<Citation>,
    /// Which packages each names: its id, the ecosystem, the package.
    packages: HashSet<(String, String, String)>,
    /// None where they were not looked through.
    answered: Option<Answered>,
}

impl Joined<'_> {
    /// Whether one of these findings cites it for a package that it names. The
    /// name alone does not join them: of two databases each may have a record
    /// of one weakness, and this one may be about what others use.
    fn is_cited_for(&self, one: &AdvisoryRow, by: &[Citation]) -> bool {
        by.iter().filter(|by| by.is_of(one)).any(|by| {
            by.about.as_ref().is_some_and(|(ecosystem, name)| {
                // A finding has the name as a file spells it, and an advisory the key that all its spellings share.
                let key = name_key(ecosystem, name);
                let named = (one.id.clone(), ecosystem.clone(), key);
                self.packages.contains(&named)
            })
        })
    }

    fn answered_in(&self, one: &AdvisoryRow) -> &[String] {
        let answered = self.answered.as_ref().and_then(|of| of.get(&one.id));
        answered.map_or(&[], Vec::as_slice)
    }

    fn to_the_workspace(&self, one: &AdvisoryRow) -> bool {
        self.ours.contains(&one.id)
            || self.is_cited_for(one, &self.cited)
            || !self.answered_in(one).is_empty()
    }

    /// To the repository that was asked about, or to the workspace where none was.
    fn to_what_was_asked(&self, one: &AdvisoryRow) -> bool {
        let Some(asset) = self.asset else {
            return self.to_the_workspace(one);
        };
        self.here.contains(&one.id)
            || self.is_cited_for(one, &self.cited_here)
            || self.answered_in(one).iter().any(|of| of == asset)
    }

    /// As many of these as are told at most, those that something joins already
    /// before the others: what the feed has for others never takes the place of
    /// one of ours.
    fn most_of(&self, all: Vec<AdvisoryRow>) -> Vec<AdvisoryRow> {
        let known = |one: &AdvisoryRow| self.to_the_workspace(one);
        let (ours, others): (Vec<_>, Vec<_>) = all.into_iter().partition(known);
        ours.into_iter().chain(others).take(GOES_BY).collect()
    }

    /// Which of those that go by `asked` is followed, and which others are told
    /// beside it.
    ///
    /// The one of that very id is what was asked about, wherever what was asked
    /// about has or had anything to do with it, and be it that a finding cites
    /// it by name alone. Else it is the first that names, or named, something
    /// there, then the first that is joined to it in another way, and then the
    /// one that the whole workspace would be told of.
    fn choose(&self, asked: &str, all: Vec<AdvisoryRow>) -> Records {
        let ours = all.into_iter().filter(|one| self.to_the_workspace(one));
        let mut known: Vec<AdvisoryRow> = ours.collect();
        if known.is_empty() {
            return (None, known);
        }
        let own = |one: &AdvisoryRow| {
            let cited = || self.cited_here.iter().any(|by| by.is_of(one));
            one.id == asked && (self.to_what_was_asked(one) || cited())
        };
        let first = |is: &dyn Fn(&AdvisoryRow) -> bool| known.iter().position(is);
        let place = first(&own)
            .or_else(|| first(&|one| self.here.contains(&one.id)))
            .or_else(|| first(&|one| self.to_what_was_asked(one)))
            .or_else(|| first(&|one| self.ours.contains(&one.id)));
        let followed = known.remove(place.unwrap_or_default());
        known.retain(|one| self.to_what_was_asked(one));
        (Some(followed), known)
    }
}

/// What may be told of the feed for each of these ids, in their order, and
/// what the earlier answers say of them where those were looked through.
///
/// They are not where the advisory of each very id names or named something of
/// what was asked about: another that goes by its id, and had only an earlier
/// result in doubt, is not looked for then.
pub(super) async fn records_of(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    asked: &[&str],
    asset: Option<&str>,
) -> Result<(Vec<Records>, Option<Answered>), sqlx::Error> {
    let mut all: Vec<Vec<AdvisoryRow>> = Vec::with_capacity(asked.len());
    for one in asked {
        all.push(rows::advisories(c, one).await?);
    }
    // What was asked for goes along each time. Where the feed has none the same is looked up by it, and nothing found.
    let found = || all.iter().flatten();
    let ids = found().map(|one| one.id.as_str());
    let ids: Vec<&str> = ids.chain(asked.iter().copied()).collect();
    let names = found().flat_map(AdvisoryRow::names);
    let names: Vec<&str> = names.chain(asked.iter().copied()).collect();

    let ours = rows::touching(c, workspace, None, &ids).await?;
    let cited = rows::citing(c, workspace, None, &names).await?;
    let (here, cited_here) = match asset {
        Some(_) => {
            let here = rows::touching(c, workspace, asset, &ids).await?;
            (here, rows::citing(c, workspace, asset, &names).await?)
        }
        None => (ours.clone(), cited.clone()),
    };
    let mut joined = Joined {
        asset,
        ours,
        here,
        cited,
        cited_here,
        packages: rows::packages(c, &ids).await?,
        answered: None,
    };
    let all: Vec<_> = all.into_iter().map(|all| joined.most_of(all)).collect();
    let each_in = |of: &HashSet<String>| asked.iter().all(|one| of.contains(*one));
    if !each_in(&joined.here) {
        // One that the workspace is known to have to do with is asked for in that repository alone.
        let of = asset.filter(|_| each_in(&joined.ours));
        let ids = all.iter().flatten().map(|one| one.id.as_str());
        let mut sought: Vec<&str> = ids.chain(asked.iter().copied()).collect();
        // Each is compared with every reason. So there are always as many as there can be, whatever the feed has.
        let most = asked.len().saturating_mul(GOES_BY.saturating_add(1));
        sought.resize(most, "");
        joined.answered = Some(rows::answered(c, workspace, [of, asset], &sought).await?);
    }
    let records = asked.iter().zip(all);
    let records = records.map(|(asked, all)| joined.choose(asked, all));
    Ok((records.collect(), joined.answered))
}
