//! The lists of packages that are given out for a feed of advisories to be made
//! (NX-9, ADR-125): what this deployment names, by name alone. A list keeps for
//! the service which workspace named which and when, so that the feed that is
//! made for it speaks to each of its own.
//!
//! The packages stand in turns: the first of every workspace, then the second
//! of each. So a workspace that names many takes none from one that names few.
//! Where there is no room for all, a list ends before a turn and not within it:
//! what of a turn is left out would else say what others have in it. And each
//! is counted for every workspace that has it. Counted once for all of them,
//! where the list ends would say whether another one has a name that is guessed.

use std::collections::{BTreeMap, HashSet};

use nv_manifests::advisory;
use sqlx::Row;

use crate::StoreError;
use crate::advisories::{EVERY, LISTED};
use crate::assets::{AssetStore, Scope};

/// How many lists stay known, and for how many days, for a feed that is yet to
/// come back; and beside them the one that the feed as it is now was made for.
const REMEMBERED: i64 = 20;
const REMEMBERED_DAYS: i64 = 30;

/// The packages that a deployment names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The list's id, by which a feed says what it was made for.
    pub list: String,
    /// Each as `ecosystem/name` by the key of its name, once for every
    /// workspace that has it and with its turn there, in this order.
    pub packages: Vec<(i32, String)>,
    /// The first turn that there was no room for, where there was one.
    pub cut: Option<i32>,
}

impl AssetStore {
    /// Gives out the packages that a feed is asked to cover, `most` of them at
    /// the most: what the latest inventories hold, what is still known from an
    /// earlier one, and the parts of the records. It is an operator's read of
    /// every workspace at once, and says neither whose a name is nor at which
    /// version.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn packages(&self, most: usize) -> Result<Named, StoreError> {
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(give_out(c, most).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }
}

/// What a workspace names, in its own order: of its inventories first, then
/// what is still known from an earlier one, then the parts of its records.
async fn named_by(
    c: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH named AS (
           SELECT r.asset_id, c.ecosystem, c.name, 0 AS known FROM nv_asset_repositories r CROSS JOIN LATERAL ({LISTED}) l
             JOIN nv_code_scan_components c ON c.scan_id = l.scan_id AND c.attempt = l.attempts WHERE r.workspace_id = $1::uuid
           UNION ALL SELECT o.asset_id, o.ecosystem, o.name, 1 FROM nv_asset_advisories o WHERE o.workspace_id = $1::uuid AND o.ended_at IS NULL
           -- A record names parts that no advisory is of as well: a toolchain, a tree of sources.
           UNION ALL SELECT p.asset_id, p.kind, p.name, 2 FROM nv_assurance_components p WHERE p.workspace_id = $1::uuid AND p.kind = ANY($2))
         SELECT ecosystem, name FROM named n WHERE EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.asset_id = n.asset_id AND g.state = 'verified')
          GROUP BY ecosystem, name ORDER BY min(known), ecosystem COLLATE \"C\", name COLLATE \"C\""
    )))
    .bind(workspace)
    .bind(advisory::ecosystems().map(str::to_owned).to_vec())
    .fetch_all(&mut *c)
    .await
}

/// These names by ecosystem, each once by its key, with the turn that it has
/// in its workspace: as many turns as a list may have packages.
fn in_turns(named: &[(String, String)], most: usize) -> BTreeMap<&str, (Vec<String>, Vec<i32>)> {
    let (mut seen, mut turn) = (HashSet::new(), 0_i32);
    let mut turns: BTreeMap<&str, (Vec<String>, Vec<i32>)> = BTreeMap::new();
    for (ecosystem, name) in named {
        // A name is what somebody wrote into a lockfile or a record. One that no registry takes is none, and `*` is
        // every package of an ecosystem, which nobody has.
        let Some(key) = advisory::package_key(ecosystem, name).filter(|key| key != EVERY) else {
            continue;
        };
        if seen.len() >= most {
            break;
        }
        if seen.insert((ecosystem.as_str(), key.clone())) {
            turn = turn.saturating_add(1);
            let (keys, at) = turns.entry(ecosystem).or_default();
            keys.push(key);
            at.push(turn);
        }
    }
    turns
}

/// The first turn that `most` has no room for, of so many packages at each.
fn room(at: &BTreeMap<i32, usize>, most: usize) -> Option<i32> {
    let mut taken = 0_usize;
    at.iter().find_map(|(turn, count)| {
        taken = taken.saturating_add(*count);
        (taken > most).then_some(*turn)
    })
}

async fn give_out(c: &mut sqlx::PgConnection, most: usize) -> Result<Named, sqlx::Error> {
    let list: String = sqlx::query_scalar(
        "INSERT INTO nv_advisory_lists(list_id, packages) VALUES (gen_random_uuid(), 0) RETURNING list_id::text",
    )
    .fetch_one(&mut *c)
    .await?;
    let workspaces: Vec<String> = sqlx::query(
        "SELECT DISTINCT r.workspace_id::text AS workspace_id FROM nv_asset_repositories r
          WHERE EXISTS (SELECT 1 FROM nv_asset_grants g WHERE g.asset_id = r.asset_id AND g.state = 'verified') ORDER BY 1",
    )
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| row.try_get("workspace_id"))
    .collect::<Result<_, _>>()?;
    let (mut packages, mut at) = (Vec::<(i32, String)>::new(), BTreeMap::<i32, usize>::new());
    for workspace in &workspaces {
        // What there is no room for by now has none either once more workspaces were counted.
        let cut = room(&at, most);
        packages.retain(|(turn, _)| cut.is_none_or(|cut| *turn < cut));
        let named = named_by(c, workspace).await?;
        for (ecosystem, (names, turns)) in in_turns(&named, most) {
            for (name, turn) in names.iter().zip(&turns) {
                let count = at.entry(*turn).or_default();
                *count = count.saturating_add(1);
                packages.push((*turn, format!("{ecosystem}/{name}")));
            }
            sqlx::query(
                "INSERT INTO nv_advisory_list_names(list_id, workspace_id, ecosystem, names, turns) VALUES ($1::uuid, $2::uuid, $3, $4, $5)",
            )
            .bind(&list)
            .bind(workspace)
            .bind(ecosystem)
            .bind(names)
            .bind(turns)
            .execute(&mut *c)
            .await?;
        }
    }
    let cut = room(&at, most);
    packages.retain(|(turn, _)| cut.is_none_or(|cut| *turn < cut));
    packages.sort_unstable();
    sqlx::query("UPDATE nv_advisory_lists SET packages = $2, cut = $3 WHERE list_id = $1::uuid")
        .bind(&list)
        .bind(i32::try_from(packages.len()).unwrap_or(i32::MAX))
        .bind(cut)
        .execute(&mut *c)
        .await?;
    sqlx::query(
        "DELETE FROM nv_advisory_lists l WHERE l.list_id <> $1::uuid AND NOT EXISTS (SELECT 1 FROM nv_advisory_feed f WHERE f.list_id = l.list_id)
            AND (l.made_at < clock_timestamp() - $2 * interval '1 day' OR (SELECT count(*) FROM nv_advisory_lists n WHERE n.made_at > l.made_at) >= $3)",
    )
    .bind(&list)
    .bind(REMEMBERED_DAYS)
    .bind(REMEMBERED)
    .execute(&mut *c)
    .await?;
    Ok(Named {
        list,
        packages,
        cut,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{in_turns, room};

    fn named(names: &[(&str, &str)]) -> Vec<(String, String)> {
        let owned =
            |(ecosystem, name): &(&str, &str)| ((*ecosystem).to_owned(), (*name).to_owned());
        names.iter().map(owned).collect()
    }

    /// Each package once by its key, and nothing that no registry takes.
    #[test]
    fn a_name_has_one_turn_however_it_is_spelled() {
        let all = named(&[
            ("npm", "Lodash"),
            ("npm", "lodash"),
            ("npm", "*"),
            ("npm", " "),
            ("pypi", "Zope.Interface"),
            ("pypi", "zope_interface"),
            ("npm", "react"),
        ]);
        let turns = in_turns(&all, 10);
        let of = |ecosystem: &str| turns.get(ecosystem).cloned().unwrap_or_default();
        assert_eq!(
            of("npm"),
            (vec!["lodash".to_owned(), "react".to_owned()], vec![1, 3])
        );
        assert_eq!(of("pypi"), (vec!["zope-interface".to_owned()], vec![2]));
        assert_eq!(in_turns(&all, 1).len(), 1, "as many turns as there is room");
    }

    /// Room ends before a turn, whatever part of it would have had some.
    #[test]
    fn room_ends_before_a_turn() {
        let at = BTreeMap::from([(1, 3), (2, 2), (3, 1)]);
        assert_eq!(room(&at, 6), None);
        assert_eq!(room(&at, 5), Some(3));
        assert_eq!(room(&at, 4), Some(2));
        assert_eq!(room(&at, 2), Some(1));
        assert_eq!(room(&BTreeMap::new(), 0), None);
    }
}
