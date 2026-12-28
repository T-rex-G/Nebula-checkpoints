//! What a workspace can learn of another by the feed of advisories (NX-9,
//! ADR-125 and ADR-129): nothing, against PostgreSQL.
//!
//! A feed is made for the packages that somebody here names. So each scenario
//! is lived through twice, in two worlds that differ only in what another
//! workspace has, and everything that the first workspace is told has to be the
//! same, word for word, but for the ids and the times of now.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

use nv_authority_pg::Limits;
use nv_authority_pg::assets::AssetStore;
use nv_authority_pg::dependencies::Quotas;
use nv_authority_pg::investigation::Start;
use serde::Serialize;

mod common;

use common::lived::{Lived, PRIVATE, WEAK, advisory, apart, plain};
use common::scanned::{States, fail};
use common::{ASSET_WRITES, Failure, Outcome, PATIENT, role_name};

const QUOTAS: Quotas = Quotas {
    osv_query: 1,
    licence: 1,
    registry: 1,
};

fn shown<T: Serialize, E: std::fmt::Debug>(read: Result<T, E>) -> Result<String, Failure> {
    Ok(match read {
        Ok(read) => plain(&serde_json::to_string_pretty(&read)?),
        Err(refused) => format!("refused: {refused:?}"),
    })
}

impl Lived {
    /// Everything that the workspace is told, by the page that tells it.
    async fn told(&self) -> Result<BTreeMap<String, String>, Failure> {
        let (p, w, asset) = (&self.who.principal, &self.who.workspace, &self.asset);
        let store = &self.world.store;
        let mut all = BTreeMap::new();
        let read = store
            .dependencies(p, w, asset, QUOTAS)
            .await
            .map_err(fail)?;
        all.insert("dependencies".to_owned(), shown(read)?);
        let read = store.findings(p, w, None).await.map_err(fail)?;
        all.insert("findings".to_owned(), shown(read)?);
        for of in [None, Some(asset.as_str())] {
            let read = store.assurance(p, w, of).await.map_err(fail)?;
            all.insert(format!("assurance of {}", of.is_some()), shown(read)?);
            let read = store.posture(p, w, of, 30).await.map_err(fail)?;
            all.insert(format!("posture of {}", of.is_some()), shown(read)?);
            for id in [WEAK, &format!("CVE-{WEAK}"), "GHSA-of-nobody"] {
                let start = Start::Advisory { id, asset: of };
                let read = store.investigation(p, w, start).await.map_err(fail)?;
                all.insert(format!("{id} of {}", of.is_some()), shown(read)?);
            }
        }
        let read = store.activity(p, w).await.map_err(fail)?;
        all.insert("activity".to_owned(), shown(read)?);
        Ok(all)
    }
}

/// Both worlds, and what may be told in each: the same.
struct Both([Lived; 2]);

impl Both {
    async fn new() -> Result<Self, Failure> {
        let [mut with, mut without] = [
            Lived::new(&[PRIVATE]).await?,
            Lived::new(&["left-pad"]).await?,
        ];
        with.built = with.ago(90).await?;
        without.built.clone_from(&with.built);
        Ok(Self([with, without]))
    }

    async fn agree(&self, when: &str) -> Outcome {
        let [with, without] = &self.0;
        let (with, without) = (with.told().await?, without.told().await?);
        let mut told = Vec::new();
        for (page, one) in &with {
            let other = without.get(page).map_or("", String::as_str);
            told.extend(apart(one, other).map(|line| format!("{page} {line}")));
        }
        assert_eq!(told, Vec::<String>::new(), "{when}");
        Ok(())
    }

    async fn end(self) -> Outcome {
        let [with, without] = self.0;
        with.world.end().await?;
        without.world.end().await
    }
}

/// A name that is guessed after the feed was made is as unknown as any other,
/// whether or not somebody else had it named by then: in an inventory, and in a
/// record of a build. And so is an advisory about it.
#[tokio::test]
async fn a_guessed_package_is_as_unknown_as_any_other() -> Outcome {
    let archive = [
        advisory(
            WEAK,
            1,
            "Synthetic: the billing core",
            "CRITICAL",
            &[(PRIVATE, "2.0.0")],
        ),
        advisory(
            "GHSA-lodash0",
            1,
            "Synthetic: lodash",
            "HIGH",
            &[("lodash", "4.17.21")],
        ),
    ];
    let mut both = Both::new().await?;
    for lived in &mut both.0 {
        lived.scan(1, &[("lodash", "4.17.20", "lock")]).await?;
        lived.import(&archive).await?;
    }
    both.agree("before anything is guessed").await?;
    for lived in &mut both.0 {
        let guessed = [("lodash", "4.17.20", "lock"), (PRIVATE, "1.0.0", "lock")];
        lived.scan(2, &guessed).await?;
        lived.settle().await?;
    }
    both.agree("guessed in a lockfile").await?;
    both.end().await?;

    let mut both = Both::new().await?;
    for lived in &mut both.0 {
        lived.scan(1, &[("lodash", "4.17.20", "lock")]).await?;
        lived.import(&archive).await?;
        lived.build(PRIVATE).await?;
        lived.settle().await?;
    }
    both.agree("guessed in a record of a build").await?;
    // From the next feed on it is asked about for this workspace too, and both hear of it.
    for lived in &mut both.0 {
        lived.import(&archive).await?;
        let told = lived.told().await?;
        let assured = told.get("assurance of true").ok_or("a page")?;
        assert!(assured.contains(WEAK), "{assured}");
    }
    both.agree("asked for by its own workspace").await?;
    both.end().await
}

/// An advisory that named a package of this workspace once, and names one of
/// another workspace alone since: what was told stays, in the words it was told
/// in, and that the feed still has it is not told, nor what became of it.
#[tokio::test]
async fn an_advisory_corrected_to_name_another_s_package_is_over_here() -> Outcome {
    let mut both = Both::new().await?;
    let ours = [("our-parser", "1.0.0", "lock")];
    let first = advisory(
        WEAK,
        1,
        "Synthetic: of the parser",
        "MODERATE",
        &[("our-parser", "2.0.0")],
    );
    for lived in &mut both.0 {
        lived.scan(1, &ours).await?;
        lived.build("our-parser").await?;
        lived.import(std::slice::from_ref(&first)).await?;
        let told = lived.told().await?;
        let known = told.get("dependencies").ok_or("a page")?;
        assert!(known.contains("Synthetic: of the parser"), "{known}");
    }
    both.agree("while it names ours").await?;

    let corrected = advisory(
        WEAK,
        2,
        "Synthetic: of the billing core after all",
        "CRITICAL",
        &[(PRIVATE, "3.0.0")],
    );
    for lived in &mut both.0 {
        lived.import(std::slice::from_ref(&corrected)).await?;
    }
    both.agree("corrected to name another's").await?;

    let mut withdrawn = corrected;
    if let Some(fields) = withdrawn.as_object_mut() {
        fields.insert("withdrawn".to_owned(), "2020-01-03T00:00:00Z".into());
        fields.insert("modified".to_owned(), "2020-01-03T00:00:00Z".into());
    }
    for lived in &mut both.0 {
        lived.import(std::slice::from_ref(&withdrawn)).await?;
    }
    both.agree("and then withdrawn").await?;

    // What was told before is in the words of then, and nothing of it is of the other workspace.
    for lived in &both.0 {
        for (page, one) in lived.told().await? {
            assert!(!one.contains("billing"), "{page}: {one}");
        }
    }
    // The access ends, and what is told of the repository is of before that.
    for lived in &both.0 {
        lived.give_up().await?;
    }
    both.agree("with no access any more").await?;
    both.end().await
}

/// Where a feed has no room for all that is named, whether one of a workspace's
/// packages is in it depends on how much is named, and on nothing that says by
/// whom: a package that another workspace has at an earlier turn is in the feed,
/// and is no more covered here than one that nobody else has.
#[tokio::test]
async fn that_a_package_had_room_is_not_told_for_another_s_sake() -> Outcome {
    let archive = [
        advisory(
            WEAK,
            1,
            "Synthetic: the billing core",
            "CRITICAL",
            &[(PRIVATE, "2.0.0")],
        ),
        advisory(
            "GHSA-lodash0",
            1,
            "Synthetic: lodash",
            "HIGH",
            &[("lodash", "4.17.21")],
        ),
    ];
    let mut both = Both::new().await?;
    // The names of an inventory stand in their order. So the private one is second here, and the first of the other
    // workspace, where that has it.
    let ours: [States<'_>; 3] = [
        ("aaa", "1.0.0", "lock"),
        (PRIVATE, "1.0.0", "lock"),
        ("lodash", "4.17.20", "lock"),
    ];
    for lived in &mut both.0 {
        lived.scan(1, &ours).await?;
        lived.import_until(&archive, Some(2)).await?;
    }
    let held = "SELECT count(*) FROM nv_advisory_packages WHERE name = $1";
    for (lived, has) in both.0.iter_mut().zip([1_i64, 0]) {
        let held = sqlx::query_scalar(held).bind(PRIVATE);
        let held: i64 = held.fetch_one(&mut lived.world.owner).await?;
        assert_eq!(held, has, "the feed has it in one of the worlds");
    }
    both.agree("where there is room for the first of each")
        .await?;
    for lived in &mut both.0 {
        lived.import(&archive).await?;
        let told = lived.told().await?;
        let known = told.get("dependencies").ok_or("a page")?;
        assert!(
            known.contains(WEAK),
            "with room for all it is told: {known}"
        );
    }
    both.agree("where there is room for all").await?;
    both.end().await
}

/// No page of an owner reads the feed itself, or what it is made for: with the
/// right to it taken away every page says what it said. So none of them can
/// tell of it, by its words or by how long it takes.
#[tokio::test]
async fn an_owner_s_pages_need_nothing_of_the_feed() -> Outcome {
    let mut lived = Lived::new(&[PRIVATE]).await?;
    lived.built = lived.ago(90).await?;
    let of = |name: &str, day| {
        advisory(
            WEAK,
            day,
            "Synthetic: of the parser",
            "HIGH",
            &[(name, "2.0.0")],
        )
    };
    lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
    lived.build("our-parser").await?;
    lived.import(&[of("our-parser", 1)]).await?;
    // By one connection and no other: a new one is refused where its role lacks a right.
    let address = lived.world.scratch.role(&ASSET_WRITES).await?;
    let alone = Limits {
        max_connections: 1,
        ..PATIENT
    };
    let store = AssetStore::connect_lazy_in(&address, "public", alone);
    lived.world.store = store.map_err(fail)?;
    let before = lived.told().await?;
    let role = role_name(&address)?;
    let feed = [
        "nv_advisories",
        "nv_advisory_packages",
        "nv_advisory_coverage",
        "nv_advisory_snapshots",
        "nv_advisory_lists",
        "nv_advisory_list_names",
        "nv_advisory_feed_history",
    ];
    let taken_away = format!("REVOKE SELECT ON {} FROM \"{role}\"", feed.join(", "));
    sqlx::raw_sql(sqlx::AssertSqlSafe(taken_away))
        .execute(&mut lived.world.owner)
        .await?;
    assert_eq!(lived.told().await?, before);
    let refused = lived.world.store.packages(1).await.is_err();
    assert!(refused, "the right is gone");
    lived.world.end().await
}
