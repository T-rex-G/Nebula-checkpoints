//! From an operator's command to an owner's page (ADR-125): the archives of a
//! source, the feed that is made of them, and what each workspace is told by
//! it. Where two worlds are compared, they differ in what another workspace
//! uses, and in nothing that this one is told.

use std::fmt::Write as _;
use std::path::PathBuf;

use nv_authority_pg::dependencies::Quotas;
use nv_control_plane::advisory_feed::{self, Seen};
use nv_control_plane::advisory_import::{Asked, Bounds, asked, import};
use serde_json::{Value, json};

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::lived::{Lived, PRIVATE};
use common::scanned::{CORRELATION, States, fail};
use common::{Failure, Outcome};

const QUOTAS: Quotas = Quotas {
    osv_query: 1,
    licence: 1,
    registry: 1,
};

/// The folder that the operator has the source's records in, and the feed; and
/// what the plane has seen of that.
struct Operator {
    folder: PathBuf,
    seen: Seen,
}

impl Drop for Operator {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

impl Operator {
    fn new() -> Result<Self, Failure> {
        let name = format!("nv-worlds-{}", common::unique());
        let folder = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&folder)?;
        Ok(Self {
            folder,
            seen: Seen::default(),
        })
    }

    /// The records of an ecosystem, each in a file, and the source's list of
    /// them: with the later date of one that is said to be changed since.
    fn give(&self, ecosystem: &str, records: &[Value], since: &[(&str, &str)]) -> Outcome {
        let folder = self.folder.join(ecosystem);
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder)?;
        let mut lines: Vec<String> = Vec::new();
        for record in records {
            let of = |key: &str| record.get(key).and_then(Value::as_str);
            let (id, changed) = (of("id").ok_or("an id")?, of("modified").ok_or("a date")?);
            std::fs::write(folder.join(format!("{id}.json")), record.to_string())?;
            if !since.iter().any(|(_, one)| *one == id) {
                lines.push(format!("{changed},{id}\n"));
            }
        }
        lines.extend(since.iter().map(|(at, id)| format!("{at},{id}\n")));
        lines.sort_by(|a, b| b.cmp(a));
        Ok(std::fs::write(
            folder.join("modified_id.csv"),
            lines.concat(),
        )?)
    }

    /// Asks which packages are named, makes a feed of that day for them, has
    /// the plane read it, and has everything judged and asked about again.
    async fn feeds(&mut self, lived: &Lived, ecosystems: &[&str], day: u32) -> Outcome {
        let store = &lived.world.store;
        let named = store.packages(50_000).await.map_err(fail)?;
        let mut lines = format!("# list {}\n", named.list);
        for (turn, package) in &named.packages {
            writeln!(lines, "{turn} {package}")?;
        }
        let out = self.folder.join("feed.json");
        let (from, as_of) = (self.folder.display(), format!("2026-12-{day:02}T00:00:00Z"));
        let mut words = format!(
            "advisories import --loose --from {from} --out {} --as-of {as_of}",
            out.display()
        );
        for one in ecosystems {
            write!(words, " --ecosystem {one}")?;
        }
        if !out.exists() {
            words.push_str(" --first");
        }
        let words: Vec<String> = words.split(' ').map(str::to_owned).collect();
        let Asked::Import(asked) = asked(&words)? else {
            return Err("it is no import".into());
        };
        import(&asked, &lines, &Bounds::DEFAULT).await?;
        advisory_feed::look(store, &out, &mut self.seen).await;
        self.settle(lived).await
    }

    async fn settle(&mut self, lived: &Lived) -> Outcome {
        let store = &lived.world.store;
        while advisory_feed::judge(store, &mut self.seen).await.more {}
        for asset in store.to_review(Vec::new(), 100).await.map_err(fail)? {
            store.review(&asset, CORRELATION).await.map_err(fail)?;
        }
        Ok(())
    }
}

/// A record of these packages, each an OSV ecosystem and a name, affected before `fixed`.
fn record(id: &str, day: u32, says: &str, fixed: &str, packages: &[(&str, &str)]) -> Value {
    let affected = packages.iter().map(|(ecosystem, name)| {
        let events = json!([{ "introduced": "0" }, { "fixed": fixed }]);
        json!({ "package": { "ecosystem": ecosystem, "name": name }, "ranges": [{ "type": "SEMVER", "events": events }] })
    });
    json!({
        "id": id, "modified": format!("2026-12-{day:02}T00:00:00Z"), "summary": says,
        "database_specific": { "severity": "HIGH" }, "affected": affected.collect::<Vec<_>>(),
    })
}

/// As many records of what nobody uses as an archive has that may lose one without a word.
fn of_nobody() -> Vec<Value> {
    let each = (0..150).map(|n| {
        let (id, name) = (format!("GHSA-other-{n:03}"), format!("of-nobody-{n}"));
        record(&id, 1, "Synthetic: of nobody", "9.0.0", &[("npm", &name)])
    });
    each.collect()
}

/// What the owner is told of the repository: what stands, by which text, and
/// why anything ended; the places that are not covered; and by which sources.
async fn told(lived: &Lived) -> Result<Value, Failure> {
    let (p, w) = (&lived.who.principal, &lived.who.workspace);
    let store = &lived.world.store;
    let page = store.dependencies(p, w, &lived.asset, QUOTAS).await;
    let page = serde_json::to_value(page.map_err(fail)?.map_err(fail)?)?;
    let of = |list: &str| -> Vec<Value> {
        let all = page.pointer(list).and_then(Value::as_array);
        let all = all.into_iter().flatten();
        let keys = ["advisoryId", "name", "version", "summary", "endedReason"];
        all.map(|one| keys.map(|key| one.get(key).cloned()).into_iter().collect())
            .collect()
    };
    Ok(json!({
        "found": of("/known/found"), "ended": of("/known/ended"),
        "uncovered": page.pointer("/known/judged/uncovered"), "sources": page.pointer("/known/judged/sources"),
    }))
}

/// How the owner's result stands, and why.
async fn result(lived: &Lived) -> Result<String, Failure> {
    let (p, w) = (&lived.who.principal, &lived.who.workspace);
    let read = lived.world.store.assurance(p, w, Some(&lived.asset)).await;
    let read = read.map_err(fail)?.map_err(fail)?;
    let mut claims = read.assets.iter().flat_map(|one| &one.claims);
    let one = claims.find(|one| one.key == "server.tests").ok_or("it")?;
    let because = serde_json::to_value(&one.because)?;
    let because = because.as_array().into_iter().flatten();
    let why = because.filter_map(|one| one.get("why")?.as_str().map(str::to_owned));
    let state = serde_json::to_value(&one.state)?;
    Ok(format!("{state} {}", why.collect::<Vec<_>>().join(" ")))
}

/// A record may be about packages of two ecosystems, whose archives are of two
/// hours. This workspace uses npm alone. By which of the two it is told does not
/// hang on whether somebody else uses a package of the other one.
#[tokio::test]
async fn the_archive_of_an_ecosystem_that_others_use_says_the_same_where_nobody_does() -> Outcome {
    let both = [("npm", "our-parser"), ("PyPI", "their-parser")];
    let mut worlds = Vec::new();
    for others in [true, false] {
        let mut lived = Lived::new(&["acme-tool"]).await?;
        if others {
            let own =
                "UPDATE nv_code_scan_components SET ecosystem = 'pypi' WHERE name = 'acme-tool'";
            sqlx::query(own).execute(&mut lived.world.owner).await?;
        }
        lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
        let mut operator = Operator::new()?;
        let before = record("GHSA-both-0001", 20, "Synthetic: minor", "9.0.0", &both);
        let edited = record(
            "GHSA-both-0001",
            26,
            "Synthetic: it is used",
            "9.0.0",
            &both,
        );
        let new = record("GHSA-newr-0001", 26, "Synthetic: a new one", "9.0.0", &both);
        let at = "2026-12-26T00:00:00Z";
        let since = [(at, "GHSA-both-0001"), (at, "GHSA-newr-0001")];
        operator.give("npm", &[before], &since)?;
        operator.give("PyPI", &[edited, new], &[])?;
        operator.feeds(&lived, &["npm", "pypi"], 27).await?;
        worlds.push(told(&lived).await?);
        lived.world.end().await?;
    }
    assert_eq!(worlds.first(), worlds.last(), "with others and without");
    let found = worlds.first().and_then(|one| one.get("found")).cloned();
    let of = |id: &str, says: &str| json!([id, "our-parser", "1.0.0", says, null]);
    let expected = json!([
        of("GHSA-both-0001", "Synthetic: it is used"),
        of("GHSA-newr-0001", "Synthetic: a new one")
    ]);
    assert_eq!(found, Some(expected));
    Ok(())
}

/// A record that an archive lost, or has in an earlier text, was in the feed
/// before since somebody named its package. A workspace that names that package
/// now, on a guess, is told what it would be if nobody had: by the earlier text
/// where there is one, and that the package is covered.
#[tokio::test]
async fn what_an_archive_lost_does_not_tell_that_somebody_named_its_package() -> Outcome {
    let guess = [("npm", PRIVATE)];
    for has in [false, true] {
        let mut worlds = Vec::new();
        for theirs in [PRIVATE, "acme-billing-corf"] {
            let mut lived = Lived::new(&[theirs]).await?;
            lived.scan(1, &[("lodash", "4.17.20", "lock")]).await?;
            let mut operator = Operator::new()?;
            let mut all = of_nobody();
            all.push(record(
                "GHSA-secr-0001",
                22,
                "Synthetic: later",
                "9.0.0",
                &guess,
            ));
            operator.give("npm", &all, &[])?;
            operator.feeds(&lived, &["npm"], 24).await?;

            // Lost from here on, for as long as three feeds, and guessed between the first two of them.
            all.pop();
            if has {
                all.push(record(
                    "GHSA-secr-0001",
                    2,
                    "Synthetic: earlier",
                    "9.0.0",
                    &guess,
                ));
            }
            operator.give("npm", &all, &[("2026-12-24T06:00:00Z", "GHSA-secr-0001")])?;
            let states: [States<'_>; 2] =
                [("lodash", "4.17.20", "lock"), (PRIVATE, "1.0.0", "lock")];
            let mut one = Vec::new();
            for day in 25..28 {
                operator.feeds(&lived, &["npm"], day).await?;
                one.push(told(&lived).await?);
                lived.scan(day, &states).await?;
                operator.settle(&lived).await?;
                one.push(told(&lived).await?);
            }
            worlds.push(one);
            lived.world.end().await?;
        }
        assert_eq!(worlds.first(), worlds.last(), "an earlier text: {has}");
        let last = worlds.first().and_then(|one| one.last());
        let last = last.ok_or("what it was told")?;
        let earlier = json!([
            "GHSA-secr-0001",
            PRIVATE,
            "1.0.0",
            "Synthetic: earlier",
            null
        ]);
        let found = if has { vec![earlier] } else { vec![] };
        assert_eq!(last.get("found"), Some(&json!(found)));
        assert_eq!(last.get("uncovered"), Some(&json!([])));
    }
    Ok(())
}

/// Whoever was told of a record goes on as it was once an archive has nothing of
/// it, or only an earlier text: its match does not end, what the record names is
/// not covered, and a result that failed by it does not pass again. Once the
/// archive has it again, or its source has it no more, that is the word.
#[tokio::test]
async fn what_an_archive_lost_is_not_over_for_whoever_was_told_of_it() -> Outcome {
    let named = [("npm", "our-parser")];
    let id = "GHSA-weak-0001";
    for has in [false, true] {
        let mut lived = Lived::new(&["acme-tool"]).await?;
        lived.built = lived.ago(90).await?;
        lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
        lived.build("our-parser").await?;
        let mut operator = Operator::new()?;
        let later = record(id, 22, "Synthetic: later", "9.0.0", &named);
        // By this one 1.0.0 is not affected.
        let earlier = record(id, 2, "Synthetic: earlier", "0.5.0", &named);
        let with =
            |more: Option<&Value>| [of_nobody(), more.cloned().into_iter().collect()].concat();
        operator.give("npm", &with(Some(&later)), &[])?;
        operator.feeds(&lived, &["npm"], 24).await?;
        let stands = json!([[id, "our-parser", "1.0.0", "Synthetic: later", null]]);
        let now = told(&lived).await?;
        assert_eq!(now.get("found"), Some(&stands));
        assert_eq!(now.get("uncovered"), Some(&json!([])));
        let failed = result(&lived).await?;
        assert!(failed.contains("advisory_affects"), "{failed}");

        operator.give(
            "npm",
            &with(has.then_some(&earlier)),
            &[("2026-12-24T06:00:00Z", id)],
        )?;
        for day in 25..27 {
            operator.feeds(&lived, &["npm"], day).await?;
            // It is judged once more by what a scan found, which is the same.
            lived.scan(day, &[("our-parser", "1.0.0", "lock")]).await?;
            operator.settle(&lived).await?;
            let now = told(&lived).await?;
            assert_eq!(now.get("found"), Some(&stands), "{has} {day}");
            assert_eq!(now.get("ended"), Some(&json!([])), "{has} {day}");
            assert_eq!(now.get("uncovered"), Some(&json!([0])), "{has} {day}");
            let now = result(&lived).await?;
            assert!(now.contains("advisory_affects"), "{has} {day}: {now}");
        }

        // It is there again, and says by now that 1.0.0 is not affected; or its source has nothing of it any more.
        let mended = record(id, 26, "Synthetic: mended", "0.5.0", &named);
        operator.give("npm", &with(has.then_some(&mended)), &[])?;
        operator.feeds(&lived, &["npm"], 27).await?;
        let (says, why) = if has {
            ("Synthetic: mended", "corrected")
        } else {
            ("Synthetic: later", "silent")
        };
        let ended = json!([[id, "our-parser", "1.0.0", says, why]]);
        let now = told(&lived).await?;
        assert_eq!(now.get("found"), Some(&json!([])), "{has}");
        assert_eq!(now.get("ended"), Some(&ended), "{has}");
        assert_eq!(now.get("uncovered"), Some(&json!([])), "{has}");
        let now = result(&lived).await?;
        assert!(!now.contains("advisory"), "{has}: {now}");
        lived.world.end().await?;
    }
    Ok(())
}
