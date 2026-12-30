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
    bounds: Bounds,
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
            bounds: Bounds::DEFAULT,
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
        import(&asked, &lines, &self.bounds).await?;
        advisory_feed::look(store, &out, &mut self.seen).await;
        self.settle(lived).await
    }

    /// Has the plane read a file of the operator's own, which does not say where it is from.
    async fn says(&mut self, lived: &Lived, records: &[Value], day: u32) -> Outcome {
        let own = self.folder.join("own.json");
        let as_of = format!("2026-12-{day:02}T00:00:00Z");
        let file = json!({ "feed": "Synthetic", "asOf": as_of, "advisories": records });
        std::fs::write(&own, file.to_string())?;
        advisory_feed::look(&lived.world.store, &own, &mut self.seen).await;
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
    // Its list has a newer change by then; or the one that the last feed had, from an archive that lacked something else.
    let (id, other) = ("GHSA-secr-0001", ("2026-12-21T00:00:00Z", "GHSA-else-0001"));
    let newer = (vec![], vec![("2026-12-24T06:00:00Z", id)]);
    let the_same = (vec![other], vec![other, ("2026-12-22T00:00:00Z", id)]);
    for (has, (first, then)) in [
        (false, newer.clone()),
        (true, newer),
        (false, the_same.clone()),
        (true, the_same),
    ] {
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
            operator.give("npm", &all, &first)?;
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
            operator.give("npm", &all, &then)?;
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

/// A record named this owner's package, and was corrected to name another's
/// alone. Then the archive lost it. That nothing is known of it any more is told
/// to whoever was told of it, whether or not somebody here names that other
/// package, which had the last feed have it.
#[tokio::test]
async fn what_was_corrected_and_then_lost_is_told_alike_whoever_it_names_now() -> Outcome {
    let id = "GHSA-weak-0001";
    let mut worlds = Vec::new();
    for theirs in ["their-parser", "acme-tool"] {
        let mut lived = Lived::new(&[theirs]).await?;
        lived.built = lived.ago(90).await?;
        lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
        lived.build("our-parser").await?;
        let mut operator = Operator::new()?;
        let of = |day: u32, name: &str| record(id, day, "Synthetic", "9.0.0", &[("npm", name)]);
        let with = |one: Option<Value>| [of_nobody(), one.into_iter().collect()].concat();
        let mut one = Vec::new();
        for (day, there, since) in [
            (23, Some(of(2, "our-parser")), vec![]),
            (24, Some(of(22, "their-parser")), vec![]),
            (25, None, vec![("2026-12-24T06:00:00Z", id)]),
            (26, None, vec![("2026-12-24T06:00:00Z", id)]),
        ] {
            operator.give("npm", &with(there), &since)?;
            operator.feeds(&lived, &["npm"], day).await?;
            one.push((told(&lived).await?, result(&lived).await?));
        }
        worlds.push(one);
        lived.world.end().await?;
    }
    assert_eq!(worlds.first(), worlds.last(), "named by another and not");
    let one = worlds.first().ok_or("what it was told")?;
    let uncovered = one.iter().map(|(told, _)| told.get("uncovered").cloned());
    let uncovered: Vec<_> = uncovered.flatten().collect();
    assert_eq!(uncovered, [json!([]), json!([]), json!([0]), json!([0])]);
    let ended = json!([[id, "our-parser", "1.0.0", "Synthetic", "silent"]]);
    let told = one.last().and_then(|(told, _)| told.get("ended"));
    assert_eq!(told, Some(&ended), "what was over stays so");
    Ok(())
}

/// The latest text of a record may not say what it is about, and is in the
/// archive of another ecosystem. A run may leave an ecosystem out. An archive and
/// its list may both have gone back to an earlier text, be that about another
/// package of the same owner, or beside a text of the operator's own that is
/// between the two. Through all of that what an owner was told stands, their
/// result stays failed, and the package is not said to be covered.
#[tokio::test]
async fn what_an_owner_was_told_stands_until_there_is_a_word_of_it() -> Outcome {
    let id = "GHSA-weak-0001";
    let ours = [("npm", "our-parser"), ("PyPI", "of-nobody")];
    let told_first = record(id, 20, "Synthetic: told", "9.0.0", &ours);
    let says_nothing = record(id, 24, "Synthetic: open", "9.0.0", &[]);
    // By these 1.0.0 is not affected.
    let earlier = record(id, 2, "Synthetic: earlier", "0.5.0", &ours);
    let by_hand = record(id, 10, "Synthetic: by hand", "0.5.0", &ours);
    let of_the_other = [("npm", "our-reader")];
    let of_the_other = record(id, 2, "Synthetic: another", "9.0.0", &of_the_other);
    let since = [("2026-12-24T06:00:00Z", id)];
    let theirs = record(
        "PYSEC-2026-0001",
        1,
        "Synthetic",
        "9.0.0",
        &[("PyPI", "acme-tool")],
    );
    let with = |one: Option<&Value>| [of_nobody(), one.cloned().into_iter().collect()].concat();
    let without_npm = "npm was left out for a day";
    let beside_one_by_hand = "both went back, beside one by hand";
    // By story: what npm's archive has then, its list, and what PyPI's has beside.
    let stories = [
        (
            "a later text says nothing",
            with(Some(&told_first)),
            &since[..],
            Some(&says_nothing),
        ),
        (without_npm, with(None), &since[..], None),
        ("both went back", with(Some(&earlier)), &[][..], None),
        (beside_one_by_hand, with(Some(&earlier)), &[][..], None),
        (
            "both went back to one about the other package",
            with(Some(&of_the_other)),
            &[][..],
            None,
        ),
    ];
    for (what, npm, listed, beside) in stories {
        let mut lived = Lived::new(&["acme-tool"]).await?;
        let own = "UPDATE nv_code_scan_components SET ecosystem = 'pypi' WHERE name = 'acme-tool'";
        sqlx::query(own).execute(&mut lived.world.owner).await?;
        lived.built = lived.ago(90).await?;
        let has = ["our-parser", "our-reader"].map(|name| (name, "1.0.0", "lock"));
        lived.scan(1, &has).await?;
        lived.build("our-parser").await?;
        let mut operator = Operator::new()?;
        if what == beside_one_by_hand {
            let own = std::slice::from_ref(&by_hand);
            operator.says(&lived, own, 21).await?;
        }
        operator.give("npm", &with(Some(&told_first)), &[])?;
        operator.give("PyPI", std::slice::from_ref(&theirs), &[])?;
        operator.feeds(&lived, &["npm", "pypi"], 22).await?;
        let stands = json!([[id, "our-parser", "1.0.0", "Synthetic: told", null]]);
        let first = told(&lived).await?;
        assert_eq!(first.get("found"), Some(&stands), "{what}");
        assert_eq!(first.get("uncovered"), Some(&json!([])), "{what}");
        if what == without_npm {
            operator.feeds(&lived, &["pypi"], 23).await?;
        }
        operator.give("npm", &npm, listed)?;
        let beside = [Some(&theirs), beside].into_iter().flatten().cloned();
        operator.give("PyPI", &beside.collect::<Vec<_>>(), &[])?;
        for day in 25..27 {
            operator.feeds(&lived, &["npm", "pypi"], day).await?;
            let now = told(&lived).await?;
            assert_eq!(now.get("found"), Some(&stands), "{what} {day}");
            assert_eq!(now.get("ended"), Some(&json!([])), "{what} {day}");
            assert_eq!(now.get("uncovered"), Some(&json!([0])), "{what} {day}");
            let now = result(&lived).await?;
            assert!(now.contains("advisory_affects"), "{what} {day}: {now}");
        }
        lived.world.end().await?;
    }
    Ok(())
}

/// The list of an ecosystem has the last word on it. A record whose later text
/// names nothing of npm is in npm's archive no more, nor in its list. That is
/// all that is ever said to whoever was told of it there, whether or not the
/// text says what else it is about.
#[tokio::test]
async fn what_the_list_of_an_ecosystem_has_no_more_is_over_there() -> Outcome {
    let id = "GHSA-weak-0001";
    let ours = [("npm", "our-parser"), ("PyPI", "of-nobody")];
    let first = record(id, 20, "Synthetic: told", "9.0.0", &ours);
    for later in [&[][..], &ours[1..]] {
        let mut lived = Lived::new(&["acme-tool"]).await?;
        lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
        let mut operator = Operator::new()?;
        let with = |one: &Value| [of_nobody(), vec![one.clone()]].concat();
        operator.give("npm", &with(&first), &[])?;
        operator.give("PyPI", std::slice::from_ref(&first), &[])?;
        operator.feeds(&lived, &["npm", "pypi"], 22).await?;
        operator.give("npm", &of_nobody(), &[])?;
        let later = record(id, 24, "Synthetic: later", "9.0.0", later);
        operator.give("PyPI", std::slice::from_ref(&later), &[])?;
        operator.feeds(&lived, &["npm", "pypi"], 25).await?;
        let now = told(&lived).await?;
        let ended = json!([[id, "our-parser", "1.0.0", "Synthetic: told", "silent"]]);
        assert_eq!(now.get("ended"), Some(&ended), "{later}");
        assert_eq!(now.get("uncovered"), Some(&json!([])), "{later}");
        lived.world.end().await?;
    }
    Ok(())
}

/// A date ahead of the clock in the operator's own file is a mistake of theirs,
/// and is no later word than any: a source's text is told beside it, and one of
/// the right date takes its place, though it is the earlier by what they say.
#[tokio::test]
async fn a_date_ahead_of_the_clock_keeps_no_right_word_out() -> Outcome {
    let id = "GHSA-weak-0001";
    let ours = [("npm", "our-parser")];
    let mut wrong = record(id, 1, "Synthetic: of next century", "9.0.0", &ours);
    if let Some(fields) = wrong.as_object_mut() {
        fields.insert("modified".to_owned(), json!("2126-12-01T00:00:00Z"));
    }
    let of_source = record(id, 20, "Synthetic: the source's", "9.0.0", &ours);
    let elsewhere = [("npm", "of-nobody-1")];
    let mended = record(id, 10, "Synthetic: mended", "9.0.0", &elsewhere);
    let mut lived = Lived::new(&["acme-tool"]).await?;
    lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
    let mut operator = Operator::new()?;
    let of = |says: &str| json!([[id, "our-parser", "1.0.0", says, null]]);

    // By their file alone she is told of it, and by the mended one it is over.
    operator.says(&lived, &[wrong.clone()], 21).await?;
    let now = told(&lived).await?;
    let stands = of("Synthetic: of next century");
    assert_eq!(now.get("found"), Some(&stands));
    operator.says(&lived, &[mended], 22).await?;
    let now = told(&lived).await?;
    assert_eq!(now.get("found"), Some(&json!([])), "{now}");

    // The wrong one once more, and then the source's.
    operator.says(&lived, &[wrong], 23).await?;
    operator.give("npm", &[of_nobody(), vec![of_source]].concat(), &[])?;
    operator.feeds(&lived, &["npm"], 24).await?;
    let now = told(&lived).await?;
    let stands = of("Synthetic: the source's");
    assert_eq!(now.get("found"), Some(&stands), "{now}");
    lived.world.end().await
}

/// The operator's own file and a source both name two packages of an owner in
/// one record. Once the source has it no more, the operator's word is heard of
/// the package that the source covers, though it does not cover the other one:
/// about that it has a record that cannot be read here. From then on what the
/// owner is told of the record is the operator's.
#[tokio::test]
async fn the_operators_word_is_heard_of_each_package_by_itself() -> Outcome {
    let id = "GHSA-weak-0001";
    let both = [("npm", "our-parser"), ("npm", "our-reader")];
    let by_hand = record(id, 10, "Synthetic: by hand", "9.0.0", &both);
    let of_source = record(id, 20, "Synthetic: the source's", "9.0.0", &both);
    let mut unread = record("GHSA-brok-0001", 1, "Synthetic", "9.0.0", &both[1..]);
    if let Some(fields) = unread.as_object_mut() {
        fields.insert("withdrawn".to_owned(), json!("yesterday"));
    }
    let mut lived = Lived::new(&["acme-tool"]).await?;
    let has = both.map(|(_, name)| (name, "1.0.0", "lock"));
    lived.scan(1, &has).await?;
    let mut operator = Operator::new()?;
    operator.says(&lived, &[by_hand], 21).await?;
    let with = |more: &[&Value]| [of_nobody(), more.iter().copied().cloned().collect()].concat();
    operator.give("npm", &with(&[&of_source, &unread]), &[])?;
    operator.feeds(&lived, &["npm"], 22).await?;
    let of = |name: &str, says: &str| json!([id, name, "1.0.0", says, null]);
    let found = |now: &Value| {
        let mut all = now.get("found").and_then(Value::as_array).cloned();
        let all = all.as_mut().map(|all| {
            all.sort_by_key(Value::to_string);
            std::mem::take(all)
        });
        all.unwrap_or_default()
    };
    let now = told(&lived).await?;
    let stands = both.map(|(_, name)| of(name, "Synthetic: the source's"));
    assert_eq!(found(&now), stands);
    assert_eq!(now.get("uncovered"), Some(&json!([1])));
    operator.give("npm", &with(&[&unread]), &[])?;
    for day in 25..27 {
        operator.feeds(&lived, &["npm"], day).await?;
        let now = told(&lived).await?;
        // What is kept of the record with the owner is the word that they heard last.
        let stands = both.map(|(_, name)| of(name, "Synthetic: by hand"));
        assert_eq!(found(&now), stands, "{day}");
        assert_eq!(now.get("uncovered"), Some(&json!([1])), "{day}");
    }
    lived.world.end().await
}

/// The records about one package may weigh more than all that is held at once.
/// Then the feed says nothing of that package: not that it has some of them, and
/// not by a record that is there for another workspace's package, which it names
/// as well. Nor does an owner learn by such a record that their source went back.
#[tokio::test]
async fn a_package_that_weighs_too_much_tells_of_nobody() -> Outcome {
    let id = "GHSA-weak-0001";
    let ours = [("npm", "our-parser"), ("npm", "our-heavy")];
    let [first, both] = [
        record(id, 20, "Synthetic: told", "9.0.0", &ours[..1]),
        record(
            id,
            2,
            "Synthetic: earlier",
            "9.0.0",
            &[ours[1], ("npm", "their-tool")],
        ),
    ];
    let heavy = (0..6).map(|n| {
        let mut one = record(
            &format!("GHSA-heav-000{n}"),
            1,
            "Synthetic",
            "0.1.0",
            &ours[1..],
        );
        if let Some(fields) = one.as_object_mut() {
            fields.insert("note".to_owned(), json!("y".repeat(5_000)));
        }
        one
    });
    let heavy = [of_nobody(), heavy.collect()].concat();
    let mut worlds = Vec::new();
    for theirs in ["their-tool", "acme-tool"] {
        let mut lived = Lived::new(&[theirs]).await?;
        lived.built = lived.ago(90).await?;
        lived
            .scan(1, &ours.map(|(_, name)| (name, "1.0.0", "lock")))
            .await?;
        lived.build("our-parser").await?;
        let mut operator = Operator::new()?;
        operator.bounds.held = 20_000;
        let mut told_since = Vec::new();
        for (day, record) in [(22, &first), (25, &both)] {
            let records = [heavy.clone(), vec![record.clone()]].concat();
            operator.give("npm", &records, &[])?;
            operator.feeds(&lived, &["npm"], day).await?;
            told_since.push((told(&lived).await?, result(&lived).await?));
        }
        worlds.push(told_since);
        lived.world.end().await?;
    }
    assert_eq!(worlds.first(), worlds.last(), "with others and without");
    let uncovered = worlds.iter().flatten().map(|(one, _)| one.get("uncovered"));
    assert!(uncovered.clone().count() > 0);
    for one in uncovered {
        assert_eq!(
            one,
            Some(&json!([1])),
            "of what weighs too much nothing is known"
        );
    }
    Ok(())
}

/// Of what was told before 060 only the id may be known. If a source lost that
/// record, it may be the one that it was of: so it goes on as well, and what it
/// was about is not covered.
#[tokio::test]
async fn what_is_known_by_its_id_alone_is_lost_as_well() -> Outcome {
    let id = "GHSA-weak-0001";
    let first = record(id, 20, "Synthetic: told", "9.0.0", &[("npm", "our-parser")]);
    let mut lived = Lived::new(&["acme-tool"]).await?;
    lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
    let mut operator = Operator::new()?;
    operator.give("npm", &[of_nobody(), vec![first]].concat(), &[])?;
    operator.feeds(&lived, &["npm"], 22).await?;
    let as_060_leaves_it = "UPDATE nv_workspace_advisories SET revision = NULL, modified = NULL, severity = NULL, summary = '', source = NULL, told_seq = 0, since = NULL";
    sqlx::query(as_060_leaves_it)
        .execute(&mut lived.world.owner)
        .await?;
    operator.give("npm", &of_nobody(), &[("2026-12-24T06:00:00Z", id)])?;
    operator.feeds(&lived, &["npm"], 25).await?;
    let now = told(&lived).await?;
    let found = now.get("found").and_then(Value::as_array).map(Vec::len);
    assert_eq!(found, Some(1), "{now}");
    assert_eq!(now.get("uncovered"), Some(&json!([0])), "{now}");
    lived.world.end().await
}

/// A file of the operator's own is their word to everybody. A source may state
/// the same record by a later text, and is in the feed with it since somebody
/// names its package. Whoever guesses that name is told by the operator's file,
/// as they would be if nobody had it; and whoever has it in the list by the
/// later one.
#[tokio::test]
async fn a_source_does_not_take_the_operators_word_away_from_others() -> Outcome {
    let guess = [("npm", PRIVATE)];
    let id = "GHSA-secr-0001";
    let own = record(id, 2, "Synthetic: the operator's", "9.0.0", &guess);
    let later = record(id, 22, "Synthetic: the source's", "9.0.0", &guess);
    let mut worlds = Vec::new();
    for theirs in [PRIVATE, "acme-billing-corf"] {
        let mut lived = Lived::new(&[theirs]).await?;
        lived.scan(1, &[("lodash", "4.17.20", "lock")]).await?;
        let mut operator = Operator::new()?;
        operator
            .says(&lived, std::slice::from_ref(&own), 20)
            .await?;
        operator.give("npm", &[of_nobody(), vec![later.clone()]].concat(), &[])?;
        operator.feeds(&lived, &["npm"], 24).await?;
        let states: [States<'_>; 1] = [(PRIVATE, "1.0.0", "lock")];
        lived.scan(2, &states).await?;
        operator.settle(&lived).await?;
        let mut one = vec![told(&lived).await?];
        operator.feeds(&lived, &["npm"], 25).await?;
        one.push(told(&lived).await?);
        // The source has it no more, and the operator's word stands.
        operator.give("npm", &of_nobody(), &[])?;
        operator.feeds(&lived, &["npm"], 26).await?;
        one.push(told(&lived).await?);
        worlds.push(one);
        lived.world.end().await?;
    }
    assert_eq!(worlds.first(), worlds.last(), "with others and without");
    let of = |says: &str| json!([[id, PRIVATE, "1.0.0", says, null]]);
    let one = worlds.into_iter().next().unwrap_or_default();
    let found: Vec<_> = one.iter().filter_map(|one| one.get("found")).collect();
    let [own, later] = ["Synthetic: the operator's", "Synthetic: the source's"].map(of);
    assert_eq!(found, [&own, &later, &own]);
    Ok(())
}

/// A record that is to be withdrawn is not yet, and stands until then.
#[tokio::test]
async fn a_withdrawal_that_is_still_to_come_is_none() -> Outcome {
    let id = "GHSA-weak-0001";
    let mut lived = Lived::new(&["acme-tool"]).await?;
    lived.scan(1, &[("our-parser", "1.0.0", "lock")]).await?;
    let mut operator = Operator::new()?;
    let of = |day: u32, withdrawn: Value| {
        let mut one = record(id, day, "Synthetic", "9.0.0", &[("npm", "our-parser")]);
        if let Some(fields) = one.as_object_mut() {
            fields.insert("withdrawn".to_owned(), withdrawn);
        }
        [of_nobody(), vec![one]].concat()
    };
    for (day, withdrawn, stands) in [
        (23, Value::Null, true),
        (24, json!("2126-12-01T00:00:00Z"), true),
        (25, json!("2026-12-24T12:00:00Z"), false),
    ] {
        operator.give("npm", &of(day - 1, withdrawn.clone()), &[])?;
        operator.feeds(&lived, &["npm"], day).await?;
        let now = told(&lived).await?;
        let found = now.get("found").and_then(Value::as_array).map(Vec::len);
        assert_eq!(found, Some(usize::from(stands)), "{withdrawn}: {now}");
    }
    lived.world.end().await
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
