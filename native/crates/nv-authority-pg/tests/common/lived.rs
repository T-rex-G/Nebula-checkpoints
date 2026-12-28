//! One workspace in a world that another one lives in too, and what an operator
//! brings into it: for the tests that live the same through in two worlds that
//! differ in the other workspace alone, and compare what the first is told.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nv_authority_pg::advisories::{Feed, Provenance, Taken};
use nv_authority_pg::assurance::Record;
use nv_manifests::advisory::Advisory;
use serde_json::{Value, json};

use super::scanned::{CORRELATION, States, World, fail, of_these};
use super::{Account, Failure, Outcome};

/// The package that another workspace alone uses, and that this one guesses.
pub(crate) const PRIVATE: &str = "acme-billing-core";
pub(crate) const WEAK: &str = "GHSA-aaaa-weak";

/// An advisory of long ago, so that its dates are never those of now.
pub(crate) fn advisory(
    id: &str,
    day: u32,
    says: &str,
    severity: &str,
    names: &[(&str, &str)],
) -> Value {
    let affected = names.iter().map(|(name, fixed)| {
        let events = json!([{ "introduced": "0" }, { "fixed": fixed }]);
        json!({ "package": { "ecosystem": "npm", "name": name }, "ranges": [{ "type": "SEMVER", "events": events }] })
    });
    json!({
        "id": id, "modified": format!("2020-01-{day:02}T00:00:00Z"), "summary": says, "aliases": [format!("CVE-{id}")],
        "database_specific": { "severity": severity }, "affected": affected.collect::<Vec<_>>(),
    })
}

/// The packages an advisory names.
fn names_of(record: &Value) -> Vec<String> {
    let affected = record.get("affected").and_then(Value::as_array);
    let of = |one: &Value| Some(one.pointer("/package/name")?.as_str()?.to_owned());
    affected.into_iter().flatten().filter_map(of).collect()
}

/// As it is told, with every id by the order it is met in and every time of now left out.
pub(crate) fn plain(told: &str) -> String {
    let (mut seen, mut out) = (BTreeMap::<&str, usize>::new(), String::new());
    let mut rest = told;
    while let Some(next) = rest.chars().next() {
        let id = rest.get(..36).filter(|part| {
            let dash = |at: usize| [8, 13, 18, 23].contains(&at);
            let mut each = part.bytes().enumerate();
            each.all(|(at, b)| {
                if dash(at) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        });
        let time = rest.get(..20).filter(|part| {
            part.starts_with("202") && !part.starts_with("2020") && part.get(10..11) == Some("T")
        });
        // A cursor begins with its record's time, in microseconds.
        let micros = rest.get(..17).filter(|part| part.ends_with('_'));
        let micros = micros.filter(|part| part.bytes().take(16).all(|b| b.is_ascii_digit()));
        if micros.is_some() {
            out.push_str("now");
            rest = rest.get(16..).unwrap_or_default();
        } else if let Some(id) = id {
            let count = seen.len();
            out.push('#');
            out.push_str(&seen.entry(id).or_insert(count).to_string());
            rest = rest.get(36..).unwrap_or_default();
        } else if time.is_some() {
            out.push_str("now");
            let after = rest.get(19..).unwrap_or_default();
            let end = after.find('Z').map_or(0, |at| at.saturating_add(1));
            rest = after.get(end..).unwrap_or_default();
        } else {
            out.push(next);
            rest = rest.get(next.len_utf8()..).unwrap_or_default();
        }
    }
    out
}

/// The first line that two answers do not have in common, and the one before it.
pub(crate) fn apart(one: &str, other: &str) -> Option<String> {
    let mut before = "";
    let mut others = other.lines();
    for line in one.lines() {
        let also = others.next().unwrap_or("(no more)");
        if line != also {
            return Some(format!("after {before:?}: {line:?} and {also:?}"));
        }
        before = line;
    }
    others.next().map(|more| format!("and then {more:?}"))
}

/// A world with this workspace in it, and one repository of it.
pub(crate) struct Lived {
    pub(crate) world: World,
    pub(crate) who: Account,
    pub(crate) asset: String,
    pub(crate) feeds: u32,
    /// When the build was that a record of this workspace tells of.
    pub(crate) built: String,
}

impl Lived {
    /// Another workspace is there too, and uses these packages beside one that this workspace has as well.
    pub(crate) async fn new(others: &[&str]) -> Result<Self, Failure> {
        let mut world = World::new().await?;
        let (who, mut assets) = world.owner_of(1, 1).await?;
        let (other, theirs) = world.owner_of(2, 1).await?;
        for asset in &theirs {
            let own = others.iter().map(|name| (*name, "1.0.0", "lock"));
            let states: Vec<States<'_>> = own.chain([("lodash", "4.17.20", "lock")]).collect();
            world.scan(&other, asset, 1, true, &states).await?;
        }
        let asset = assets.pop().ok_or("a repository")?;
        Ok(Self {
            world,
            who,
            asset,
            feeds: 0,
            built: String::new(),
        })
    }

    pub(crate) async fn scan(&mut self, n: u32, states: &[States<'_>]) -> Outcome {
        let (who, asset) = (&self.who, &self.asset);
        self.world.scan(who, asset, n, true, states).await
    }

    /// What the operator's import makes of an archive for what is named here:
    /// every advisory about it, and that the feed covers it.
    pub(crate) async fn import(&mut self, archive: &[Value]) -> Outcome {
        self.import_until(archive, None).await
    }

    /// The same where there is no room from this turn on.
    pub(crate) async fn import_until(&mut self, archive: &[Value], cut: Option<i32>) -> Outcome {
        self.feeds = self.feeds.saturating_add(1);
        let given = self.world.store.packages(1000).await.map_err(fail)?;
        let asked: Vec<(&str, &str)> = given
            .packages
            .iter()
            .filter(|(turn, _)| cut.is_none_or(|cut| *turn < cut))
            .filter_map(|(_, one)| one.split_once('/'))
            .collect();
        let about = |record: &&Value| {
            let of = names_of(record);
            of.iter()
                .any(|name| asked.contains(&("npm", name.as_str())))
        };
        let advisories = archive
            .iter()
            .filter(about)
            .map(|record| Some((Advisory::read(record)?, record.to_string())))
            .collect::<Option<_>>()
            .ok_or("every record is an advisory")?;
        let as_of = self.ago(60_u32.saturating_sub(self.feeds)).await?;
        let from = of_these(&as_of, &asked).map(|from| Provenance {
            list: Some(given.list.clone()),
            cut,
            ..from
        });
        let feed = Feed {
            name: "Synthetic feed".to_owned(),
            provenance: from,
            as_of,
            digest: format!("{:064x}", self.feeds),
            advisories,
        };
        let taken = self.world.hand_in(feed).await?;
        assert!(matches!(taken, Taken::New { .. }), "{taken:?}");
        self.settle().await
    }

    /// The instant so many minutes ago.
    pub(crate) async fn ago(&mut self, minutes: u32) -> Result<String, Failure> {
        let at = sqlx::query_scalar(
            "SELECT to_char((now() - $1 * interval '1 minute') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
        );
        let at = at.bind(i32::try_from(minutes)?);
        Ok(at.fetch_one(&mut self.world.owner).await?)
    }

    /// Everything is judged and asked about again that waits for it, in a second
    /// of its own. Where a service looks at its file every fifteen seconds each
    /// round has one, and which record of the activity is of which change is
    /// told by the second.
    pub(crate) async fn settle(&self) -> Outcome {
        let passed = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .subsec_millis();
        let left = 1010_u32.saturating_sub(passed);
        tokio::time::sleep(Duration::from_millis(left.into())).await;
        let store = &self.world.store;
        for asset in store.to_judge(100).await.map_err(fail)? {
            store.judge(&asset, CORRELATION).await.map_err(fail)?;
        }
        for asset in store.to_review(Vec::new(), 100).await.map_err(fail)? {
            store.review(&asset, CORRELATION).await.map_err(fail)?;
        }
        Ok(())
    }

    /// A record of a build that has this part, and a check that rests on it.
    pub(crate) async fn build(&self, part: &str) -> Outcome {
        let of = json!({ "layer": "installed", "kind": "npm", "name": part, "version": "1.0.0", "foundIn": "a synthetic build" });
        let rests = json!([{ "layer": "installed", "kind": "npm", "name": part }]);
        let record = Record::read(&json!({
            "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": format!("sha256:{}", "b".repeat(64)),
            "observedAt": self.built, "policy": { "id": "release-gate", "version": 1 }, "components": [of],
            "claims": [{
                "key": "server.tests", "title": "Synthetic: server.tests", "scope": "All of it.", "outcome": "pass",
                "engine": { "name": "node", "version": "26.15.0", "digest": null }, "freshDays": 300, "restsOn": rests,
            }],
        }))?;
        let (p, w) = (&self.who.principal, &self.who.workspace);
        let store = &self.world.store;
        let taken = store.take_record(p, w, &self.asset, record, CORRELATION);
        taken.await.map_err(fail)?.map_err(fail)?;
        Ok(())
    }

    /// The access to the repository ends.
    pub(crate) async fn give_up(&self) -> Outcome {
        let (p, w) = (&self.who.principal, &self.who.workspace);
        let ended = self.world.store.deselect(p, w, &self.asset, CORRELATION);
        ended.await.map_err(fail)?.map_err(fail)?;
        self.settle().await
    }
}
