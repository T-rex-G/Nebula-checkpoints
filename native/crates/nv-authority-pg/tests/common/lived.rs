//! One workspace in a world that another one lives in too, and what an operator
//! brings into it: for the tests that live the same through in two worlds that
//! differ in the other workspace alone, and compare what the first is told.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nv_authority::provenance::Term;
use nv_authority_pg::advisories::{Covers, Feed, MOST_NAMED, Provenance, Snapshot, Source, Taken};
use nv_authority_pg::assets::Refused;
use nv_authority_pg::assurance::{Record, Taken as Kept};
use nv_authority_pg::provenance::{Signature, Signed, Signer, Trust};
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

/// What a feed was made from beside, where another workspace names the runtime
/// and a package of `PyPI`: Node's own list of its releases, and an archive that
/// stood still for years. So the feed is of that one's date.
pub(crate) fn and_of_others(from: &mut Provenance) {
    let snapshot = |ecosystem: &str, as_of: &str, complete: bool| Snapshot {
        ecosystem: ecosystem.to_owned(),
        as_of: as_of.to_owned(),
        sha256: "7".repeat(64),
        bytes: 7,
        records: 7,
        left_out: 0,
        index: complete.then(|| "8".repeat(64)),
        complete,
        absent: 0,
    };
    let has = |ecosystem: &str, name: &str, complete: bool| {
        let has = Covers {
            complete,
            shares: 0,
        };
        ((ecosystem.to_owned(), name.to_owned()), has)
    };
    if let Some(first) = from.sources.first_mut() {
        let still = snapshot("pypi", "2020-02-01T00:00:00Z", true);
        first.snapshots.retain(|one| one.ecosystem != "pypi");
        first.snapshots.push(still);
        first.covers.extend([has("pypi", "acme-billing", true)]);
    }
    from.sources.push(Source {
        id: "nodejs".to_owned(),
        snapshots: vec![snapshot("npm", "2020-03-01T00:00:00Z", false)],
        covers: BTreeMap::from([has("npm", "node", false)]),
        advisories: Vec::new(),
        lacks: BTreeMap::new(),
    });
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
    /// The other workspace, and a repository of it.
    pub(crate) other: (Account, String),
    pub(crate) feeds: u32,
    /// When the build was that a record of this workspace tells of.
    pub(crate) built: String,
    /// What each feed has beside what is asked for here, which is nothing.
    pub(crate) beside: fn(&mut Provenance),
}

/// How many packages one repository of the other workspace has at the most: as
/// many as matches with an advisory are kept of one, so that each is told.
const IN_ONE: usize = 2_000;

impl Lived {
    /// Another workspace is there too, and uses these packages beside one that this workspace has as well.
    pub(crate) async fn new(others: &[&str]) -> Result<Self, Failure> {
        let mut world = World::new().await?;
        let (who, mut assets) = world.owner_of(1, 1).await?;
        let repositories = u64::try_from(others.len().div_ceil(IN_ONE).max(1))?;
        let (other, theirs) = world.owner_of(2, repositories).await?;
        for (asset, others) in theirs.iter().zip(others.chunks(IN_ONE)) {
            let own = others.iter().map(|name| (*name, "1.0.0", "lock"));
            let states: Vec<States<'_>> = own.chain([("lodash", "4.17.20", "lock")]).collect();
            world.scan(&other, asset, 1, true, &states).await?;
        }
        let asset = assets.pop().ok_or("a repository")?;
        let theirs = theirs.into_iter().next().ok_or("a repository of theirs")?;
        Ok(Self {
            world,
            who,
            asset,
            other: (other, theirs),
            feeds: 0,
            built: String::new(),
            beside: |_| {},
        })
    }

    pub(crate) async fn scan(&mut self, n: u32, states: &[States<'_>]) -> Outcome {
        let (who, asset) = (&self.who, &self.asset);
        self.world.scan(who, asset, n, true, states).await
    }

    /// What the operator's import makes of an archive for what is named here:
    /// every advisory about it, and that the feed covers it.
    pub(crate) async fn import(&mut self, archive: &[Value]) -> Outcome {
        self.import_into(archive, MOST_NAMED, None).await
    }

    /// The same where the list has room for so many packages, and the feed for
    /// none from this turn on.
    pub(crate) async fn import_into(
        &mut self,
        archive: &[Value],
        most: usize,
        cut: Option<i32>,
    ) -> Outcome {
        self.hand_in(archive, most, cut).await?;
        self.settle().await
    }

    /// The same, before anything was judged by it.
    pub(crate) async fn hand_in(
        &mut self,
        archive: &[Value],
        most: usize,
        cut: Option<i32>,
    ) -> Outcome {
        self.feeds = self.feeds.saturating_add(1);
        let given = self.world.store.packages(most).await.map_err(fail)?;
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
        let made_at = self.ago(60_u32.saturating_sub(self.feeds)).await?;
        let mut from = of_these(&made_at, &asked).ok_or("where it is from")?;
        (from.list, from.cut) = (Some(given.list), cut);
        (self.beside)(&mut from);
        // It is of the oldest date that what covers something in it is of, whoever that is for.
        let whole = from.sources.iter().flat_map(|one| &one.snapshots);
        let whole = whole.filter(|one| one.complete).map(|one| &one.as_of);
        let feed = Feed {
            name: "Synthetic feed".to_owned(),
            as_of: whole.min().cloned().unwrap_or(made_at),
            provenance: Some(from),
            digest: format!("{:064x}", self.feeds),
            advisories,
        };
        let taken = self.world.hand_in(feed).await?;
        assert!(matches!(taken, Taken::New { .. }), "{taken:?}");
        Ok(())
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
        for asset in store.to_judge(Vec::new(), 100).await.map_err(fail)? {
            store.judge(&asset, CORRELATION).await.map_err(fail)?;
        }
        for asset in store.to_review(Vec::new(), 100).await.map_err(fail)? {
            store.review(&asset, CORRELATION).await.map_err(fail)?;
        }
        Ok(())
    }

    /// A record of a build that has this part, and a check that rests on it.
    pub(crate) async fn build(&self, part: &str) -> Outcome {
        let record = Record::read(&self.record("server.tests", part))?;
        let (p, w) = (&self.who.principal, &self.who.workspace);
        let store = &self.world.store;
        let taken = store.take_record(p, w, &self.asset, record, CORRELATION);
        taken.await.map_err(fail)?.map_err(fail)?;
        Ok(())
    }

    /// GitHub's number of a repository, and the builder that signs for it here: its public key, and the id of that.
    async fn builder_of(&mut self, asset: &str) -> Result<(i64, Vec<u8>, String), Failure> {
        let number =
            "SELECT provider_repository_id FROM nv_asset_repositories WHERE asset_id = $1::uuid";
        let number = sqlx::query_scalar(number).bind(asset);
        let number: i64 = number.fetch_one(&mut self.world.owner).await?;
        let ed25519 = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let key = [&ed25519[..], &[7; 24], &number.to_be_bytes()].concat();
        let id = sqlx::query_scalar("SELECT encode(sha256($1), 'hex')").bind(&key);
        let id = id.fetch_one(&mut self.world.owner).await?;
        Ok((number, key, id))
    }

    /// The operator's file names a builder for each of these repositories, and for it alone.
    pub(crate) async fn trust(&mut self, assets: &[&str]) -> Outcome {
        let mut signers = Vec::new();
        for asset in assets {
            let (number, key, key_id) = self.builder_of(asset).await?;
            let term = Term {
                from: 0,
                until: 4_102_444_800_000_000,
                revoked_since: None,
            };
            let signer = Signer {
                key_id,
                name: format!("Builder {number}"),
                key,
                term,
                revoked_why: None,
            };
            signers.push((signer, vec![number]));
        }
        let digest = sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')");
        let digest = digest.bind(assets.join(" "));
        let digest = digest.fetch_one(&mut self.world.owner).await?;
        let taken = self.world.store.take_trust(Trust { digest, signers });
        taken.await.map_err(fail)?;
        Ok(())
    }

    /// The same record in the envelope that the builder of its repository signed, of another check, handed in by whoever has that.
    pub(crate) async fn sign(
        &self,
        (who, asset): (&Account, &str),
        part: &str,
    ) -> Result<Result<Kept, Refused>, Failure> {
        let document = self.record("native.tests", part);
        let mut record = Record::read(&document)?;
        // Of what was signed, and so another than that of the record by itself.
        record.digest = record.digest.chars().rev().collect();
        let (p, w, store) = (&who.principal, &who.workspace, &self.world.store);
        let trusted = store.trusted(p, w, asset).await.map_err(fail)?;
        let trusted = trusted.map_err(fail)?.ok_or("somebody is trusted")?;
        let by = trusted.signers.first().ok_or("a builder of its own")?;
        let signature = Signature {
            key_id: by.key_id.clone(),
            signer: by.name.clone(),
            sig: "c2lnbmVk".to_owned(),
        };
        let signed = Signed {
            envelope: json!({ "holds": document }).to_string(),
            seq: trusted.seq,
            received_at: trusted.at,
            signatures: vec![signature],
        };
        let taken = store.take_signed(p, w, asset, record, signed, CORRELATION);
        taken.await.map_err(fail)
    }

    /// What a record says of a build that has this part, and of one check that rests on it.
    fn record(&self, check: &str, part: &str) -> Value {
        let of = json!({ "layer": "installed", "kind": "npm", "name": part, "version": "1.0.0", "foundIn": "a synthetic build" });
        let rests = json!([{ "layer": "installed", "kind": "npm", "name": part }]);
        json!({
            "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": format!("sha256:{}", "b".repeat(64)),
            "observedAt": self.built, "policy": { "id": "release-gate", "version": 1 }, "components": [of],
            "claims": [{
                "key": check, "title": format!("Synthetic: {check}"), "scope": "All of it.", "outcome": "pass",
                "engine": { "name": "node", "version": "26.15.0", "digest": null }, "freshDays": 300, "restsOn": rests,
            }],
        })
    }

    /// The access to the repository ends.
    pub(crate) async fn give_up(&self) -> Outcome {
        let (p, w) = (&self.who.principal, &self.who.workspace);
        let ended = self.world.store.deselect(p, w, &self.asset, CORRELATION);
        ended.await.map_err(fail)?.map_err(fail)?;
        self.settle().await
    }
}
