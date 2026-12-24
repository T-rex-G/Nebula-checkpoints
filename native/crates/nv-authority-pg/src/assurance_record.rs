//! A qualification record as its author hands it in (NX-7, ADR-127): what one
//! build of a repository was made of, what was checked of it, and which of its
//! parts each check rests on.
//!
//! It is read strictly and whole. A claim that rests on nothing the record
//! names could never be asked about again, so there is none; a part whose
//! version nobody saw is said so, and never left out in silence. Nothing here
//! says that a record is true: it is its author's word, kept as it came.

use std::collections::HashSet;

use nv_authority::assurance::Outcome;
use nv_authority::clock::rfc3339_micros;
use nv_manifests::name_key;
use serde::Deserialize;
use serde_json::Value;

use crate::scans::digest;

/// The one form that is read.
const SCHEMA: &str = "nebulavisory.qualification/1";
/// The longest record that is taken: what the account's server passes on.
pub const LONGEST: usize = 32 << 10;
/// The most parts, claims, and parts one claim rests on.
const MOST_COMPONENTS: usize = 200;
const MOST_CLAIMS: usize = 50;
const MOST_NEEDS: usize = 50;
/// How long a claim may say that it is fresh.
const FRESH_DAYS: std::ops::RangeInclusive<i32> = 1..=365;
/// The first moment a record may have been observed at, in microseconds since
/// the epoch: 1 January 2020. What is before is a clock that was never set.
const EARLIEST: i64 = 1_577_836_800_000_000;
/// What this service claims of its own scans begins so; no record's claim does.
pub(crate) const OWN: &str = "scan.";

/// Where a version was read: what a manifest or a pin declares, what that was
/// resolved to, what is installed in the build, and what was seen deployed.
const LAYERS: [&str; 4] = ["declared", "resolved", "installed", "deployed"];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Document {
    schema: String,
    name: String,
    revision: String,
    artifact: Option<String>,
    observed_at: String,
    policy: Policy,
    components: Vec<Component>,
    claims: Vec<Claimed>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    pub id: String,
    pub version: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Component {
    pub layer: String,
    pub kind: String,
    pub name: String,
    /// None: nobody observed it, and `found_in` says why.
    pub version: Option<String>,
    pub found_in: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Engine {
    pub name: String,
    pub version: Option<String>,
    pub digest: Option<String>,
}

/// One part of the record that a claim rests on.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Need {
    pub layer: String,
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Claimed {
    pub key: String,
    pub title: String,
    pub scope: String,
    pub outcome: String,
    pub engine: Engine,
    pub fresh_days: i32,
    pub rests_on: Vec<Need>,
}

/// A record that was read, and the text and digest it is kept by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub revision: String,
    pub artifact: Option<String>,
    /// In microseconds since the epoch.
    pub observed_at: i64,
    pub policy: Policy,
    pub components: Vec<Component>,
    pub claims: Vec<Claimed>,
    pub digest: String,
    pub text: String,
}

/// Words to be shown: something, no longer than it may be, on one line.
fn said(text: &str, longest: usize) -> bool {
    text.trim() == text
        && !text.is_empty()
        && text.chars().count() <= longest
        && !text.chars().any(char::is_control)
}

fn is_name(text: &str, extra: &[u8], longest: usize) -> bool {
    let mut bytes = text.bytes();
    text.len() <= longest
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || extra.contains(&b))
}

fn is_hex(text: &str, lengths: &[usize]) -> bool {
    lengths.contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_component(one: &Component) -> bool {
    LAYERS.contains(&one.layer.as_str())
        && is_name(&one.kind, b"-", 32)
        && said(&one.name, 256)
        && one.version.as_deref().is_none_or(|v| said(v, 160))
        && said(&one.found_in, 200)
}

fn is_claim(one: &Claimed) -> bool {
    is_name(&one.key, b".-", 64)
        && !one.key.starts_with(OWN)
        && said(&one.title, 200)
        && said(&one.scope, 500)
        && Outcome::from_code(&one.outcome).is_some()
        && said(&one.engine.name, 80)
        && one.engine.version.as_deref().is_none_or(|v| said(v, 80))
        && one
            .engine
            .digest
            .as_deref()
            .is_none_or(|d| is_hex(d, &[64]))
        && FRESH_DAYS.contains(&one.fresh_days)
        && (1..=MOST_NEEDS).contains(&one.rests_on.len())
}

impl Record {
    /// The record `document` states, or why it is not taken.
    ///
    /// # Errors
    ///
    /// `record_unreadable` for anything but the one form, whole;
    /// `record_too_large`; `record_repeats` where one part or claim is there
    /// twice; `record_rests_on_nothing_named` where a claim names a part that
    /// the record does not.
    pub fn read(document: &Value) -> Result<Self, &'static str> {
        // As JSON is written again: the same document, however it was spaced, is one record.
        let text = document.to_string();
        if text.len() > LONGEST {
            return Err("record_too_large");
        }
        let unreadable = "record_unreadable";
        let read = Document::deserialize(document).map_err(|_| unreadable)?;
        let observed_at = rfc3339_micros(&read.observed_at)
            .filter(|at| *at >= EARLIEST)
            .ok_or(unreadable)?;
        let sound = read.schema == SCHEMA
            && said(&read.name, 120)
            && is_hex(&read.revision, &[40, 64])
            && read.artifact.as_deref().is_none_or(|artifact| {
                artifact
                    .strip_prefix("sha256:")
                    .is_some_and(|hex| is_hex(hex, &[64]))
            })
            && is_name(&read.policy.id, b".-", 64)
            && (1..=1_000_000).contains(&read.policy.version)
            && (1..=MOST_COMPONENTS).contains(&read.components.len())
            // None: it only says what was seen, as an inventory of what is deployed does.
            && read.claims.len() <= MOST_CLAIMS
            && read.components.iter().all(is_component)
            && read.claims.iter().all(is_claim);
        if !sound {
            return Err(unreadable);
        }
        let named: HashSet<Need> = read
            .components
            .iter()
            .map(|one| Need {
                layer: one.layer.clone(),
                kind: one.kind.clone(),
                name: one.name.clone(),
            })
            .collect();
        // One part is there once, however it is spelt.
        let parts: HashSet<_> = read
            .components
            .iter()
            .map(|one| (&one.layer, &one.kind, name_key(&one.kind, &one.name)))
            .collect();
        let keys: HashSet<&str> = read.claims.iter().map(|one| one.key.as_str()).collect();
        let once = |one: &Claimed| one.rests_on.iter().collect::<HashSet<_>>().len();
        if parts.len() < read.components.len()
            || keys.len() < read.claims.len()
            || read.claims.iter().any(|one| once(one) < one.rests_on.len())
        {
            return Err("record_repeats");
        }
        let grounded = |one: &Claimed| one.rests_on.iter().all(|need| named.contains(need));
        if !read.claims.iter().all(grounded) {
            return Err("record_rests_on_nothing_named");
        }
        Ok(Self {
            name: read.name,
            revision: read.revision,
            artifact: read.artifact,
            observed_at,
            policy: read.policy,
            components: read.components,
            claims: read.claims,
            digest: digest(&text),
            text,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Record;
    use serde_json::{Value, json};

    fn whole() -> Value {
        json!({
            "schema": "nebulavisory.qualification/1", "name": "Release gate", "revision": "a".repeat(40), "artifact": format!("sha256:{}", "b".repeat(64)),
            "observedAt": "2026-12-21T10:00:00Z", "policy": { "id": "release-gate", "version": 1 },
            "components": [
                { "layer": "installed", "kind": "npm", "name": "node", "version": "26.15.0", "foundIn": "node -v in the gate" },
                { "layer": "deployed", "kind": "npm", "name": "node", "version": null, "foundIn": "nobody looked" }
            ],
            "claims": [{
                "key": "unit", "title": "The unit programs pass", "scope": "464 programs", "outcome": "pass",
                "engine": { "name": "node", "version": "26.15.0", "digest": null }, "freshDays": 30,
                "restsOn": [{ "layer": "installed", "kind": "npm", "name": "node" }]
            }]
        })
    }

    fn with(pointer: &str, value: Value) -> Result<Record, &'static str> {
        let mut document = whole();
        match document.pointer_mut(pointer) {
            Some(place) => *place = value,
            None => return Err("no such place"),
        }
        Record::read(&document)
    }

    #[test]
    fn a_record_is_read_whole_or_not_at_all() {
        let read = Record::read(&whole());
        assert_eq!(read.as_ref().map(|one| one.claims.len()), Ok(1));
        // One that claims nothing says what was seen.
        assert_eq!(
            with("/claims", json!([])).map(|one| one.claims.len()),
            Ok(0)
        );
        // The same document in another order is the same record.
        let spaced = serde_json::from_str::<Value>(
            &serde_json::to_string_pretty(&whole()).unwrap_or_default(),
        );
        assert_eq!(spaced.ok().map(|one| Record::read(&one)), Some(read));
        for (pointer, value) in [
            ("/schema", json!("nebulavisory.qualification/2")),
            ("/name", json!(" padded")),
            ("/name", json!("two\nlines")),
            ("/revision", json!("main")),
            ("/artifact", json!("latest")),
            ("/observedAt", json!("yesterday")),
            ("/observedAt", json!("0000-01-01T00:00:00Z")),
            ("/observedAt", json!("2019-12-31T23:59:59Z")),
            ("/policy/id", json!("Release gate")),
            ("/policy/version", json!(0)),
            ("/components", json!([])),
            ("/components/0/layer", json!("running")),
            ("/components/0/kind", json!("NPM")),
            ("/components/0/version", json!("")),
            ("/claims", json!(null)),
            ("/claims/0/key", json!("scan.code")),
            ("/claims/0/outcome", json!("current")),
            ("/claims/0/freshDays", json!(366)),
            ("/claims/0/engine/digest", json!("abc")),
            ("/claims/0/restsOn", json!([])),
            (
                "/claims/0/engine",
                json!({ "name": "node" , "secret": "x" }),
            ),
        ] {
            assert_eq!(
                with(pointer, value.clone()).map(|_| ()),
                Err("record_unreadable"),
                "{pointer} {value}"
            );
        }
        assert_eq!(
            with("/claims/0/scope", json!("x".repeat(70_000))).map(|_| ()),
            Err("record_too_large")
        );
    }

    #[test]
    fn a_claim_rests_on_what_the_record_names_once() {
        let node = json!({ "layer": "installed", "kind": "npm", "name": "node" });
        let elsewhere = json!({ "layer": "resolved", "kind": "npm", "name": "node" });
        assert_eq!(
            with("/claims/0/restsOn", json!([node, elsewhere])).map(|_| ()),
            Err("record_rests_on_nothing_named")
        );
        assert_eq!(
            with("/claims/0/restsOn", json!([node, node])).map(|_| ()),
            Err("record_repeats")
        );
        // One part twice, spelt another way the second time.
        let part = |name: &str| json!({ "layer": "installed", "kind": "pypi", "name": name, "version": "6.0", "foundIn": "a list" });
        let of = json!([{ "layer": "installed", "kind": "pypi", "name": "Py_YAML" }]);
        for (other, said) in [("py.yaml", Err("record_repeats")), ("yaml", Ok(()))] {
            let mut document = whole();
            for (place, value) in [
                ("/components", json!([part("Py_YAML"), part(other)])),
                ("/claims/0/restsOn", of.clone()),
            ] {
                if let Some(at) = document.pointer_mut(place) {
                    *at = value;
                }
            }
            assert_eq!(Record::read(&document).map(|_| ()), said, "{other}");
        }
        let mut document = whole();
        if let Some(claims) = document
            .pointer_mut("/claims")
            .and_then(Value::as_array_mut)
        {
            claims.extend(claims.clone());
        }
        assert_eq!(Record::read(&document).map(|_| ()), Err("record_repeats"));
    }
}
