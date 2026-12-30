//! Each format on a small file of its own; the engine's reading of the same
//! files and many more is held by `tests/golden.rs`.

use serde_json::{Value, json};

use super::advisory::{
    Advisory, Answer, BEGINS_UNKNOWN, Stated, Unsure, ecosystems, named, osv_name,
};
use super::{declared, exact, floor, format, name_key, version_key};

/// A source may say which version mended a fault, and not since which it was
/// there: whoever is below may be affected, and nobody is told that they are.
#[test]
fn where_a_range_begins_may_not_be_known() -> Result<(), &'static str> {
    let read = |own: &Value| {
        Advisory::read(&json!({
            "id": "NODE-26.3.1", "modified": "2026-12-24T10:00:00Z",
            "affected": [{
                "package": { "ecosystem": "npm", "name": "node" },
                "ranges": semver(&json!([{ "introduced": "26.0.0" }, { "fixed": "26.3.1" }])),
                "database_specific": own
            }]
        }))
        .ok_or("the record is read")
    };
    let (field, unknown) = BEGINS_UNKNOWN;
    let one = read(&json!({ field: unknown }))?;
    let begins = Answer::MayBe(Unsure::Begins);
    assert_eq!(judge(&one, "npm", "node", "26.3.0", true), begins);
    assert_eq!(judge(&one, "npm", "node", "26.3.1", true), NOT);
    assert_eq!(judge(&one, "npm", "node", "25.9.0", true), NOT);
    // That only a range is declared is told before it.
    assert_eq!(judge(&one, "npm", "node", "26.3.0", false), DECLARED);
    // Another word there, or none, is of somebody else.
    for own in [json!({ field: "known" }), json!({ field: 1 }), json!(null)] {
        let answer = judge(&read(&own)?, "npm", "node", "26.3.0", true);
        assert_eq!(answer, affected(Some("26.3.1")), "{own}");
    }
    Ok(())
}

/// A record of one package, with these ranges and listed versions.
fn advisory(ecosystem: &str, name: &str, ranges: &Value, versions: &Value) -> Option<Advisory> {
    Advisory::read(&json!({
        "id": "GHSA-0000-0000-0001", "modified": "2026-12-24T10:00:00.5Z", "aliases": ["CVE-2026-0001", 7, "x"],
        "summary": "A\u{7}made one", "database_specific": { "severity": "MODERATE" },
        "affected": [
            { "package": { "ecosystem": "Linux", "name": name }, "versions": ["1.0.0"] },
            { "package": { "ecosystem": ecosystem, "name": name }, "ranges": ranges, "versions": versions }
        ]
    }))
}

fn semver(events: &Value) -> Value {
    json!([{ "type": "SEMVER", "events": events }])
}

fn judge(one: &Advisory, ecosystem: &str, name: &str, version: &str, installed: bool) -> Answer {
    one.judge(&Stated::read(ecosystem, name, version, installed))
}

fn affected(fixed: Option<&str>) -> Answer {
    Answer::Affected {
        fixed: fixed.map(str::to_owned),
    }
}

const DECLARED: Answer = Answer::MayBe(Unsure::Declared);
const UNREAD: Answer = Answer::MayBe(Unsure::Unread);
const NOT: Answer = Answer::NotAffected;

#[test]
fn an_installed_version_is_judged_as_the_schema_judges_it() -> Result<(), &'static str> {
    // The schema's own examples: [1.0.0, 1.0.2) and [3.0.0, 3.2.5), written out of order.
    let two = semver(&json!([
        { "fixed": "3.2.5" }, { "introduced": "1.0.0" }, { "introduced": "3.0.0" }, { "fixed": "1.0.2" }
    ]));
    let one = advisory("npm", "Left-Pad", &two, &json!([])).ok_or("a record")?;
    assert_eq!(
        (
            one.id.as_str(),
            one.summary.as_str(),
            one.severity,
            one.aliases.as_slice()
        ),
        (
            "GHSA-0000-0000-0001",
            "Amade one",
            Some("moderate"),
            ["CVE-2026-0001".to_owned()].as_slice()
        )
    );
    for (version, answer) in [
        ("0.9.9", NOT),
        ("1.0.0-rc.1", NOT),
        ("1.0.0", affected(Some("1.0.2"))),
        ("1.0.1+build.7", affected(Some("1.0.2"))),
        ("1.0.2-beta", affected(Some("1.0.2"))),
        ("1.0.2", NOT),
        ("2.9.0", NOT),
        ("3.2.4", affected(Some("3.2.5"))),
        ("3.2.5", NOT),
        ("10.0.0", NOT),
        // What is no version is not one that is safe.
        ("latest", UNREAD),
        ("1.0", UNREAD),
        ("0", UNREAD),
    ] {
        assert_eq!(
            judge(&one, "npm", "left-pad", version, true),
            answer,
            "{version}"
        );
    }
    assert_eq!(judge(&one, "npm", "left-pad-2", "1.0.0", true), NOT);
    assert_eq!(
        judge(&one, "pypi", "left-pad", "1.0.0", true),
        NOT,
        "another registry's package"
    );

    // A version that one range is fixed in and another holds is no fix.
    let mut over = semver(&json!([{ "introduced": "0" }, { "fixed": "1.5.0" }]));
    let held = semver(&json!([{ "introduced": "1.4.0" }, { "fixed": "2.0.0" }]));
    if let (Some(over), Some(held)) = (over.as_array_mut(), held.as_array()) {
        over.extend(held.iter().cloned());
    }
    let one = advisory("npm", "a", &over, &json!([])).ok_or("a record")?;
    assert_eq!(
        judge(&one, "npm", "a", "1.4.5", true),
        affected(Some("2.0.0"))
    );

    // No fix, a last affected version, and a version that is affected alone.
    for (events, version, answer) in [
        (json!([{ "introduced": "0" }]), "0.0.1", affected(None)),
        (
            json!([{ "introduced": "0" }, { "last_affected": "2.0.0" }]),
            "2.0.0",
            affected(None),
        ),
        (
            json!([{ "introduced": "0" }, { "last_affected": "2.0.0" }]),
            "2.0.1",
            NOT,
        ),
        (
            json!([{ "introduced": "1.0.0" }, { "last_affected": "1.0.0" }]),
            "1.0.0",
            affected(None),
        ),
        (
            json!([{ "introduced": "0" }, { "fixed": "1.0.0" }, { "introduced": "1.0.0" }]),
            "1.0.0",
            affected(None),
        ),
    ] {
        let one = advisory("npm", "a", &semver(&events), &json!([])).ok_or("a record")?;
        assert_eq!(
            judge(&one, "npm", "a", version, true),
            answer,
            "{version} of {events}"
        );
    }
    Ok(())
}

#[test]
fn a_version_is_read_by_its_own_ecosystems_order_or_not_at_all() -> Result<(), &'static str> {
    // However the record names the range's type, the versions are ordered as their ecosystem has them.
    let ranges = |kind: &str, fixed: &str| json!([{ "type": kind, "events": [{ "introduced": "0" }, { "fixed": fixed }] }]);
    for (ecosystem, name, inventory, fixed, version, answer) in [
        (
            "PyPI",
            "Flask_Cors",
            "pypi",
            "4.0.1",
            "4.0",
            affected(Some("4.0.1")),
        ),
        ("PyPI", "flask-cors", "pypi", "4.0", "4.0.0", NOT),
        ("PyPI", "flask-cors", "pypi", "4.0.1", "4.0.1rc1", UNREAD),
        ("PyPI", "flask-cors", "pypi", "4.0.1rc1", "3.0", UNREAD),
        // For Maven a build after 1.2.3, for npm one before it.
        ("Maven", "g:a", "maven", "1.2.3", "1.2.3-jre", UNREAD),
        (
            "npm",
            "a",
            "npm",
            "1.2.3",
            "1.2.3-jre",
            affected(Some("1.2.3")),
        ),
        (
            "Maven:https://repo.example.test",
            "g:a",
            "maven",
            "1.10",
            "1.9",
            affected(Some("1.10")),
        ),
        (
            "Go",
            "a.test/b",
            "go",
            "1.2.0",
            "v1.1.9",
            affected(Some("1.2.0")),
        ),
        (
            "RubyGems",
            "rack",
            "rubygems",
            "2.2.10",
            "2.2.9",
            affected(Some("2.2.10")),
        ),
        ("crates.io", "a", "cargo", "0.2.0", "0.2.0", NOT),
        // Tagged with a v, which the inventory leaves out.
        (
            "Packagist",
            "acme/lib",
            "packagist",
            "v4.0.26",
            "4.0.0",
            affected(Some("4.0.26")),
        ),
        (
            "Packagist",
            "acme/lib",
            "packagist",
            "v4.0.26",
            "vNext",
            UNREAD,
        ),
        // Build metadata of another form is no version.
        ("npm", "a", "npm", "2.0.0+a\u{0}", "1.0.0", UNREAD),
    ] {
        for kind in ["ECOSYSTEM", "SEMVER"] {
            let one =
                advisory(ecosystem, name, &ranges(kind, fixed), &json!([])).ok_or("a record")?;
            let asked = if name == "Flask_Cors" {
                "flask.cors"
            } else {
                name
            };
            assert_eq!(
                judge(&one, inventory, asked, version, true),
                answer,
                "{kind} {ecosystem} {version}"
            );
        }
    }
    Ok(())
}

/// A fix that the same advisory names as affected, in whatever part of it, is no fix to tell of.
#[test]
fn a_fix_is_one_that_the_whole_advisory_leaves_out() -> Result<(), &'static str> {
    let range = |from: &str, to: &str| json!({ "type": "SEMVER", "events": [{ "introduced": from }, { "fixed": to }] });
    let entry = |ranges: Value, versions: Value| json!({ "package": { "ecosystem": "npm", "name": "a" }, "ranges": ranges, "versions": versions });
    let unread = |fixed: &str| json!({ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": fixed }] });
    let (first, second) = (range("0", "1.5.0"), range("1.4.0", "2.0.0"));
    for (affected_of, fixed) in [
        // Two entries of one package, as one entry with both ranges; and in the other order.
        (
            vec![
                entry(json!([first]), json!([])),
                entry(json!([second]), json!([])),
            ],
            Some("2.0.0"),
        ),
        (
            vec![
                entry(json!([second]), json!([])),
                entry(json!([first]), json!([])),
            ],
            Some("2.0.0"),
        ),
        // Listed all the same, there or in another entry.
        (vec![entry(json!([first]), json!(["1.5.0"]))], None),
        (
            vec![
                entry(json!([first]), json!([])),
                entry(json!([]), json!(["1.5.0"])),
            ],
            None,
        ),
        // A range that is not read may hold it.
        (
            vec![
                entry(json!([first]), json!([])),
                entry(json!([unread("two")]), json!([])),
            ],
            None,
        ),
        // The one fix there is, which has no place: told of, unless it is listed.
        (
            vec![entry(json!([unread("two")]), json!(["1.4.5"]))],
            Some("two"),
        ),
        (
            vec![entry(json!([unread("two")]), json!(["1.4.5", "two"]))],
            None,
        ),
        (vec![entry(json!([first]), json!([]))], Some("1.5.0")),
    ] {
        let record = json!({ "id": "GHSA-0000-0000-0002", "modified": "2026-12-24T10:00:00Z", "affected": affected_of });
        let one = Advisory::read(&record).ok_or("a record")?;
        assert_eq!(
            judge(&one, "npm", "a", "1.4.5", true),
            affected(fixed),
            "{record}"
        );
    }
    Ok(())
}

#[test]
fn a_listed_version_needs_no_order_and_one_not_listed_is_safe_only_where_something_says_so()
-> Result<(), &'static str> {
    let ranges = |fixed: &str| json!([{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": fixed }] }]);
    let listed =
        advisory("PyPI", "a", &ranges("2.0rc1"), &json!(["1.0", "1.0.post1"])).ok_or("a record")?;
    let fix = || affected(Some("2.0rc1"));
    assert_eq!(judge(&listed, "pypi", "a", "1.0.post1", true), fix());
    assert_eq!(
        judge(&listed, "pypi", "a", "1.0.0", true),
        fix(),
        "the same version, spelt otherwise; and the one fix there is, though its place is not known"
    );
    assert_eq!(judge(&listed, "pypi", "a", "1.1", true), UNREAD);
    let alone = advisory("PyPI", "a", &json!([]), &json!(["1.0", "2.0.0b3"])).ok_or("a record")?;
    for (version, installed, answer) in [
        ("1.0.0", true, affected(None)),
        ("1.1", true, NOT),
        // PEP 440 has this and the second for one version, which is not known here.
        ("2.0.0-beta3", true, UNREAD),
        ("0.9", false, DECLARED),
        ("1.1", false, UNREAD),
    ] {
        assert_eq!(
            judge(&alone, "pypi", "a", version, installed),
            answer,
            "{version} {installed}"
        );
    }
    // Letters would have them 1.0, 10.0, 2.0, 9.0.
    let many = advisory(
        "PyPI",
        "a",
        &json!([]),
        &json!(["9.0", "1.0", "10.0", "2.0"]),
    );
    let many = many.ok_or("a record")?;
    for version in ["1.0.0", "2.0.0", "9.0.0", "10.0.0"] {
        assert_eq!(judge(&many, "pypi", "a", version, true), affected(None));
    }
    // Where a range answers, a listed version that has no place does not undo it.
    let beside =
        advisory("PyPI", "a", &ranges("3.2.4"), &json!(["3.0", "3.2rc1"])).ok_or("a record")?;
    assert_eq!(judge(&beside, "pypi", "a", "4.2.0", false), NOT);
    assert_eq!(judge(&beside, "pypi", "a", "3.1", false), DECLARED);
    // More than one fix that has no place is none to tell of, nor is one that it begins again after, and a fix is a plain word.
    for ranges in [
        json!([{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "0.9rc1" }, { "introduced": "1.0" }] }]),
        json!([{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.0rc1" }, { "introduced": "3.0" }, { "fixed": "3.1rc1" }] }]),
        json!([{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "0.9rc1" }, { "fixed": "2.0rc1" }] }]),
        json!([{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.0 or later" }] }]),
        json!([{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.0rc1" }] }, { "type": "NEWER", "events": [] }]),
    ] {
        let one = advisory("PyPI", "a", &ranges, &json!(["1.0"])).ok_or("a record")?;
        assert_eq!(
            judge(&one, "pypi", "a", "1.0", true),
            affected(None),
            "{ranges}"
        );
    }

    // Ranges this does not read say so, and commits say nothing beside something that does.
    for ranges in [
        json!([]),
        json!([{ "type": "GIT", "events": [{ "introduced": "0" }] }]),
        json!([{ "type": "SEMVER", "events": [{ "introduced": "0", "fixed": "2.0.0" }] }]),
        json!([{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "limit": "2.0.0" }] }]),
        json!([{ "type": "SEMVER", "events": [{ "fixed": "2.0.0" }] }]),
        json!([{ "type": "NEWER", "events": [{ "introduced": "0" }] }]),
        json!([{ "events": [{ "introduced": "0" }] }]),
        json!(["2.0.0"]),
    ] {
        let one = advisory("npm", "a", &ranges, &json!([])).ok_or("a record")?;
        for installed in [true, false] {
            assert_eq!(
                judge(&one, "npm", "a", "9.0.0", installed),
                UNREAD,
                "{ranges}"
            );
        }
    }
    let beside = json!([
        { "type": "GIT", "events": [{ "introduced": "0" }] },
        { "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }
    ]);
    let one = advisory("npm", "a", &beside, &json!([])).ok_or("a record")?;
    assert_eq!(judge(&one, "npm", "a", "9.0.0", true), NOT);
    Ok(())
}

#[test]
fn a_declared_range_may_reach_what_its_lowest_version_does_not() -> Result<(), &'static str> {
    let one = advisory(
        "npm",
        "a",
        &semver(&json!([{ "introduced": "2.0.0" }, { "fixed": "2.4.0" }])),
        &json!(["1.5.0"]),
    )
    .ok_or("a record")?;
    for (floor, answer) in [
        ("1.0.0", DECLARED), // It accepts 2.0.0 too, or may: the range's end is not known here.
        ("2.3.0", DECLARED),
        ("2.4.0", NOT),
        ("3.0.0", NOT),
        ("next", UNREAD),
    ] {
        assert_eq!(
            judge(&one, "npm", "a", floor, false),
            answer,
            "from {floor}"
        );
    }
    assert_eq!(
        judge(&one, "npm", "a", "1.0.0", true),
        NOT,
        "installed, it is known"
    );
    // The inventory states ^5.0.0-beta.3 as 5.0.0, so what is wrong with 5.0.0's pre-releases may be in its reach.
    let early = semver(&json!([{ "introduced": "5.0.0-beta.0" }, { "fixed": "5.0.0-beta.30" }]));
    for (ranges, versions) in [
        (early, json!([])),
        (json!([]), json!(["4.0.0", "5.0.0-beta.5"])),
    ] {
        let one = advisory("npm", "a", &ranges, &versions).ok_or("a record")?;
        for (floor, installed, answer) in [
            ("5.0.0", false, DECLARED),
            ("5.0.1", false, NOT),
            ("5.0.0", true, NOT),
        ] {
            assert_eq!(
                judge(&one, "npm", "a", floor, installed),
                answer,
                "{floor} {installed}"
            );
        }
    }
    Ok(())
}

#[test]
fn many_versions_of_one_package_are_judged_at_once_by_many_that_are_listed()
-> Result<(), &'static str> {
    let listed: Vec<String> = (0..30_000).map(|n| format!("1.0.{n}")).collect();
    let one = advisory("npm", "a", &json!([]), &json!(listed)).ok_or("a record")?;
    let begun = std::time::Instant::now();
    let affected = (0..5_000)
        .filter(|n| judge(&one, "npm", "a", &format!("1.{}.{n}", n % 2), true) != NOT)
        .count();
    assert_eq!(affected, 2_500);
    // Each against each other took minutes.
    assert!(begun.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(
        judge(&one.without_versions(), "npm", "a", "1.0.0", true),
        NOT
    );
    Ok(())
}

#[test]
fn a_record_that_is_not_one_is_refused_and_a_withdrawn_one_affects_nothing() {
    let good = json!({ "id": "OSV-2026-1", "modified": "2026-12-24T10:00:00Z",
        "affected": [{ "package": { "ecosystem": "npm", "name": "a" }, "versions": ["1.0.0"] }] });
    let with = |key: &str, value: Value| {
        let mut record = good.clone();
        if let Some(fields) = record.as_object_mut() {
            fields.insert(key.to_owned(), value);
        }
        Advisory::read(&record)
    };
    assert!(Advisory::read(&good).is_some());
    let withdrawn = with("withdrawn", json!("2026-12-24T11:00:00Z"));
    assert_eq!(
        withdrawn.map(|one| judge(&one, "npm", "a", "1.0.0", true)),
        Some(NOT)
    );
    for (key, value) in [
        ("id", json!("no spaces allowed")),
        ("id", json!(7)),
        ("modified", json!("yesterday")),
        ("modified", json!("2026-12-24T10:00:00+02:00")),
        ("modified", Value::Null),
        ("modified", json!("2026-02-29T10:00:00Z")),
        ("modified", json!("2026-13-01T10:00:00Z")),
        ("modified", json!("2026-12-24T24:00:00Z")),
        ("modified", json!("2026-12-24T10:60:00Z")),
        ("withdrawn", json!(true)),
        ("withdrawn", json!("2026-06-31T10:00:00Z")),
    ] {
        assert_eq!(with(key, value.clone()), None, "{key} {value}");
    }
    assert!(with("modified", json!("2028-02-29T23:59:59.123456Z")).is_some());
    assert_eq!(Advisory::read(&json!([])), None);
    // What it holds more of than is kept is left out, and a package no registry could have is no package.
    let many: Vec<String> = (0..99).map(|n| format!("CVE-2026-{n:04}")).collect();
    let kept = with("aliases", json!(many)).map(|one| one.aliases.len());
    assert_eq!(kept, Some(64));
    for name in [String::new(), "a\u{0}".to_owned(), "a".repeat(257)] {
        let package =
            json!([{ "package": { "ecosystem": "npm", "name": name }, "versions": ["1.0.0"] }]);
        let named = with("affected", package).map(|one| one.affected.len());
        assert_eq!(named, Some(0), "{name}");
    }
}

/// The versions `text` states as a file at `path`, sorted.
fn versions(path: &str, text: &str) -> Vec<String> {
    declared(path, text).map_or_default(|found| found.versions.into_iter().collect())
}

fn names(path: &str, text: &str) -> Vec<String> {
    declared(path, text).map_or_default(|found| found.names.into_iter().collect())
}

#[test]
fn a_file_is_read_by_its_base_name_alone() {
    for path in [
        "package.json",
        "a/b/yarn.lock",
        "requirements.txt",
        "requirements-dev.txt",
        "src/App.csproj",
        "Directory.Packages.props",
        "gems.locked",
    ] {
        assert!(format(path).is_some(), "{path}");
    }
    // One format for every name that a project gives a file of it as it likes; the others go by their own.
    for (paths, one) in [
        (["src/a.csproj", "b.fsproj", "c/d.vbproj"], "*proj"),
        (
            [
                "requirements.txt",
                "a/requirements-dev.txt",
                "Requirements_ci.txt",
            ],
            "requirements",
        ),
        (
            ["package.json", "a/package.json", "a/b/package.json"],
            "package.json",
        ),
    ] {
        assert_eq!(paths.map(format), [Some(one); 3], "{paths:?}");
    }
    for path in [
        "a.js",
        "package.json.bak",
        "package.json/a.txt",
        "requirementsx.txt",
        "requirements-.txt",
        "Cargo.lock.orig",
        "",
    ] {
        assert_eq!(format(path), None, "{path}");
        assert_eq!(declared(path, "lodash==4.17.20"), None, "{path}");
    }
}

#[test]
fn package_json_states_pins_and_floors_and_leaves_out_other_sources() {
    let text = r#"{ "dependencies": { "lodash": "4.17.20", "Express": "^4.17", "any": "*", "fork": "github:a/b", "local": "file:../x",
      "alias": "npm:real@1.0.0", "short": "a/b" }, "devDependencies": { "@types/node": "~20.1.2" }, "scripts": { "x": "9.9.9" } }"#;
    assert_eq!(
        versions("package.json", text),
        [
            "npm/@types/node@20.1.2",
            "npm/express@4.17.0",
            "npm/lodash@4.17.20",
            "npm/real@1.0.0"
        ],
        "under an alias, the package that is there"
    );
    assert_eq!(
        names("package.json", text),
        [
            "npm/@types/node",
            "npm/Express",
            "npm/any",
            "npm/lodash",
            "npm/real"
        ],
        "as the file spells them, one with no version included"
    );
}

#[test]
fn a_package_lock_of_either_form_states_what_was_installed() {
    let map = r#"{ "lockfileVersion": 3, "packages": { "": { "name": "app", "version": "1.0.0" }, "packages/own": { "version": "2.0.0" },
      "node_modules/own": { "resolved": "packages/own", "link": true, "version": "2.0.0" },
      "node_modules/lodash": { "version": "4.17.20" }, "node_modules/a/node_modules/@s/b": { "version": "1.2.3" },
      "node_modules/alias": { "name": "real", "version": "3.0.0" }, "node_modules/..": { "version": "1.0.0" },
      "node_modules/na\u00efve": { "version": "1.0.0" }, "node_modules/spaced": { "version": "1.0.0 beta" } } }"#;
    assert_eq!(
        versions("package-lock.json", map),
        ["npm/@s/b@1.2.3", "npm/lodash@4.17.20", "npm/real@3.0.0"],
        "no local package, no path's own segment, and nothing outside the grammar"
    );
    let tree = r#"{ "dependencies": { "a": { "version": "1.0.0", "dependencies": { "b": { "version": "2.0.0" } } }, "c": { "version": "git+ssh://x" }, "d": { "version": "https://x/y.tgz" } } }"#;
    let read = versions("npm-shrinkwrap.json", tree);
    assert!(read.contains(&"npm/a@1.0.0".to_owned()) && read.contains(&"npm/b@2.0.0".to_owned()));
    assert!(!read.iter().any(|one| one.contains("npm/d@")));
}

#[test]
fn yarn_and_pnpm_locks_state_what_was_installed() {
    let yarn = "# yarn lockfile v1\n\n\"@s/a@^1.0.0\", \"@s/a@^1.1.0\":\n  version \"1.1.0\"\n  dependencies:\n    b \"^2.0.0\"\n\nb@^2.0.0:\n  version \"2.0.1\"\n\n\"own@workspace:.\":\n  version: 0.0.0-use.local\n";
    assert_eq!(
        versions("yarn.lock", yarn),
        ["npm/@s/a@1.1.0", "npm/b@2.0.1"]
    );
    let pnpm = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        version: 1.0.0\n\npackages:\n\n  '@s/a@1.0.0':\n    resolution: {integrity: x}\n\n  /b/2.0.0(react@18.0.0):\n    dev: true\n\nsnapshots:\n\n  c@3.0.0:\n    dependencies:\n      d: 1.0.0\n";
    assert_eq!(
        versions("pnpm-lock.yaml", pnpm),
        ["npm/@s/a@1.0.0", "npm/b@2.0.0"]
    );
    let earlier = "lockfileVersion: 5.4\n\npackages:\n\n  /@s/a/1.0.0_react@17.0.2:\n    dev: true\n\n  /b/2.0.0_x@1.0.0+y@2.0.0:\n    dev: true\n";
    assert_eq!(
        versions("pnpm-lock.yaml", earlier),
        ["npm/@s/a@1.0.0", "npm/b@2.0.0"],
        "without the peers that they were resolved with"
    );
}

#[test]
fn python_files_state_their_requirements() {
    let requirements = "# one\nPyYAML==5.3  # pinned\nrequests[socks]>=2.20,<3 ; python_version > '3'\n-r other.txt\ngit+https://x/y\nlocal @ file:///x\nbare\n";
    assert_eq!(
        versions("requirements.txt", requirements),
        [
            "pypi/pyyaml@5.3",
            "pypi/pyyaml@5.3.0",
            "pypi/requests@2.20.0"
        ],
        "a pin as written and as a range's floor: one version, two spellings"
    );
    assert_eq!(
        names("requirements.txt", requirements),
        ["pypi/PyYAML", "pypi/bare", "pypi/pyyaml", "pypi/requests"]
    );
    let poetry = "[[package]]\nname = \"flask\"\nversion = \"1.0\"\n\n[package.dependencies]\nname = \"9\"\nversion = \"9\"\n\n[[package]]\nname = \"Zope.Interface\"\nversion = \"5.0\"\n\n[metadata]\nversion = \"7\"\n";
    assert_eq!(
        versions("poetry.lock", poetry),
        ["pypi/flask@1.0", "pypi/zope-interface@5.0"]
    );
    assert_eq!(
        versions(
            "Pipfile.lock",
            r#"{ "default": { "a": { "version": "==1.2" } }, "develop": { "b": { "version": "*" } } }"#
        ),
        ["pypi/a@1.2"]
    );
    assert_eq!(
        versions(
            "Pipfile",
            "[packages]\na = \"==1.2\"\nb = { version = \">=2\" }\n[requires]\nc = \"3\"\n"
        ),
        ["pypi/a@1.2", "pypi/a@1.2.0", "pypi/b@2.0.0"]
    );
    let pyproject = "[project]\nname = \"x\"\ndependencies = [\n  \"requests>=2.20\", # note\n  \"django==3.2.0 ; x\",\n]\n[tool.poetry.dependencies]\npython = \"^3.9\"\nflask = \"^1.0\"\n[tool.other]\nz = \"9\"\n";
    assert_eq!(
        versions("pyproject.toml", pyproject),
        [
            "pypi/django@3.2.0",
            "pypi/flask@1.0.0",
            "pypi/requests@2.20.0"
        ]
    );
}

#[test]
fn go_cargo_and_bundler_files_state_what_they_select() {
    let go = "module x\n\nrequire (\n\ta.com/b v1.6.0\n\ta.com/old v1.0.0 // indirect\n\ta.com/local v1.0.0\n)\nrequire a.com/c v0.9.1+incompatible\nreplace a.com/old => a.com/new v1.2.0\nreplace a.com/local => ../x\n";
    assert_eq!(
        versions("go.mod", go),
        ["go/a.com/b@1.6.0", "go/a.com/c@0.9.1", "go/a.com/new@1.2.0"]
    );
    let toml = "[package]\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1.0\"\nlocal = { path = \"../x\" }\nr = { package = \"real-name\", version = \"=2.1.0\" }\n";
    assert_eq!(
        versions("Cargo.toml", toml),
        ["cargo/real-name@2.1.0", "cargo/serde@1.0.0"]
    );
    let lock = "[[package]]\nname = \"own\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+x\"\n";
    assert_eq!(versions("Cargo.lock", lock), ["cargo/serde@1.0.1"]);
    assert_eq!(
        versions(
            "Gemfile",
            "gem 'rails', '~> 6.1'\n  gem \"rake\"\n# gem 'x', '1'\n"
        ),
        ["rubygems/rails@6.1.0"]
    );
    let gems = "GEM\n  specs:\n    nokogiri (1.10.0-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.4.16)\n\nDEPENDENCIES\n    fake (9.9)\n";
    assert_eq!(
        versions("Gemfile.lock", gems),
        ["rubygems/nokogiri@1.10.0", "rubygems/racc@1.4.16"]
    );
}

#[test]
fn maven_composer_and_nuget_files_state_what_they_name() {
    let pom = "<project><version>3.1.0</version><properties><v>2.14.1</v></properties><dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId><version>${v}</version></dependency></dependencies></dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId></dependency><dependency><groupId>g</groupId><artifactId>own</artifactId><version>${project.version}</version></dependency><dependency><groupId>g</groupId><artifactId>unknown</artifactId><version>${absent}</version></dependency><!-- <dependency><groupId>no</groupId><artifactId>no</artifactId><version>1</version></dependency> --></dependencies><build><dependency><groupId>p</groupId><artifactId>p</artifactId><version>1</version></dependency></build></project>";
    assert_eq!(
        versions("pom.xml", pom),
        ["maven/g:m@2.14.1", "maven/g:own@3.1.0"]
    );
    assert_eq!(
        versions(
            "build.gradle.kts",
            "  implementation(\"g:a:5.3.0\")\n  kapt(\"g:$x:1\")\n"
        ),
        ["maven/g:a@5.3.0"]
    );
    assert_eq!(
        versions(
            "gradle.lockfile",
            "# c\ng:a:5.3.0=compileClasspath\nempty=\n"
        ),
        ["maven/g:a@5.3.0"]
    );
    assert_eq!(
        versions(
            "composer.json",
            r#"{ "require": { "php": ">=7.4", "g/g": "^6.3" } }"#
        ),
        ["packagist/g/g@6.3.0"]
    );
    assert_eq!(
        versions(
            "composer.lock",
            r#"{ "packages": [{ "name": "g/p", "version": "v1.4.2" }], "packages-dev": [{ "name": "u/t", "version": "dev-main" }] }"#
        ),
        ["packagist/g/p@1.4.2", "packagist/u/t@dev-main"]
    );
    let project = "<PackageReference Include=\"N.Json\" Version=\"12.0.1\" /><PackageReference Include=\"S\"><Version>2.10.0</Version></PackageReference><HintPath>..\\packages\\Old.4.5.11\\lib\\Old.dll</HintPath>";
    assert_eq!(
        versions("App.csproj", project),
        ["nuget/n.json@12.0.1", "nuget/old@4.5.11", "nuget/s@2.10.0"]
    );
    assert_eq!(
        versions(
            "packages.config",
            "<packages><package id=\"jQuery\" version=\"1.8.0\" /></packages>"
        ),
        ["nuget/jquery@1.8.0"]
    );
    assert_eq!(
        versions(
            "packages.lock.json",
            r#"{ "dependencies": { "net6.0": { "S": { "type": "Direct", "resolved": "2.10.0" }, "L": { "type": "Project", "resolved": "1" } } } }"#
        ),
        ["nuget/s@2.10.0"]
    );
}

#[test]
fn a_file_that_is_not_what_its_name_says_states_nothing() {
    for path in [
        "package.json",
        "package-lock.json",
        "Pipfile.lock",
        "composer.lock",
        "packages.lock.json",
        "pom.xml",
        "yarn.lock",
        "Cargo.lock",
    ] {
        for text in [
            "",
            "{",
            "null",
            "[]",
            "\u{0}\u{1}",
            "secret source text\nof a file\n",
        ] {
            let found = declared(path, text).unwrap_or_default();
            assert!(
                found.names.is_empty() && found.versions.is_empty(),
                "{path} {text:?}"
            );
        }
    }
    // As deep as a hostile file nests, it is refused, not followed.
    let deep = format!("{}{}", r#"{"dependencies":{"a":"#.repeat(5_000), "1");
    assert_eq!(versions("package-lock.json", &deep), Vec::<String>::new());
}

#[test]
fn a_hostile_file_costs_no_more_than_its_size() {
    const MIB: usize = 1024 * 1024;
    let filled = |start: &str, unit: &str| -> String {
        let mut text = start.to_owned();
        while text.len() < MIB {
            text.push_str(unit);
        }
        text
    };
    // Each would take minutes, or gigabytes, if a line or an element were read once for every other.
    let nested = filled("<project><properties><a>${b}</a><b>", "${a}${b}")
        + "</b></properties><dependencies><dependency><groupId>${a}</groupId><artifactId>${b}</artifactId></dependency>";
    let began = std::time::Instant::now();
    for (path, text) in [
        (
            "pyproject.toml",
            filled("[project]\ndependencies = [\n", "\"a\",\n"),
        ),
        ("pom.xml", nested),
        ("pom.xml", filled("", "<dependency><groupId>${a}")),
        ("App.csproj", filled("", "<PackageReference Include=\"a\">")),
        ("App.csproj", filled("", "<PackageReference ")),
        ("yarn.lock", filled("", "\"@a/")),
        ("Gemfile.lock", filled("GEM\n    a (", "1-x86")),
        ("package.json", filled("", "[")),
    ] {
        let _ = declared(path, &text);
    }
    assert!(
        began.elapsed() < std::time::Duration::from_secs(30),
        "{:?}",
        began.elapsed()
    );
}

#[test]
fn versions_and_names_have_one_key_whatever_their_spelling() {
    assert_eq!(name_key("pypi", "Zope._-Interface"), "zope-interface");
    assert_eq!(name_key("npm", "Lodash.Get"), "lodash.get");
    assert_eq!(
        version_key("go", "a.com/b", "v1.2.3"),
        version_key("go", "a.com/b", "1.2.3")
    );
    assert_ne!(
        version_key("npm", "a", "v1.2.3"),
        version_key("npm", "a", "1.2.3")
    );
    for (ecosystem, spec, lowest) in [
        ("cargo", "1.2", Some("1.2.0")),
        ("packagist", "~1.2", Some("1.2.0")),
        ("rubygems", "~> 6.1.0", Some("6.1.0")),
        ("pypi", "^1.0", Some("1.0.0")),
        ("npm", "1.x || 2.x", None),
        ("npm", "<2", None),
        ("maven", "[1.0,2.0)", None),
    ] {
        assert_eq!(
            floor(spec, ecosystem).as_deref(),
            lowest,
            "{ecosystem} {spec}"
        );
    }
    assert_eq!(
        exact("1.2", "cargo"),
        None,
        "a bare Cargo version is a range"
    );
    assert_eq!(exact("[1.0]", "nuget").as_deref(), Some("1.0"));
}

/// Which packages a record names is known before it is known whether the rest
/// of it can be read, and where it does not say plainly, that is known too.
#[test]
fn a_record_says_which_packages_it_names_or_that_it_does_not() {
    let of = |affected: Value| named(&json!({ "id": "not read here", "affected": affected }));
    let package = |ecosystem: &str, name: &str| json!({ "package": { "ecosystem": ecosystem, "name": name } });
    let plain = |all: &[(&'static str, &str)]| {
        Some(
            all.iter()
                .map(|(of, name)| (*of, (*name).to_owned()))
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        of(json!([
            package("npm", "Lodash"),
            package("PyPI", "Flask_Login"),
            package("Maven:https://repo.example.test/", "org.example:x"),
            package("Debian:12", "openssl"),
            package("crates.io", "*"),
            { "ranges": [{ "type": "GIT" }] },
        ])),
        plain(&[
            ("npm", "lodash"),
            ("pypi", "flask-login"),
            ("maven", "org.example:x"),
            ("cargo", "*")
        ])
    );
    assert_eq!(
        named(&json!({ "id": "withdrawn, and says no more" })),
        plain(&[])
    );
    // Written with a space or in capitals, it is about the same package.
    assert_eq!(
        of(json!([
            package("NPM", "lodash\n"),
            package(" npm", " Left-Pad "),
            package("pypi", "\tFlask")
        ])),
        plain(&[("npm", "lodash"), ("npm", "left-pad"), ("pypi", "flask")])
    );
    assert_eq!(of(json!([package("npm", " \n")])), plain(&[]));
    for unclear in [
        json!(null),
        json!({}),
        json!(["npm/lodash"]),
        json!([{ "package": null }]),
        json!([{ "package": { "name": "lodash" } }]),
        json!([{ "package": { "ecosystem": "npm" } }]),
        json!([package("npm", "minimist"), { "package": { "ecosystem": "npm", "name": 7 } }]),
    ] {
        assert_eq!(of(unclear.clone()), None, "{unclear}");
    }
    // What it names is what the whole of it is read to name.
    let record = json!({ "id": "GHSA-made-0001", "modified": "2026-12-01T00:00:00Z", "affected": [package("npm", "Lodash"), package("NuGet", "Example.X")] });
    let read = Advisory::read(&record).map(|one| {
        one.affected
            .into_iter()
            .map(|of| (of.ecosystem, of.name))
            .collect::<Vec<_>>()
    });
    assert_eq!(read, named(&record));
    let names = [
        "npm",
        "pypi",
        "go",
        "maven",
        "packagist",
        "rubygems",
        "cargo",
        "nuget",
    ]
    .map(osv_name);
    assert_eq!(
        names,
        [
            "npm",
            "PyPI",
            "Go",
            "Maven",
            "Packagist",
            "RubyGems",
            "crates.io",
            "NuGet"
        ]
        .map(Some)
    );
    assert_eq!((osv_name("debian"), osv_name("PyPI")), (None, None));
    assert_eq!(ecosystems().map(osv_name), names);
}
