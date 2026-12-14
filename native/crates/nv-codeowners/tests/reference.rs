//! The port against answers the TypeScript reference gave.
//!
//! `golden/codeowners.jsonl` holds cases and the reference's answers, written
//! by `node native/differential/codeowners.cjs --write-golden`; its first line
//! names the reference file and its SHA-256. `--check-golden` confirms the
//! reference still gives the same answers. The full seeded corpus is compared
//! live by the same script; this file keeps a subset runnable without Node.

use nv_codeowners::{
    CodeownersError, LOCATIONS, MAX_OWNERS_PER_RULE, MAX_PATTERN_UNITS, MAX_RULES, evaluation_cost,
    owners_of, parse, revive, serialize,
};
use serde_json::{Value, json};

const GOLDEN: &str = include_str!("golden/codeowners.jsonl");

fn answer(case: &Value) -> Value {
    let paths: Vec<&str> = case
        .get("paths")
        .and_then(Value::as_array)
        .map_or_default(|paths| paths.iter().filter_map(Value::as_str).collect());
    let rules = match case.get("text").and_then(Value::as_str) {
        Some(text) => parse(text),
        None => revive(case.get("list").unwrap_or(&Value::Null)),
    };
    match rules {
        Ok(rules) => {
            let owners: Vec<Vec<String>> =
                paths.iter().map(|path| owners_of(&rules, path)).collect();
            json!({ "id": case.get("id"), "rules": serialize(&rules), "owners": owners })
        }
        Err(error) => json!({ "id": case.get("id"), "error": error.to_string() }),
    }
}

#[test]
fn every_golden_case_matches_the_reference() {
    let mut lines = GOLDEN.lines().filter(|line| !line.trim().is_empty());
    let header: Value = serde_json::from_str(lines.next().unwrap_or("{}")).unwrap_or_default();
    assert_eq!(
        header.get("reference").and_then(Value::as_str),
        Some("packages/contracts/src/codeowners.ts")
    );
    let mut compared = 0_usize;
    for line in lines {
        let entry: Value = serde_json::from_str(line).unwrap_or_default();
        let case = entry.get("case").cloned().unwrap_or_default();
        let expected = entry.get("expected").cloned().unwrap_or_default();
        assert_eq!(
            answer(&case),
            expected,
            "case {}",
            case.get("id").unwrap_or(&Value::Null)
        );
        compared = compared.saturating_add(1);
    }
    // Every entry the header names, so a pruned file fails here too; the
    // harness's --check-golden compares the whole file with what it writes.
    let named = header.get("entries").and_then(Value::as_u64);
    assert_eq!(
        named,
        u64::try_from(compared).ok(),
        "the header names {named:?} entries, the file holds {compared}"
    );
    assert!(compared >= 100, "the golden file holds {compared} cases");
}

/// `test/codeowners.test.js`, case for case.
#[test]
fn the_reference_unit_tests_hold() {
    let file = [
        "# Lines starting with # are comments.",
        "*       @global-owner1 @global-owner2",
        "*.js    @js-owner #This is an inline comment.",
        "*.go docs@example.com",
        "*.txt @octo-org/octocats",
        "/build/logs/ @doctocat",
        "docs/*  docs@example.com",
        "apps/ @octocat",
        "/docs/ @doctocat",
        "/scripts/ @doctocat @octocat",
        "**/logs @octocat",
        "/apps/github",
        "!secret.txt @nobody",
        "[abc].md @nobody",
        "\\#notes.md @hash-owner",
        "odd @not-an-owner!",
    ]
    .join("\n");
    let rules = parse(&file).unwrap_or_default();
    let of = |path: &str| owners_of(&rules, path);
    assert_eq!(of("README.md"), ["@global-owner1", "@global-owner2"]);
    assert_eq!(of("src/deep/app.js"), ["@js-owner"]);
    assert_eq!(of("main.go"), ["docs@example.com"]);
    assert_eq!(of("notes/a.txt"), ["@octo-org/octocats"]);
    assert_eq!(of("build/logs/today.log"), ["@octocat"]);
    assert_eq!(of("docs/getting-started.md"), ["@doctocat"]);
    assert_eq!(of("apps/web/index.html"), ["@octocat"]);
    assert_eq!(of("lib/apps/x.rb"), ["@octocat"]);
    assert_eq!(of("apps/github/x.rb"), Vec::<String>::new());
    assert_eq!(of("scripts/run.sh"), ["@doctocat", "@octocat"]);
    assert_eq!(
        of("src/scripts/run.sh"),
        ["@global-owner1", "@global-owner2"]
    );
    assert_eq!(of("secret.txt"), ["@octo-org/octocats"]);
    assert_eq!(of("a.md"), ["@global-owner1", "@global-owner2"]);
    assert_eq!(of("#notes.md"), ["@hash-owner"]);
    assert_eq!(of("odd"), Vec::<String>::new());
    assert_eq!(of(""), Vec::<String>::new());

    let shallow = parse("docs/* @docs\n").unwrap_or_default();
    assert_eq!(owners_of(&shallow, "docs/a.md"), ["@docs"]);
    assert_eq!(owners_of(&shallow, "docs/build/b.md"), Vec::<String>::new());
    let deep = parse("docs/** @deep\n").unwrap_or_default();
    assert_eq!(owners_of(&deep, "docs/build/b.md"), ["@deep"]);

    let wire = serde_json::to_value(serialize(&rules)).unwrap_or_default();
    assert!(!wire.to_string().contains("matcher"));
    let revived = revive(&wire).unwrap_or_default();
    for path in [
        "README.md",
        "src/deep/app.js",
        "build/logs/today.log",
        "apps/github/x.rb",
        "docs/getting-started.md",
    ] {
        assert_eq!(owners_of(&revived, path), of(path), "{path}");
    }
    assert_eq!(
        LOCATIONS,
        [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"]
    );
}

#[test]
fn bounds_hold() {
    let huge = (0..MAX_RULES + 50)
        .map(|index| format!("f{index}.x @o"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(parse(&huge).map(|rules| rules.len()), Ok(MAX_RULES));
    let wire = Value::Array(
        (0..MAX_RULES + 50)
            .map(|index| json!({ "pattern": format!("f{index}"), "owners": ["@o"] }))
            .collect(),
    );
    assert_eq!(revive(&wire).map(|rules| rules.len()), Ok(MAX_RULES));

    let owners: Vec<String> = (0..25).map(|index| format!("@o{index}")).collect();
    let rules = parse(&format!("* {}", owners.join(" "))).unwrap_or_default();
    assert_eq!(owners_of(&rules, "x").len(), MAX_OWNERS_PER_RULE);

    let longest = "a".repeat(MAX_PATTERN_UNITS);
    let too_long = "a".repeat(MAX_PATTERN_UNITS + 1);
    let rules = parse(&format!("{longest} @o\n{too_long} @p")).unwrap_or_default();
    assert_eq!(rules.len(), 1, "parse skips a pattern over the bound");
    assert_eq!(
        revive(&json!([{ "pattern": too_long, "owners": ["@p"] }])).map(|rules| rules.len()),
        Err(CodeownersError::PatternTooLong),
        "revive refuses one: no parse could have produced it"
    );
}

#[test]
fn cost_counts_words_times_units() {
    let rules = parse("*.js @a\n/docs/ @b").unwrap_or_default();
    assert_eq!(evaluation_cost(&rules, ["ab", "\u{1F600}"]), 2 * (2 + 2));
    assert_eq!(evaluation_cost(&[], ["ab"]), 0);
}
