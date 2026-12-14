//! Properties that hold for any input: no panic, the bounds, owners that
//! name owners, a wire round trip that changes nothing, and a cost bound
//! that holds before any matching starts.

use nv_codeowners::{
    MAX_OWNERS_PER_RULE, MAX_RULES, evaluation_cost, owners_of, parse, revive, serialize,
};
use proptest::prelude::*;

/// Characters that mean something to the parser or the matcher, and some
/// that do not, including line ends, Unicode whitespace and astral text.
fn piece() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "*",
        "**",
        "?",
        "/",
        "\\",
        "#",
        "!",
        "[",
        "]",
        " ",
        "\t",
        "\r",
        "\n",
        "\r\n",
        "\u{2028}",
        "\u{a0}",
        "\u{feff}",
        "a",
        "b",
        "docs",
        ".",
        "-",
        "_",
        "@",
        "@o",
        "@org/team",
        "x@example.com",
        "\u{e9}",
        "\u{1F600}",
    ])
    .prop_map(str::to_owned)
}

fn text(max: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(piece(), 0..max).prop_map(|pieces| pieces.concat())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, ..ProptestConfig::default() })]

    #[test]
    fn parsing_and_matching_never_fail(file in text(80), paths in prop::collection::vec(text(12), 0..6)) {
        let rules = parse(&file);
        prop_assert!(rules.is_ok());
        let rules = rules.unwrap_or_default();
        prop_assert!(rules.len() <= MAX_RULES);
        for rule in &rules {
            prop_assert!(rule.owners().len() <= MAX_OWNERS_PER_RULE);
            prop_assert!(!rule.pattern().is_empty());
        }
        for path in &paths {
            let owners = owners_of(&rules, path);
            prop_assert!(owners.is_empty() || rules.iter().any(|rule| rule.owners() == owners.as_slice()));
        }
    }

    #[test]
    fn the_wire_round_trip_changes_no_answer(file in text(80), paths in prop::collection::vec(text(12), 0..6)) {
        let rules = parse(&file).unwrap_or_default();
        let wire = serde_json::to_value(serialize(&rules)).unwrap_or_default();
        let revived = revive(&wire).unwrap_or_default();
        prop_assert_eq!(serialize(&revived), serialize(&rules));
        for path in &paths {
            prop_assert_eq!(owners_of(&revived, path), owners_of(&rules, path));
        }
    }

    #[test]
    fn the_cost_bound_is_known_before_matching(file in text(80), paths in prop::collection::vec(text(12), 0..6)) {
        let rules = parse(&file).unwrap_or_default();
        let units: u64 = paths.iter().map(|path| u64::try_from(path.encode_utf16().count()).unwrap_or(u64::MAX)).fold(0, u64::saturating_add);
        let cost = evaluation_cost(&rules, paths.iter().map(String::as_str));
        prop_assert!(cost >= units.saturating_mul(u64::try_from(rules.len()).unwrap_or(u64::MAX)));
    }
}
