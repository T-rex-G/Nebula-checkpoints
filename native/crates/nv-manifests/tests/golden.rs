//! Every version and name the engine would ask about is one this crate finds
//! in the same file. The corpus and the engine's answers are written, and held
//! to the engine, by `test/native-manifests.test.js`.

use nv_manifests::{declared, version_key};
use serde_json::Value;

/// `case[list]` as lists of text.
fn listed(case: &Value, list: &str) -> Vec<Vec<String>> {
    serde_json::from_value(case.get(list).cloned().unwrap_or_default()).unwrap_or_default()
}

/// A name or version the plane's grammar has no room for: never asked about, so not looked for here.
fn unaskable(text: &str) -> bool {
    text.is_empty() || !text.bytes().all(|b| (b'!'..=b'~').contains(&b))
}

#[test]
fn all_the_engine_would_ask_about_is_found_in_the_same_file() {
    let mut versions = 0;
    let mut missed = Vec::new();
    for line in include_str!("golden/manifests.jsonl").lines() {
        let case: Value = serde_json::from_str(line).unwrap_or_default();
        let read = |field: &str| {
            case.get(field)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let (path, text) = (read("path"), read("text"));
        let found = declared(&path, &text).unwrap_or_default();
        for asked in listed(&case, "versions") {
            let [ecosystem, name, version] = asked.as_slice() else {
                missed.push(format!(
                    "{path}: not an ecosystem, a name and a version: {asked:?}"
                ));
                continue;
            };
            versions += 1;
            if unaskable(name) || unaskable(version) {
                continue;
            }
            if !found.names.contains(&format!("{ecosystem}/{name}"))
                || !found
                    .versions
                    .contains(&version_key(ecosystem, name, version))
            {
                missed.push(format!("{path}: {ecosystem}/{name}@{version}\n{text}"));
            }
        }
        for asked in listed(&case, "names") {
            let name = asked.join("/");
            if !unaskable(&name) && !found.names.contains(&name) {
                missed.push(format!("{path}: {name}\n{text}"));
            }
        }
    }
    assert!(versions > 500, "the corpus was read: {versions}");
    assert!(
        missed.is_empty(),
        "{} missed, the first:\n{}",
        missed.len(),
        missed
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n---\n")
    );
}
