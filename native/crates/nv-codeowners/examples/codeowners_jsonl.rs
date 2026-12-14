//! The differential harness's native side: one JSON case per input line,
//! one JSON answer per output line, in order.
//!
//! A case is `{"id": …, "text": "…", "paths": […]}` (parse the text) or
//! `{"id": …, "list": …, "paths": […]}` (revive the wire list). The answer is
//! `{"id": …, "rules": [{pattern, owners}…], "owners": [[…] per path]}`, or
//! `{"id": …, "error": "<CodeownersError>"}`. `native/differential/codeowners.cjs`
//! sends the same cases to the TypeScript reference and compares the answers.

use std::io::{self, BufRead, BufWriter, Write};

use nv_codeowners::{CodeownersError, owners_of, parse, revive, serialize};
use serde_json::{Value, json};

fn answer(case: &Value) -> Value {
    let id = case.get("id").cloned().unwrap_or(Value::Null);
    let rules = match (case.get("text"), case.get("list")) {
        (Some(Value::String(text)), _) => parse(text),
        (None, Some(list)) => revive(list),
        _ => return json!({ "id": id, "error": "InvalidCase" }),
    };
    match rules {
        Ok(rules) => {
            let owners: Vec<Vec<String>> = case
                .get("paths")
                .and_then(Value::as_array)
                .map_or_default(|paths| {
                    paths
                        .iter()
                        .map(|path| owners_of(&rules, path.as_str().unwrap_or_default()))
                        .collect()
                });
            json!({ "id": id, "rules": serialize(&rules), "owners": owners })
        }
        Err(error) => json!({ "id": id, "error": error_name(error) }),
    }
}

fn error_name(error: CodeownersError) -> &'static str {
    match error {
        CodeownersError::PatternTooLong => "PatternTooLong",
        CodeownersError::Unrepresentable => "Unrepresentable",
    }
}

fn main() -> io::Result<()> {
    let stdin = io::stdin().lock();
    let mut out = BufWriter::new(io::stdout().lock());
    for line in stdin.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(case) => answer(&case),
            Err(_) => json!({ "id": Value::Null, "error": "InvalidJson" }),
        };
        writeln!(out, "{reply}")?;
    }
    out.flush()
}
