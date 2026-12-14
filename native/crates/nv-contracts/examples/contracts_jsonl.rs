//! The contracts differential's native side: one JSON case per input line,
//! one JSON answer per output line, in order.
//!
//! A case is either
//! `{"id": …, "op": "envelope", "facts": {message?, code?, providerChanged?,
//! safeState?, nextAction?}, "correlationId"?: …}`, answered with
//! `{"id": …, "body": <PublicErrorBody>}`, or
//! `{"id": …, "op": "text", "value": "…"}`, answered with every format check
//! and the credential signal for that text, or
//! `{"id": …, "op": "workspace", "facts": {workspace: {id, kind, role,
//! createdAt}, session: {expiresAt, verifiedUntil}, offered: [..]}}`, answered
//! with `{"id": …, "body": <WorkspaceContract>}` or, for malformed facts,
//! `{"id": …, "refused": "<field>"}`. A fact that is absent or `null` is
//! absent; any other shape is refused as `InvalidCase`, because native failures
//! are typed. A fresh support reference is always `nvx-00000000000000ff`, so
//! both sides mint the same one. `native/differential/contracts.cjs` sends the
//! same cases to the TypeScript reference and compares the answers.

use std::io::{self, BufRead, BufWriter, Write};

use nv_contracts::envelope::{FailureFacts, has_secret_signal, is_error_code, public_error_body};
use nv_contracts::ids::{
    is_commit_sha, is_correlation_id, is_mutation_id, is_policy_key, is_record_id,
    is_repository_segment, is_sha256_hex,
};
use nv_contracts::workspace::{WorkspaceFacts, workspace_contract};
use serde_json::{Value, json};

const MINTED: &str = "nvx-00000000000000ff";

/// A string field of an object; anything else is not a native fact.
fn string_at<'a>(value: &'a Value, key: &str) -> Result<&'a str, ()> {
    value.get(key).and_then(Value::as_str).ok_or(())
}

/// The contract, or the field the facts are refused for. Facts of the wrong JSON shape are not native facts.
fn workspace(case: &Value, id: &Value) -> Result<Value, ()> {
    let facts = case.get("facts").ok_or(())?;
    let place = facts.get("workspace").ok_or(())?;
    let session = facts.get("session").ok_or(())?;
    let offered: Vec<&str> = facts
        .get("offered")
        .and_then(Value::as_array)
        .ok_or(())?
        .iter()
        .map(Value::as_str)
        .collect::<Option<_>>()
        .ok_or(())?;
    let typed = WorkspaceFacts {
        id: string_at(place, "id")?,
        kind: string_at(place, "kind")?,
        role: string_at(place, "role")?,
        created_at: string_at(place, "createdAt")?,
        expires_at: string_at(session, "expiresAt")?,
        verified_until: string_at(session, "verifiedUntil")?,
        offered: &offered,
    };
    match workspace_contract(&typed) {
        Ok(contract) => serde_json::to_value(contract)
            .map(|body| json!({ "id": id, "body": body }))
            .map_err(|_| ()),
        Err(invalid) => Ok(json!({ "id": id, "refused": invalid.field() })),
    }
}

/// A text fact: absent, or a string. Anything else is not a native fact.
fn text_fact<'a>(facts: &'a Value, key: &str) -> Result<Option<&'a str>, ()> {
    match facts.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(()),
    }
}

fn envelope(case: &Value) -> Result<Value, ()> {
    let facts = case.get("facts").ok_or(())?;
    let provider_changed = match facts.get("providerChanged") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(changed)) => Some(*changed),
        Some(_) => return Err(()),
    };
    let typed = FailureFacts {
        message: text_fact(facts, "message")?,
        code: text_fact(facts, "code")?,
        provider_changed,
        safe_state: text_fact(facts, "safeState")?,
        next_action: text_fact(facts, "nextAction")?,
    };
    let correlation_id = text_fact(case, "correlationId")?;
    let body = public_error_body(&typed, correlation_id, || MINTED.to_owned());
    serde_json::to_value(body).map_err(|_| ())
}

fn text(case: &Value) -> Result<Value, ()> {
    let value = case.get("value").and_then(Value::as_str).ok_or(())?;
    Ok(json!({
        "errorCode": is_error_code(value),
        "secretSignal": has_secret_signal(value),
        "sha256Hex": is_sha256_hex(value),
        "commitSha": is_commit_sha(value),
        "recordId": is_record_id(value),
        "mutationId": is_mutation_id(value),
        "correlationId": is_correlation_id(value),
        "policyKey": is_policy_key(value),
        "repositorySegment": is_repository_segment(value),
    }))
}

fn answer(case: &Value) -> Value {
    let id = case.get("id").cloned().unwrap_or(Value::Null);
    let reply = match case.get("op").and_then(Value::as_str) {
        Some("envelope") => envelope(case).map(|body| json!({ "id": id, "body": body })),
        Some("text") => text(case).map(|checks| json!({ "id": id, "checks": checks })),
        Some("workspace") => workspace(case, &id),
        _ => Err(()),
    };
    reply.unwrap_or_else(|()| json!({ "id": id, "error": "InvalidCase" }))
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
