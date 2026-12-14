//! `POST /api/native/v1/codeowners/evaluate`: who owns each path, by a
//! CODEOWNERS file the caller sends.
//!
//! Read-only and non-authoritative: the service fetches nothing, stores
//! nothing and grants nothing. The caller sends the file's text and the
//! paths; the answer is the rules as the reference's `serialize` gives them
//! and, per path, the owners `ownersOf` gives.
//!
//! Every input is bounded before work starts, and each bound has its own
//! refusal: the request contract's version, the file's size (the same cap the
//! TypeScript route applies to the repository file), the number and length of
//! paths, and the evaluation's cost, known from the parsed rules before any
//! path is matched. Parsing and matching run on the blocking pool, at most
//! [`EVALUATION_SLOTS`] at a time; a request that cannot get a slot within
//! [`SLOT_WAIT`] is refused 503 rather than queued without end.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use nv_codeowners::{
    CODEOWNERS_CONTRACT_VERSION, SerializedRule, evaluation_cost, owners_of, parse, serialize,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::{Refusal, json_refusal};

/// The largest CODEOWNERS text, in UTF-8 bytes: the TypeScript route's
/// `CODEOWNERS_MAX_BYTES`.
pub const CODEOWNERS_MAX_BYTES: usize = 256 * 1024;
/// The most paths one request may ask about.
pub const MAX_PATHS: usize = 100;
/// The longest path, in UTF-16 units.
pub const MAX_PATH_UNITS: usize = 1024;
/// The most simulation steps (machine words) one request may cost. At the
/// slowest rate measured (about 12 ns a step on hostile input) this is under
/// a second; a real file of 2,000 rules asked about 100 ordinary paths costs
/// well under a tenth of it.
pub const EVALUATION_BUDGET: u64 = 1 << 26;
/// Evaluations running at once; others wait for a slot.
pub const EVALUATION_SLOTS: usize = 2;
/// How long a request waits for an evaluation slot before it is refused 503.
pub const SLOT_WAIT: Duration = Duration::from_secs(2);
/// The largest request body this route reads. It holds the file at its cap
/// and 100 paths of 1,024 units as JSON writes ordinary text; a request that
/// meets every other bound but escapes nearly every unit (six bytes each)
/// can exceed it, and is refused 413 like any body over the limit.
pub const BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;

/// The evaluation slots one router shares: how many evaluations run at once,
/// and how long a request waits for one.
#[derive(Debug, Clone)]
pub struct Slots {
    permits: Arc<Semaphore>,
    wait: Duration,
}

impl Slots {
    #[must_use]
    pub fn new(count: usize, wait: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(count)),
            wait,
        }
    }

    /// The slots themselves, so a test can hold one.
    #[must_use]
    pub fn permits(&self) -> Arc<Semaphore> {
        Arc::clone(&self.permits)
    }
}

impl Default for Slots {
    fn default() -> Self {
        Self::new(EVALUATION_SLOTS, SLOT_WAIT)
    }
}

/// The request, version 1. Unknown fields are refused, not ignored.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EvaluateRequest {
    pub contract_version: u32,
    pub codeowners: String,
    #[serde(deserialize_with = "at_most_one_too_many")]
    pub paths: Vec<String>,
}

/// Reads the paths, keeping one more than [`MAX_PATHS`] at most: enough for
/// `admit` to refuse the request as too many, without first holding every
/// string a large body can spell.
fn at_most_one_too_many<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    struct Paths;
    impl<'de> serde::de::Visitor<'de> for Paths {
        type Value = Vec<String>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a list of paths")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut paths = Vec::new();
            while paths.len() <= MAX_PATHS {
                match seq.next_element::<String>()? {
                    Some(path) => paths.push(path),
                    None => return Ok(paths),
                }
            }
            // Already too many: the rest are still read as paths, one at a
            // time, so a request is checked the same way however long it is,
            // but none is kept.
            while seq.next_element::<String>()?.is_some() {}
            Ok(paths)
        }
    }
    deserializer.deserialize_seq(Paths)
}

/// One path and its owners.
#[derive(Debug, Serialize)]
pub struct PathOwners {
    pub path: String,
    pub owners: Vec<String>,
}

/// The answer, version 1.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluateAnswer {
    pub contract_version: u32,
    pub rule_count: usize,
    pub rules: Vec<SerializedRule>,
    pub owners: Vec<PathOwners>,
}

const fn refusal(status: StatusCode, code: &'static str, message: &'static str) -> Refusal {
    Refusal {
        status,
        code,
        message,
    }
}

const UNSUPPORTED_VERSION: Refusal = refusal(
    StatusCode::BAD_REQUEST,
    "UNSUPPORTED_CONTRACT_VERSION",
    "This route answers CODEOWNERS contract version 1 only.",
);
const FILE_TOO_LARGE: Refusal = refusal(
    StatusCode::PAYLOAD_TOO_LARGE,
    "CODEOWNERS_TOO_LARGE",
    "The CODEOWNERS text is larger than 256 KiB.",
);
const TOO_MANY_PATHS: Refusal = refusal(
    StatusCode::PAYLOAD_TOO_LARGE,
    "TOO_MANY_PATHS",
    "A request may ask about at most 100 paths.",
);
const PATH_TOO_LONG: Refusal = refusal(
    StatusCode::PAYLOAD_TOO_LARGE,
    "PATH_TOO_LONG",
    "A path may be at most 1024 UTF-16 units long.",
);
const TOO_COSTLY: Refusal = refusal(
    StatusCode::PAYLOAD_TOO_LARGE,
    "EVALUATION_TOO_LARGE",
    "These rules and paths together are more work than one request may ask for.",
);
const UNAVAILABLE: Refusal = refusal(
    StatusCode::SERVICE_UNAVAILABLE,
    "EVALUATION_UNAVAILABLE",
    "The evaluation could not be completed.",
);
const BUSY: Refusal = refusal(
    StatusCode::SERVICE_UNAVAILABLE,
    "EVALUATION_BUSY",
    "Every evaluation slot is in use. Retry shortly.",
);
const UNREPRESENTABLE: Refusal = refusal(
    StatusCode::BAD_REQUEST,
    "CODEOWNERS_UNREPRESENTABLE",
    "The CODEOWNERS text could not be read.",
);

/// The request's bounds, checked before any parsing.
fn admit(request: &EvaluateRequest) -> Result<(), Refusal> {
    if request.contract_version != CODEOWNERS_CONTRACT_VERSION {
        return Err(UNSUPPORTED_VERSION);
    }
    if request.codeowners.len() > CODEOWNERS_MAX_BYTES {
        return Err(FILE_TOO_LARGE);
    }
    if request.paths.len() > MAX_PATHS {
        return Err(TOO_MANY_PATHS);
    }
    if request
        .paths
        .iter()
        .any(|path| path.encode_utf16().count() > MAX_PATH_UNITS)
    {
        return Err(PATH_TOO_LONG);
    }
    Ok(())
}

/// Parse, bound the cost, match. Runs on the blocking pool.
fn evaluate_now(request: EvaluateRequest) -> Result<EvaluateAnswer, Refusal> {
    let rules = parse(&request.codeowners).map_err(|_| UNREPRESENTABLE)?;
    if evaluation_cost(&rules, request.paths.iter().map(String::as_str)) > EVALUATION_BUDGET {
        return Err(TOO_COSTLY);
    }
    let owners = request
        .paths
        .into_iter()
        .map(|path| {
            let owners = owners_of(&rules, &path);
            PathOwners { path, owners }
        })
        .collect();
    Ok(EvaluateAnswer {
        contract_version: CODEOWNERS_CONTRACT_VERSION,
        rule_count: rules.len(),
        rules: serialize(&rules),
        owners,
    })
}

/// The route's handler.
pub async fn evaluate(
    State(slots): State<Slots>,
    request: Result<axum::Json<EvaluateRequest>, JsonRejection>,
) -> Response {
    let request = match request {
        Ok(axum::Json(request)) => request,
        Err(rejection) => return json_refusal(&rejection).into_response(),
    };
    if let Err(refused) = admit(&request) {
        return refused.into_response();
    }
    let permit = match tokio::time::timeout(slots.wait, slots.permits.acquire_owned()).await {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => return UNAVAILABLE.into_response(),
        Err(_) => return BUSY.into_response(),
    };
    let outcome = tokio::task::spawn_blocking(move || {
        let answer = evaluate_now(request);
        drop(permit);
        answer
    })
    .await;
    match outcome {
        Ok(Ok(answer)) => axum::Json(answer).into_response(),
        Ok(Err(refused)) => refused.into_response(),
        Err(_) => UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::{EvaluateRequest, MAX_PATHS, admit};

    fn request_with(paths: &[String]) -> Option<EvaluateRequest> {
        let body =
            serde_json::json!({ "contractVersion": 1, "codeowners": "* @o", "paths": paths });
        serde_json::from_value(body).ok()
    }

    #[test]
    fn paths_past_the_bound_are_read_but_not_kept() {
        let many: Vec<String> = (0..5000).map(|n| format!("p{n}")).collect();
        let request = request_with(&many);
        assert!(request.is_some());
        let Some(request) = request else { return };
        assert_eq!(Some(request.paths.len()), MAX_PATHS.checked_add(1));
        assert!(matches!(admit(&request), Err(refusal) if refusal.code == "TOO_MANY_PATHS"));

        let exact: Vec<String> = (0..MAX_PATHS).map(|n| format!("p{n}")).collect();
        let request = request_with(&exact);
        assert!(request.is_some());
        let Some(request) = request else { return };
        assert_eq!(request.paths, exact);
        assert!(admit(&request).is_ok());
    }

    #[test]
    fn a_path_that_is_not_a_string_is_refused_wherever_it_is() {
        for at in [0, MAX_PATHS, 4000] {
            let mut paths: Vec<serde_json::Value> = (0..5000)
                .map(|n| serde_json::json!(format!("p{n}")))
                .collect();
            if let Some(slot) = paths.get_mut(at) {
                *slot = serde_json::json!(7);
            }
            let body =
                serde_json::json!({ "contractVersion": 1, "codeowners": "", "paths": paths });
            assert!(
                serde_json::from_value::<EvaluateRequest>(body).is_err(),
                "a number at {at} was read as a path"
            );
        }
    }
}
