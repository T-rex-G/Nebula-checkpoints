//! What a native service answers when it refuses a request: the public error
//! body of `packages/contracts/src/api-envelope.ts`
//! (`API_ENVELOPE_CONTRACT_VERSION` 2), with `publicErrorBody` ported.
//!
//! A message is shown only when its code is one the catalogue format admits
//! and nothing in it looks like a credential; otherwise the generic message is
//! sent. Every text field is cleaned of control characters and bounded.

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::ids::is_correlation_id;
use crate::text::clean;

/// The TypeScript module's version this port follows.
pub const API_ENVELOPE_CONTRACT_VERSION: u32 = 2;
/// The application header every same-site request carries.
pub const APP_HEADER: &str = "x-nv";
/// The header that echoes a public error's support reference.
pub const CORRELATION_HEADER: &str = "x-nebulaverse-correlation-id";

const TEXT_LIMIT_UTF16: usize = 300;
const GENERIC_MESSAGE: &str = "Operation could not be completed";
const GENERIC_CODE: &str = "OPERATION_FAILED";
const NO_CHANGE: &str = "No provider change was confirmed.";
const UNCONFIRMED: &str = "The final provider state is not yet confirmed.";
const RETRY: &str = "Retry once. If the problem remains, copy the support correlation ID.";

/// `ProviderChanged`: whether the provider's state was changed by the refused request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderChanged {
    Yes,
    No,
    Unknown,
}

/// `PublicErrorBody`: every field present, in the reference's field order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicErrorBody {
    pub error: String,
    pub code: String,
    pub correlation_id: String,
    pub provider_changed: ProviderChanged,
    pub safe_state: String,
    pub next_action: String,
}

/// `FailureFacts`: what a refusal says about itself. Native failures are typed,
/// so each fact is either absent or of the type the reference expects.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FailureFacts<'a> {
    pub message: Option<&'a str>,
    pub code: Option<&'a str>,
    pub provider_changed: Option<bool>,
    pub safe_state: Option<&'a str>,
    pub next_action: Option<&'a str>,
}

/// `ERROR_CODE_FORMAT`: `/^[A-Z][A-Z0-9_]{2,80}$/`.
#[must_use]
pub fn is_error_code(value: &str) -> bool {
    let bytes = value.as_bytes();
    match bytes.split_first() {
        Some((first, rest)) => {
            first.is_ascii_uppercase()
                && (2..=80).contains(&rest.len())
                && rest
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        }
        None => false,
    }
}

/// `SECRET_SIGNAL`, matched against text whose ASCII letters were lowered
/// first. The reference uses the `i` flag without `u`; under that flag a
/// non-ASCII character never matches an ASCII pattern letter (ECMA-262
/// Canonicalize), so lowering ASCII letters only is exactly equivalent. `\s`
/// is the ECMAScript whitespace set, written out.
const SECRET_SIGNAL_LOWERED: &str = concat!(
    r"(?:gh[pousr]_|glpat-|(?:access[_ -]?)?token[WS]*[=:]|authorization[WS]*:|bearer[WS]+",
    r"|pass(?:word)?[WS]*[=:]|private[_ -]?key|client[_ -]?secret|session[_ -]?cookie",
    r"|postgres(?:ql)?://)"
);
const JS_WHITESPACE_CLASS: &str = r"[\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]";

static SECRET_SIGNAL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let class = JS_WHITESPACE_CLASS
        .trim_start_matches('[')
        .trim_end_matches(']');
    Regex::new(&SECRET_SIGNAL_LOWERED.replace("WS", class)).ok()
});

/// Whether `text` looks like it carries a credential. Fails closed: if the
/// pattern could not be built, every text is treated as carrying one.
#[must_use]
pub fn has_secret_signal(text: &str) -> bool {
    match SECRET_SIGNAL.as_ref() {
        Some(pattern) => pattern.is_match(&text.to_ascii_lowercase()),
        None => true,
    }
}

/// `publicErrorBody(error, { correlationId }, mint)`.
///
/// `correlation_id` is kept when it has the support-reference format;
/// otherwise `mint` supplies a fresh one.
pub fn public_error_body(
    facts: &FailureFacts<'_>,
    correlation_id: Option<&str>,
    mint: impl FnOnce() -> String,
) -> PublicErrorBody {
    let correlation_id = match correlation_id {
        Some(candidate) if is_correlation_id(candidate) => candidate.to_owned(),
        _ => mint(),
    };
    let raw = clean(facts.message, TEXT_LIMIT_UTF16);
    let code = facts.code.unwrap_or_default();
    let known = is_error_code(code);
    let error = if !raw.is_empty() && known && !has_secret_signal(&raw) {
        raw
    } else {
        GENERIC_MESSAGE.to_owned()
    };
    let provider_changed = match facts.provider_changed {
        Some(true) => ProviderChanged::Yes,
        Some(false) => ProviderChanged::No,
        None => ProviderChanged::Unknown,
    };
    let safe_state = non_empty_or(clean(facts.safe_state, TEXT_LIMIT_UTF16), || {
        if facts.provider_changed == Some(false) {
            NO_CHANGE
        } else {
            UNCONFIRMED
        }
    });
    let next_action = non_empty_or(clean(facts.next_action, TEXT_LIMIT_UTF16), || RETRY);
    PublicErrorBody {
        error,
        code: if known {
            code.to_owned()
        } else {
            GENERIC_CODE.to_owned()
        },
        correlation_id,
        provider_changed,
        safe_state,
        next_action,
    }
}

fn non_empty_or(value: String, fallback: impl FnOnce() -> &'static str) -> String {
    if value.is_empty() {
        fallback().to_owned()
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mint() -> String {
        "nvx-00000000000000ff".to_owned()
    }

    #[test]
    fn the_secret_pattern_compiles() {
        assert!(SECRET_SIGNAL.is_some());
    }

    #[test]
    fn a_known_code_with_a_clean_message_is_shown() {
        let body = public_error_body(
            &FailureFacts {
                message: Some("Asset not found"),
                code: Some("ASSET_NOT_FOUND"),
                ..FailureFacts::default()
            },
            Some("nvx-0123456789abcdef"),
            mint,
        );
        assert_eq!(body.error, "Asset not found");
        assert_eq!(body.code, "ASSET_NOT_FOUND");
        assert_eq!(body.correlation_id, "nvx-0123456789abcdef");
        assert_eq!(body.provider_changed, ProviderChanged::Unknown);
        assert_eq!(body.safe_state, UNCONFIRMED);
        assert_eq!(body.next_action, RETRY);
    }

    #[test]
    fn a_message_that_looks_like_a_credential_is_replaced() {
        for message in [
            "token = abc",
            "Bearer\u{3000}x",
            "postgresql://u@h/db",
            "PASSWORD: x",
            "ghp_123",
        ] {
            let body = public_error_body(
                &FailureFacts {
                    message: Some(message),
                    code: Some("BAD_INPUT"),
                    ..FailureFacts::default()
                },
                None,
                mint,
            );
            assert_eq!(body.error, GENERIC_MESSAGE, "{message}");
            assert_eq!(body.code, "BAD_INPUT");
        }
    }

    #[test]
    fn non_ascii_letters_do_not_fold_into_the_pattern() {
        // U+017F folds to 's' under Unicode case folding but not under the
        // reference's ECMAScript `i` flag, so this is not a credential signal.
        assert!(!has_secret_signal("pa\u{017F}\u{017F}word=1"));
        assert!(has_secret_signal("PaSsWoRd=1"));
    }

    #[test]
    fn an_unknown_code_hides_the_message() {
        let body = public_error_body(
            &FailureFacts {
                message: Some("detail"),
                code: Some("lower"),
                provider_changed: Some(false),
                ..FailureFacts::default()
            },
            Some("not-a-reference"),
            mint,
        );
        assert_eq!(body.error, GENERIC_MESSAGE);
        assert_eq!(body.code, GENERIC_CODE);
        assert_eq!(body.correlation_id, mint());
        assert_eq!(body.provider_changed, ProviderChanged::No);
        assert_eq!(body.safe_state, NO_CHANGE);
    }

    #[test]
    fn serialises_in_the_reference_field_order() {
        let body = public_error_body(&FailureFacts::default(), None, mint);
        let json = serde_json::to_string(&body).unwrap_or_default();
        assert_eq!(
            json,
            r#"{"error":"Operation could not be completed","code":"OPERATION_FAILED","correlationId":"nvx-00000000000000ff","providerChanged":"unknown","safeState":"The final provider state is not yet confirmed.","nextAction":"Retry once. If the problem remains, copy the support correlation ID."}"#
        );
    }
}
