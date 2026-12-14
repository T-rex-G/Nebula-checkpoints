//! Identifier formats that cross a trust boundary, from
//! `packages/contracts/src/ids.ts` (`IDS_CONTRACT_VERSION` 1).
//!
//! Each check is written without a regular-expression engine and accepts
//! exactly the strings the TypeScript pattern accepts.

/// The TypeScript module's version these checks follow.
pub const IDS_CONTRACT_VERSION: u32 = 1;

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn all_lower_hex(value: &[u8]) -> bool {
    value.iter().copied().all(is_lower_hex)
}

/// `/^[0-9a-f]{64}$/`: a lower-case SHA-256 digest.
#[must_use]
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && all_lower_hex(value.as_bytes())
}

/// `/^[0-9a-f]{40}$/`: a full Git commit identifier.
#[must_use]
pub fn is_commit_sha(value: &str) -> bool {
    value.len() == 40 && all_lower_hex(value.as_bytes())
}

/// `/^nvx-[0-9a-f]{16}$/`: the support reference a public error carries.
#[must_use]
pub fn is_correlation_id(value: &str) -> bool {
    value
        .strip_prefix("nvx-")
        .is_some_and(|rest| rest.len() == 16 && all_lower_hex(rest.as_bytes()))
}

fn is_uuid_with_versions(value: &str, versions: core::ops::RangeInclusive<u8>) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes
        .iter()
        .copied()
        .enumerate()
        .all(|(index, b)| match index {
            8 | 13 | 18 | 23 => b == b'-',
            14 => versions.contains(&b),
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => is_lower_hex(b),
        })
}

/// `RECORD_ID`: an RFC 9562 UUID of versions 1 to 8, lower case.
#[must_use]
pub fn is_record_id(value: &str) -> bool {
    is_uuid_with_versions(value, b'1'..=b'8')
}

/// `MUTATION_ID`: a UUID of versions 1 to 5, lower case.
#[must_use]
pub fn is_mutation_id(value: &str) -> bool {
    is_uuid_with_versions(value, b'1'..=b'5')
}

/// `/^[a-z][a-z0-9._-]{1,63}$/`: a governance policy's stable key.
#[must_use]
pub fn is_policy_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    match bytes.split_first() {
        Some((first, rest)) => {
            first.is_ascii_lowercase()
                && (1..=63).contains(&rest.len())
                && rest.iter().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
                })
        }
        None => false,
    }
}

/// `/^[A-Za-z0-9_.-]+$/`: one segment of a repository owner or name. As in
/// the reference, `.` and `..` match the shape and are refused by callers.
#[must_use]
pub fn is_repository_segment(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_accept_and_refuse_like_the_reference() {
        assert!(is_sha256_hex(&"a".repeat(64)));
        assert!(!is_sha256_hex(&"A".repeat(64)));
        assert!(is_commit_sha(&"0".repeat(40)));
        assert!(!is_commit_sha(&"0".repeat(41)));
        assert!(is_correlation_id("nvx-0123456789abcdef"));
        assert!(!is_correlation_id("nvx-0123456789ABCDEF"));
        assert!(is_record_id("123e4567-e89b-82d3-a456-426614174000"));
        assert!(!is_mutation_id("123e4567-e89b-82d3-a456-426614174000"));
        assert!(!is_record_id("123e4567-e89b-92d3-a456-426614174000"));
        assert!(!is_record_id("123e4567-e89b-12d3-c456-426614174000"));
        assert!(is_policy_key("a.b"));
        assert!(!is_policy_key("a"));
        assert!(!is_policy_key(&format!("a{}", "b".repeat(64))));
        assert!(is_repository_segment(".."));
        assert!(!is_repository_segment("a/b"));
        assert!(!is_repository_segment(""));
    }
}
