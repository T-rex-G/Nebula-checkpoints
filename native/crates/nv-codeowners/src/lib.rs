//! Who owns a path, by a repository's CODEOWNERS file.
//!
//! A native port of `packages/contracts/src/codeowners.ts`, the reference the
//! differential harness compares it with. It reads, matches and serializes
//! exactly as the reference does, measuring and matching text in UTF-16 code
//! units as JavaScript does, with two deliberate differences:
//!
//! - matching takes time proportional to the path's length times the
//!   pattern's length over 64 for any pattern the file can hold, where the
//!   reference's backtracking expressions can take seconds on a 26-character
//!   pattern ([`evaluation_cost`] bounds the work before it starts);
//! - `revive` refuses, with an error, a wire rule whose pattern is longer than
//!   any `parse` can produce, where the reference compiles it whatever its size.
//!
//! The crate reads nothing and writes nothing: it is given text and paths and
//! returns owners.

mod owner;
mod pattern;
mod units;

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::owner::is_owner;
use crate::pattern::{Matcher, compile};
use crate::units::{
    BACKSLASH, BANG, HASH, SLASH, split_lines, split_whitespace, strip_inline_comment, trim,
};

/// The reference's `CODEOWNERS_CONTRACT_VERSION`.
pub const CODEOWNERS_CONTRACT_VERSION: u32 = 1;
/// Where GitHub looks for the file, in the order it looks.
pub const LOCATIONS: [&str; 3] = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"];
/// The most rules a file or a wire list yields; later lines are not read.
pub const MAX_RULES: usize = 2000;
/// The longest pattern, in UTF-16 units, a rule may have.
pub const MAX_PATTERN_UNITS: usize = 512;
/// The most owners `parse` keeps for one rule.
pub const MAX_OWNERS_PER_RULE: usize = 20;

const OPEN_BRACKET: u16 = 0x5B;
const CLOSE_BRACKET: u16 = 0x5D;

/// Why a file or a wire list could not be turned into rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeownersError {
    /// A wire rule's pattern is longer than [`MAX_PATTERN_UNITS`].
    PatternTooLong,
    /// Text that is not whole UTF-16 where whole text was expected.
    Unrepresentable,
}

impl fmt::Display for CodeownersError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::PatternTooLong => "a CODEOWNERS pattern is longer than 512 UTF-16 units",
            Self::Unrepresentable => "CODEOWNERS text is not representable",
        })
    }
}

impl std::error::Error for CodeownersError {}

/// One line of the file: its pattern as written, its owners, and its matcher.
#[derive(Debug, Clone)]
pub struct Rule {
    pattern: String,
    owners: Vec<String>,
    matcher: Matcher,
}

impl Rule {
    /// The pattern as the file wrote it.
    #[must_use]
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// The owners, in the file's order.
    #[must_use]
    pub fn owners(&self) -> &[String] {
        &self.owners
    }
}

/// A rule as it crosses the wire: the pattern and its owners, never a matcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedRule {
    pub pattern: String,
    pub owners: Vec<String>,
}

fn text(units: &[u16]) -> Result<String, CodeownersError> {
    String::from_utf16(units).map_err(|_| CodeownersError::Unrepresentable)
}

/// `pattern.replace(/^\\#/, '#')`: an escaped `#` starts a pattern.
fn unescape_hash(pattern: &[u16]) -> &[u16] {
    match pattern {
        [BACKSLASH, HASH, ..] => pattern.get(1..).unwrap_or_default(),
        _ => pattern,
    }
}

/// The file's text into ordered rules. Bounded: at most [`MAX_RULES`] rules,
/// each pattern at most [`MAX_PATTERN_UNITS`] units.
///
/// # Errors
///
/// [`CodeownersError::Unrepresentable`] if a pattern or owner is not whole
/// UTF-16, which text that arrived as `&str` never is.
pub fn parse(source: &str) -> Result<Vec<Rule>, CodeownersError> {
    let all: Vec<u16> = source.encode_utf16().collect();
    let mut rules = Vec::new();
    for line in split_lines(&all) {
        if rules.len() >= MAX_RULES {
            break;
        }
        let trimmed = trim(line);
        if trimmed.is_empty() || trimmed.first() == Some(&HASH) {
            continue;
        }
        let tokens = split_whitespace(strip_inline_comment(trimmed));
        let Some((pattern, rest)) = tokens.split_first() else {
            continue;
        };
        if pattern.is_empty()
            || pattern.first() == Some(&BANG)
            || pattern.contains(&OPEN_BRACKET)
            || pattern.contains(&CLOSE_BRACKET)
            || pattern.len() > MAX_PATTERN_UNITS
        {
            continue;
        }
        let Some(matcher) = compile(unescape_hash(pattern)) else {
            continue;
        };
        let owners = rest
            .iter()
            .filter(|owner| is_owner(owner))
            .take(MAX_OWNERS_PER_RULE)
            .map(|owner| text(owner))
            .collect::<Result<Vec<_>, _>>()?;
        rules.push(Rule {
            pattern: text(pattern)?,
            owners,
            matcher,
        });
    }
    Ok(rules)
}

/// The owners of one path: those of the last rule that matches it, or none.
#[must_use]
pub fn owners_of(rules: &[Rule], path: &str) -> Vec<String> {
    let units: Vec<u16> = path.encode_utf16().collect();
    let start = units.iter().position(|unit| *unit != SLASH);
    let Some(target) = start.and_then(|start| units.get(start..)) else {
        return Vec::new();
    };
    let mut present = target.to_vec();
    present.sort_unstable();
    present.dedup();
    rules
        .iter()
        .rev()
        .find(|rule| rule.matcher.is_match(target, &present))
        .map_or_default(|rule| rule.owners.clone())
}

/// Rules as they cross the wire.
#[must_use]
pub fn serialize(rules: &[Rule]) -> Vec<SerializedRule> {
    rules
        .iter()
        .map(|rule| SerializedRule {
            pattern: rule.pattern.clone(),
            owners: rule.owners.clone(),
        })
        .collect()
}

/// Wire rules back into rules: the first [`MAX_RULES`] entries; an entry
/// that is not an object with a string pattern, or whose pattern yields no
/// matcher, is skipped; owners that are not strings naming an owner are
/// dropped. Anything that is not a list yields no rules.
///
/// # Errors
///
/// [`CodeownersError::PatternTooLong`] for a pattern longer than any `parse`
/// can produce.
pub fn revive(list: &Value) -> Result<Vec<Rule>, CodeownersError> {
    let Some(entries) = list.as_array() else {
        return Ok(Vec::new());
    };
    let mut rules = Vec::new();
    for entry in entries.iter().take(MAX_RULES) {
        let Some(object) = entry.as_object() else {
            continue;
        };
        let Some(pattern) = object.get("pattern").and_then(Value::as_str) else {
            continue;
        };
        let units: Vec<u16> = pattern.encode_utf16().collect();
        if units.len() > MAX_PATTERN_UNITS {
            return Err(CodeownersError::PatternTooLong);
        }
        let Some(matcher) = compile(unescape_hash(&units)) else {
            continue;
        };
        let owners = object
            .get("owners")
            .and_then(Value::as_array)
            .map_or_default(|owners| {
                owners
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|owner| is_owner(&owner.encode_utf16().collect::<Vec<_>>()))
                    .map(str::to_owned)
                    .collect()
            });
        rules.push(Rule {
            pattern: pattern.to_owned(),
            owners,
            matcher,
        });
    }
    Ok(rules)
}

/// An upper bound on the work of answering `paths` with `rules`: machine-word
/// steps of the simulation if no rule were skipped early. A caller that must
/// bound its work refuses a request above its budget before matching.
#[must_use]
pub fn evaluation_cost<'a>(rules: &[Rule], paths: impl IntoIterator<Item = &'a str>) -> u64 {
    let words: u64 = rules
        .iter()
        .map(|rule| u64::try_from(rule.matcher.words()).unwrap_or(u64::MAX))
        .fold(0, u64::saturating_add);
    let units: u64 = paths
        .into_iter()
        .map(|path| u64::try_from(path.encode_utf16().count()).unwrap_or(u64::MAX))
        .fold(0, u64::saturating_add);
    words.saturating_mul(units)
}
