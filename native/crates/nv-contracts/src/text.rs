//! JavaScript string semantics the ported contracts depend on.
//!
//! The TypeScript reference trims with `String.prototype.trim` and bounds text
//! with `String.prototype.slice`, which count UTF-16 code units. Rust's
//! `str::trim` uses a different whitespace set (it removes U+0085 and keeps
//! U+FEFF), so the exact ECMAScript set is written out here.

/// ECMAScript `WhiteSpace` and `LineTerminator` (ECMA-262 §12.2, §12.3) as of
/// Unicode 15: TAB, VT, FF, SP, NBSP, ZWNBSP and the `Zs` category, plus LF,
/// CR, LS and PS. This is the set `String.prototype.trim` and the regular
/// expression class `\s` use.
#[must_use]
pub fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'
            | '\u{000A}'
            | '\u{000B}'
            | '\u{000C}'
            | '\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// `String.prototype.trim`.
#[must_use]
pub fn js_trim(value: &str) -> &str {
    value.trim_matches(is_js_whitespace)
}

/// The longest prefix of `value` that is at most `max_units` UTF-16 code units
/// long and ends on a character boundary.
///
/// This equals `value.slice(0, max_units)` except when that slice would end
/// between the two halves of a surrogate pair: JavaScript then keeps a lone
/// high surrogate, which a Rust string cannot hold, and this keeps neither
/// half. The differential harness records that case as a named divergence.
#[must_use]
pub fn truncate_utf16(value: &str, max_units: usize) -> &str {
    let mut units: usize = 0;
    for (index, c) in value.char_indices() {
        let next = units.saturating_add(c.len_utf16());
        if next > max_units {
            return value.get(..index).unwrap_or_default();
        }
        units = next;
    }
    value
}

/// `String(value || '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max)`:
/// the `clean` helper of `packages/contracts/src/api-envelope.ts`.
#[must_use]
pub fn clean(value: Option<&str>, max_units: usize) -> String {
    let replaced: String = value
        .unwrap_or_default()
        .chars()
        .map(|c| {
            if c <= '\u{001F}' || c == '\u{007F}' {
                ' '
            } else {
                c
            }
        })
        .collect();
    truncate_utf16(js_trim(&replaced), max_units).to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_matches_ecmascript_not_rust() {
        assert_eq!(js_trim("\u{FEFF} a \u{3000}"), "a");
        // U+0085 (NEL) is White_Space in Unicode but not whitespace in JavaScript.
        assert_eq!(js_trim("\u{0085}a\u{0085}"), "\u{0085}a\u{0085}");
        assert_eq!(js_trim("\u{180E}a"), "\u{180E}a");
    }

    #[test]
    fn truncation_counts_utf16_units() {
        assert_eq!(truncate_utf16("abc", 2), "ab");
        // U+1F600 takes two units: a limit of 3 keeps "a" and the emoji, 2 keeps only "a".
        assert_eq!(truncate_utf16("a\u{1F600}b", 3), "a\u{1F600}");
        assert_eq!(truncate_utf16("a\u{1F600}b", 2), "a");
        assert_eq!(truncate_utf16("é", 0), "");
    }

    #[test]
    fn clean_replaces_controls_then_trims_then_bounds() {
        assert_eq!(clean(Some("\u{0000}x\u{007F}y\n"), 300), "x y");
        assert_eq!(clean(None, 300), "");
        assert_eq!(clean(Some("  abcdef  "), 3), "abc");
    }
}
