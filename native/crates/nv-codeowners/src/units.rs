//! UTF-16 code-unit operations with ECMAScript meaning.
//!
//! The reference measures, trims, splits and matches strings as JavaScript
//! does: in UTF-16 code units, with the ECMAScript whitespace and
//! line-terminator sets. Working on `u16` units here reproduces that exactly,
//! including the length bounds and the pattern pieces that count an astral
//! character as two units.

pub(crate) const SLASH: u16 = 0x2F;
pub(crate) const HASH: u16 = 0x23;
pub(crate) const BANG: u16 = 0x21;
pub(crate) const BACKSLASH: u16 = 0x5C;
pub(crate) const STAR: u16 = 0x2A;
pub(crate) const QUESTION: u16 = 0x3F;
pub(crate) const AT: u16 = 0x40;
const LINE_FEED: u16 = 0x0A;
const CARRIAGE_RETURN: u16 = 0x0D;

/// ECMAScript `WhiteSpace` and `LineTerminator`: the class `\s` and the set
/// `String.prototype.trim` removes.
pub(crate) fn is_whitespace(unit: u16) -> bool {
    matches!(
        unit,
        0x09..=0x0D
            | 0x20
            | 0xA0
            | 0x1680
            | 0x2000..=0x200A
            | 0x2028
            | 0x2029
            | 0x202F
            | 0x205F
            | 0x3000
            | 0xFEFF
    )
}

/// ECMAScript `LineTerminator`: what `.` in a regular expression without the
/// `s` flag does not match.
pub(crate) fn is_line_terminator(unit: u16) -> bool {
    matches!(unit, LINE_FEED | CARRIAGE_RETURN | 0x2028 | 0x2029)
}

/// `String.prototype.trim`.
pub(crate) fn trim(units: &[u16]) -> &[u16] {
    let start = units.iter().position(|unit| !is_whitespace(*unit));
    let end = units.iter().rposition(|unit| !is_whitespace(*unit));
    match (start, end) {
        (Some(start), Some(end)) => units.get(start..=end).unwrap_or_default(),
        _ => &[],
    }
}

/// `text.split(/\r?\n/)`.
pub(crate) fn split_lines(units: &[u16]) -> Vec<&[u16]> {
    let mut lines = Vec::new();
    let mut start = 0_usize;
    for (index, unit) in units.iter().enumerate() {
        if *unit != LINE_FEED {
            continue;
        }
        let end = match index.checked_sub(1) {
            Some(before) if before >= start && units.get(before) == Some(&CARRIAGE_RETURN) => {
                before
            }
            _ => index,
        };
        lines.push(units.get(start..end).unwrap_or_default());
        start = index.saturating_add(1);
    }
    lines.push(units.get(start..).unwrap_or_default());
    lines
}

/// `text.replace(/\s#.*$/, '')`: the text before the leftmost whitespace
/// followed by `#` whose remainder holds no line terminator (`.` cannot cross
/// one and `$` only matches at the end), or the whole text.
pub(crate) fn strip_inline_comment(units: &[u16]) -> &[u16] {
    let last_terminator = units.iter().rposition(|unit| is_line_terminator(*unit));
    for index in 0..units.len() {
        let rest_start = index.saturating_add(2);
        let clear = last_terminator.is_none_or(|last| last < rest_start);
        if clear
            && units.get(index).copied().is_some_and(is_whitespace)
            && units.get(index.saturating_add(1)) == Some(&HASH)
        {
            return units.get(..index).unwrap_or_default();
        }
    }
    units
}

/// `text.split(/\s+/)`.
pub(crate) fn split_whitespace(units: &[u16]) -> Vec<&[u16]> {
    let mut tokens = Vec::new();
    let mut start = 0_usize;
    let mut index = 0_usize;
    while index < units.len() {
        if units.get(index).copied().is_some_and(is_whitespace) {
            let mut end = index;
            while units.get(end).copied().is_some_and(is_whitespace) {
                end = end.saturating_add(1);
            }
            tokens.push(units.get(start..index).unwrap_or_default());
            start = end;
            index = end;
        } else {
            index = index.saturating_add(1);
        }
    }
    tokens.push(units.get(start..).unwrap_or_default());
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn s(units: &[u16]) -> String {
        String::from_utf16_lossy(units)
    }

    #[test]
    fn lines_split_like_javascript() {
        let text = u("a\r\r\nb\n\r\nc\r");
        let lines: Vec<String> = split_lines(&text).into_iter().map(s).collect();
        assert_eq!(lines, ["a\r", "b", "", "c\r"]);
        assert_eq!(split_lines(&u("")).len(), 1);
    }

    #[test]
    fn comments_need_whitespace_and_a_clear_remainder() {
        assert_eq!(s(strip_inline_comment(&u("a #x"))), "a");
        assert_eq!(s(strip_inline_comment(&u("a#x"))), "a#x");
        // A line terminator after the `#` stops `.*$` there, so the first `\s#` cannot match.
        assert_eq!(
            s(strip_inline_comment(&u("a #x\u{2028}y"))),
            "a #x\u{2028}y"
        );
        // ...but the line separator is itself `\s`, so `\u{2028}#z` matches there.
        assert_eq!(s(strip_inline_comment(&u("a #x\u{2028}#z"))), "a #x");
        assert_eq!(
            s(strip_inline_comment(&u("a #x\u{2028} #z"))),
            "a #x\u{2028}"
        );
    }

    #[test]
    fn whitespace_split_keeps_a_trailing_empty_token() {
        let tokens: Vec<String> = split_whitespace(&u("a \u{3000}b "))
            .into_iter()
            .map(s)
            .collect();
        assert_eq!(tokens, ["a", "b", ""]);
        assert_eq!(split_whitespace(&u("")).len(), 1);
    }
}
