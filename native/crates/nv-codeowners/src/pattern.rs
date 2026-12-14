//! A CODEOWNERS pattern as a matcher: `patternRegex` of the reference.
//!
//! The reference builds a JavaScript regular expression and runs it with a
//! backtracking engine, so a pattern of many `*` against a long path takes
//! time exponential in the number of stars. A general regular-expression
//! engine is no better at the other extreme: a pattern like `**a` followed by
//! sixty `?` has a deterministic automaton with 2^60 states. The expressions
//! `patternRegex` builds use only six pieces, so here the pattern becomes a
//! row of those pieces and is matched by simulating every position of the row
//! at once, sixty-four positions to a machine word: time proportional to the
//! path's length times the pattern's length over 64, whatever the pattern.
//!
//! The pieces, over UTF-16 units as JavaScript sees a string:
//!
//! | piece        | reference       | matches                                   |
//! |--------------|-----------------|-------------------------------------------|
//! | `Literal(u)` | escaped char    | the unit `u`                              |
//! | `Any`        | `[^/]`          | one unit that is not `/`                  |
//! | `AnyStar`    | `[^/]*`         | any run of units that are not `/`         |
//! | `DotStar`    | `.*`            | any run of units that are not line ends   |
//! | directories  | `(?:.*/)?`      | nothing, or a run ending in `/`           |
//! | rest         | `(?:/.*)?`      | nothing, or `/` and a run                 |
//!
//! `^` and `$` hold for the whole row: a match consumes the whole path.

use crate::units::{BACKSLASH, QUESTION, SLASH, STAR, is_line_terminator};

const WORD_BITS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Literal(u16),
    Any,
    AnyStar,
    DotStar,
    /// The way into an optional group of two pieces: consumes nothing, and
    /// moves both to the group's first piece and past the group. The way past
    /// must leave from here, not from the group's `.*`, which may already
    /// have consumed units by the time it would be taken.
    Entry,
}

/// One position of the row. `optional` marks the members of an optional
/// group (its entry included), which a matching path need not contain.
#[derive(Debug, Clone, Copy)]
struct Piece {
    kind: Kind,
    optional: bool,
}

/// From an entry, past the two pieces of its group.
const SKIP: u32 = 3;
/// The bits of a word that an entry's move past its group carries into the
/// next word.
const PAST_CARRY: u32 = 64 - SKIP;

/// The row being built, with the simplifications that keep every chain of
/// empty moves short: `.*.*` is `.*`, and `(?:.*/)?(?:.*/)?` is
/// `(?:.*/)?` (a run ending in `/`, then another, is one run ending in `/`,
/// since `/` is not a line end).
#[derive(Debug, Default)]
struct Row {
    pieces: Vec<Piece>,
    ends_with_directories: bool,
}

impl Row {
    fn push(&mut self, kind: Kind) {
        let repeats = kind == Kind::DotStar
            && self
                .pieces
                .last()
                .is_some_and(|last| last.kind == Kind::DotStar && !last.optional);
        if !repeats {
            self.pieces.push(Piece {
                kind,
                optional: false,
            });
        }
        self.ends_with_directories = false;
    }

    fn group(&mut self, first: Kind, second: Kind) {
        for kind in [Kind::Entry, first, second] {
            self.pieces.push(Piece {
                kind,
                optional: true,
            });
        }
    }

    /// `(?:.*/)?`.
    fn directories(&mut self) {
        if !self.ends_with_directories {
            self.group(Kind::DotStar, Kind::Literal(SLASH));
            self.ends_with_directories = true;
        }
    }

    /// `(?:/.*)?`, only ever last.
    fn rest(&mut self) {
        self.group(Kind::Literal(SLASH), Kind::DotStar);
        self.ends_with_directories = false;
    }
}

/// A rule's compiled pattern: one bit mask per piece kind over positions
/// `0..k`, with position `k` (one past the last piece) the accepting state.
#[derive(Debug, Clone)]
pub(crate) struct Matcher {
    words: usize,
    accept: usize,
    /// The distinct literal units, sorted; `literal_masks` holds one mask of
    /// `words` words per unit, in the same order: the positions it matches.
    literal_units: Vec<u16>,
    literal_masks: Vec<u64>,
    any: Vec<u64>,
    any_star: Vec<u64>,
    dot_star: Vec<u64>,
    entry: Vec<u64>,
    /// Units a matching path must contain, sorted and unique.
    required: Vec<u16>,
    /// The fewest units a matching path can have.
    shortest: usize,
}

fn set_bit(words: &mut [u64], position: usize) {
    if let Some(word) = words.get_mut(position / WORD_BITS) {
        *word |= 1_u64 << (position % WORD_BITS);
    }
}

fn has_bit(words: &[u64], position: usize) -> bool {
    words
        .get(position / WORD_BITS)
        .is_some_and(|word| word & (1_u64 << (position % WORD_BITS)) != 0)
}

impl Matcher {
    fn from_row(row: &Row) -> Self {
        let accept = row.pieces.len();
        let words = accept.saturating_add(1).div_ceil(WORD_BITS);
        let mut matcher = Self {
            words,
            accept,
            literal_units: Vec::new(),
            literal_masks: Vec::new(),
            any: vec![0; words],
            any_star: vec![0; words],
            dot_star: vec![0; words],
            entry: vec![0; words],
            required: Vec::new(),
            shortest: 0,
        };
        for (position, piece) in row.pieces.iter().enumerate() {
            match piece.kind {
                Kind::Literal(unit) => {
                    matcher.literal_units.push(unit);
                    if !piece.optional {
                        matcher.required.push(unit);
                    }
                }
                Kind::Any => set_bit(&mut matcher.any, position),
                Kind::AnyStar => set_bit(&mut matcher.any_star, position),
                Kind::DotStar => set_bit(&mut matcher.dot_star, position),
                Kind::Entry => set_bit(&mut matcher.entry, position),
            }
            if !piece.optional && matches!(piece.kind, Kind::Literal(_) | Kind::Any) {
                matcher.shortest = matcher.shortest.saturating_add(1);
            }
        }
        matcher.literal_units.sort_unstable();
        matcher.literal_units.dedup();
        matcher.literal_masks = vec![0; matcher.literal_units.len().saturating_mul(words)];
        for (position, piece) in row.pieces.iter().enumerate() {
            if let Kind::Literal(unit) = piece.kind
                && let Ok(slot) = matcher.literal_units.binary_search(&unit)
                && let Some(mask) = matcher.literal_masks.chunks_exact_mut(words).nth(slot)
            {
                set_bit(mask, position);
            }
        }
        matcher.required.sort_unstable();
        matcher.required.dedup();
        matcher
    }

    /// Machine words one step of the simulation touches: the cost unit of
    /// [`crate::evaluation_cost`].
    pub(crate) fn words(&self) -> usize {
        self.words
    }

    /// Every empty move, repeated until nothing changes: a star or an entry
    /// to the next position, an entry past its group. The row's
    /// simplifications keep the repetitions to a handful.
    fn close(&self, state: &mut [u64]) {
        loop {
            let mut changed = false;
            let mut carry_next = 0_u64;
            let mut carry_past = 0_u64;
            for ((word, any_star), (dot_star, entry)) in state
                .iter_mut()
                .zip(&self.any_star)
                .zip(self.dot_star.iter().zip(&self.entry))
            {
                let current = *word;
                let onward = current & (any_star | dot_star | entry);
                let past = current & entry;
                let next = current | (onward << 1) | carry_next | (past << SKIP) | carry_past;
                carry_next = onward >> (WORD_BITS - 1);
                carry_past = past >> PAST_CARRY;
                changed |= next != current;
                *word = next;
            }
            if !changed {
                break;
            }
        }
    }

    /// Whether the path matches. `present` is the path's units, sorted and
    /// unique, so a rule that needs a unit the path lacks costs nothing.
    pub(crate) fn is_match(&self, path: &[u16], present: &[u16]) -> bool {
        if path.len() < self.shortest
            || !self
                .required
                .iter()
                .all(|unit| present.binary_search(unit).is_ok())
        {
            return false;
        }
        let mut state = vec![0_u64; self.words];
        let mut next = vec![0_u64; self.words];
        let mut single = vec![0_u64; self.words];
        set_bit(&mut state, 0);
        self.close(&mut state);
        for &unit in path {
            let not_slash = unit != SLASH;
            for (out, any) in single.iter_mut().zip(&self.any) {
                *out = if not_slash { *any } else { 0 };
            }
            if let Ok(slot) = self.literal_units.binary_search(&unit)
                && let Some(mask) = self.literal_masks.chunks_exact(self.words).nth(slot)
            {
                for (out, bits) in single.iter_mut().zip(mask) {
                    *out |= bits;
                }
            }
            let stays_dot = !is_line_terminator(unit);
            let mut carry = 0_u64;
            let mut alive = false;
            for ((out, (current, single)), (any_star, dot_star)) in next
                .iter_mut()
                .zip(state.iter().zip(&single))
                .zip(self.any_star.iter().zip(&self.dot_star))
            {
                let moves = current & single;
                let mut stays = 0_u64;
                if not_slash {
                    stays |= current & any_star;
                }
                if stays_dot {
                    stays |= current & dot_star;
                }
                *out = (moves << 1) | carry | stays;
                carry = moves >> (WORD_BITS - 1);
                alive |= *out != 0;
            }
            if !alive {
                return false;
            }
            self.close(&mut next);
            std::mem::swap(&mut state, &mut next);
        }
        has_bit(&state, self.accept)
    }
}

/// Whether the pattern ends in `/*` (the reference's
/// `/(^|\/)\*$/.test(pattern) && pattern !== '*'`).
fn is_shallow(pattern: &[u16]) -> bool {
    match pattern {
        [.., before, last] => *last == STAR && *before == SLASH,
        _ => false,
    }
}

/// `patternRegex(raw)`: `None` where the reference returns `null`.
pub(crate) fn compile(raw: &[u16]) -> Option<Matcher> {
    let mut pattern = raw;
    let mut anchored = false;
    if let Some((&SLASH, rest)) = pattern.split_first() {
        anchored = true;
        pattern = rest;
    }
    let directory = pattern.last() == Some(&SLASH);
    if directory {
        pattern = pattern.split_last().map_or(pattern, |(_, rest)| rest);
    }
    let mut row = Row::default();
    if pattern.is_empty() {
        if !(directory || anchored) {
            return None;
        }
        row.push(Kind::DotStar);
        return Some(Matcher::from_row(&row));
    }
    if pattern.contains(&SLASH) {
        anchored = true;
    }
    let shallow = !directory && is_shallow(pattern);
    if !anchored {
        row.directories();
    }
    let mut index = 0_usize;
    while let Some(&unit) = pattern.get(index) {
        let next = pattern.get(index.saturating_add(1)).copied();
        match unit {
            STAR if next == Some(STAR) => {
                let before = index == 0
                    || index.checked_sub(1).and_then(|before| pattern.get(before)) == Some(&SLASH);
                let after = pattern.get(index.saturating_add(2)) == Some(&SLASH);
                if before && after {
                    row.directories();
                    index = index.saturating_add(3);
                } else {
                    row.push(Kind::DotStar);
                    index = index.saturating_add(2);
                }
                continue;
            }
            STAR => row.push(Kind::AnyStar),
            QUESTION => row.push(Kind::Any),
            BACKSLASH if next.is_some() => {
                if let Some(escaped) = next {
                    row.push(Kind::Literal(escaped));
                }
                index = index.saturating_add(1);
            }
            _ => row.push(Kind::Literal(unit)),
        }
        index = index.saturating_add(1);
    }
    if directory {
        row.push(Kind::Literal(SLASH));
        row.push(Kind::DotStar);
    } else if !shallow {
        row.rest();
    }
    Some(Matcher::from_row(&row))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, path: &str) -> bool {
        let pattern: Vec<u16> = pattern.encode_utf16().collect();
        let path: Vec<u16> = path.encode_utf16().collect();
        let mut present = path.clone();
        present.sort_unstable();
        present.dedup();
        compile(&pattern).is_some_and(|matcher| matcher.is_match(&path, &present))
    }

    #[test]
    fn documented_forms() {
        assert!(matches("*.js", "src/deep/app.js"));
        assert!(matches("/build/logs/", "build/logs/today.log"));
        assert!(!matches("/build/logs/", "x/build/logs/today.log"));
        assert!(matches("docs/*", "docs/a.md"));
        assert!(!matches("docs/*", "docs/b/c.md"));
        assert!(matches("docs/**", "docs/b/c.md"));
        assert!(matches("**/logs", "a/b/logs"));
        assert!(matches("**/logs", "logs/x"));
        assert!(matches("apps/", "lib/apps/x.rb"));
        assert!(matches("**/**/x", "a/b/x"));
        assert!(matches("**/**/x", "x"));
        // The way past `(?:.*/)?` leaves before its `.*` consumes anything.
        assert!(!matches("?.md", "ab.md"));
        assert!(!matches("a/**/b", "a/qb"));
        assert!(matches("a/**/b", "a/q/b"));
    }

    #[test]
    fn question_mark_is_one_utf16_unit() {
        // U+1F600 is two units: one `?` does not cover it, two do.
        assert!(!matches("a?b", "a\u{1F600}b"));
        assert!(matches("a??b", "a\u{1F600}b"));
        assert!(matches("a?b", "a\u{E9}b"));
    }

    #[test]
    fn dot_star_does_not_cross_line_terminators() {
        assert!(matches("/", "a/b"));
        assert!(!matches("/", "a\nb"));
        assert!(!matches("/", "a\u{2029}b"));
        // `[^/]*` does cross them.
        assert!(matches("/a*", "ab\nc"));
        // `.*[^/]*` is not `.*`: the second can take a line end.
        assert!(matches("/a***", "ab\n"));
        assert!(!matches("/a**", "ab\n"));
    }

    #[test]
    fn unanchored_empty_pattern_is_no_rule() {
        assert!(compile(&[]).is_none());
    }

    #[test]
    fn hostile_patterns_match_in_linear_time() {
        let stars = format!("*{}b", "a*".repeat(255));
        let questions = format!("**a{}z", "?".repeat(60));
        let path = "a".repeat(1024);
        let started = std::time::Instant::now();
        assert!(!matches(&stars, &path));
        assert!(matches(&questions, &format!("{path}z")));
        assert!(!matches(&questions, &format!("a{}z", "b".repeat(59))));
        assert!(matches(&questions, &format!("{path}{}z", "b".repeat(60))));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn rows_stay_simplified() {
        let mut row = Row::default();
        row.directories();
        row.directories();
        row.push(Kind::DotStar);
        row.push(Kind::DotStar);
        assert_eq!(row.pieces.len(), 4);
        let pattern: Vec<u16> = "**/**/**/****x".encode_utf16().collect();
        assert!(compile(&pattern).is_some_and(|matcher| matcher.accept == 8));
    }
}
