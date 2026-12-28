//! Whose word on a build is taken, and for how long (NX-9, ADR-127).
//!
//! An operator names the keys that may speak for a repository: each from when
//! until when, and since when it is taken back, where it was. What counts is
//! when the service received what a key signed, by the service's own clock. The
//! time that a statement gives for itself is its signer's word: it has to lie in
//! the key's time as well, and extends nothing. So one that is dated back after
//! a theft is worth nothing, and one that came long before the theft stays.

/// When a key may speak, in microseconds since the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Term {
    pub from: i64,
    /// The first moment at which it may not any more.
    pub until: i64,
    /// Since when it is taken back.
    pub revoked_since: Option<i64>,
}

/// What a signature by a key is worth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Worth {
    Counts,
    /// The key is taken back as of before that.
    TakenBack,
    /// The key may not speak at that time.
    OutOfTerm,
}

impl Term {
    /// What is worth that comes at this moment.
    #[must_use]
    pub fn at(&self, moment: i64) -> Worth {
        if self.revoked_since.is_some_and(|since| since <= moment) {
            Worth::TakenBack
        } else if (self.from..self.until).contains(&moment) {
            Worth::Counts
        } else {
            Worth::OutOfTerm
        }
    }

    /// The same of what was received at one moment and says that it is of another.
    #[must_use]
    pub fn of(&self, received_at: i64, observed_at: i64) -> Worth {
        match self.at(received_at) {
            Worth::Counts => self.at(observed_at),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Term, Worth};

    const TERM: Term = Term {
        from: 100,
        until: 200,
        revoked_since: None,
    };
    const STOLEN: Term = Term {
        revoked_since: Some(150),
        ..TERM
    };

    #[test]
    fn a_key_speaks_from_its_first_moment_and_not_at_its_last() {
        for (moment, worth) in [
            (99, Worth::OutOfTerm),
            (100, Worth::Counts),
            (199, Worth::Counts),
            (200, Worth::OutOfTerm),
        ] {
            assert_eq!(TERM.at(moment), worth, "{moment}");
        }
    }

    /// What was received before the theft stays, whatever is known of it since;
    /// and nothing that came after it counts, however early it says it is of.
    #[test]
    fn nothing_received_since_a_key_was_taken_back_counts_however_it_is_dated() {
        for (received, observed, worth) in [
            (149, 120, Worth::Counts),
            (150, 120, Worth::TakenBack),
            (190, 101, Worth::TakenBack),
            // The statement says of itself that it is of after the theft.
            (149, 150, Worth::TakenBack),
        ] {
            let of = STOLEN.of(received, observed);
            assert_eq!(of, worth, "{received} {observed}");
        }
        // Past its end as well: that it was taken back is what is told.
        assert_eq!(STOLEN.of(250, 120), Worth::TakenBack);
        // Taken back as of before it ever spoke, nothing of it counts.
        let never = Term {
            revoked_since: Some(0),
            ..TERM
        };
        assert_eq!(never.of(120, 120), Worth::TakenBack);
    }

    #[test]
    fn what_a_statement_says_of_its_own_time_extends_nothing() {
        for (received, observed) in [(250, 150), (150, 99), (150, 250), (99, 150)] {
            let worth = TERM.of(received, observed);
            assert_eq!(worth, Worth::OutOfTerm, "{received} {observed}");
        }
    }
}
