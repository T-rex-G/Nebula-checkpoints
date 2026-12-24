//! Instants as RFC 3339 text, read and written with no clock: the times an
//! observation holds, a site's view says, and an approval states.
//! `nv_github::codec` has its own for what GitHub writes; the dependency
//! policy keeps that crate and this one apart.

use crate::session::Instant;

fn number(part: Option<&str>) -> Option<i64> {
    let part = part?;
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm), checked.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let shifted = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = shifted.checked_div_euclid(400)?;
    let year_of_era = shifted.checked_sub(era.checked_mul(400)?)?;
    let day_of_year = month
        .checked_add(9)?
        .checked_rem(12)?
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.checked_div(4)?)?
        .checked_sub(year_of_era.checked_div(100)?)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

/// `at` as the store's views write a time, UTC and to the second. A part of a
/// second counts as a whole one: a time to wait for is never written early.
#[must_use]
pub fn rfc3339_text(at: Instant) -> Option<String> {
    let seconds = at
        .micros()
        .checked_add(999_999)?
        .checked_div_euclid(1_000_000)?;
    let days = seconds.checked_div_euclid(86_400)?;
    let rest = seconds.checked_rem_euclid(86_400)?;
    let started = |year: i64, month: i64| {
        days_from_civil(year, month, 1).is_some_and(|first_day| first_day <= days)
    };
    // From a year that cannot be past the one it is in, to one that cannot be before it.
    let year = (days.checked_div(366)?.checked_add(1970)?
        ..=days.checked_div(365)?.checked_add(1970)?)
        .take_while(|year| started(*year, 1))
        .last()?;
    let month = (1..=12).take_while(|month| started(year, *month)).last()?;
    let day = days
        .checked_sub(days_from_civil(year, month, 1)?)?
        .checked_add(1)?;
    let (hour, minute) = (
        rest.checked_div(3_600)?,
        rest.checked_div(60)?.checked_rem(60)?,
    );
    let second = rest.checked_rem(60)?;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Microseconds since the Unix epoch of an RFC 3339 instant, read strictly:
/// `YYYY-MM-DDTHH:MM:SS`, a fraction of 1 to 9 digits or none, then `Z` or
/// `+HH:MM` / `-HH:MM`. `None` for any other text, or a date or time that
/// does not exist (a 60th second is taken, as RFC 3339 allows).
#[must_use]
pub fn rfc3339_micros(text: &str) -> Option<i64> {
    let at = |index: usize| text.as_bytes().get(index).copied();
    let shaped = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
        .iter()
        .all(|&(index, byte)| at(index) == Some(byte));
    if !shaped {
        return None;
    }
    let field = |from: usize, to: usize| number(text.get(from..to));
    let (year, month, day) = (field(0, 4)?, field(5, 7)?, field(8, 10)?);
    let (hour, minute, second) = (field(11, 13)?, field(14, 16)?, field(17, 19)?);
    let rest = text.get(19..)?;
    let (fraction, zone) = match rest.strip_prefix('.') {
        Some(tail) => {
            let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
            if !(1..=9).contains(&digits) {
                return None;
            }
            tail.split_at_checked(digits)?
        }
        None => ("", rest),
    };
    let offset_minutes = match zone.as_bytes() {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (hours, minutes) = (number(zone.get(1..3))?, number(zone.get(4..6))?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let magnitude = hours.checked_mul(60)?.checked_add(minutes)?;
            if *sign == b'-' {
                magnitude.checked_neg()?
            } else {
                magnitude
            }
        }
        _ => return None,
    };
    let leap =
        year.checked_rem(4)? == 0 && (year.checked_rem(100)? != 0 || year.checked_rem(400)? == 0);
    let month_days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return None,
    };
    if !(1..=month_days).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let micros = format!("{fraction:0<6}").get(..6)?.parse::<i64>().ok()?;
    days_from_civil(year, month, day)?
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?
        .checked_sub(offset_minutes.checked_mul(60)?)?
        .checked_mul(1_000_000)?
        .checked_add(micros)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_it_is_read() {
        for text in [
            "1970-01-01T00:00:00Z",
            "1972-02-29T12:00:59Z",
            "1999-12-31T23:59:59Z",
            "2000-02-29T00:00:00Z",
            "2026-12-31T23:59:59Z",
            "2027-01-01T00:00:00Z",
            "2027-03-01T01:02:03Z",
            "2100-02-28T23:59:59Z",
            "2400-02-29T00:00:00Z",
        ] {
            let at = rfc3339_micros(text).map(Instant::from_micros);
            assert_eq!(at.and_then(rfc3339_text).as_deref(), Some(text));
        }
        assert_eq!(
            rfc3339_text(Instant::from_micros(1)).as_deref(),
            Some("1970-01-01T00:00:01Z"),
            "never earlier than it is"
        );
    }
}
