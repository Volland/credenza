//! ISO 8601 durations `PnYnMnWnDTnHnMnS` in node-time milliseconds, with whole-number components
//! only. A year is 365 days and a month 30 days, so bounds such as `P100Y` compare exactly with
//! durations written in days.

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// The milliseconds of an ISO 8601 duration, or `None` when it does not parse or overflows.
pub fn parse_duration_ms(s: &str) -> Option<u64> {
    let rest = s.strip_prefix('P')?;
    if rest.is_empty() || s.len() > 64 {
        return None;
    }
    let (date, time) = match rest.split_once('T') {
        Some((d, t)) if !t.is_empty() => (d, Some(t)),
        Some(_) => return None,
        None => (rest, None),
    };
    let mut total: u64 = 0;
    let mut any = false;
    for (part, units) in [
        (
            date,
            &[
                ('Y', 365 * DAY),
                ('M', 30 * DAY),
                ('W', 7 * DAY),
                ('D', DAY),
            ][..],
        ),
        (
            time.unwrap_or(""),
            &[('H', HOUR), ('M', MINUTE), ('S', SECOND)][..],
        ),
    ] {
        let mut digits = String::new();
        let mut next_unit = 0usize;
        for c in part.chars() {
            if c.is_ascii_digit() {
                digits.push(c);
                continue;
            }
            if digits.is_empty() {
                return None;
            }
            let pos = units
                .iter()
                .skip(next_unit)
                .position(|(u, _)| *u == c)?
                .checked_add(next_unit)?;
            let (_, ms) = units.get(pos)?;
            let n: u64 = digits.parse().ok()?;
            total = total.checked_add(n.checked_mul(*ms)?)?;
            digits.clear();
            next_unit = pos.checked_add(1)?;
            any = true;
        }
        if !digits.is_empty() {
            return None;
        }
    }
    any.then_some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_durations_parse() {
        assert_eq!(parse_duration_ms("PT1M"), Some(60_000));
        assert_eq!(parse_duration_ms("PT59S"), Some(59_000));
        assert_eq!(parse_duration_ms("PT1H30M"), Some(5_400_000));
        assert_eq!(parse_duration_ms("P1DT1S"), Some(86_401_000));
        assert_eq!(parse_duration_ms("P100Y"), parse_duration_ms("P36500D"));
        assert_eq!(parse_duration_ms("P2W"), Some(14 * 86_400_000));
        for bad in [
            "", "P", "PT", "1D", "P1", "PT1D", "P1H", "P1.5D", "PT-1S", "P1DT", "P1M1Y", "pt1m",
        ] {
            assert_eq!(parse_duration_ms(bad), None, "{bad}");
        }
        assert_eq!(parse_duration_ms("P99999999999999999999Y"), None);
    }
}
