//! UTC timestamps as written in did:webvh logs: RFC 3339 / ISO 8601 with an explicit `Z` or
//! `+00:00` zone (spec "Read (Resolve)": values without a zone, or with another zone, are refused).

use alloc::format;
use alloc::string::String;

/// A UTC instant: seconds since the Unix epoch and a sub-second part. Ordered by time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    secs: i64,
    nanos: u32,
}

const NANOS_PER_SEC: u32 = 1_000_000_000;

impl Timestamp {
    /// The instant `secs` seconds after the Unix epoch.
    pub const fn from_unix_secs(secs: i64) -> Self {
        Self { secs, nanos: 0 }
    }

    /// The instant `secs` seconds and `nanos` nanoseconds after the epoch; `None` if
    /// `nanos` is not below one second.
    pub const fn from_unix(secs: i64, nanos: u32) -> Option<Self> {
        if nanos < NANOS_PER_SEC {
            Some(Self { secs, nanos })
        } else {
            None
        }
    }

    /// Whole seconds since the epoch (floor).
    pub const fn unix_secs(&self) -> i64 {
        self.secs
    }

    /// The sub-second part, in nanoseconds.
    pub const fn subsec_nanos(&self) -> u32 {
        self.nanos
    }

    /// Milliseconds since the epoch (floor), saturating.
    pub fn unix_millis(&self) -> i64 {
        self.secs
            .saturating_mul(1000)
            .saturating_add(i64::from(self.nanos / 1_000_000))
    }

    /// `self` moved by `secs` seconds, saturating.
    pub const fn saturating_add_secs(self, secs: i64) -> Self {
        Self {
            secs: self.secs.saturating_add(secs),
            nanos: self.nanos,
        }
    }

    /// Read `YYYY-MM-DDTHH:MM:SS[.fraction](Z|+00:00)` for years 0000–9999. Anything else, such as
    /// a missing or non-UTC zone, a lowercase `t`/`z`, or an out-of-range field, is `None`.
    pub fn from_rfc3339(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        let num = |from: usize, len: usize| -> Option<u32> {
            let digits = b.get(from..from.checked_add(len)?)?;
            digits.iter().try_fold(0u32, |acc, &d| {
                d.is_ascii_digit().then(|| acc * 10 + u32::from(d - b'0'))
            })
        };
        let sep = |at: usize, c: u8| b.get(at) == Some(&c);
        if !(sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':')) {
            return None;
        }
        let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
        let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
        if !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }
        let mut at = 19usize;
        let mut nanos = 0u32;
        if sep(at, b'.') {
            at += 1;
            let start = at;
            let mut scale = NANOS_PER_SEC;
            while let Some(d) = b.get(at).filter(|d| d.is_ascii_digit()) {
                scale /= 10;
                nanos = nanos.saturating_add(u32::from(d - b'0').saturating_mul(scale));
                at += 1;
            }
            if at == start {
                return None;
            }
        }
        match b.get(at..)? {
            b"Z" | b"+00:00" => {}
            _ => return None,
        }
        let days = days_from_civil(i64::from(year), month, day);
        let secs =
            days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
        Some(Self { secs, nanos })
    }

    /// `YYYY-MM-DDTHH:MM:SSZ`, with a fraction only when it is non-zero.
    pub fn to_rfc3339(&self) -> String {
        let days = self.secs.div_euclid(86_400);
        let rem = self.secs.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        let base = format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        );
        if self.nanos == 0 {
            format!("{base}Z")
        } else {
            let frac = format!("{:09}", self.nanos);
            format!("{base}.{}Z", frac.trim_end_matches('0'))
        }
    }
}

fn is_leap(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant, `days_from_civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (H. Hinnant, `civil_from_days`).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_round_trip_and_refusals() {
        let t = Timestamp::from_rfc3339("2000-01-01T00:00:00Z").unwrap();
        assert_eq!(t.unix_secs(), 946_684_800);
        assert_eq!(t.to_rfc3339(), "2000-01-01T00:00:00Z");
        let t = Timestamp::from_rfc3339("2024-02-29T23:59:59.250+00:00").unwrap();
        assert_eq!(t.subsec_nanos(), 250_000_000);
        assert_eq!(t.to_rfc3339(), "2024-02-29T23:59:59.25Z");
        assert_eq!(
            Timestamp::from_rfc3339("1969-12-31T23:59:59Z")
                .unwrap()
                .unix_secs(),
            -1
        );
        assert_eq!(
            Timestamp::from_rfc3339("9999-01-01T00:00:00Z")
                .unwrap()
                .to_rfc3339(),
            "9999-01-01T00:00:00Z"
        );
        for bad in [
            "2000-01-01T00:00:00",
            "2000-01-01T00:00:00+01:00",
            "2000-01-01T00:00:00-00:00",
            "2000-01-01t00:00:00Z",
            "2000-01-01T00:00:00z",
            "2023-02-29T00:00:00Z",
            "2000-13-01T00:00:00Z",
            "2000-01-01T24:00:00Z",
            "2000-01-01T00:00:60Z",
            "2000-01-01T00:00:00.Z",
            "2000-01-01T00:00:00ZZ",
            "+2000-01-01T00:00:00Z",
            "",
        ] {
            assert_eq!(Timestamp::from_rfc3339(bad), None, "{bad}");
        }
    }
}
