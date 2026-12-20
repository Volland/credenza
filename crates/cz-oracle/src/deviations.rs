//! Accepted differences between Rust and the Lean model, each with an expiry date.

use serde::Deserialize;
use std::path::Path;

/// One entry of `lean/oracle/deviations.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deviation {
    pub case: String,
    pub reason: String,
    /// `(year, month, day)`.
    pub expires: (u16, u8, u8),
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    deviation: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    case: String,
    reason: String,
    expires: toml::value::Datetime,
}

/// Parse a deviations file. Every entry needs a case, a reason and a date.
pub fn parse(text: &str) -> Result<Vec<Deviation>, String> {
    let f: File = toml::from_str(text).map_err(|e| format!("deviations: {e}"))?;
    f.deviation
        .into_iter()
        .map(|e| match e.expires.date {
            Some(d) => Ok(Deviation {
                case: e.case,
                reason: e.reason,
                expires: (d.year, d.month, d.day),
            }),
            None => Err(format!("deviation `{}`: `expires` must be a date", e.case)),
        })
        .collect()
}

pub fn load(path: &Path) -> Result<Vec<Deviation>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&text)
}

/// The run's date. Injected so a test can fix it; CI uses [`SystemClock`] (UTC today).
pub trait OracleClock {
    fn today(&self) -> (u16, u8, u8);
}

/// UTC today from the system clock.
pub struct SystemClock;

impl OracleClock for SystemClock {
    fn today(&self) -> (u16, u8, u8) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        civil_from_days(i64::try_from(secs / 86_400).unwrap_or(0))
    }
}

/// A fixed date.
pub struct FixedClock(pub (u16, u8, u8));

impl OracleClock for FixedClock {
    fn today(&self) -> (u16, u8, u8) {
        self.0
    }
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (u16, u8, u8) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        u16::try_from(y).unwrap_or(0),
        u8::try_from(m).unwrap_or(0),
        u8::try_from(d).unwrap_or(0),
    )
}

/// Report every deviation; fail naming each entry whose expiry is before the run's date.
// @tg: implements:: [[openspec:differential-oracle#Deviations expire]]
pub fn check(devs: &[Deviation], clock: &dyn OracleClock) -> Result<Vec<String>, String> {
    let today = clock.today();
    let report: Vec<String> = devs
        .iter()
        .map(|d| {
            format!(
                "deviation {} (expires {:04}-{:02}-{:02}): {}",
                d.case, d.expires.0, d.expires.1, d.expires.2, d.reason
            )
        })
        .collect();
    let expired: Vec<&Deviation> = devs.iter().filter(|d| d.expires < today).collect();
    if expired.is_empty() {
        Ok(report)
    } else {
        Err(expired
            .iter()
            .map(|d| {
                format!(
                    "expired deviation: {} (expired {:04}-{:02}-{:02}, run date {:04}-{:02}-{:02})",
                    d.case, d.expires.0, d.expires.1, d.expires.2, today.0, today.1, today.2
                )
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_807), (2026, 12, 20));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn expiry_is_strictly_after() {
        let d =
            parse("[[deviation]]\ncase = \"x\"\nreason = \"r\"\nexpires = 2026-12-20\n").unwrap();
        assert!(check(&d, &FixedClock((2026, 12, 20))).is_ok());
        assert!(check(&d, &FixedClock((2026, 12, 21))).is_err());
    }
}
