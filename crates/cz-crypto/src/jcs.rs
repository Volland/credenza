//! RFC 8785 JSON canonicalization (m0-hybrid-crypto design D4): the pinned
//! `serde_json_canonicalizer` plus the number rule it does not enforce. RFC 8785 serializes every
//! number as an IEEE-754 double, so an input number that a double cannot hold would be signed as a
//! different number than the one written. Such inputs are refused with
//! [`JcsError::NonCanonicalNumber`]: integers outside the I-JSON range ±(2^53 − 1) (RFC 7493 §2.2),
//! whether written as integer literals or as numbers RFC 8785 would print as one (`50e16`), literals
//! that overflow a double, and non-zero literals that underflow to zero.
//! Fractions with more digits than a double holds round to the nearest double, as RFC 8785 does
//! itself (its example `333333333.33333329`).
//!
//! Object keys in serde_json's reserved namespace (`$serde_json::private::`, the markers of its
//! `raw_value` and `arbitrary_precision` features) are refused with [`JcsError::InvalidJson`] at any
//! depth. With `raw_value` on anywhere in a build (`cz-ingest` turns it on, and features unify),
//! serde_json reads an object whose *first* key is `$serde_json::private::RawValue` as a raw value.
//! Canonical order sorts such a key first, so a document that parsed could fail to parse once
//! canonical. Refusing the namespace makes the result the same whichever features are on (nightly
//! fuzzing, `fuzz_targets/jcs.rs`, 2026-12-25).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::Value;

/// The prefix of serde_json's reserved object keys.
pub const SERDE_JSON_RESERVED: &str = "$serde_json::private::";

/// The largest integer magnitude I-JSON allows, 2^53 − 1.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Why a document has no canonical form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JcsError {
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("number outside IEEE-754 double precision: {0}")]
    NonCanonicalNumber(String),
}

/// The canonical bytes of a JSON document.
// @tg: implements:: [[openspec:hybrid-signatures#Known-answer vectors]] {note: "JCS, RFC 8785"}
pub fn canonicalize(json: &[u8]) -> Result<Vec<u8>, JcsError> {
    let value: Value = match serde_json::from_slice(json) {
        Ok(v) => v,
        Err(e) => {
            // serde_json refuses a number that overflows a double; report it as a number.
            first_bad_number(json)?;
            return Err(JcsError::InvalidJson(e.to_string()));
        }
    };
    first_bad_number(json)?;
    canonicalize_value(&value)
}

/// The canonical bytes of a value built in code. Integers outside ±(2^53 − 1) are refused.
pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>, JcsError> {
    check_value(value)?;
    serde_json_canonicalizer::to_vec(value).map_err(|e| JcsError::InvalidJson(e.to_string()))
}

fn check_value(v: &Value) -> Result<(), JcsError> {
    match v {
        Value::Number(n) => {
            let too_big = n.as_u64().is_some_and(|u| u > MAX_SAFE_INTEGER)
                || n.as_i64()
                    .is_some_and(|i| i.unsigned_abs() > MAX_SAFE_INTEGER);
            if too_big {
                return Err(JcsError::NonCanonicalNumber(n.to_string()));
            }
            Ok(())
        }
        Value::Array(a) => a.iter().try_for_each(check_value),
        Value::Object(m) => {
            if let Some(k) = m.keys().find(|k| k.starts_with(SERDE_JSON_RESERVED)) {
                return Err(JcsError::InvalidJson(alloc::format!(
                    "reserved serde_json key {k:?}"
                )));
            }
            m.values().try_for_each(check_value)
        }
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
    }
}

/// Scan the number literals of a document (outside strings) and refuse the first one a double
/// cannot hold.
fn first_bad_number(json: &[u8]) -> Result<(), JcsError> {
    let mut i = 0usize;
    let mut in_string = false;
    while let Some(&b) = json.get(i) {
        if in_string {
            match b {
                b'\\' => i = i.saturating_add(1),
                b'"' => in_string = false,
                _ => {}
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'"' {
            in_string = true;
            i = i.saturating_add(1);
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            while json.get(i).is_some_and(|c| {
                c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E')
            }) {
                i = i.saturating_add(1);
            }
            let token = json.get(start..i).unwrap_or_default();
            check_literal(token)?;
            continue;
        }
        i = i.saturating_add(1);
    }
    Ok(())
}

fn check_literal(token: &[u8]) -> Result<(), JcsError> {
    let text = core::str::from_utf8(token).unwrap_or_default();
    let bad = || JcsError::NonCanonicalNumber(text.to_string());
    let integer = !token.iter().any(|c| matches!(c, b'.' | b'e' | b'E'));
    if integer {
        let digits = text.trim_start_matches('-').trim_start_matches('0');
        let max = "9007199254740991";
        if digits.len() > max.len() || (digits.len() == max.len() && digits > max) {
            return Err(bad());
        }
        return Ok(());
    }
    let Ok(x) = text.parse::<f64>() else {
        return Ok(()); // not a number literal: the JSON parser reports it
    };
    if x.is_infinite() {
        return Err(bad());
    }
    let mantissa = text.split(['e', 'E']).next().unwrap_or_default();
    if x == 0.0 && mantissa.bytes().any(|c| matches!(c, b'1'..=b'9')) {
        return Err(bad());
    }
    if serialized_as_unsafe_integer(x) {
        return Err(bad());
    }
    Ok(())
}

/// Whether RFC 8785 writes `x` as an integer literal outside the I-JSON range. ECMAScript formats an
/// integral double below 10^21 without exponent, so `50e16` canonicalizes to `500000000000000000`;
/// refusing such values whatever their notation keeps every output of [`canonicalize`] acceptable
/// to it again (fuzz target `jcs`).
#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)] // |x| < 10^21 fits i128
fn serialized_as_unsafe_integer(x: f64) -> bool {
    let m = x.abs();
    m > MAX_SAFE_INTEGER as f64 && m < 1e21 && (m as i128) as f64 == m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jcs_number_boundaries() {
        for ok in [
            "9007199254740991",
            "-9007199254740991",
            "1e308",
            "5e-324",
            "0.0",
            "-0",
            "1.5e3",
            "9007199254740991.0",
            "1e21",
        ] {
            assert!(canonicalize(ok.as_bytes()).is_ok(), "{ok}");
        }
        for bad in [
            "9007199254740992",
            "-9007199254740993",
            "12345678901234567890",
            "1e400",
            "-1e400",
            "1e-400",
            "50e16",
            "9007199254740992.0",
            "-9.007199254740992e15",
            "9.99999999999999e20",
        ] {
            assert!(
                matches!(
                    canonicalize(bad.as_bytes()),
                    Err(JcsError::NonCanonicalNumber(_))
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            canonicalize(b"{\"a\":"),
            Err(JcsError::InvalidJson(_))
        ));
        // A number inside a string is text, not a number.
        assert_eq!(
            canonicalize(br#"{"n":"99999999999999999999"}"#).unwrap(),
            br#"{"n":"99999999999999999999"}"#
        );
        assert!(matches!(
            canonicalize_value(&serde_json::json!({ "n": 9_007_199_254_740_992u64 })),
            Err(JcsError::NonCanonicalNumber(_))
        ));
    }
}
