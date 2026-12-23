//! Punycode encoding (RFC 3492), for the A-labels of internationalized domain names.

use alloc::string::String;

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

fn digit(d: u32) -> char {
    let b = u8::try_from(d).unwrap_or(0);
    if d < 26 {
        char::from(b'a' + b)
    } else {
        char::from(b'0' + b.saturating_sub(26))
    }
}

fn adapt(delta: u32, numpoints: u32, first: bool) -> u32 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / numpoints.max(1);
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (BASE - TMIN + 1) * delta / (delta + SKEW)
}

/// The Punycode of a label (without the `xn--` prefix); `None` on overflow.
pub fn punycode_encode(input: &[char]) -> Option<String> {
    let mut out: String = input.iter().filter(|c| c.is_ascii()).collect();
    let basic = u32::try_from(out.len()).ok()?;
    let total = u32::try_from(input.len()).ok()?;
    if basic > 0 {
        out.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut h = basic;
    while h < total {
        let m = input
            .iter()
            .map(|&c| u32::from(c))
            .filter(|&c| c >= n)
            .min()?;
        delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
        n = m;
        for &c in input {
            let c = u32::from(c);
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, h + 1, h == basic);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn enc(s: &str) -> String {
        punycode_encode(&s.chars().collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn rfc3492_and_spec_labels() {
        assert_eq!(enc("bücher"), "bcher-kva");
        assert_eq!(enc("faß"), "fa-hia");
        assert_eq!(enc("jp納豆"), "jp-cd2fp15c");
        assert_eq!(enc("例"), "fsq");
        assert_eq!(enc("ü"), "tda");
        // RFC 3492 7.1 (L): Japanese
        assert_eq!(enc("3年B組金八先生"), "3B-ww4c5e180e575a65lsy2b");
    }
}
