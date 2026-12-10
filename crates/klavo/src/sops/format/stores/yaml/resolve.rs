//! What go-yaml v3 reads a plain (unquoted, untagged) scalar as.

use regex::Regex;
use std::sync::LazyLock;

/// The value go-yaml (and so sops) reads from a plain scalar.
#[derive(Debug, PartialEq)]
pub(super) enum Plain {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// A timestamp, as Go writes it back (see [`crate::sops::format::timestamp::canonical`]).
    Time(String),
    Str,
    /// An integer between `i64::MAX` and `u64::MAX`: sops refuses it.
    TooBig,
}

static FLOAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$").unwrap());

/// go-yaml v3's `resolve` for an untagged plain scalar.
pub(super) fn resolve(v: &str) -> Plain {
    match v {
        "" | "~" | "null" | "Null" | "NULL" => return Plain::Null,
        "true" | "True" | "TRUE" => return Plain::Bool(true),
        "false" | "False" | "FALSE" => return Plain::Bool(false),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Plain::Float(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return Plain::Float(f64::NEG_INFINITY),
        ".nan" | ".NaN" | ".NAN" => return Plain::Float(f64::NAN),
        _ => {}
    }
    match v.as_bytes()[0] {
        b'.' => match finite_float(v) {
            Some(f) => Plain::Float(f),
            None => Plain::Str,
        },
        b'0'..=b'9' | b'+' | b'-' => {
            if let Some(t) = crate::sops::format::timestamp::canonical(v) {
                return Plain::Time(t);
            }
            let plain = v.replace('_', "");
            match go_int(&plain) {
                Some(GoInt::I64(i)) => Plain::Int(i),
                Some(GoInt::U64) => Plain::TooBig,
                None => match FLOAT
                    .is_match(&plain)
                    .then(|| finite_float(&plain))
                    .flatten()
                {
                    Some(f) => Plain::Float(f),
                    None => Plain::Str,
                },
            }
        }
        _ => Plain::Str,
    }
}

/// Go's `ParseFloat`, which fails (and go-yaml keeps a string) on overflow.
fn finite_float(v: &str) -> Option<f64> {
    v.parse::<f64>().ok().filter(|f| f.is_finite())
}

enum GoInt {
    I64(i64),
    /// Fits `u64` but not `i64` (Go's `ParseUint` succeeds).
    U64,
}

/// Go's `strconv.ParseInt(v, 0, 64)`, then `ParseUint(v, 0, 64)`: an optional
/// sign, then decimal, `0x`, `0o`, `0b` (any case) or a leading-zero octal.
fn go_int(v: &str) -> Option<GoInt> {
    let (sign, body) = match v.as_bytes().first() {
        Some(b'+') => (Some(false), &v[1..]),
        Some(b'-') => (Some(true), &v[1..]),
        _ => (None, v),
    };
    let lower = body.to_ascii_lowercase();
    let (radix, digits) = if let Some(d) = lower.strip_prefix("0x") {
        (16, d)
    } else if let Some(d) = lower.strip_prefix("0o") {
        (8, d)
    } else if let Some(d) = lower.strip_prefix("0b") {
        (2, d)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, &lower[1..])
    } else {
        (10, lower.as_str())
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let magnitude = u128::from_str_radix(digits, radix).ok()?;
    match sign {
        Some(true) if magnitude <= 1 << 63 => {
            Some(GoInt::I64((magnitude as i128).wrapping_neg() as i64))
        }
        _ if magnitude <= i64::MAX as u128 => Some(GoInt::I64(magnitude as i64)),
        None if magnitude <= u64::MAX as u128 => Some(GoInt::U64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_go_yaml() {
        assert_eq!(resolve("017"), Plain::Int(15));
        assert_eq!(resolve("-0x1F"), Plain::Int(-31));
        assert_eq!(resolve("0B11"), Plain::Int(3));
        assert_eq!(resolve("1_000"), Plain::Int(1000));
        assert_eq!(resolve("-9223372036854775808"), Plain::Int(i64::MIN));
        assert_eq!(resolve("9223372036854775808"), Plain::TooBig);
        assert_eq!(
            resolve("-9223372036854775809"),
            Plain::Float(-9223372036854775809.0)
        );
        assert_eq!(
            resolve("18446744073709551616"),
            Plain::Float(18446744073709551616.0)
        );
        assert_eq!(resolve("0x1FFFFFFFFFFFFFFFF"), Plain::Str);
        assert_eq!(resolve("08"), Plain::Float(8.0));
        assert_eq!(resolve("1e400"), Plain::Str);
        assert_eq!(resolve(".5"), Plain::Float(0.5));
        assert_eq!(resolve("1:20"), Plain::Str);
        assert_eq!(resolve("yes"), Plain::Str);
        assert_eq!(resolve("-"), Plain::Str);
        assert_eq!(
            resolve("2001-12-14"),
            Plain::Time("2001-12-14T00:00:00Z".into())
        );
    }
}
