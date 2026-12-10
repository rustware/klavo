//! YAML timestamps, the way go-yaml reads them and Go writes them back.

use regex::Regex;
use std::sync::LazyLock;

static TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})",
        r"(?:[Tt]([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[.,]([0-9]+))?(Z|[+-][0-9]{2}:[0-9]{2})",
        r"| ([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[.,]([0-9]+))?)?$"
    ))
    .unwrap()
});

/// A plain YAML scalar that go-yaml reads as a timestamp (`2001-12-14`,
/// `2001-12-14T21:59:43.10-05:00`, `2001-12-14 21:59:43.10`), written the way
/// Go's `time.MarshalText` writes it: `2001-12-14T21:59:43.1-05:00`. `None` if
/// `v` isn't one (including out-of-range dates such as `2001-13-14`).
pub(crate) fn canonical(v: &str) -> Option<String> {
    let c = TIMESTAMP.captures(v)?;
    let num = |i: usize| {
        c.get(i)
            .map(|m| m.as_str().parse::<u32>().unwrap_or(u32::MAX))
    };
    let (year, month, day) = (num(1)?, num(2)?, num(3)?);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days {
        return None;
    }
    let (time, frac, zone) = if c.get(4).is_some() {
        (
            (num(4)?, num(5)?, num(6)?),
            c.get(7),
            c.get(8).map(|m| m.as_str()),
        )
    } else if c.get(9).is_some() {
        ((num(9)?, num(10)?, num(11)?), c.get(12), None)
    } else {
        ((0, 0, 0), None, None)
    };
    let (h, m, s) = time;
    if h >= 24 || m >= 60 || s >= 60 {
        return None;
    }
    let mut out = format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}");
    if let Some(frac) = frac {
        let digits: String = frac.as_str().chars().take(9).collect();
        let digits = digits.trim_end_matches('0');
        if !digits.is_empty() {
            out.push('.');
            out.push_str(digits);
        }
    }
    match zone {
        None | Some("Z") | Some("+00:00") | Some("-00:00") => out.push('Z'),
        Some(z) => out.push_str(z),
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_go() {
        assert_eq!(
            canonical("2001-12-14").as_deref(),
            Some("2001-12-14T00:00:00Z")
        );
        assert_eq!(
            canonical("2001-12-14T21:59:43.10-05:00").as_deref(),
            Some("2001-12-14T21:59:43.1-05:00")
        );
        assert_eq!(
            canonical("2026-12-08t10:00:00+00:00").as_deref(),
            Some("2026-12-08T10:00:00Z")
        );
        assert_eq!(
            canonical("2001-12-14 21:59:43.10").as_deref(),
            Some("2001-12-14T21:59:43.1Z")
        );
        assert_eq!(
            canonical("2001-2-3").as_deref(),
            Some("2001-02-03T00:00:00Z")
        );
        assert_eq!(
            canonical("2024-02-29").as_deref(),
            Some("2024-02-29T00:00:00Z")
        );
        for not in [
            "2001-13-14",
            "2023-02-29",
            "2001-12-14T21:59:43",
            "01-12-14",
            "2001-12-14x",
        ] {
            assert_eq!(canonical(not), None, "{not}");
        }
    }
}
