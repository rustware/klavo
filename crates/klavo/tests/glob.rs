use klavo::Error;
use klavo::config::{glob_to_regex, globs_overlap, path_matches};
use regex::Regex;

fn re(glob: &str) -> Regex {
    Regex::new(&glob_to_regex(glob).unwrap()).unwrap()
}

#[test]
fn exact_conversions() {
    for (glob, regex) in [
        ("secrets/**", r"^secrets[/\\].*$"),
        ("**/*.yaml", r"^(?:.*[/\\])?[^/\\]*\.yaml$"),
        (
            "deploy/prod/*.sops.yaml",
            r"^deploy[/\\]prod[/\\][^/\\]*\.sops\.yaml$",
        ),
        ("a/?.env", r"^a[/\\][^/\\]\.env$"),
        ("**", r"^.*$"),
        ("a/**/b", r"^a[/\\](?:.*[/\\])?b$"),
        ("my-app/x_y", r"^my-app[/\\]x_y$"),
    ] {
        assert_eq!(glob_to_regex(glob).unwrap(), regex, "{glob}");
    }
}

#[test]
fn matching() {
    let s = re("secrets/**");
    for p in ["secrets/a.yaml", "secrets/x/y.json", r"secrets\x\y.json"] {
        assert!(path_matches(&s, p), "{p}");
    }
    for p in ["secretsx/a", "other/secrets/a", "secrets"] {
        assert!(!path_matches(&s, p), "{p}");
    }
    let y = re("**/*.yaml");
    assert!(path_matches(&y, "a.yaml"));
    assert!(path_matches(&y, "x/y/a.yaml"));
    assert!(!path_matches(&y, "a.yml"));
    let one = re("deploy/*.yaml");
    assert!(path_matches(&one, "deploy/a.yaml"));
    assert!(!path_matches(&one, "deploy/x/a.yaml"));
}

#[test]
fn literal_metacharacters() {
    let r = re("secrets/v1.2/+prod/(eu)/*.yaml");
    assert!(path_matches(&r, "secrets/v1.2/+prod/(eu)/a.yaml"));
    assert!(!path_matches(&r, "secrets/v1x2/+prod/(eu)/a.yaml"));
    assert!(!path_matches(&r, "secrets/v1.2/prod/eu/a.yaml"));
    let dollar = re("a$b^c|d");
    assert!(path_matches(&dollar, "a$b^c|d"));
}

#[test]
fn refused() {
    for g in [
        "/abs/**", "./x", "a/../b", "a//b", "a/", "a**", "**b", "[ab]/x", "{a,b}/x", r"a\b", "",
        "a/\nb",
    ] {
        assert!(
            matches!(glob_to_regex(g), Err(Error::BadGlob { .. })),
            "{g:?}"
        );
    }
}

#[test]
fn overlap_is_exact() {
    assert!(globs_overlap("**/*.yaml", "secrets/**").unwrap());
    assert!(globs_overlap("s/?x", "s/x?").unwrap());
    assert!(!globs_overlap("a/*.yaml", "a/x/*.yaml").unwrap());
    assert!(!globs_overlap("a/?", "a/??").unwrap());
}

#[test]
fn overlap_cases() {
    for (a, b, overlap) in [
        ("a/**/b", "a/b", true),
        ("a/**", "a", false),
        ("**", "x", true),
        ("a/**/b", "a/x/y/b", true),
        ("*.yaml", "a/b.yaml", false),
        ("a/*", "a/**", true),
        ("a/?", "a/**", true),
        ("é/*", "?/x", true),
        ("a/b*", "a/c*", false),
    ] {
        assert_eq!(globs_overlap(a, b).unwrap(), overlap, "{a} {b}");
        assert_eq!(globs_overlap(b, a).unwrap(), overlap, "{b} {a}");
    }
}

#[test]
fn crafted_patterns_are_checked_quickly() {
    let q = "?".repeat(20);
    let started = std::time::Instant::now();
    assert!(!globs_overlap(&format!("x/**/*a{q}"), &format!("x/**/*b{q}")).unwrap());
    assert!(globs_overlap(&format!("x/**/*a{q}"), "x/**").unwrap());
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
}

#[test]
fn long_globs_are_refused() {
    let longest = format!("a/{}", "b".repeat(1022));
    assert!(glob_to_regex(&longest).is_ok());
    let too_long = format!("{longest}c");
    match glob_to_regex(&too_long) {
        Err(e @ Error::BadGlob { .. }) => {
            let text = e.to_string();
            assert!(text.contains("1024 characters"), "{text}");
            assert!(text.len() < 300, "{text}");
        }
        other => panic!("{other:?}"),
    }
    assert!(globs_overlap(&too_long, "a/**").is_err());
}

#[test]
fn longest_crafted_patterns_are_checked_quickly() {
    let a = format!("**/{}x", "*a".repeat(510));
    let b = format!("**/{}y", "*b".repeat(510));
    let q = format!("x/**/*a{}", "?".repeat(1017));
    for g in [&a, &b, &q] {
        assert_eq!(g.chars().count(), 1024);
    }
    let started = std::time::Instant::now();
    assert!(!globs_overlap(&a, &b).unwrap());
    assert!(globs_overlap(&a, &q).unwrap());
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_millis(500), "{took:?}");
}

/// Every path of up to `len` characters over `a`, `b` and `/`.
fn short_paths(len: usize) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut layer = vec![String::new()];
    for _ in 0..len {
        layer = layer
            .iter()
            .flat_map(|p| ['a', 'b', '/'].map(|c| format!("{p}{c}")))
            .collect();
        out.extend(layer.iter().cloned());
    }
    out
}

/// `globs_overlap` agrees with the regexes sops matches: for these short
/// globs, some short path matches both exactly when they overlap.
#[test]
fn overlap_agrees_with_regexes() {
    let globs = [
        "a", "b", "?", "*", "**", "ab", "a?", "?b", "a*", "*b", "*a*", "??", "a/b", "a/?", "?/b",
        "a/*", "*/a", "*/*", "a/**", "**/a", "**/b", "**/*", "**/?", "*/**", "?/**", "a/**/b",
        "**/a/**", "a/*/b", "*/b/*", "a?/*", "*/?b", "**/ab", "ab/**", "a/b/**", "**/b/b", "**/*b",
        "a*/**", "a/**/*", "*/**/a", "?/?", "a/a", "b/a", "b/**", "**/b/a", "a/b*", "a/?b", "b*/a",
        "**/**", "a/**/**", "**/?/b",
    ];
    let paths = short_paths(6);
    let matches: Vec<Vec<bool>> = globs
        .iter()
        .map(|g| {
            let r = re(g);
            paths.iter().map(|p| path_matches(&r, p)).collect()
        })
        .collect();
    for (i, a) in globs.iter().enumerate() {
        for (j, b) in globs.iter().enumerate() {
            let both = matches[i].iter().zip(&matches[j]).any(|(x, y)| *x && *y);
            assert_eq!(globs_overlap(a, b).unwrap(), both, "{a} {b}");
        }
    }
}
