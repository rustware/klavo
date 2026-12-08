use klavo::Error;
use klavo::config::{glob_to_regex, path_matches, sample_path};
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
fn samples() {
    assert_eq!(sample_path("secrets/**/*.yaml"), "secrets/w.yaml");
    assert_eq!(sample_path("secrets/**"), "secrets/w");
    assert_eq!(sample_path("a/?.env"), "a/w.env");
}
