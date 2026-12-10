use klavo::key::Salt;

const GOOD: &str = "AAECAwQFBgcICQoLDA0ODw";

#[test]
fn generated_salts_parse_and_differ() {
    let (a, b) = (Salt::generate(), Salt::generate());
    assert_eq!(a.as_str().len(), 22);
    assert_eq!(b.as_str().len(), 22);
    assert_eq!(Salt::parse(a.as_str()), Some(a.clone()));
    assert_eq!(Salt::parse(b.as_str()), Some(b.clone()));
    assert_ne!(a, b);
    assert_eq!(a.to_string(), a.as_str());
}

#[test]
fn parse_accepts_only_canonical_salts() {
    assert_eq!(Salt::parse(GOOD).unwrap().as_str(), GOOD);
    for bad in [
        "",
        &GOOD[..21],
        &format!("{GOOD}A"),
        &format!("{GOOD}=="),
        "AAECAwQFBgcICQoLDA0OD+",
        "AAECAwQFBgcICQoLDA0OD/",
        "AAECAwQFBgcICQoLDA0OD\u{e9}",
        "AAECAwQFBgcICQoLDA0ODx",
    ] {
        assert_eq!(Salt::parse(bad), None, "{bad:?}");
    }
}
