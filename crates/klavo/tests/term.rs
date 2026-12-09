use klavo::suggest::closest;
use klavo::term::{clean, clean_line};
use std::borrow::Cow;

#[test]
fn clean_escapes_controls() {
    assert_eq!(
        clean("a\x1b[31mb\u{202e}c\nd"),
        "a\\u{1B}[31mb\\u{202E}c\nd"
    );
    assert!(matches!(clean("plain"), Cow::Borrowed("plain")));
}

#[test]
fn clean_keeps_tab_and_escapes_del_and_c1() {
    assert_eq!(
        clean("a\tb\x7fc\u{85}d\u{2066}"),
        "a\tb\\u{7F}c\\u{85}d\\u{2066}"
    );
}

#[test]
fn closest_suggests() {
    assert_eq!(closest("stagin", ["staging", "prod"]), Some("staging"));
    assert_eq!(closest("x", ["staging"]), None);
    assert_eq!(closest("prdo", ["prod", "dev"]), Some("prod"));
}

#[test]
fn closest_ties_go_to_first() {
    assert_eq!(closest("abcd", ["abce", "abcf"]), Some("abce"));
}

#[test]
fn clean_line_also_escapes_newline_and_tab() {
    assert_eq!(clean_line("a\nb\tc\x1b"), "a\\u{A}b\\u{9}c\\u{1B}");
    assert!(matches!(clean_line("plain"), Cow::Borrowed("plain")));
}
