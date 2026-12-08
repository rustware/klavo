//! Where a link written in `docs/<x>.md` points.

/// A link target as written in a doc.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Another doc: `x.md`, `./x.md#a`. `slug` is the file stem (`README` for the index).
    Doc {
        slug: String,
        anchor: Option<String>,
    },
    /// A heading in the same doc: `#a`.
    Anchor(String),
    /// A file in the repository outside `docs/`, as a path from the repo root.
    Repo(String),
    /// A URL that is used as is and not checked.
    External(String),
}

/// Classifies `href` as written in `docs/<x>.md`.
pub fn classify_link(href: &str) -> Target {
    let is_external = href.starts_with("//")
        || href.split_once(':').is_some_and(|(scheme, _)| {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
        });
    if is_external {
        return Target::External(href.to_string());
    }
    if let Some(anchor) = href.strip_prefix('#') {
        return Target::Anchor(anchor.to_string());
    }
    if let Some(path) = href.strip_prefix("../") {
        return Target::Repo(path.to_string());
    }
    let href = href.strip_prefix("./").unwrap_or(href);
    let (path, anchor) = match href.split_once('#') {
        Some((p, a)) => (p, Some(a.to_string())),
        None => (href, None),
    };
    match path.strip_suffix(".md") {
        Some(slug) if !slug.contains('/') => Target::Doc {
            slug: slug.to_string(),
            anchor,
        },
        _ => Target::Repo(format!("docs/{href}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(slug: &str, anchor: Option<&str>) -> Target {
        Target::Doc {
            slug: slug.into(),
            anchor: anchor.map(Into::into),
        }
    }

    #[test]
    fn classify_links() {
        assert_eq!(classify_link("run.md"), doc("run", None));
        assert_eq!(classify_link("./run.md"), doc("run", None));
        assert_eq!(
            classify_link("run.md#denied-names"),
            doc("run", Some("denied-names"))
        );
        assert_eq!(classify_link("README.md"), doc("README", None));
        assert_eq!(classify_link("#setup"), Target::Anchor("setup".into()));
        assert_eq!(
            classify_link("../SECURITY.md"),
            Target::Repo("SECURITY.md".into())
        );
        assert_eq!(
            classify_link("../crates/klavo"),
            Target::Repo("crates/klavo".into())
        );
        assert_eq!(
            classify_link("https://age-encryption.org"),
            Target::External("https://age-encryption.org".into())
        );
        assert_eq!(
            classify_link("http://localhost:3000"),
            Target::External("http://localhost:3000".into())
        );
        assert_eq!(
            classify_link("mailto:x@example.com"),
            Target::External("mailto:x@example.com".into())
        );
    }
}
