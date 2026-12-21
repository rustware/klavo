//! Which values and comments sops encrypts.

use crate::sops::format::Error;
use regex::Regex;

/// The rules deciding what sops encrypts, as stored in a file's metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    pub unencrypted_suffix: Option<String>,
    pub encrypted_suffix: Option<String>,
    pub unencrypted_regex: Option<String>,
    pub encrypted_regex: Option<String>,
    pub unencrypted_comment_regex: Option<String>,
    pub encrypted_comment_regex: Option<String>,
    pub mac_only_encrypted: bool,
}

/// The `encrypted_regex` of Kubernetes Secrets: only the values under
/// `data` and `stringData` are encrypted, so tools such as Flux and KSOPS
/// can still read `apiVersion`, `kind` and `metadata`.
pub const KUBERNETES_REGEX: &str = "^(data|stringData)$";

impl Rules {
    /// What sops uses when nothing else is configured.
    pub fn sops_default() -> Rules {
        Rules {
            unencrypted_suffix: Some("_unencrypted".into()),
            ..Rules::default()
        }
    }

    /// The selectors for Kubernetes Secrets: `encrypted_regex:
    /// ^(data|stringData)$`.
    pub fn kubernetes() -> Rules {
        Rules {
            encrypted_regex: Some(KUBERNETES_REGEX.into()),
            ..Rules::default()
        }
    }

    /// Whether the selectors are exactly [`Rules::kubernetes`]'s, whatever
    /// `mac_only_encrypted` is.
    pub fn is_kubernetes(&self) -> bool {
        Rules {
            mac_only_encrypted: false,
            ..self.clone()
        } == Rules::kubernetes()
    }

    /// Whether no selector is set, so sops's default applies.
    pub fn no_selectors(&self) -> bool {
        Rules {
            mac_only_encrypted: false,
            ..self.clone()
        } == Rules::default()
    }

    /// These rules with the selectors of `selectors`, keeping
    /// `mac_only_encrypted`.
    pub fn with_selectors(&self, selectors: &Rules) -> Rules {
        Rules {
            mac_only_encrypted: self.mac_only_encrypted,
            ..selectors.clone()
        }
    }

    /// Whether a value (or, with `is_comment`, a comment) at `path` is
    /// encrypted; see [`CompiledRules::encrypted`]. Compiles the regexes on
    /// every call: [`Rules::compile`] them once to check many entries.
    #[cfg(test)]
    pub(crate) fn encrypted(
        &self,
        path: &[String],
        comments: &[Vec<String>],
        is_comment: bool,
    ) -> bool {
        self.compile().encrypted(path, comments, is_comment)
    }

    /// The rules with their regexes compiled, to check many entries.
    pub(crate) fn compile(&self) -> CompiledRules<'_> {
        CompiledRules {
            rules: self,
            unencrypted_regex: compile(&self.unencrypted_regex),
            encrypted_regex: compile(&self.encrypted_regex),
            unencrypted_comment_regex: compile(&self.unencrypted_comment_regex),
            encrypted_comment_regex: compile(&self.encrypted_comment_regex),
        }
    }

    /// Refuses rules sops refuses: more than one value selector, or a regex
    /// that doesn't compile.
    pub fn validate(&self) -> Result<(), Error> {
        let selectors = [
            &self.unencrypted_suffix,
            &self.encrypted_suffix,
            &self.unencrypted_regex,
            &self.encrypted_regex,
            &self.unencrypted_comment_regex,
            &self.encrypted_comment_regex,
        ]
        .iter()
        .filter(|s| s.is_some())
        .count();
        if selectors > 1 {
            return Err(Error::InvalidRules(
                "only one of unencrypted_suffix, encrypted_suffix, unencrypted_regex, encrypted_regex, unencrypted_comment_regex and encrypted_comment_regex can be set".into(),
            ));
        }
        for r in [
            &self.unencrypted_regex,
            &self.encrypted_regex,
            &self.unencrypted_comment_regex,
            &self.encrypted_comment_regex,
        ]
        .into_iter()
        .flatten()
        {
            Regex::new(r).map_err(|e| Error::InvalidRules(e.to_string()))?;
        }
        Ok(())
    }
}

/// [`Rules`] with their regexes compiled once. A regex that doesn't
/// compile counts as not set.
pub(crate) struct CompiledRules<'r> {
    rules: &'r Rules,
    unencrypted_regex: Option<Regex>,
    encrypted_regex: Option<Regex>,
    unencrypted_comment_regex: Option<Regex>,
    encrypted_comment_regex: Option<Regex>,
}

impl CompiledRules<'_> {
    /// Whether a value (or, with `is_comment`, a comment) at `path` is
    /// encrypted. `comments` holds, per nesting level, the comments directly
    /// above the entry being walked there (sops's comments stack); for a
    /// comment, the last one is the comment itself. Mirrors sops's
    /// `shouldBeEncrypted`: each rule set overrides the ones before it.
    pub(crate) fn encrypted(
        &self,
        path: &[String],
        comments: &[Vec<String>],
        is_comment: bool,
    ) -> bool {
        let mut encrypted = true;
        if let Some(s) = &self.rules.unencrypted_suffix
            && path.iter().any(|p| p.ends_with(s.as_str()))
        {
            encrypted = false;
        }
        if let Some(s) = &self.rules.encrypted_suffix {
            encrypted = path.iter().any(|p| p.ends_with(s.as_str()));
        }
        if let Some(r) = &self.unencrypted_regex
            && path.iter().any(|p| r.is_match(p))
        {
            encrypted = false;
        }
        if let Some(r) = &self.encrypted_regex {
            encrypted = path.iter().any(|p| r.is_match(p));
        }
        if let Some(r) = &self.unencrypted_comment_regex
            && comments.iter().flatten().any(|c| r.is_match(c))
        {
            encrypted = false;
        }
        if let Some(r) = &self.encrypted_comment_regex {
            // The comment matching the regex isn't encrypted itself: when
            // `is_comment`, the last comment of the last level is skipped.
            let last = comments.len().checked_sub(1);
            encrypted = comments.iter().enumerate().any(|(i, level)| {
                let skip = (is_comment && Some(i) == last).then(|| level.len().saturating_sub(1));
                level
                    .iter()
                    .enumerate()
                    .any(|(j, c)| Some(j) != skip && r.is_match(c))
            });
        }
        encrypted
    }
}

fn compile(r: &Option<String>) -> Option<Regex> {
    r.as_deref().and_then(|r| Regex::new(r).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    /// Whether the value at `path` is encrypted, with no comment above it.
    fn value(r: &Rules, path: &[&str]) -> bool {
        r.encrypted(&p(path), &[Vec::new()], false)
    }

    #[test]
    fn rules_suffix() {
        let r = Rules::sops_default();
        assert!(!value(&r, &["db", "user_unencrypted"]));
        assert!(!value(&r, &["cfg_unencrypted", "region"]));
        assert!(value(&r, &["db", "password"]));
    }

    #[test]
    fn rules_regex() {
        let r = Rules {
            encrypted_regex: Some("^(data|stringData)$".into()),
            ..Rules::default()
        };
        assert!(value(&r, &["stringData", "TOKEN"]));
        assert!(!value(&r, &["metadata", "name"]));
        assert!(!r.encrypted(&p(&[]), &stack(&[&[" top"]]), true));
        assert!(r.encrypted(&p(&["stringData"]), &stack(&[&[], &[" inside"]]), true));
    }

    #[test]
    fn rules_encrypted_suffix() {
        let r = Rules {
            encrypted_suffix: Some("_secret".into()),
            ..Rules::default()
        };
        assert!(value(&r, &["db_secret", "x"]));
        assert!(!value(&r, &["db", "x"]));
    }

    #[test]
    fn rules_unencrypted_regex() {
        let r = Rules {
            unencrypted_regex: Some("^public".into()),
            ..Rules::default()
        };
        assert!(!value(&r, &["public_key"]));
        assert!(value(&r, &["private_key"]));
    }

    fn stack(levels: &[&[&str]]) -> Vec<Vec<String>> {
        levels
            .iter()
            .map(|l| l.iter().map(|c| c.to_string()).collect())
            .collect()
    }

    #[test]
    fn comment_regexes_select_the_values_below_them() {
        let r = Rules {
            encrypted_comment_regex: Some("sops:enc".into()),
            ..Rules::default()
        };
        assert!(r.encrypted(&p(&["password"]), &stack(&[&[" sops:enc"]]), false));
        assert!(!r.encrypted(&p(&["user"]), &stack(&[&[]]), false));
        // The marker itself stays plain; a comment after it is encrypted.
        assert!(!r.encrypted(&p(&[]), &stack(&[&[" sops:enc"]]), true));
        assert!(r.encrypted(&p(&[]), &stack(&[&[" sops:enc", " after"]]), true));
        // A marker above a key covers everything nested under it.
        assert!(r.encrypted(&p(&["a", "b"]), &stack(&[&[" sops:enc"], &[]]), false));
        let r = Rules {
            unencrypted_comment_regex: Some("sops:plain".into()),
            ..Rules::default()
        };
        assert!(!r.encrypted(&p(&["public"]), &stack(&[&[" sops:plain"]]), false));
        assert!(!r.encrypted(&p(&[]), &stack(&[&[" sops:plain"]]), true));
        assert!(r.encrypted(&p(&["secret"]), &stack(&[&[]]), false));
    }

    #[test]
    fn compiled_rules_decide_like_the_rules() {
        let r = Rules {
            unencrypted_regex: Some("^public".into()),
            ..Rules::default()
        };
        let compiled = r.compile();
        for path in [&["public_key"][..], &["private_key"], &["a", "public"]] {
            assert_eq!(
                compiled.encrypted(&p(path), &[Vec::new()], false),
                value(&r, path),
                "{path:?}"
            );
        }
        assert!(!compiled.encrypted(&p(&["public_key"]), &[Vec::new()], false));
    }

    #[test]
    fn validate_counts_comment_regexes_as_selectors() {
        let r = Rules {
            unencrypted_suffix: Some("_u".into()),
            encrypted_comment_regex: Some("x".into()),
            ..Rules::default()
        };
        assert!(matches!(r.validate(), Err(Error::InvalidRules(_))));
    }

    #[test]
    fn validate_refuses_two_selectors() {
        let r = Rules {
            unencrypted_suffix: Some("_u".into()),
            encrypted_regex: Some("x".into()),
            ..Rules::default()
        };
        assert!(matches!(r.validate(), Err(Error::InvalidRules(_))));
        assert!(Rules::sops_default().validate().is_ok());
        let bad = Rules {
            encrypted_regex: Some("(".into()),
            ..Rules::default()
        };
        assert!(matches!(bad.validate(), Err(Error::InvalidRules(_))));
    }
}
