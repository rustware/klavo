//! `--kubernetes`: groups whose rules encrypt only `data` and `stringData`.

mod common;

use common::people::{People, group};
use common::secrets::decrypt;
use klavo::Error;
use klavo::ops;
use klavo::sops::format::{Rules, SopsFile};
use zeroize::Zeroizing;

const SECRET: &str = "apiVersion: v1\nkind: Secret\nmetadata:\n    name: app\n    namespace: web\ntype: Opaque\nstringData:\n    password: hunter2\n";

fn team() -> People {
    People::new(vec![group("deploy", &["deploy/**"], &["ana", "ben"])])
}

fn rules_of(p: &People, group: &str) -> Rules {
    p.sops_yaml().group_rules(group).unwrap().clone()
}

/// The values of `path` as stored: plain or `ENC[…]`.
fn stored(p: &People, path: &str, key: &str) -> String {
    let file = SopsFile::parse(klavo::sops::format::Format::Yaml, &p.read(path)).unwrap();
    let klavo::sops::format::Node::Map(top) = &file.tree else {
        panic!("not a map")
    };
    top.iter()
        .find_map(|e| match e {
            klavo::sops::format::Entry::Pair(k, v) if k == key => Some(format!("{v:?}")),
            _ => None,
        })
        .unwrap_or_default()
}

#[test]
fn the_kubernetes_rules() {
    let k = Rules::kubernetes();
    assert_eq!(k.encrypted_regex.as_deref(), Some("^(data|stringData)$"));
    assert!(k.is_kubernetes());
    assert!(
        Rules {
            mac_only_encrypted: true,
            ..Rules::kubernetes()
        }
        .is_kubernetes()
    );
    assert!(!Rules::sops_default().is_kubernetes());
    assert!(Rules::default().no_selectors());
    let mac = Rules {
        mac_only_encrypted: true,
        ..Rules::sops_default()
    };
    assert_eq!(
        mac.with_selectors(&Rules::kubernetes()),
        Rules {
            mac_only_encrypted: true,
            ..Rules::kubernetes()
        }
    );
}

#[test]
fn group_add_with_kubernetes_writes_the_rule() {
    let p = team();
    let done = p
        .as_(1, |ctx| {
            ops::group_add(ctx, "k8s", &["k8s/**".into()], &[], true, true)
        })
        .unwrap();
    assert!(
        done.summary
            .contains("encrypting only `data` and `stringData`"),
        "{}",
        done.summary
    );
    assert!(rules_of(&p, "k8s").is_kubernetes());
    assert!(
        p.read(".sops.yaml")
            .contains("    encrypted_regex: \"^(data|stringData)$\"\n"),
        "{}",
        p.read(".sops.yaml")
    );
    // Other groups keep theirs, and the next change keeps it.
    assert_eq!(rules_of(&p, "deploy"), Rules::default());
    p.as_(1, |ctx| ops::revoke(ctx, "ben", &["deploy".into()], true))
        .unwrap();
    assert!(rules_of(&p, "k8s").is_kubernetes());
    let st = p.as_(1, ops::status).unwrap();
    assert_eq!(st.kubernetes, ["k8s"]);
}

#[test]
fn group_edit_switches_the_rules_both_ways() {
    let p = team();
    let edit = |on: Option<bool>, globs: &[&str]| {
        let globs: Vec<String> = globs.iter().map(|g| g.to_string()).collect();
        p.as_(1, |ctx| ops::group_edit(ctx, "deploy", &globs, on, true))
    };
    let err = edit(Some(false), &[]).unwrap_err();
    assert!(matches!(err, Error::NotKubernetes { .. }), "{err}");
    let done = edit(Some(true), &[]).unwrap();
    assert_eq!(
        done.summary,
        "deploy now encrypts only `data` and `stringData`; run `klavo sync` to re-encrypt its files that way"
    );
    assert!(rules_of(&p, "deploy").is_kubernetes());
    let err = edit(Some(true), &[]).unwrap_err();
    assert!(matches!(err, Error::AlreadyKubernetes { .. }), "{err}");
    // New paths keep the rules.
    let done = edit(None, &["deploy/**", "k8s/**"]).unwrap();
    assert_eq!(done.summary, "deploy now covers deploy/**, k8s/**");
    let cfg = p.sops_yaml();
    assert!(
        cfg.rule_for("k8s/a.yaml")
            .unwrap()
            .unwrap()
            .rules
            .is_kubernetes()
    );
    edit(Some(false), &[]).unwrap();
    assert_eq!(rules_of(&p, "deploy"), Rules::default());
    let err = p
        .as_(1, |ctx| ops::group_edit(ctx, "nope", &[], Some(true), true))
        .unwrap_err();
    assert!(matches!(err, Error::UnknownGroup { .. }), "{err}");
}

/// A Secret encrypted whole, then the group switched to `--kubernetes`:
/// sync re-encrypts it with `apiVersion`, `kind` and `metadata` in plain
/// text and `stringData` encrypted.
#[test]
fn sync_moves_a_secret_to_the_kubernetes_rules() {
    let p = team();
    p.put(
        "deploy/app.yaml",
        SECRET,
        &Rules::sops_default(),
        &["ana", "ben"],
    );
    p.commit("secret");
    assert!(stored(&p, "deploy/app.yaml", "kind").contains("ENC["));
    p.as_(1, |ctx| {
        ops::group_edit(ctx, "deploy", &[], Some(true), false)
    })
    .unwrap();
    let plan = p.as_(1, |ctx| ops::plan(ctx, false)).unwrap();
    assert!(plan.blocked.is_empty(), "{:?}", plan.blocked);
    assert_eq!(plan.files.len(), 1, "{:?}", plan.files);
    assert!(plan.files[0].rules_change.is_some());
    p.as_(1, |ctx| ops::apply(ctx, &plan, false, false))
        .unwrap();
    assert_eq!(
        stored(&p, "deploy/app.yaml", "kind"),
        format!(
            "{:?}",
            klavo::sops::format::Node::Scalar(klavo::sops::format::Scalar::Str("Secret".into()))
        )
    );
    assert!(!stored(&p, "deploy/app.yaml", "metadata").contains("ENC["));
    assert!(stored(&p, "deploy/app.yaml", "stringData").contains("ENC["));
    assert!(!p.read("deploy/app.yaml").contains("hunter2"));
    let plain = decrypt(&p.repo.path().join("deploy/app.yaml"), &p.ben);
    assert!(plain.contains("password: hunter2"), "{plain}");
    assert!(plain.contains("namespace: web"), "{plain}");
}

/// Only a Secret's own fields may become plain text: anything else, and
/// any comment, still stops the sync.
#[test]
fn sync_still_refuses_to_expose_other_values() {
    for (src, why) in [
        (
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n    name: app\ndata:\n    a: b\n",
            "`apiVersion`",
        ),
        (
            "apiVersion: v1\nkind: Secret\nmetadata:\n    name: app\npassword: hunter2\nstringData:\n    a: b\n",
            "`password`",
        ),
        (
            "apiVersion: v1\nkind: Secret\nmetadata:\n    # the old one was s3cret\n    name: app\nstringData:\n    a: b\n",
            "comment",
        ),
    ] {
        let p = team();
        p.put("deploy/app.yaml", src, &Rules::sops_default(), &["ana"]);
        p.commit("secret");
        p.as_(1, |ctx| {
            ops::group_edit(ctx, "deploy", &[], Some(true), false)
        })
        .unwrap();
        let plan = p.as_(1, |ctx| ops::plan(ctx, false)).unwrap();
        assert_eq!(plan.blocked.len(), 1, "{src}: {:?}", plan);
        let (path, reason) = &plan.blocked[0];
        assert_eq!(path, "deploy/app.yaml");
        assert!(reason.contains(why), "{src}: {reason}");
        assert!(!reason.contains("hunter2") && !reason.contains("s3cret"));
    }
}

fn set(p: &People, path: &str, name: &str) -> Result<Option<String>, Error> {
    p.as_(1, |ctx| {
        ops::set(ctx, path, name, Zeroizing::new("v".into()))
    })
    .map(|out| out.kubernetes_hint)
}

#[test]
fn saving_a_secret_encrypted_whole_suggests_kubernetes() {
    let p = team();
    p.put(
        "deploy/app.yaml",
        SECRET,
        &Rules::sops_default(),
        &["ana", "ben"],
    );
    p.put(
        "deploy/plain.yaml",
        "a: b\n",
        &Rules::sops_default(),
        &["ana", "ben"],
    );
    p.commit("files");
    assert_eq!(
        set(&p, "deploy/app.yaml", "token").unwrap().as_deref(),
        Some("deploy")
    );
    assert_eq!(set(&p, "deploy/plain.yaml", "token").unwrap(), None);
    let text = klavo::cli::render::kubernetes_hint(Some("deploy"));
    assert!(
        text.contains("`klavo group edit deploy --kubernetes`"),
        "{text}"
    );
    assert_eq!(klavo::cli::render::kubernetes_hint(None), "");

    // `edit` says the same.
    let editing = p.as_(1, |ctx| ops::open(ctx, "deploy/new.yaml")).unwrap();
    let out = p.as_(1, |ctx| ops::save(ctx, &editing, SECRET)).unwrap();
    match out {
        ops::SaveOutcome::Created {
            kubernetes_hint, ..
        } => assert_eq!(kubernetes_hint.as_deref(), Some("deploy")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn set_in_a_kubernetes_group_writes_secrets_only() {
    let p = team();
    p.as_(1, |ctx| {
        ops::group_edit(ctx, "deploy", &[], Some(true), false)
    })
    .unwrap();
    p.put(
        "deploy/app.yaml",
        SECRET,
        &Rules::kubernetes(),
        &["ana", "ben"],
    );
    p.commit("secret");
    assert_eq!(set(&p, "deploy/app.yaml", "token").unwrap(), None);
    let plain = decrypt(&p.repo.path().join("deploy/app.yaml"), &p.ana);
    assert!(plain.contains("    token: v"), "{plain}");
    let err = set(&p, "deploy/new.yaml", "token").unwrap_err().to_string();
    assert!(err.contains("only `data` and `stringData`"), "{err}");
    assert!(err.contains("`klavo edit deploy/new.yaml`"), "{err}");
}
