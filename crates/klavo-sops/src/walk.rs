//! Encrypting and decrypting every value of a tree, and the MAC, as sops does.

use crate::cipher::{aad, decrypt_value, encrypt_value, is_enc};
use crate::tree::{Comment, Entry, Node, Scalar};
use crate::{DataKey, Error, Rules};
use regex::Regex;
use sha2::{Digest, Sha512};

/// What sops hashes first when `mac_only_encrypted` is set, so a MAC in that
/// mode never equals one over the same values without it (sops's
/// `MACOnlyEncryptedInitialization`).
const MAC_ONLY_ENCRYPTED_SEED: [u8; 32] = [
    0x8a, 0x3f, 0xd2, 0xad, 0x54, 0xce, 0x66, 0x52, 0x7b, 0x10, 0x34, 0xf3, 0xd1, 0x47, 0xbe, 0x0b,
    0x0b, 0x97, 0x5b, 0x3b, 0xf4, 0x4f, 0x72, 0xc6, 0xfd, 0xad, 0xec, 0x81, 0x76, 0xf2, 0x7d, 0x69,
];

fn new_mac(rules: &Rules) -> Sha512 {
    let mut mac = Sha512::new();
    if rules.mac_only_encrypted {
        mac.update(MAC_ONLY_ENCRYPTED_SEED);
    }
    mac
}

/// Encrypts every value and comment `rules` select, in place. Returns the
/// MAC (uppercase hex SHA-512 of the plaintext values).
pub fn encrypt_tree(tree: &mut Node, rules: &Rules, key: &DataKey) -> Result<String, Error> {
    let mut mac = new_mac(rules);
    let unencrypted_comment = rules
        .unencrypted_comment_regex
        .as_deref()
        .and_then(|r| Regex::new(r).ok());
    walk(
        tree,
        &mut Vec::new(),
        &mut Vec::new(),
        &mut mac,
        &mut |leaf, path, comments| match leaf {
            Leaf::Scalar(scalar) => {
                let encrypted = rules.encrypted(path, comments, false);
                let bytes = scalar.sops_bytes();
                let hash = encrypted || !rules.mac_only_encrypted;
                if encrypted && !bytes.is_empty() {
                    *scalar =
                        Scalar::Str(encrypt_value(key, &bytes, &aad(path), scalar.type_tag()));
                }
                Ok(hash.then_some(bytes))
            }
            Leaf::Comment(c) => {
                if rules.encrypted(path, comments, true) {
                    c.text = encrypt_value(key, c.text.as_bytes(), &aad(path), "comment");
                    // sops refuses this too: the encrypted comment would read
                    // as an unencrypted one and its values would never decrypt.
                    if unencrypted_comment
                        .as_ref()
                        .is_some_and(|r| r.is_match(&c.text))
                    {
                        return Err(Error::InvalidRules(
                            "an encrypted comment matches unencrypted_comment_regex; make the regex unable to match `ENC[...]`".into(),
                        ));
                    }
                }
                Ok(None)
            }
        },
    )?;
    Ok(hex_upper(&mac.finalize()))
}

/// Decrypts every encrypted value and comment, in place. Returns the MAC
/// computed over the decrypted values, for the caller to compare with the
/// stored one. A value the rules say is encrypted but isn't is refused. A
/// comment that doesn't decrypt is kept as it is, as sops does: comments
/// aren't covered by the MAC.
pub fn decrypt_tree(tree: &mut Node, rules: &Rules, key: &DataKey) -> Result<String, Error> {
    let mut mac = new_mac(rules);
    walk(
        tree,
        &mut Vec::new(),
        &mut Vec::new(),
        &mut mac,
        &mut |leaf, path, comments| match leaf {
            Leaf::Scalar(scalar) => {
                let encrypted = rules.encrypted(path, comments, false);
                if encrypted {
                    match scalar {
                        Scalar::Str(s) if is_enc(s) => {
                            let (plain, ty) = decrypt_value(key, s, &aad(path))?;
                            *scalar = typed(&plain, &ty).ok_or_else(|| Error::Decrypt {
                                path: path.join("."),
                            })?;
                        }
                        Scalar::Str(s) if s.is_empty() => {}
                        Scalar::Null => {}
                        _ => {
                            return Err(Error::Decrypt {
                                path: path.join("."),
                            });
                        }
                    }
                }
                let hash = encrypted || !rules.mac_only_encrypted;
                Ok(hash.then(|| scalar.sops_bytes()))
            }
            Leaf::Comment(c) => {
                if rules.encrypted(path, comments, true) {
                    if let Ok((plain, _)) = decrypt_value(key, &c.text, &aad(path)) {
                        if let Ok(plain) = String::from_utf8(plain.to_vec()) {
                            // Like sops, a decrypted comment is no longer
                            // inline: it moves above its entry.
                            *c = Comment {
                                text: plain,
                                inline: false,
                            };
                        }
                    }
                }
                Ok(None)
            }
        },
    )?;
    Ok(hex_upper(&mac.finalize()))
}

/// Returns the bytes to hash for a leaf, if any. Gets the leaf, its path,
/// and the comments stack (see [`Rules::encrypted`]).
type Visitor<'v> =
    dyn FnMut(Leaf<'_>, &[String], &[Vec<String>]) -> Result<Option<Vec<u8>>, Error> + 'v;

enum Leaf<'a> {
    Scalar(&'a mut Scalar),
    Comment(&'a mut Comment),
}

/// Visits leaves in sops's order (`walkBranch`/`walkSlice`): file order, except
/// that an inline comment comes before the entry it follows, as in sops's tree.
/// The visitor returns the bytes to hash, if any. Nulls are never hashed. List
/// items don't extend the path. Each map or list adds a level to `comments`;
/// a comment joins its level before it is visited, and every non-comment entry
/// clears its level once walked. Inline comments the visitor made own-line
/// (decrypted ones) move above their entry.
fn walk(
    node: &mut Node,
    path: &mut Vec<String>,
    comments: &mut Vec<Vec<String>>,
    mac: &mut Sha512,
    visit: &mut Visitor<'_>,
) -> Result<(), Error> {
    match node {
        Node::Scalar(Scalar::Null) => Ok(()),
        Node::Scalar(s) => {
            if let Some(bytes) = visit(Leaf::Scalar(s), path, comments)? {
                mac.update(&bytes);
            }
            Ok(())
        }
        Node::Map(entries) | Node::List(entries) => {
            comments.push(Vec::new());
            let groups = groups(entries);
            for &i in groups
                .iter()
                .flat_map(|(owner, inline)| inline.iter().chain(owner))
            {
                match &mut entries[i] {
                    Entry::Pair(k, v) => {
                        path.push(k.clone());
                        walk(v, path, comments, mac, visit)?;
                        path.pop();
                        level(comments).clear();
                    }
                    Entry::Item(v) => {
                        walk(v, path, comments, mac, visit)?;
                        level(comments).clear();
                    }
                    Entry::Comment(c) => {
                        level(comments).push(c.text.clone());
                        visit(Leaf::Comment(c), path, comments)?;
                    }
                }
            }
            comments.pop();
            reorder(entries, &groups);
            Ok(())
        }
    }
}

/// Each entry with the inline comments following it: `(Some(entry), inline)`,
/// or `(None, [comment])` for a comment of its own.
fn groups(entries: &[Entry]) -> Vec<(Option<usize>, Vec<usize>)> {
    let mut out: Vec<(Option<usize>, Vec<usize>)> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        match e {
            Entry::Comment(c) if c.inline && matches!(out.last(), Some((Some(_), _))) => {
                out.last_mut().unwrap().1.push(i);
            }
            Entry::Comment(_) => out.push((None, vec![i])),
            _ => out.push((Some(i), Vec::new())),
        }
    }
    out
}

/// Puts inline comments that are no longer inline above their entry.
fn reorder(entries: &mut Vec<Entry>, groups: &[(Option<usize>, Vec<usize>)]) {
    let moved = groups.iter().any(|(owner, inline)| {
        owner.is_some()
            && inline
                .iter()
                .any(|&i| matches!(&entries[i], Entry::Comment(c) if !c.inline))
    });
    if !moved {
        return;
    }
    let mut slots: Vec<Option<Entry>> = std::mem::take(entries).into_iter().map(Some).collect();
    for (owner, inline) in groups {
        let is_inline = |i: &usize| matches!(&slots[*i], Some(Entry::Comment(c)) if c.inline);
        let (after, before): (Vec<usize>, Vec<usize>) = inline.iter().partition(|i| is_inline(i));
        for i in before.iter().chain(owner).chain(&after) {
            entries.extend(slots[*i].take());
        }
    }
}

fn level(comments: &mut [Vec<String>]) -> &mut Vec<String> {
    comments.last_mut().expect("a level per open map or list")
}

fn typed(plain: &[u8], ty: &str) -> Option<Scalar> {
    let text = std::str::from_utf8(plain).ok()?;
    Some(match ty {
        "str" => Scalar::Str(text.to_string()),
        "int" => Scalar::Int(text.parse().ok()?),
        "float" => Scalar::Float(text.parse().ok()?),
        "bool" => match text {
            "True" | "true" => Scalar::Bool(true),
            "False" | "false" => Scalar::Bool(false),
            _ => return None,
        },
        "time" => Scalar::Time(crate::timestamp::canonical(text)?),
        _ => return None,
    })
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::{aad, encrypt_value};
    use crate::tree::{Comment, Entry, Node, Scalar};
    use crate::{DataKey, Rules};

    fn s(v: &str) -> Node {
        Node::Scalar(Scalar::Str(v.into()))
    }

    fn sample() -> Node {
        Node::Map(vec![
            Entry::Comment(Comment {
                text: " top".into(),
                inline: false,
            }),
            Entry::Pair(
                "db".into(),
                Node::Map(vec![
                    Entry::Pair("host".into(), s("db.example")),
                    Entry::Comment(Comment {
                        text: " inline".into(),
                        inline: true,
                    }),
                    Entry::Pair("port".into(), Node::Scalar(Scalar::Int(5432))),
                    Entry::Pair("ratio".into(), Node::Scalar(Scalar::Float(0.5))),
                    Entry::Pair("on".into(), Node::Scalar(Scalar::Bool(true))),
                    Entry::Pair("none".into(), Node::Scalar(Scalar::Null)),
                    Entry::Pair("empty".into(), s("")),
                    Entry::Pair("user_unencrypted".into(), s("admin")),
                ]),
            ),
            Entry::Pair(
                "list".into(),
                Node::List(vec![
                    Entry::Item(s("one")),
                    Entry::Item(Node::Map(vec![Entry::Pair("k".into(), s("v"))])),
                ]),
            ),
        ])
    }

    fn get<'a>(n: &'a Node, key: &str) -> &'a Node {
        match n {
            Node::Map(es) => es
                .iter()
                .find_map(|e| match e {
                    Entry::Pair(k, v) if k == key => Some(v),
                    _ => None,
                })
                .unwrap(),
            _ => panic!("not a map"),
        }
    }

    #[test]
    fn encrypt_then_decrypt_restores_tree() {
        let k = DataKey::generate();
        let rules = Rules::sops_default();
        let mut t = sample();
        let mac1 = encrypt_tree(&mut t, &rules, &k).unwrap();
        assert_ne!(t, sample());
        assert_eq!(get(get(&t, "db"), "user_unencrypted"), &s("admin"));
        let mac2 = decrypt_tree(&mut t, &rules, &k).unwrap();
        // Values come back; like sops, the decrypted inline comment now sits
        // on its own line above `host`.
        let Node::Map(db) = get(&t, "db") else {
            panic!()
        };
        assert_eq!(
            db[0],
            Entry::Comment(Comment {
                text: " inline".into(),
                inline: false
            })
        );
        assert!(matches!(&db[1], Entry::Pair(k, _) if k == "host"));
        let mut expected = sample();
        let Node::Map(root) = &mut expected else {
            panic!()
        };
        let Entry::Pair(_, Node::Map(edb)) = &mut root[1] else {
            panic!()
        };
        let mut moved = edb.remove(1);
        if let Entry::Comment(c) = &mut moved {
            c.inline = false;
        }
        edb.insert(0, moved);
        assert_eq!(t, expected);
        assert_eq!(mac1, mac2);
        assert_eq!(mac1.len(), 128);
        assert!(
            mac1.chars()
                .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
        );
    }

    #[test]
    fn mac_skips_comments() {
        let k = DataKey::generate();
        let mut a = sample();
        let mut b = sample();
        if let Node::Map(es) = &mut b {
            es[0] = Entry::Comment(Comment {
                text: " changed".into(),
                inline: false,
            });
        }
        let rules = Rules::sops_default();
        assert_eq!(
            encrypt_tree(&mut a, &rules, &k).unwrap(),
            encrypt_tree(&mut b, &rules, &k).unwrap()
        );
    }

    #[test]
    fn mac_only_encrypted() {
        let k = DataKey::generate();
        let change = |n: &mut Node| {
            if let Node::Map(es) = n {
                if let Entry::Pair(_, Node::Map(db)) = &mut es[1] {
                    db[7] = Entry::Pair("user_unencrypted".into(), s("root"));
                }
            }
        };
        for (only, same) in [(true, true), (false, false)] {
            let rules = Rules {
                mac_only_encrypted: only,
                ..Rules::sops_default()
            };
            let (mut a, mut b) = (sample(), sample());
            change(&mut b);
            let equal = encrypt_tree(&mut a, &rules, &k).unwrap()
                == encrypt_tree(&mut b, &rules, &k).unwrap();
            assert_eq!(equal, same, "mac_only_encrypted = {only}");
        }
    }

    #[test]
    fn empty_and_null_stay_plain() {
        let k = DataKey::generate();
        let mut t = sample();
        encrypt_tree(&mut t, &Rules::sops_default(), &k).unwrap();
        let db = get(&t, "db");
        assert_eq!(get(db, "empty"), &s(""));
        assert_eq!(get(db, "none"), &Node::Scalar(Scalar::Null));
    }

    #[test]
    fn comments_are_encrypted_with_parent_path() {
        let k = DataKey::generate();
        let mut t = sample();
        encrypt_tree(&mut t, &Rules::sops_default(), &k).unwrap();
        let Node::Map(db) = get(&t, "db") else {
            panic!()
        };
        let Entry::Comment(c) = &db[1] else { panic!() };
        assert!(c.text.contains("type:comment"));
        assert!(c.inline);
        let (pt, _) = crate::cipher::decrypt_value(&k, &c.text, "db:").unwrap();
        assert_eq!(&pt[..], b" inline");
    }

    #[test]
    fn tamper_swap_detected() {
        let k = DataKey::generate();
        let rules = Rules::sops_default();
        let mut t = sample();
        encrypt_tree(&mut t, &rules, &k).unwrap();
        if let Node::Map(es) = &mut t {
            if let Entry::Pair(_, Node::Map(db)) = &mut es[1] {
                let host = db[0].clone();
                let Entry::Pair(_, host_v) = host else {
                    panic!()
                };
                db[2] = Entry::Pair("port".into(), host_v);
            }
        }
        match decrypt_tree(&mut t, &rules, &k) {
            Err(crate::Error::Decrypt { path }) => assert_eq!(path, "db.port"),
            other => panic!("expected Decrypt error, got {other:?}"),
        }
    }

    #[test]
    fn tamper_reencrypted_value_changes_mac() {
        let k = DataKey::generate();
        let rules = Rules::sops_default();
        let mut t = sample();
        let mac = encrypt_tree(&mut t, &rules, &k).unwrap();
        if let Node::Map(es) = &mut t {
            if let Entry::Pair(_, Node::Map(db)) = &mut es[1] {
                let path = ["db".to_string(), "host".to_string()];
                db[0] = Entry::Pair(
                    "host".into(),
                    s(&encrypt_value(&k, b"evil.example", &aad(&path), "str")),
                );
            }
        }
        assert_ne!(decrypt_tree(&mut t, &rules, &k).unwrap(), mac);
    }

    #[test]
    fn plaintext_where_encryption_expected_is_refused() {
        let k = DataKey::generate();
        let rules = Rules::sops_default();
        let mut t = sample();
        encrypt_tree(&mut t, &rules, &k).unwrap();
        if let Node::Map(es) = &mut t {
            if let Entry::Pair(_, Node::Map(db)) = &mut es[1] {
                db[0] = Entry::Pair("host".into(), s("injected.example"));
            }
        }
        assert!(matches!(
            decrypt_tree(&mut t, &rules, &k),
            Err(crate::Error::Decrypt { path }) if path == "db.host"
        ));
    }
}
