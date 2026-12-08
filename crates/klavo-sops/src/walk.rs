//! Encrypting and decrypting every value of a tree, and the MAC, as sops does.

use crate::cipher::{aad, decrypt_value, encrypt_value, is_enc};
use crate::tree::{Entry, Node, Scalar};
use crate::{DataKey, Error, Rules};
use sha2::{Digest, Sha512};

/// Encrypts every value and comment `rules` select, in place. Returns the
/// MAC (uppercase hex SHA-512 of the plaintext values).
pub fn encrypt_tree(tree: &mut Node, rules: &Rules, key: &DataKey) -> Result<String, Error> {
    let mut mac = Sha512::new();
    walk(
        tree,
        &mut Vec::new(),
        &mut mac,
        &mut |leaf, path| match leaf {
            Leaf::Scalar(scalar) => {
                let encrypted = rules.value_encrypted(path);
                let bytes = scalar.sops_bytes();
                let hash = encrypted || !rules.mac_only_encrypted;
                if encrypted && !bytes.is_empty() {
                    *scalar =
                        Scalar::Str(encrypt_value(key, &bytes, &aad(path), scalar.type_tag()));
                }
                Ok(hash.then_some(bytes))
            }
            Leaf::Comment(text) => {
                if rules.comment_encrypted(path, text) {
                    *text = encrypt_value(key, text.as_bytes(), &aad(path), "comment");
                }
                Ok(None)
            }
        },
    )?;
    Ok(hex_upper(&mac.finalize()))
}

/// Decrypts every encrypted value and comment, in place. Returns the MAC
/// computed over the decrypted values, for the caller to compare with the
/// stored one. A value the rules say is encrypted but isn't is refused.
pub fn decrypt_tree(tree: &mut Node, rules: &Rules, key: &DataKey) -> Result<String, Error> {
    let mut mac = Sha512::new();
    walk(
        tree,
        &mut Vec::new(),
        &mut mac,
        &mut |leaf, path| match leaf {
            Leaf::Scalar(scalar) => {
                let encrypted = rules.value_encrypted(path);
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
            Leaf::Comment(text) => {
                if is_enc(text) {
                    let (plain, _) = decrypt_value(key, text, &aad(path))?;
                    *text = String::from_utf8(plain.to_vec()).map_err(|_| Error::Decrypt {
                        path: path.join("."),
                    })?;
                }
                Ok(None)
            }
        },
    )?;
    Ok(hex_upper(&mac.finalize()))
}

/// Returns the bytes to hash for a leaf, if any.
type Visitor<'v> = dyn FnMut(Leaf<'_>, &[String]) -> Result<Option<Vec<u8>>, Error> + 'v;

enum Leaf<'a> {
    Scalar(&'a mut Scalar),
    Comment(&'a mut String),
}

/// Visits leaves in file order. The visitor returns the bytes to hash, if any.
/// Nulls are never hashed. List items don't extend the path.
fn walk(
    node: &mut Node,
    path: &mut Vec<String>,
    mac: &mut Sha512,
    visit: &mut Visitor<'_>,
) -> Result<(), Error> {
    match node {
        Node::Scalar(Scalar::Null) => Ok(()),
        Node::Scalar(s) => {
            if let Some(bytes) = visit(Leaf::Scalar(s), path)? {
                mac.update(&bytes);
            }
            Ok(())
        }
        Node::Map(entries) | Node::List(entries) => {
            for entry in entries {
                match entry {
                    Entry::Pair(k, v) => {
                        path.push(k.clone());
                        walk(v, path, mac, visit)?;
                        path.pop();
                    }
                    Entry::Item(v) => walk(v, path, mac, visit)?,
                    Entry::Comment(c) => {
                        visit(Leaf::Comment(&mut c.text), path)?;
                    }
                }
            }
            Ok(())
        }
    }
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
        assert_eq!(t, sample());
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
