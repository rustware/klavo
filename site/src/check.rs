//! Checks a built site: internal links resolve, anchors exist, nothing is
//! loaded from another host.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::SiteError;

/// A start tag: lowercase name and attributes (values with entities decoded).
struct Tag {
    name: String,
    attrs: Vec<(String, String)>,
}

impl Tag {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Every root-relative `href`/`src` resolves, every `#anchor` exists, and no
/// page or stylesheet loads anything from another host.
pub fn check_output(out: &Path) -> Vec<SiteError> {
    let mut files = Vec::new();
    walk(out, &mut files);
    files.sort();

    let mut pages: HashMap<PathBuf, Vec<Tag>> = HashMap::new();
    let mut ids: HashMap<PathBuf, HashSet<String>> = HashMap::new();
    for file in &files {
        if file.extension().is_some_and(|e| e == "html") {
            let tags = parse_tags(&fs::read_to_string(file).unwrap_or_default());
            let found = tags
                .iter()
                .filter_map(|t| t.attr("id"))
                .map(str::to_string)
                .collect();
            ids.insert(file.clone(), found);
            pages.insert(file.clone(), tags);
        }
    }

    let mut errors = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(out).unwrap_or(file).to_path_buf();
        let mut report = |message: String| {
            errors.push(SiteError {
                file: rel.clone(),
                line: None,
                message,
            })
        };
        if let Some(tags) = pages.get(file) {
            for tag in tags {
                for (url, is_request) in urls(tag) {
                    check_url(out, file, url, is_request, &ids, &mut report);
                }
            }
        } else if file.extension().is_some_and(|e| e == "css") {
            for url in css_urls(&fs::read_to_string(file).unwrap_or_default()) {
                check_url(out, file, &url, true, &ids, &mut report);
            }
        }
    }
    errors
}

fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, files);
        } else {
            files.push(path);
        }
    }
}

/// The URLs a tag refers to, each flagged with whether the browser fetches it while loading the page.
fn urls(tag: &Tag) -> Vec<(&str, bool)> {
    let mut found = Vec::new();
    if let Some(src) = tag.attr("src") {
        found.push((src, true));
    }
    if let Some(href) = tag.attr("href") {
        let fetched = tag.name == "link"
            && tag.attr("rel").is_some_and(|rel| {
                rel.split_whitespace().any(|r| {
                    matches!(
                        r,
                        "stylesheet"
                            | "icon"
                            | "preload"
                            | "modulepreload"
                            | "manifest"
                            | "apple-touch-icon"
                    )
                })
            });
        found.push((href, fetched));
    }
    found
}

fn check_url(
    out: &Path,
    from: &Path,
    url: &str,
    is_request: bool,
    ids: &HashMap<PathBuf, HashSet<String>>,
    report: &mut impl FnMut(String),
) {
    let is_absolute =
        url.starts_with("//") || url.split_once(':').is_some_and(|(s, _)| !s.contains('/'));
    if is_absolute {
        let foreign =
            url.starts_with("//") || url.starts_with("http:") || url.starts_with("https:");
        if is_request && foreign {
            report(format!("loads {url} from another host"));
        }
        return;
    }
    let (path, anchor) = match url.split_once('#') {
        Some((p, a)) => (p, Some(percent_decode(a))),
        None => (url, None),
    };
    let path = path.split_once('?').map_or(path, |(p, _)| p);
    let target = if path.is_empty() {
        Some(from.to_path_buf())
    } else {
        let base = match path.strip_prefix('/') {
            Some(p) => out.join(p),
            None => from.parent().unwrap_or(out).join(path),
        };
        resolve(&base)
    };
    let Some(target) = target else {
        report(format!("{url}: no such page or file"));
        return;
    };
    if let Some(anchor) = anchor.filter(|a| !a.is_empty()) {
        let has = ids.get(&target).is_some_and(|set| set.contains(&anchor));
        if !has {
            report(format!("{url}: no element with id \"{anchor}\""));
        }
    }
}

/// The file a site path is served from: the file itself, or a directory's `index.html`.
fn resolve(base: &Path) -> Option<PathBuf> {
    if base.is_file() {
        return Some(base.to_path_buf());
    }
    let index = base.join("index.html");
    index.is_file().then_some(index)
}

fn css_urls(css: &str) -> Vec<String> {
    css.match_indices("url(")
        .filter_map(|(i, _)| {
            let rest = &css[i + 4..];
            let end = rest.find(')')?;
            Some(rest[..end].trim().trim_matches(['"', '\'']).to_string())
        })
        .filter(|u| !u.starts_with("data:"))
        .collect()
}

/// A forgiving scanner for start tags; enough for HTML this crate and its templates write.
fn parse_tags(html: &str) -> Vec<Tag> {
    let bytes = html.as_bytes();
    let mut tags = Vec::new();
    let mut i = 0;
    while let Some(off) = html[i..].find('<') {
        i += off + 1;
        if html[i..].starts_with("!--") {
            i = html[i..].find("-->").map_or(html.len(), |e| i + e + 3);
            continue;
        }
        if !bytes.get(i).is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let name_end = html[i..]
            .find(|c: char| !c.is_ascii_alphanumeric())
            .map_or(html.len(), |e| i + e);
        let name = html[i..name_end].to_ascii_lowercase();
        i = name_end;
        let mut attrs = Vec::new();
        loop {
            while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            match bytes.get(i) {
                None => break,
                Some(b'>') => {
                    i += 1;
                    break;
                }
                Some(b'/') => {
                    i += 1;
                    continue;
                }
                _ => {}
            }
            let attr_end = html[i..]
                .find(|c: char| c.is_ascii_whitespace() || "=>/".contains(c))
                .map_or(html.len(), |e| i + e);
            let attr = html[i..attr_end].to_ascii_lowercase();
            i = attr_end;
            let mut value = String::new();
            if bytes.get(i) == Some(&b'=') {
                i += 1;
                match bytes.get(i) {
                    Some(&q @ (b'"' | b'\'')) => {
                        let end = html[i + 1..]
                            .find(q as char)
                            .map_or(html.len(), |e| i + 1 + e);
                        value = decode_entities(&html[i + 1..end]);
                        i = (end + 1).min(html.len());
                    }
                    _ => {
                        let end = html[i..]
                            .find(|c: char| c.is_ascii_whitespace() || c == '>')
                            .map_or(html.len(), |e| i + e);
                        value = decode_entities(&html[i..end]);
                        i = end;
                    }
                }
            }
            if !attr.is_empty() {
                attrs.push((attr, value));
            }
        }
        if name == "script" || name == "style" {
            let close = format!("</{name}");
            i = html[i..].find(&close).map_or(html.len(), |e| i + e);
        }
        tags.push(Tag { name, attrs });
    }
    tags
}

fn decode_entities(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = match bytes[i] {
            b'%' => s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok()),
            _ => None,
        };
        if let Some(b) = escaped {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_attributes_and_skips_scripts() {
        let tags = parse_tags(
            r#"<!doctype html><!-- <a href="/x"> --><A HREF='/a?x=1&amp;y=2' id=top><script>if (a<b) {}</script><img src="/i.png" alt="">"#,
        );
        let names: Vec<_> = tags.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["a", "script", "img"]);
        assert_eq!(tags[0].attr("href"), Some("/a?x=1&y=2"));
        assert_eq!(tags[0].attr("id"), Some("top"));
    }

    #[test]
    fn decodes_percent_encoded_anchors() {
        assert_eq!(percent_decode("%C3%BCn"), "ün");
        assert_eq!(percent_decode("100%"), "100%");
    }
}
