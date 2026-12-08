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
    /// The text inside `<script>` or `<style>`.
    body: Option<String>,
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
                    check_url(out, file, &url, is_request, &ids, &mut report);
                }
                let css = match tag.name.as_str() {
                    "style" => tag.body.as_deref(),
                    _ => tag.attr("style"),
                };
                if let Some(css) = css {
                    check_css(out, file, css, &ids, &mut report);
                }
                if tag.name == "script" {
                    check_script(tag.body.as_deref().unwrap_or_default(), &mut report);
                }
            }
        } else if file.extension().is_some_and(|e| e == "css") {
            let css = fs::read_to_string(file).unwrap_or_default();
            check_css(out, file, &css, &ids, &mut report);
        } else if file.extension().is_some_and(|e| e == "js" || e == "mjs") {
            check_script(&fs::read_to_string(file).unwrap_or_default(), &mut report);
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

/// `rel` values whose `href` the browser doesn't fetch while loading the page.
const NAVIGATION_RELS: &[&str] = &[
    "canonical",
    "alternate",
    "author",
    "license",
    "me",
    "next",
    "prev",
    "help",
    "search",
];

/// The URLs a tag refers to, each flagged with whether the browser fetches it while loading
/// the page. Only links people follow (`<a href>`, `<link rel=canonical>` and the like) may
/// point to another host; every other URL-bearing attribute counts as a request.
fn urls(tag: &Tag) -> Vec<(String, bool)> {
    let mut found = Vec::new();
    for (name, value) in &tag.attrs {
        match name.as_str() {
            "href" => {
                let navigation = match tag.name.as_str() {
                    "a" | "area" => true,
                    "link" => tag.attr("rel").is_some_and(|rel| {
                        let rels: Vec<String> = rel
                            .split_whitespace()
                            .map(str::to_ascii_lowercase)
                            .collect();
                        !rels.is_empty()
                            && rels.iter().all(|r| NAVIGATION_RELS.contains(&r.as_str()))
                    }),
                    _ => false,
                };
                found.push((value.clone(), !navigation));
            }
            "src" | "poster" | "data" | "action" | "formaction" | "background" | "xlink:href" => {
                found.push((value.clone(), true));
            }
            "srcset" | "imagesrcset" => {
                for candidate in value.split(',') {
                    if let Some(url) = candidate.split_whitespace().next() {
                        found.push((url.to_string(), true));
                    }
                }
            }
            _ => {}
        }
    }
    let refresh = tag.name == "meta"
        && tag
            .attr("http-equiv")
            .is_some_and(|h| h.eq_ignore_ascii_case("refresh"));
    if refresh {
        if let Some(content) = tag.attr("content") {
            let lower = content.to_ascii_lowercase();
            if let Some(i) = lower.find("url=") {
                found.push((
                    content[i + 4..]
                        .trim()
                        .trim_matches(['"', '\''])
                        .to_string(),
                    true,
                ));
            }
        }
    }
    found
}

/// Whether a URL points to another host (by scheme or protocol-relative).
fn is_foreign(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("//") || lower.starts_with("http:") || lower.starts_with("https:")
}

/// Stylesheets, `<style>` blocks and `style` attributes: nothing from another host, in any
/// form (`url()`, `@import`, `image-set()`), and every local `url()` must exist.
fn check_css(
    out: &Path,
    from: &Path,
    css: &str,
    ids: &HashMap<PathBuf, HashSet<String>>,
    report: &mut impl FnMut(String),
) {
    let css = strip_css_comments(css);
    let lower = css.to_ascii_lowercase();
    for needle in ["http://", "https://", "url(//", "\"//", "'//"] {
        if let Some(i) = lower.find(needle) {
            let snippet: String = css[i..].chars().take(60).collect();
            report(format!("loads {snippet} from another host"));
        }
    }
    for (i, _) in lower.match_indices("url(") {
        let rest = &css[i + 4..];
        let Some(end) = rest.find(')') else { continue };
        let url = rest[..end].trim().trim_matches(['"', '\'']);
        if !url.starts_with("data:") && !is_foreign(url) {
            check_url(out, from, url, true, ids, report);
        }
    }
}

fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        rest = rest[start + 2..]
            .find("*/")
            .map_or("", |e| &rest[start + 2 + e + 2..]);
    }
    out.push_str(rest);
    out
}

/// Scripts must not reach other hosts; any absolute web URL in one is refused.
fn check_script(js: &str, report: &mut impl FnMut(String)) {
    let lower = js.to_ascii_lowercase();
    for needle in ["http://", "https://"] {
        if let Some(i) = lower.find(needle) {
            let snippet: String = js[i..].chars().take(60).collect();
            report(format!("script loads {snippet} from another host"));
        }
    }
}

fn check_url(
    out: &Path,
    from: &Path,
    url: &str,
    is_request: bool,
    ids: &HashMap<PathBuf, HashSet<String>>,
    report: &mut impl FnMut(String),
) {
    let url = url.trim();
    if is_foreign(url) {
        if is_request {
            report(format!("loads {url} from another host"));
        }
        return;
    }
    let has_scheme = url
        .split_once(':')
        .is_some_and(|(s, _)| !s.is_empty() && !s.contains(['/', '?', '#']));
    if has_scheme {
        return; // mailto:, data:, …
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
        let mut body = None;
        if name == "script" || name == "style" {
            let close = format!("</{name}");
            let end = html[i..]
                .to_ascii_lowercase()
                .find(&close)
                .map_or(html.len(), |e| i + e);
            body = Some(html[i..end].to_string());
            i = end;
        }
        tags.push(Tag { name, attrs, body });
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
