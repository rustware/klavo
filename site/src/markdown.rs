//! Markdown to HTML for docs pages.

use std::collections::{HashMap, HashSet};

use pulldown_cmark::{BlockQuoteKind, CowStr, Event, HeadingLevel, Options, Parser, Tag, TagEnd};

fn options() -> Options {
    Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_GFM
}

/// What the first pass learns about a doc.
pub(crate) struct DocInfo {
    /// Text of the first `# ` heading.
    pub title: Option<String>,
    /// The first paragraph as plain text, shortened for a meta description.
    pub description: String,
    /// Every heading id, as GitHub assigns them.
    pub ids: HashSet<String>,
    /// Links inside the first list (the docs index uses these as the sidebar), with lines.
    pub first_list_links: Vec<(String, usize)>,
}

/// A rendered doc and the link errors found, as (line, message).
pub(crate) struct Rendered {
    pub html: String,
    pub errors: Vec<(usize, String)>,
}

/// Assigns ids as GitHub does: the first heading gets the slug, repeats get `-1`, `-2`, ….
#[derive(Default)]
struct IdAllocator(HashMap<String, usize>);

impl IdAllocator {
    /// github-slugger's algorithm.
    fn next(&mut self, text: &str) -> String {
        let base = heading_id(text);
        let mut id = base.clone();
        while self.0.contains_key(&id) {
            let n = self.0.get_mut(&base).expect("base was inserted first");
            *n += 1;
            id = format!("{base}-{n}");
        }
        self.0.insert(id.clone(), 0);
        id
    }
}

/// Turns byte offsets into 1-based line numbers.
struct Lines(Vec<usize>);

impl Lines {
    fn new(src: &str) -> Lines {
        Lines(src.match_indices('\n').map(|(i, _)| i).collect())
    }
    fn line(&self, offset: usize) -> usize {
        self.0.partition_point(|&nl| nl < offset) + 1
    }
}

pub(crate) fn scan(src: &str) -> DocInfo {
    let mut info = DocInfo {
        title: None,
        description: String::new(),
        ids: HashSet::new(),
        first_list_links: Vec::new(),
    };
    let lines = Lines::new(src);
    let mut ids = IdAllocator::default();
    let mut heading: Option<(HeadingLevel, String)> = None;
    let mut paragraph: Option<String> = None;
    let mut list_depth = 0usize;
    let mut first_list_done = false;
    for (event, range) in Parser::new_ext(src, options()).into_offset_iter() {
        match event {
            Event::Start(Tag::Heading { level, .. }) => heading = Some((level, String::new())),
            Event::End(TagEnd::Heading(_)) => {
                if let Some((level, text)) = heading.take() {
                    info.ids.insert(ids.next(&text));
                    if level == HeadingLevel::H1 && info.title.is_none() {
                        info.title = Some(text.trim().to_string());
                    }
                }
            }
            Event::Start(Tag::Paragraph)
                if info.description.is_empty() && list_depth == 0 && heading.is_none() =>
            {
                paragraph = Some(String::new());
            }
            Event::End(TagEnd::Paragraph) => {
                if let Some(text) = paragraph.take() {
                    info.description = shorten(&text, 160);
                }
            }
            Event::Start(Tag::List(_)) => list_depth += 1,
            Event::End(TagEnd::List(_)) => {
                list_depth -= 1;
                if list_depth == 0 {
                    first_list_done = true;
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) if list_depth > 0 && !first_list_done => {
                info.first_list_links
                    .push((dest_url.to_string(), lines.line(range.start)));
            }
            Event::Text(t) | Event::Code(t) => {
                if let Some((_, text)) = heading.as_mut() {
                    text.push_str(&t);
                }
                if let Some(text) = paragraph.as_mut() {
                    text.push_str(&t);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if let Some(text) = paragraph.as_mut() {
                    text.push(' ');
                }
            }
            _ => {}
        }
    }
    info
}

/// Collapses whitespace and cuts at a word boundary so the result is at most `max` characters.
fn shorten(text: &str, max: usize) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    let full = words.join(" ");
    if full.chars().count() <= max {
        return full;
    }
    let mut out = String::new();
    for w in words {
        if out.chars().count() + w.chars().count() + 2 > max {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    out.push('…');
    out
}

/// Renders a doc. `resolve` maps an href as written to the href to emit, or explains why it's broken.
pub(crate) fn render(src: &str, resolve: &dyn Fn(&str) -> Result<String, String>) -> Rendered {
    let lines = Lines::new(src);
    let mut errors = Vec::new();
    let mut ids = IdAllocator::default();
    let mut out: Vec<Event> = Vec::new();
    let mut heading_start: Option<usize> = None;
    for (event, range) in Parser::new_ext(src, options()).into_offset_iter() {
        match event {
            Event::Start(Tag::Heading { .. }) => {
                heading_start = Some(out.len());
                out.push(event);
            }
            Event::End(TagEnd::Heading(level)) => {
                let start = heading_start.take().expect("heading start");
                let text: String = out[start + 1..]
                    .iter()
                    .filter_map(|e| match e {
                        Event::Text(t) | Event::Code(t) => Some(t.as_ref()),
                        _ => None,
                    })
                    .collect();
                let id = ids.next(&text);
                if let Event::Start(Tag::Heading { id: slot, .. }) = &mut out[start] {
                    *slot = Some(CowStr::from(id.clone()));
                }
                if matches!(
                    level,
                    HeadingLevel::H2 | HeadingLevel::H3 | HeadingLevel::H4
                ) {
                    out.push(Event::InlineHtml(CowStr::from(format!(
                        r##" <a class="anchor" href="#{}" aria-label="Link to this section">#</a>"##,
                        escape(&id)
                    ))));
                }
                out.push(Event::End(TagEnd::Heading(level)));
            }
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                let dest_url = match resolve(&dest_url) {
                    Ok(href) => CowStr::from(href),
                    Err(message) => {
                        errors.push((lines.line(range.start), message));
                        dest_url
                    }
                };
                out.push(Event::Start(Tag::Link {
                    link_type,
                    dest_url,
                    title,
                    id,
                }));
            }
            Event::Start(Tag::BlockQuote(Some(kind))) => {
                let (class, label) = match kind {
                    BlockQuoteKind::Warning | BlockQuoteKind::Caution => ("warning", "Warning"),
                    BlockQuoteKind::Note | BlockQuoteKind::Tip | BlockQuoteKind::Important => {
                        ("note", "Note")
                    }
                };
                out.push(Event::Html(CowStr::from(format!(
                    "<div class=\"callout callout-{class}\">\n<p><strong>{label}</strong></p>\n"
                ))));
            }
            Event::End(TagEnd::BlockQuote(Some(_))) => {
                out.push(Event::Html(CowStr::from("</div>\n")))
            }
            Event::Start(Tag::Table(_)) => {
                out.push(Event::Html(CowStr::from("<div class=\"table-wrap\">")));
                out.push(event);
            }
            Event::End(TagEnd::Table) => {
                out.push(event);
                out.push(Event::Html(CowStr::from("</div>\n")));
            }
            other => out.push(other),
        }
    }
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, out.into_iter());
    Rendered { html, errors }
}

/// Escapes text for use in HTML text or a double-quoted attribute.
pub(crate) fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// The id GitHub gives a heading with this text, before de-duplication.
pub fn heading_id(text: &str) -> String {
    text.trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            '-' | '_' => Some(c),
            c if c.is_alphanumeric() => Some(c),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heading_id_matches_github() {
        assert_eq!(heading_id("Getting started"), "getting-started");
        assert_eq!(heading_id("klavo run"), "klavo-run");
        assert_eq!(heading_id("Who can read what?"), "who-can-read-what");
        assert_eq!(heading_id("CI & machines"), "ci--machines");
        assert_eq!(heading_id("Ünïcode ✓"), "ünïcode-");
        assert_eq!(heading_id("KLAVO_AGE_KEY"), "klavo_age_key");
    }

    #[test]
    fn ids_deduplicate_like_github() {
        let mut ids = IdAllocator::default();
        assert_eq!(ids.next("Example"), "example");
        assert_eq!(ids.next("Example"), "example-1");
        assert_eq!(ids.next("Example 1"), "example-1-1");
        assert_eq!(ids.next("Example"), "example-2");
    }

    #[test]
    fn scan_finds_title_description_and_first_list() {
        let info = scan(
            "# Title\n\nFirst `para`\ngraph.\n\n- [A](a.md)\n- [B](b.md)\n\nMore:\n\n- [C](c.md)\n",
        );
        assert_eq!(info.title.as_deref(), Some("Title"));
        assert_eq!(info.description, "First para graph.");
        assert_eq!(
            info.first_list_links,
            [("a.md".to_string(), 6), ("b.md".to_string(), 7)]
        );
    }

    #[test]
    fn shorten_cuts_on_words() {
        assert_eq!(shorten("aaa bbb ccc", 11), "aaa bbb ccc");
        assert_eq!(shorten("aaa bbb ccc", 9), "aaa bbb…");
    }
}
