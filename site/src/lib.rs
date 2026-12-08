//! Builds klavo.dev: renders `docs/*.md` and `site/pages/*.html` into one
//! layout, copies `site/static/`, and checks every internal link.

mod check;
mod links;
mod markdown;

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use markdown::{DocInfo, escape};

pub use check::check_output;
pub use links::{Target, classify_link};
pub use markdown::heading_id;

/// Where the site is published.
pub const BASE_URL: &str = "https://klavo.dev";
/// Where the source lives.
pub const REPO_URL: &str = "https://github.com/rustware/klavo";

/// What to build and where to put it.
pub struct Config {
    /// The repository root (holds `docs/` and `site/`).
    pub root: PathBuf,
    /// The output directory.
    pub out: PathBuf,
}

/// What a successful build wrote.
#[derive(Debug)]
pub struct Report {
    /// Site paths written, e.g. `/docs/run/`.
    pub pages: Vec<String>,
}

/// One problem found while building, located in a source or output file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteError {
    pub file: PathBuf,
    pub line: Option<usize>,
    pub message: String,
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let file = self.file.to_string_lossy().replace('\\', "/");
        match self.line {
            Some(line) => write!(f, "{file}:{line}: {}", self.message),
            None => write!(f, "{file}: {}", self.message),
        }
    }
}

/// Written into the output directory so a rebuild knows it may replace it.
const MARKER: &str = ".klavo-site";

/// Builds the whole site. Returns every error found, not just the first.
pub fn build(cfg: &Config) -> Result<Report, Vec<SiteError>> {
    let mut b = Builder {
        root: &cfg.root,
        out: &cfg.out,
        errors: Vec::new(),
        pages: Vec::new(),
    };
    b.prepare_out()?;
    let layout = b.read("site/templates/layout.html");
    let doc_template = b.read("site/templates/doc.html");
    if let (Some(layout), Some(doc_template)) = (layout, doc_template) {
        b.docs(&layout, &doc_template);
        b.html_pages(&layout);
    }
    b.copy_static(&cfg.root.join("site/static"), &cfg.out.clone());
    b.sitemap();
    b.write_marker();
    if b.errors.is_empty() {
        b.errors.extend(check_output(&cfg.out));
    }
    if b.errors.is_empty() {
        Ok(Report { pages: b.pages })
    } else {
        Err(b.errors)
    }
}

struct Builder<'a> {
    root: &'a Path,
    out: &'a Path,
    errors: Vec<SiteError>,
    pages: Vec<String>,
}

/// One doc: its file stem (`README` for the index), source and first-pass facts.
struct Doc {
    slug: String,
    src: String,
    info: DocInfo,
}

fn doc_url(slug: &str) -> String {
    if slug == "README" {
        "/docs/".to_string()
    } else {
        format!("/docs/{slug}/")
    }
}

impl Builder<'_> {
    fn error(&mut self, file: impl Into<PathBuf>, line: Option<usize>, message: impl Into<String>) {
        self.errors.push(SiteError {
            file: file.into(),
            line,
            message: message.into(),
        });
    }

    /// Reads a file given relative to the repo root, recording an error if it can't.
    fn read(&mut self, rel: &str) -> Option<String> {
        match fs::read_to_string(self.root.join(rel)) {
            Ok(s) => Some(s),
            Err(e) => {
                self.error(rel, None, format!("can't read: {e}"));
                None
            }
        }
    }

    /// Clears the output directory, but only of files a previous build listed in its marker.
    /// Refuses an empty path, the repository itself (or a folder containing it), a git
    /// checkout, and any directory holding files it didn't write. Never removes a directory tree.
    fn prepare_out(&mut self) -> Result<(), Vec<SiteError>> {
        let out = self.out;
        let fail = |message: String| {
            Err(vec![SiteError {
                file: out.to_path_buf(),
                line: None,
                message,
            }])
        };
        if out.as_os_str().is_empty() {
            return fail("the output path is empty".into());
        }
        if out.join(".git").exists() {
            return fail("holds .git; refusing to build into a git checkout".into());
        }
        if let (Ok(out_abs), Ok(root_abs)) = (out.canonicalize(), self.root.canonicalize()) {
            if root_abs.starts_with(&out_abs) {
                return fail("is the repository or contains it; pick another --out".into());
            }
        }
        let mut existing = Vec::new();
        walk_files(out, out, &mut existing);
        existing.retain(|p| p != Path::new(MARKER));
        if !existing.is_empty() {
            let Ok(listed) = fs::read_to_string(out.join(MARKER)) else {
                return fail(
                    "is not empty and wasn't written by klavo-site; refusing to replace it".into(),
                );
            };
            let listed: Vec<&str> = listed.lines().collect();
            if let Some(foreign) = existing
                .iter()
                .find(|p| !listed.contains(&slash_path(p).as_str()))
            {
                return fail(format!(
                    "contains {}, which klavo-site didn't write; remove it or pick another --out",
                    slash_path(foreign)
                ));
            }
            for file in &existing {
                if let Err(e) = fs::remove_file(out.join(file)) {
                    return fail(format!("can't remove {}: {e}", slash_path(file)));
                }
            }
            remove_empty_dirs(out);
        }
        if let Err(e) = fs::create_dir_all(out).and_then(|()| fs::write(out.join(MARKER), "")) {
            return fail(format!("can't create output directory: {e}"));
        }
        Ok(())
    }

    /// Lists every file this build wrote, so the next build may remove exactly those.
    fn write_marker(&mut self) {
        let mut files = Vec::new();
        walk_files(self.out, self.out, &mut files);
        let list: String = files
            .iter()
            .filter(|p| *p != Path::new(MARKER))
            .map(|p| slash_path(p) + "\n")
            .collect();
        if let Err(e) = fs::write(self.out.join(MARKER), list) {
            self.error(self.out.join(MARKER), None, format!("can't write: {e}"));
        }
    }

    fn write_page(&mut self, site_path: &str, html: &str) {
        let mut path = self.out.to_path_buf();
        path.extend(site_path.split('/').filter(|p| !p.is_empty()));
        if site_path.ends_with('/') {
            path.push("index.html");
        }
        let written = fs::create_dir_all(path.parent().expect("inside out"))
            .and_then(|()| fs::write(&path, html));
        match written {
            Ok(()) => self.pages.push(site_path.to_string()),
            Err(e) => self.error(path, None, format!("can't write: {e}")),
        }
    }

    fn fill(&mut self, template_file: &str, template: &str, vars: &[(&str, &str)]) -> String {
        match fill(template, vars) {
            Ok(s) => s,
            Err(message) => {
                self.error(template_file, None, message);
                String::new()
            }
        }
    }

    fn layout(
        &mut self,
        layout: &str,
        title: &str,
        description: &str,
        site_path: &str,
        class: &str,
        body: &str,
    ) -> String {
        let canonical = format!("{BASE_URL}{site_path}");
        self.fill(
            "site/templates/layout.html",
            layout,
            &[
                ("title", &escape(title)),
                ("description", &escape(description)),
                ("canonical", &canonical),
                ("body_class", class),
                ("body", body),
            ],
        )
    }

    fn load_docs(&mut self) -> Vec<Doc> {
        let dir = self.root.join("docs");
        let mut docs = Vec::new();
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                self.error("docs", None, format!("can't read: {e}"));
                return docs;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = format!("docs/{name}");
            let Some(slug) = name.strip_suffix(".md").filter(|_| path.is_file()) else {
                self.error(
                    rel,
                    None,
                    "only Markdown files (*.md) belong directly in docs/",
                );
                continue;
            };
            let Some(src) = self.read(&rel) else { continue };
            let info = markdown::scan(&src);
            if info.title.is_none() {
                self.error(&rel, Some(1), "needs a `# Title` heading");
            }
            docs.push(Doc {
                slug: slug.to_string(),
                src,
                info,
            });
        }
        docs.sort_by(|a, b| a.slug.cmp(&b.slug));
        docs
    }

    /// The sidebar: the index, then the docs its first list links to, in that order.
    fn nav_order(&mut self, docs: &[Doc]) -> Vec<String> {
        let Some(index) = docs.iter().find(|d| d.slug == "README") else {
            self.error(
                "docs/README.md",
                None,
                "missing; it is the docs index and lists the pages in sidebar order",
            );
            return Vec::new();
        };
        let mut order = vec!["README".to_string()];
        for (href, line) in &index.info.first_list_links {
            if let Target::Doc { slug, .. } = classify_link(href) {
                if !docs.iter().any(|d| d.slug == slug) {
                    self.error(
                        "docs/README.md",
                        Some(*line),
                        format!("lists {href}, but docs/{slug}.md doesn't exist"),
                    );
                } else if !order.contains(&slug) {
                    order.push(slug);
                }
            }
        }
        for doc in docs {
            if !order.contains(&doc.slug) {
                self.error(
                    format!("docs/{}.md", doc.slug),
                    None,
                    "isn't linked from the first list in docs/README.md, so it would be missing from the sidebar",
                );
            }
        }
        order
    }

    fn docs(&mut self, layout: &str, doc_template: &str) {
        let docs = self.load_docs();
        let order = self.nav_order(&docs);
        let by_slug: HashMap<&str, &Doc> = docs.iter().map(|d| (d.slug.as_str(), d)).collect();
        let label = |slug: &str| -> String {
            if slug == "README" {
                return "Overview".to_string();
            }
            by_slug
                .get(slug)
                .and_then(|d| d.info.title.clone())
                .unwrap_or_else(|| slug.to_string())
        };
        for doc in &docs {
            let file = format!("docs/{}.md", doc.slug);
            let resolve = |href: &str| self.resolve_doc_link(&by_slug, doc, href);
            let rendered = markdown::render(&doc.src, &resolve);
            for (line, message) in rendered.errors {
                self.error(&file, Some(line), message);
            }
            let url = doc_url(&doc.slug);
            let mut nav =
                String::from("<nav class=\"docs-nav\" aria-label=\"Documentation\"><ul>\n");
            for slug in &order {
                let current = if slug == &doc.slug {
                    " aria-current=\"page\""
                } else {
                    ""
                };
                nav += &format!(
                    "<li><a href=\"{}\"{current}>{}</a></li>\n",
                    doc_url(slug),
                    escape(&label(slug))
                );
            }
            nav += "</ul></nav>";
            let mut prev_next = String::new();
            if let Some(i) = order.iter().position(|s| s == &doc.slug) {
                prev_next += "<nav class=\"prev-next\" aria-label=\"Previous and next page\">";
                if i > 0 {
                    let s = &order[i - 1];
                    prev_next += &format!(
                        "<a class=\"prev\" href=\"{}\"><span>Previous</span> {}</a>",
                        doc_url(s),
                        escape(&label(s))
                    );
                }
                if let Some(s) = order.get(i + 1) {
                    prev_next += &format!(
                        "<a class=\"next\" href=\"{}\"><span>Next</span> {}</a>",
                        doc_url(s),
                        escape(&label(s))
                    );
                }
                prev_next += "</nav>";
            }
            let edit_url = format!("{REPO_URL}/edit/main/{file}");
            let body = self.fill(
                "site/templates/doc.html",
                doc_template,
                &[
                    ("nav", &nav),
                    ("content", &rendered.html),
                    ("prev_next", &prev_next),
                    ("edit_url", &edit_url),
                ],
            );
            let title = doc.info.title.clone().unwrap_or_default();
            let html = self.layout(
                layout,
                &format!("{title} · Klavo docs"),
                &doc.info.description,
                &url,
                "doc",
                &body,
            );
            self.write_page(&url, &html);
        }
    }

    fn resolve_doc_link(
        &self,
        docs: &HashMap<&str, &Doc>,
        from: &Doc,
        href: &str,
    ) -> Result<String, String> {
        match classify_link(href) {
            Target::External(url) => Ok(url),
            Target::Anchor(anchor) => {
                if from.info.ids.contains(&anchor) {
                    Ok(href.to_string())
                } else {
                    Err(format!("link to #{anchor}: no such heading on this page"))
                }
            }
            Target::Doc { slug, anchor } => {
                let Some(target) = docs.get(slug.as_str()) else {
                    return Err(format!("link to {href}: docs/{slug}.md doesn't exist"));
                };
                match anchor {
                    Some(a) if !target.info.ids.contains(&a) => {
                        Err(format!("link to {href}: no heading #{a} in docs/{slug}.md"))
                    }
                    Some(a) => Ok(format!("{}#{a}", doc_url(&slug))),
                    None => Ok(doc_url(&slug)),
                }
            }
            Target::Repo(path) => {
                let file = path.split(['#', '?']).next().unwrap_or_default();
                let full = self.root.join(file);
                if full.is_dir() {
                    Ok(format!("{REPO_URL}/tree/main/{path}"))
                } else if full.is_file() {
                    Ok(format!("{REPO_URL}/blob/main/{path}"))
                } else {
                    Err(format!(
                        "link to {href}: {file} doesn't exist in the repository"
                    ))
                }
            }
        }
    }

    fn html_pages(&mut self, layout: &str) {
        let dir = self.root.join("site/pages");
        let mut names: Vec<String> = match fs::read_dir(&dir) {
            Ok(entries) => entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect(),
            Err(e) => {
                self.error("site/pages", None, format!("can't read: {e}"));
                return;
            }
        };
        names.sort();
        for name in names {
            let rel = format!("site/pages/{name}");
            let Some(stem) = name.strip_suffix(".html") else {
                self.error(rel, None, "only .html fragments belong in site/pages/");
                continue;
            };
            let Some(src) = self.read(&rel) else { continue };
            let (title, rest) = header_comment(&src, "title");
            let (description, body) = header_comment(rest, "description");
            let (Some(title), Some(description)) = (title, description) else {
                self.error(
                    rel,
                    Some(1),
                    "must start with <!-- title: … --> and <!-- description: … --> lines",
                );
                continue;
            };
            let site_path = match stem {
                "index" => "/".to_string(),
                "404" => "/404.html".to_string(),
                other => format!("/{other}/"),
            };
            let html = self.layout(
                layout,
                &title,
                &description,
                &site_path,
                &format!("page-{stem}"),
                body,
            );
            self.write_page(&site_path, &html);
        }
    }

    fn copy_static(&mut self, from: &Path, to: &Path) {
        let Ok(entries) = fs::read_dir(from) else {
            return;
        };
        for entry in entries.flatten() {
            let (src, dst) = (entry.path(), to.join(entry.file_name()));
            let copied = if src.is_dir() {
                fs::create_dir_all(&dst).map(|()| self.copy_static(&src, &dst))
            } else {
                fs::copy(&src, &dst).map(|_| ())
            };
            if let Err(e) = copied {
                self.error(src, None, format!("can't copy: {e}"));
            }
        }
    }

    fn sitemap(&mut self) {
        let mut pages: Vec<&String> = self.pages.iter().filter(|p| p.ends_with('/')).collect();
        pages.sort();
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
        );
        for p in pages {
            xml += &format!("<url><loc>{BASE_URL}{p}</loc></url>\n");
        }
        xml += "</urlset>\n";
        if let Err(e) = fs::write(self.out.join("sitemap.xml"), xml) {
            self.error(
                self.out.join("sitemap.xml"),
                None,
                format!("can't write: {e}"),
            );
        }
    }
}

/// Every file under `dir`, as paths relative to `base`.
fn walk_files(base: &Path, dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            walk_files(base, &path, files);
        } else if let Ok(rel) = path.strip_prefix(base) {
            files.push(rel.to_path_buf());
        }
    }
}

/// Removes directories under `dir` that are empty (deepest first); keeps `dir` itself.
fn remove_empty_dirs(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            remove_empty_dirs(&entry.path());
            let _ = fs::remove_dir(entry.path()); // fails, harmlessly, if not empty
        }
    }
}

fn slash_path(p: &Path) -> String {
    p.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Splits `<!-- key: value -->` off the start of `src` (after whitespace), if it's there.
fn header_comment<'s>(src: &'s str, key: &str) -> (Option<String>, &'s str) {
    let trimmed = src.trim_start();
    let prefix = format!("<!-- {key}:");
    if let Some(rest) = trimmed.strip_prefix(prefix.as_str()) {
        if let Some(end) = rest.find("-->") {
            return (Some(rest[..end].trim().to_string()), &rest[end + 3..]);
        }
    }
    (None, src)
}

/// Replaces each `{{name}}` in `template` with its value, in one pass, so text inside
/// values (like `${{ secrets.X }}` in a code block) is never touched.
/// `{{` followed by anything but a lowercase name is left as is.
fn fill(template: &str, vars: &[(&str, &str)]) -> Result<String, String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let name_len = after
            .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
            .unwrap_or(after.len());
        if name_len > 0 && after[name_len..].starts_with("}}") {
            let name = &after[..name_len];
            let Some((_, value)) = vars.iter().find(|(k, _)| *k == name) else {
                return Err(format!("unknown placeholder {{{{{name}}}}}"));
            };
            out.push_str(value);
            rest = &after[name_len + 2..];
        } else {
            out.push_str("{{");
            rest = after;
        }
    }
    out.push_str(rest);
    Ok(out)
}
