use std::fs;
use std::path::{Path, PathBuf};

use klavo_site::{Config, Report, SiteError, build, check_output};
use tempfile::TempDir;

const LAYOUT: &str = r#"<!doctype html>
<html lang="en"><head><title>{{title}}</title>
<meta name="description" content="{{description}}"><link rel="canonical" href="{{canonical}}">
</head><body class="{{body_class}}"><main id="main">{{body}}</main></body></html>
"#;
const DOC: &str = r#"<div class="doc">{{nav}}<article>{{content}}</article>{{prev_next}}<a href="{{edit_url}}">Edit this page on GitHub</a></div>"#;
const INDEX: &str = "<!-- title: Home -->\n<!-- description: The home page. -->\n<h1>Home</h1>\n";

/// A minimal repository with `site/` and `docs/`; `docs` is (file, contents).
struct Fixture {
    root: TempDir,
    out: TempDir,
}

impl Fixture {
    fn new(docs: &[(&str, &str)]) -> Fixture {
        let root = TempDir::new().unwrap();
        let r = root.path();
        write(r, "site/templates/layout.html", LAYOUT);
        write(r, "site/templates/doc.html", DOC);
        write(r, "site/pages/index.html", INDEX);
        write(r, "site/static/a.txt", "static");
        write(r, "SECURITY.md", "# Security\n");
        for (name, text) in docs {
            write(r, &format!("docs/{name}"), text);
        }
        Fixture {
            root,
            out: TempDir::new().unwrap(),
        }
    }

    fn build(&self) -> Result<Report, Vec<SiteError>> {
        build(&Config {
            root: self.root.path().to_path_buf(),
            out: self.out.path().join("site"),
        })
    }

    fn page(&self, site_path: &str) -> String {
        let mut p = self.out.path().join("site");
        for part in site_path.split('/').filter(|s| !s.is_empty()) {
            p.push(part);
        }
        if site_path.ends_with('/') {
            p.push("index.html");
        }
        fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }
}

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}

fn errors_text(errors: &[SiteError]) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

const README: &str = "# Docs\n\nAll about it.\n\n- [A](a.md)\n- [Run](run.md)\n";
const RUN: &str = "# Running\n\nHow to run.\n\n## Denied names\n\nPATH and friends.\n";

#[test]
fn rewrites_doc_links() {
    let f = Fixture::new(&[
        ("README.md", README),
        (
            "a.md",
            "# A\n\nSee [denied](run.md#denied-names), [index](README.md), [sec](../SECURITY.md).\n",
        ),
        ("run.md", RUN),
    ]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    let a = f.page("/docs/a/");
    assert!(a.contains(r#"href="/docs/run/#denied-names""#), "{a}");
    assert!(a.contains(r#"href="/docs/""#), "{a}");
    assert!(
        a.contains(r#"href="https://github.com/rustware/klavo/blob/main/SECURITY.md""#),
        "{a}"
    );
    assert!(a.contains("<title>A · Klavo docs</title>"), "{a}");
    assert!(a.contains(r#"content="See denied, index, sec.""#), "{a}");
    assert!(a.contains(r#"href="https://klavo.dev/docs/a/""#), "{a}");
}

#[test]
fn headings_get_ids_and_anchor_links() {
    let f = Fixture::new(&[
        ("README.md", README),
        ("a.md", "# A\n\n## `klavo run`\n"),
        ("run.md", RUN),
    ]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    let a = f.page("/docs/a/");
    assert!(
        a.contains(r##"<h2 id="klavo-run"><code>klavo run</code> <a class="anchor" href="#klavo-run" aria-label="Link to this section">#</a></h2>"##),
        "{a}"
    );
}

#[test]
fn duplicate_headings_get_suffixes() {
    let f = Fixture::new(&[
        ("README.md", README),
        (
            "a.md",
            "# A\n\n## Example\n\n## Example\n\n[second](#example-1)\n",
        ),
        ("run.md", RUN),
    ]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    let a = f.page("/docs/a/");
    assert!(a.contains(r#"<h2 id="example">"#), "{a}");
    assert!(a.contains(r#"<h2 id="example-1">"#), "{a}");
}

#[test]
fn broken_link_fails_build() {
    let f = Fixture::new(&[
        ("README.md", README),
        ("a.md", "# A\n\nSee [x](missing.md).\n"),
        ("run.md", RUN),
    ]);
    let errors = errors_text(&f.build().unwrap_err());
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("docs/a.md:3:") && e.contains("missing.md")),
        "{errors:?}"
    );
}

#[test]
fn broken_anchor_fails_build() {
    let f = Fixture::new(&[
        ("README.md", README),
        ("a.md", "# A\n\n[x](run.md#nope) and [y](#also-nope)\n"),
        ("run.md", RUN),
    ]);
    let errors = errors_text(&f.build().unwrap_err());
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("docs/a.md:3:") && e.contains("#nope")),
        "{errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("#also-nope")),
        "{errors:?}"
    );
}

#[test]
fn broken_repo_link_fails_build() {
    let f = Fixture::new(&[
        ("README.md", README),
        ("a.md", "# A\n\n[x](../NOPE.md)\n"),
        ("run.md", RUN),
    ]);
    let errors = errors_text(&f.build().unwrap_err());
    assert!(errors.iter().any(|e| e.contains("NOPE.md")), "{errors:?}");
}

#[test]
fn orphan_doc_fails_build() {
    let f = Fixture::new(&[
        ("README.md", README),
        ("a.md", "# A\n"),
        ("run.md", RUN),
        ("b.md", "# B\n"),
    ]);
    let errors = errors_text(&f.build().unwrap_err());
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("docs/b.md") && e.contains("docs/README.md")),
        "{errors:?}"
    );
}

#[test]
fn listed_doc_without_file_fails_build() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n")]);
    let errors = errors_text(&f.build().unwrap_err());
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("docs/README.md") && e.contains("run.md")),
        "{errors:?}"
    );
}

#[test]
fn unreplaced_placeholder_fails_build() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n"), ("run.md", RUN)]);
    write(
        f.root.path(),
        "site/templates/doc.html",
        "{{nav}}{{content}}{{prev_next}}{{edit_url}}{{oops}}",
    );
    let errors = errors_text(&f.build().unwrap_err());
    assert!(errors.iter().any(|e| e.contains("{{oops}}")), "{errors:?}");
}

#[test]
fn template_like_text_in_docs_is_left_alone() {
    let f = Fixture::new(&[
        ("README.md", README),
        (
            "a.md",
            "# A\n\n```yaml\nkey: ${{ secrets.KLAVO_AGE_KEY }}\nx: {{title}}\n```\n",
        ),
        ("run.md", RUN),
    ]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    let a = f.page("/docs/a/");
    assert!(a.contains("${{ secrets.KLAVO_AGE_KEY }}"), "{a}");
    assert!(a.contains("x: {{title}}"), "{a}");
}

#[test]
fn sidebar_follows_readme_order() {
    let readme =
        "# Docs\n\nIntro.\n\n- [Run](run.md)\n- [A](a.md)\n\nOther list:\n\n- [A again](a.md)\n";
    let f = Fixture::new(&[("README.md", readme), ("a.md", "# A\n"), ("run.md", RUN)]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    let a = f.page("/docs/a/");
    let nav = &a[a.find(r#"<nav class="docs-nav""#).expect("nav")..];
    let nav = &nav[..nav.find("</nav>").unwrap()];
    let (i, r, x) = (
        nav.find(r#"href="/docs/""#).unwrap(),
        nav.find("/docs/run/").unwrap(),
        nav.find("/docs/a/").unwrap(),
    );
    assert!(i < r && r < x, "{nav}");
    assert!(
        nav.contains(r#"<a href="/docs/a/" aria-current="page">A</a>"#),
        "{nav}"
    );
    assert!(
        nav.contains(">Running</a>"),
        "labels come from the target's title: {nav}"
    );
}

#[test]
fn prev_next_links() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n"), ("run.md", RUN)]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    let a = f.page("/docs/a/");
    let pn = &a[a.find(r#"<nav class="prev-next""#).expect("prev-next")..];
    assert!(pn.contains(r#"<a class="prev" href="/docs/">"#), "{pn}");
    assert!(pn.contains(r#"<a class="next" href="/docs/run/">"#), "{pn}");
    let run = f.page("/docs/run/");
    assert!(!run.contains(r#"class="next""#), "last page has no next");
    assert!(run.contains("https://github.com/rustware/klavo/edit/main/docs/run.md"));
}

#[test]
fn alerts_render_as_callouts() {
    let f = Fixture::new(&[
        ("README.md", README),
        (
            "a.md",
            "# A\n\n> [!WARNING]\n> Don't forward your agent.\n\n> [!NOTE]\n> Fine.\n",
        ),
        ("run.md", RUN),
    ]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    let a = f.page("/docs/a/");
    let w = &a[a
        .find(r#"<div class="callout callout-warning">"#)
        .expect("warning callout")..];
    assert!(
        w[..w.find("</div>").unwrap()].contains("Don't forward your agent."),
        "{w}"
    );
    assert!(w.contains("<strong>Warning</strong>"));
    assert!(a.contains(r#"<div class="callout callout-note">"#), "{a}");
}

#[test]
fn tables_scroll_in_a_wrapper() {
    let f = Fixture::new(&[
        ("README.md", README),
        ("a.md", "# A\n\n| a | b |\n|---|---|\n| 1 | 2 |\n"),
        ("run.md", RUN),
    ]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    assert!(
        f.page("/docs/a/")
            .contains(r#"<div class="table-wrap"><table>"#)
    );
}

#[test]
fn pages_static_and_sitemap() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n"), ("run.md", RUN)]);
    write(
        f.root.path(),
        "site/pages/404.html",
        "<!-- title: Not found -->\n<!-- description: Nothing here. -->\n<p>Gone</p>\n",
    );
    let report = f.build().map_err(|e| errors_text(&e)).unwrap();
    let home = f.page("/");
    assert!(
        home.contains("<title>Home</title>") && home.contains("<h1>Home</h1>"),
        "{home}"
    );
    assert!(home.contains(r#"class="page-index""#), "{home}");
    assert!(!home.contains("<!-- title"), "{home}");
    assert!(f.page("/404.html").contains("<p>Gone</p>"));
    assert_eq!(f.page("/a.txt"), "static");
    let sitemap = f.page("/sitemap.xml");
    assert!(
        sitemap.contains("<loc>https://klavo.dev/</loc>")
            && sitemap.contains("<loc>https://klavo.dev/docs/run/</loc>")
    );
    assert!(!sitemap.contains("404"), "{sitemap}");
    let mut pages = report.pages.clone();
    pages.sort();
    assert_eq!(
        pages,
        ["/", "/404.html", "/docs/", "/docs/a/", "/docs/run/"]
    );
}

#[test]
fn rebuild_replaces_previous_output() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n"), ("run.md", RUN)]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    fs::remove_file(f.root.path().join("site/static/a.txt")).unwrap();
    f.build().map_err(|e| errors_text(&e)).unwrap();
    assert!(!f.out.path().join("site/a.txt").exists());
}

#[test]
fn refuses_to_overwrite_a_foreign_directory() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n"), ("run.md", RUN)]);
    write(f.out.path(), "site/precious.txt", "keep me");
    let errors = errors_text(&f.build().unwrap_err());
    assert!(errors.iter().any(|e| e.contains("not empty")), "{errors:?}");
    assert!(f.out.path().join("site/precious.txt").exists());
}

fn check_html(files: &[(&str, &str)]) -> Vec<String> {
    let out = TempDir::new().unwrap();
    for (name, text) in files {
        write(out.path(), name, text);
    }
    errors_text(&check_output(out.path()))
}

#[test]
fn no_third_party_requests() {
    let bad = [
        r#"<script src="https://cdn.example/x.js"></script>"#,
        r#"<link rel="stylesheet" href="https://fonts.example/css">"#,
        r#"<img src="//img.example/x.png" alt="">"#,
    ];
    for html in bad {
        let errors = check_html(&[("index.html", html)]);
        assert_eq!(errors.len(), 1, "{html}: {errors:?}");
        assert!(errors[0].contains("another host"), "{errors:?}");
    }
    let css = check_html(&[(
        "style.css",
        "@font-face { src: url(https://fonts.example/a.woff2) }",
    )]);
    assert_eq!(css.len(), 1, "{css:?}");
    let ok = check_html(&[(
        "index.html",
        r#"<a href="https://github.com/rustware/klavo">GitHub</a><link rel="canonical" href="https://klavo.dev/"><meta property="og:url" content="https://klavo.dev/">"#,
    )]);
    assert!(ok.is_empty(), "{ok:?}");
}

#[test]
fn check_output_finds_missing_pages_files_and_anchors() {
    let errors = check_html(&[
        (
            "index.html",
            r##"<a href="/docs/">ok</a><a href="/docs/#top">ok</a><a href="/nope/">bad</a><a href="#here">ok</a><a href="#gone">bad</a><link rel="stylesheet" href="/style.css"><a href="/docs/#missing">bad</a><p id="here"></p>"##,
        ),
        ("docs/index.html", r#"<h1 id="top">Docs</h1>"#),
        (
            "style.css",
            "body { background: url(/img/missing.png) } .x { font: url('/f.woff2') }",
        ),
        ("f.woff2", ""),
    ]);
    let joined = errors.join("\n");
    assert!(joined.contains("/nope/"), "{joined}");
    assert!(joined.contains("#gone"), "{joined}");
    assert!(joined.contains("/docs/#missing"), "{joined}");
    assert!(joined.contains("/img/missing.png"), "{joined}");
    assert_eq!(errors.len(), 4, "{joined}");
}

#[test]
fn repo_site_builds() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let out = TempDir::new().unwrap();
    let report = build(&Config {
        root,
        out: out.path().join("site"),
    })
    .map_err(|e| errors_text(&e))
    .unwrap();
    assert!(report.pages.contains(&"/".to_string()));
    assert!(report.pages.contains(&"/docs/".to_string()));
    let errors = errors_text(&check_output(&out.path().join("site")));
    assert!(errors.is_empty(), "{errors:?}");
}

/// Builds the repository's real site into a temp dir and returns it with the HTML of `site_path`.
fn repo_page(site_path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let out = TempDir::new().unwrap();
    build(&Config {
        root,
        out: out.path().join("site"),
    })
    .map_err(|e| errors_text(&e))
    .unwrap();
    let mut p = out.path().join("site");
    p.extend(site_path.split('/').filter(|s| !s.is_empty()));
    if site_path.ends_with('/') {
        p.push("index.html");
    }
    fs::read_to_string(p).unwrap()
}

/// Text with tags removed and whitespace collapsed, for asserting on copy.
fn text_of(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn homepage_first_screen() {
    let home = repo_page("/");
    let text = text_of(&home);
    assert!(home.contains("<h1>Team secrets that live in <em>your repo,</em> unlocked by <em>your fingerprint.</em></h1>"), "{home}");
    assert!(text.contains(
        "Klavo keeps your team's secrets encrypted in git with SOPS. Your key comes from your password manager, and Touch ID or Windows Hello approves each use. No key files on disk."
    ));
    assert!(
        home.contains(r#"<code id="install-npm">npm i -g klavo</code>"#),
        "install command is selectable text"
    );
    for label in [
        "In your repo",
        "Secrets sit next to your code",
        "On your laptop",
        "Your password manager unlocks",
        "Touch ID approves. No key file ever touches your disk.",
        "In your process",
        "Your app gets the values",
        "klavo run -g staging -- npm run dev",
    ] {
        assert!(text.contains(label), "missing {label:?}");
    }
    assert!(
        text.contains("Nothing else to run: no vault server no SaaS no cloud KMS"),
        "{text}"
    );
    assert_eq!(home.matches("<s>").count(), 3);
    assert!(home.contains(r#"<a href="/docs/">Docs</a>"#));
    assert!(home.contains(r##"href="/#how""##));
    assert!(home.contains(r#"href="https://github.com/rustware/klavo""#));
    assert!(home.contains(r#"rel="icon" href="/favicon.svg""#));
}

#[test]
fn homepage_sections() {
    let home = repo_page("/");
    for id in ["how", "tui", "install"] {
        assert!(home.contains(&format!(r#"id="{id}""#)), "missing #{id}");
    }
    assert!(home.contains("cargo install klavo"));
    assert!(home.contains("npx klavo"));
    assert!(home.contains("https://github.com/rustware/klavo/releases"));
    assert!(home.contains(r#"href="/docs/getting-started/""#));
    assert!(home.contains(r#"href="/docs/existing-sops/""#));
}

/// The opening tags in `html` named `name`, e.g. every `<pre ...>`.
fn opening_tags<'a>(html: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}");
    html.match_indices(&open)
        .filter(|(i, _)| {
            html[i + open.len()..].starts_with(|c: char| c == '>' || c.is_whitespace())
        })
        .map(|(i, _)| &html[i..i + html[i..].find('>').unwrap() + 1])
        .collect()
}

#[test]
fn homepage_accessibility_basics() {
    let home = repo_page("/");
    assert!(home.contains(r#"<html lang="en">"#));
    assert_eq!(opening_tags(&home, "h1").len(), 1, "exactly one h1");
    assert!(
        home.contains(r##"<a class="skip" href="#main">"##) && home.contains(r#"<main id="main">"#)
    );
    // Terminal and TUI drawings are hidden from assistive tech and described by a caption.
    let figures: Vec<&str> = home
        .split("<figure")
        .skip(1)
        .map(|f| &f[..f.find("</figure>").unwrap()])
        .collect();
    assert!(figures.len() >= 2, "hero demo and TUI are figures");
    for f in &figures {
        let caption = &f[f.find("<figcaption").expect("figcaption")..];
        assert!(
            text_of(caption).len() > 20,
            "caption describes the drawing: {caption}"
        );
        assert!(
            f.contains(r#"aria-hidden="true""#),
            "drawing is hidden: {f}"
        );
    }
    let pres_in_figures: usize = figures.iter().map(|f| f.matches("<pre").count()).sum();
    assert_eq!(
        home.matches("<pre").count(),
        pres_in_figures,
        "every terminal <pre> sits in a captioned figure"
    );
    // Scrolling <pre>s are keyboard-focusable; inside aria-hidden that's a silent tab stop.
    for pre in opening_tags(&home, "pre") {
        assert!(pre.contains(r#"tabindex="-1""#), "{pre}");
    }
    for button in home.split("<button").skip(1) {
        let inner = &button[button.find('>').unwrap() + 1..button.find("</button>").unwrap()];
        assert!(!inner.trim().is_empty(), "button has text");
    }
    for img in opening_tags(&home, "img") {
        assert!(img.contains("alt="), "{img}");
    }
}

#[test]
fn not_found_page() {
    let page = repo_page("/404.html");
    assert!(page.contains(r#"href="/""#) && page.contains(r#"href="/docs/""#));
    assert!(text_of(&page).contains("This page doesn’t exist."));
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn docs_cover_every_command() {
    let commands =
        fs::read_to_string(repo_root().join("docs/commands.md")).expect("docs/commands.md");
    let headings: Vec<&str> = commands.lines().filter(|l| l.starts_with('#')).collect();
    for name in [
        "klavo init",
        "klavo onboard",
        "klavo whoami",
        "klavo add",
        "klavo remove",
        "klavo grant",
        "klavo revoke",
        "klavo group",
        "klavo machine add",
        "klavo sync",
        "klavo status",
        "klavo set",
        "klavo edit",
        "klavo run",
        "klavo key",
        "klavo completions",
    ] {
        assert!(
            headings.iter().any(|h| h.contains(name)),
            "docs/commands.md has no heading for `{name}`"
        );
    }
}

/// Every file under `dir`, recursively.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let p = entry.path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn docs_and_pages_hold_nothing_personal() {
    let root = repo_root();
    let mut files = files_under(&root.join("docs"));
    files.extend(files_under(&root.join("site/pages")));
    files.extend(files_under(&root.join("site/templates")));
    // user@host.tld, where the TLD is letters (so `app@1.4.0` isn't one).
    let email = |w: &str| {
        let w = w.trim_matches(|c: char| !c.is_alphanumeric());
        w.split_once('@').is_some_and(|(user, host)| {
            let tld = host.rsplit('.').next().unwrap_or_default();
            !user.is_empty()
                && host.contains('.')
                && tld.len() >= 2
                && tld.chars().all(|c| c.is_ascii_alphabetic())
                && !user.starts_with("noreply")
        })
    };
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        for needle in ["/Users/", "/home/", "C:\\Users"] {
            assert!(
                !text.contains(needle),
                "{} contains {needle}",
                file.display()
            );
        }
        let found: Vec<&str> = text.split_whitespace().filter(|w| email(w)).collect();
        assert!(
            found.is_empty(),
            "{} contains an email address: {found:?}",
            file.display()
        );
    }
}

#[test]
fn rejects_an_empty_output_path() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n"), ("run.md", RUN)]);
    let errors = errors_text(
        &build(&Config {
            root: f.root.path().to_path_buf(),
            out: PathBuf::new(),
        })
        .unwrap_err(),
    );
    assert!(errors.iter().any(|e| e.contains("empty")), "{errors:?}");
}

#[test]
fn never_builds_into_the_repository_or_a_git_checkout() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n"), ("run.md", RUN)]);
    // Even with a marker planted, the repo root and anything holding .git are refused.
    write(f.root.path(), ".klavo-site", "index.html\n");
    let errors = errors_text(
        &build(&Config {
            root: f.root.path().to_path_buf(),
            out: f.root.path().join("."),
        })
        .unwrap_err(),
    );
    assert!(
        errors.iter().any(|e| e.contains("repository")),
        "{errors:?}"
    );
    assert!(f.root.path().join("docs/README.md").exists());

    let checkout = TempDir::new().unwrap();
    write(checkout.path(), ".git/HEAD", "ref: refs/heads/main\n");
    write(checkout.path(), ".klavo-site", "");
    write(checkout.path(), "notes.txt", "keep me");
    let errors = errors_text(
        &build(&Config {
            root: f.root.path().to_path_buf(),
            out: checkout.path().to_path_buf(),
        })
        .unwrap_err(),
    );
    assert!(errors.iter().any(|e| e.contains(".git")), "{errors:?}");
    assert!(checkout.path().join("notes.txt").exists());
}

#[test]
fn rebuild_refuses_files_it_did_not_write() {
    let f = Fixture::new(&[("README.md", README), ("a.md", "# A\n"), ("run.md", RUN)]);
    f.build().map_err(|e| errors_text(&e)).unwrap();
    write(f.out.path(), "site/notes.txt", "keep me");
    let errors = errors_text(&f.build().unwrap_err());
    assert!(errors.iter().any(|e| e.contains("notes.txt")), "{errors:?}");
    assert!(f.out.path().join("site/notes.txt").exists());
    assert!(
        f.out.path().join("site/index.html").exists(),
        "nothing deleted when refusing"
    );
}

#[test]
fn third_party_requests_in_every_form_are_caught() {
    let cases = [
        r#"<img src="HTTPS://cdn.example/x.png" alt="">"#,
        r#"<img src=" https://cdn.example/x.png" alt="">"#,
        r#"<img srcset="/a.png 1x, https://cdn.example/b.png 2x" src="/a.png" alt="">"#,
        r#"<video poster="https://cdn.example/p.jpg"></video>"#,
        r#"<object data="https://cdn.example/x.swf"></object>"#,
        r#"<svg><image href="https://cdn.example/x.png"/></svg>"#,
        r#"<div style="background: URL(https://cdn.example/x.png)"></div>"#,
        r#"<style>@import url(https://fonts.example/css);</style>"#,
        r#"<link rel="preconnect" href="https://fonts.example">"#,
        r#"<link rel="dns-prefetch" href="//fonts.example">"#,
        r#"<meta http-equiv="refresh" content="0; url=https://elsewhere.example/">"#,
        r#"<script>import("https://cdn.example/m.js")</script>"#,
    ];
    for html in cases {
        let mut files = vec![("index.html", html)];
        if html.contains("/a.png") {
            files.push(("a.png", ""));
        }
        let errors = check_html(&files);
        assert!(
            errors.iter().any(|e| e.contains("another host")),
            "{html}: {errors:?}"
        );
    }
    for css in [
        r#"@import "https://fonts.example/css";"#,
        "a { background: image-set(\"https://cdn.example/x.png\" 1x) }",
        "a { background: URL(//cdn.example/x.png) }",
    ] {
        let errors = check_html(&[("style.css", css)]);
        assert!(
            errors.iter().any(|e| e.contains("another host")),
            "{css}: {errors:?}"
        );
    }
    let js = check_html(&[("site.js", r#"fetch("https://api.example/track")"#)]);
    assert!(js.iter().any(|e| e.contains("another host")), "{js:?}");
}

fn contrast(a: &str, b: &str) -> f64 {
    fn lum(hex: &str) -> f64 {
        let hex = hex.trim_start_matches('#');
        let c = |i: usize| {
            let v = f64::from(u8::from_str_radix(&hex[i..i + 2], 16).unwrap()) / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * c(0) + 0.7152 * c(2) + 0.0722 * c(4)
    }
    let (x, y) = (lum(a), lum(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

/// The values a custom property is given in style.css, in order (light first, then dark).
fn token_values(css: &str, name: &str) -> Vec<String> {
    css.match_indices(&format!("{name}:"))
        .map(|(i, _)| {
            css[i + name.len() + 1..]
                .split(';')
                .next()
                .unwrap()
                .trim()
                .to_string()
        })
        .collect()
}

#[test]
fn focus_ring_is_visible_in_both_schemes() {
    let css = fs::read_to_string(repo_root().join("site/static/style.css")).unwrap();
    assert!(
        css.contains(":focus-visible { outline: 2px solid var(--focus)"),
        "focus ring uses --focus"
    );
    let (focus, bg) = (token_values(&css, "--focus"), token_values(&css, "--bg"));
    assert_eq!((focus.len(), bg.len()), (2, 2), "{focus:?} {bg:?}");
    for (f, b) in focus.iter().zip(&bg) {
        let ratio = contrast(f, b);
        assert!(
            ratio >= 3.0,
            "focus ring {f} on {b} is {ratio:.2}:1; WCAG 1.4.11 needs 3:1"
        );
    }
}
