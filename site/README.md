# klavo.dev

The website, built by a small generator in this crate from `site/` and `../docs/`.

```sh
cargo run -p klavo-site                          # builds into target/site
python3 -m http.server -d target/site 8000       # preview at http://localhost:8000
```

`cargo test -p klavo-site` builds the real site too and fails on any broken link.

## Where things live

- `templates/layout.html`: the page shell (header, footer). Placeholders: `{{title}}`, `{{description}}`, `{{canonical}}`, `{{body_class}}`, `{{body}}`.
- `templates/doc.html`: the docs layout. Placeholders: `{{nav}}`, `{{content}}`, `{{prev_next}}`, `{{edit_url}}`.
- `pages/*.html`: hand-written pages. Each starts with `<!-- title: … -->` and `<!-- description: … -->`. `index.html` is `/`, `404.html` is `/404.html`, `x.html` is `/x/`.
- `static/`: copied as is (styles, script, fonts, favicon, `CNAME`).
- `../docs/*.md`: the documentation, each at `/docs/<name>/`; `docs/README.md` is `/docs/`.

## Writing docs

Docs are plain GitHub Markdown, so they read the same on GitHub and on the site:

- The first `# ` heading is the page title.
- The first list in `docs/README.md` sets the sidebar order. Every doc must be in it.
- Link to other docs by file (`run.md#denied-names`) and to the rest of the repository with `../` (`../README.md`). The build checks every link and anchor.
- `> [!NOTE]` and `> [!WARNING]` render as callouts.

## Fonts

Inter, Instrument Serif and JetBrains Mono, latin subsets from Fontsource 5.3.1, under the SIL Open Font License (see `static/fonts/LICENSE-*.txt`). The site loads nothing from other hosts.
