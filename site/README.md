# klavo.dev

The website: an [Astro](https://astro.build) site with the docs on [Starlight](https://starlight.astro.build). Cloudflare Workers Builds builds it from this folder and deploys it as static assets on every push to `main`. Pull requests aren't built or previewed there.

Needs Node 22.23.4 or newer, as `package.json` says. Cloudflare builds with Node 24, the version in `.node-version`.

```sh
npm ci
npm run dev       # live preview at http://localhost:4321
npm run build     # builds into dist/, then runs the checks and tests
npm run preview   # serves dist/ the way Cloudflare does (wrangler dev)
```

## Where things live

- `src/pages/index.astro`, `src/pages/404.astro`: the homepage and the 404 page, in `src/layouts/Base.astro`.
- `src/content/docs/docs/*.md`: the documentation, each at `/docs/<name>/`; `README.md` is `/docs/`.
- `src/site.config.mjs`: the site URL, the docs sidebar order (`DOC_PAGES`) and the `LAUNCHED` switch.
- `src/styles/tokens.css`: fonts and color tokens shared by the homepage (`home.css`) and the docs (`starlight.css`).
- `src/assets/fonts/`, `src/scripts/copy.js`: the fonts and the copy-button script. The build gives them hashed names.
- `src/components/Head.astro`, `src/components/SpeculationRules.astro`: what the docs add to Starlight's head (font preload, prerendering).
- `public/`: copied as is (favicon, font licenses, `_headers`).
- `wrangler.jsonc`: the Cloudflare deploy (static assets only, no Worker script), served at `klavo.dev`.
- `scripts/check.mjs`, `test/`: checks and tests that `npm run build` runs.

## Speed

- Hovering or focusing a link fetches its page (Astro prefetch). Chrome and Edge also render it in the background (speculation rules), so the click is instant.
- Files with a hash in their name (`/_astro/*`, the search index) are cached for a year (`public/_headers`). Pages revalidate on every visit, so a deploy shows up at once.
- Every page preloads the body font.

## Writing docs

Docs are Markdown that reads well on GitHub too:

- Each page starts with front matter: `title` (shown as the page heading) and `description`. Don't add a `# ` heading.
- A new page also goes in `DOC_PAGES` in `src/site.config.mjs`, which sets the sidebar order.
- Link to other docs by file (`run.md#denied-names`); the build turns these into site links and fails on a broken link or anchor. Link to the rest of the repository with a full GitHub URL.
- `> [!NOTE]` and `> [!WARNING]` render as callouts.
- Every command needs a heading in `commands.md` (the build checks the list in `scripts/checks.mjs`).

## Search engines

`LAUNCHED` in `src/site.config.mjs` is `true`: `robots.txt` allows crawling and points to the sitemap, and pages carry no `noindex`. The 404 page always carries `noindex`. Setting `LAUNCHED` to `false` hides the whole site from search again: every page gets `noindex` and `robots.txt` turns crawlers away.

## What the build checks

`npm run build` fails if a page, stylesheet or script would load anything from another host, if a site link or anchor points nowhere, if the docs or pages contain a machine path or an email address, or if a command is undocumented. URL-shaped strings in generated JavaScript that are never fetched are listed, with the reason, in `scripts/checks.mjs`.

## Fonts

Inter, Instrument Serif and JetBrains Mono, latin subsets from Fontsource 5.3.1, under the SIL Open Font License (see `public/fonts/LICENSE-*.txt`; the font files are in `src/assets/fonts/`). The site loads nothing from other hosts.
