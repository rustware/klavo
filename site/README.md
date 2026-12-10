# klavo.dev

The website: an [Astro](https://astro.build) site with the docs on [Starlight](https://starlight.astro.build). Cloudflare Workers Builds builds it from this folder and deploys it as static assets on every push to `main`. Pull requests aren't built or previewed there.

Needs Node 24 (see `.node-version`).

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
- `src/assets/fonts/`, `src/scripts/`: the fonts, the copy-button script and the prefetch script.
- `src/components/Head.astro`, `src/components/SpeculationRules.astro`: what the docs add to Starlight's head (font preload, prerendering).
- `public/`: copied as is (favicon, font licenses, `_headers`).
- `wrangler.jsonc`: the Cloudflare deploy (static assets only, no Worker script), served at `klavo.dev`.
- `scripts/check.mjs`, `test/`: checks and tests that `npm run build` runs.

## Speed

- Hovering, touching or focusing a link fetches its page (`src/scripts/prefetch.js`, inlined in every page). It uses `fetch()`, not `<link rel="prefetch">`, which Firefox ignores when `network.prefetch-next` is off (uBlock Origin turns it off). Astro's own prefetch is off.
- Pages are cached for 30 seconds (`public/_headers`), so the click opens the prefetched copy without asking the server again. A deploy reaches returning visitors within 30 seconds.
- Chrome and Edge also render a hovered page in the background (speculation rules).
- Files with a hash in their name (`/_astro/*`, the search index) are cached for a year.
- Every page preloads the body font.

## Writing docs

Docs are Markdown that reads well on GitHub too:

- Each page starts with front matter: `title` (shown as the page heading) and `description`. Don't add a `# ` heading.
- A new page also goes in `DOC_PAGES` in `src/site.config.mjs`, which sets the sidebar order.
- Link to other docs by file (`run.md#denied-names`); the build turns these into site links and fails on a broken link or anchor. Link to the rest of the repository with a full GitHub URL.
- `> [!NOTE]` and `> [!WARNING]` render as callouts.
- Every command needs a heading in `commands.md` (the build checks the list in `scripts/checks.mjs`).

## Before launch

Until 0.1, `LAUNCHED` in `src/site.config.mjs` is `false`: every page carries `noindex` and `robots.txt` turns crawlers away, so the site can be reviewed at its workers.dev address without showing up in search. At launch, set it to `true` and remove the "isn't released yet" note from the docs index.

## What the build checks

`npm run build` fails if a page, stylesheet or script would load anything from another host, if a site link or anchor points nowhere, if the docs or pages contain a machine path or an email address, or if a command is undocumented. URL-shaped strings in generated JavaScript that are never fetched are listed, with the reason, in `scripts/checks.mjs`.

## Fonts

Inter, Instrument Serif and JetBrains Mono, latin subsets from Fontsource 5.3.1, under the SIL Open Font License (see `public/fonts/LICENSE-*.txt`; the font files are in `src/assets/fonts/`). The site loads nothing from other hosts.
