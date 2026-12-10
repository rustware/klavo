import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import relativeLinks from 'astro-rehype-relative-markdown-links';
import { rehypeGithubAlerts } from 'rehype-github-alerts';
import { DOC_PAGES, LAUNCHED, REPO_URL, SITE_URL, robotsHead } from './src/site.config.mjs';

export default defineConfig({
  site: SITE_URL,
  trailingSlash: 'always',
  build: { format: 'directory' },
  // The homepage relies on whitespace in white-space: pre blocks that aren't <pre>s.
  compressHTML: false,
  // Off: Astro's prefetch uses <link rel="prefetch">, which Firefox can ignore.
  // src/scripts/prefetch.js does it with fetch() instead. `false`, not omitted: Starlight turns it on otherwise.
  prefetch: false,
  markdown: {
    rehypePlugins: [
      // GitHub-style `> [!NOTE]` alerts, so the docs read the same on GitHub and here.
      rehypeGithubAlerts,
      // Docs link to each other as `name.md`, which works on GitHub; the site needs `/docs/name/`.
      [relativeLinks, { collectionBase: false, trailingSlash: 'always' }],
    ],
  },
  integrations: [
    starlight({
      title: 'Klavo',
      description: 'Team secrets in your repo, unlocked by your fingerprint.',
      plugins: [starlightLinksValidator()],
      components: {
        Head: './src/components/Head.astro',
        SiteTitle: './src/components/SiteTitle.astro',
        // Docs follow the system color scheme, like the homepage.
        ThemeSelect: './src/components/Empty.astro',
      },
      customCss: ['./src/styles/tokens.css', './src/styles/starlight.css'],
      social: [{ icon: 'github', label: 'GitHub', href: REPO_URL }],
      editLink: { baseUrl: `${REPO_URL}/edit/main/site/` },
      head: robotsHead(LAUNCHED),
      disable404Route: true,
      sidebar: [{ label: 'Overview', link: '/docs/' }, ...DOC_PAGES.map((name) => `docs/${name}`)],
    }),
  ],
});
