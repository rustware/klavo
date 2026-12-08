// Site-wide settings for klavo.dev.

/**
 * Flip to true when 0.1 ships. Until then every page carries `noindex` and
 * robots.txt turns crawlers away, so the site can be reviewed on its
 * workers.dev address without showing up in search.
 */
export const LAUNCHED = false;

export const SITE_URL = 'https://klavo.dev';
export const REPO_URL = 'https://github.com/rustware/klavo';

/** Doc pages after the index, in sidebar order. Each is src/content/docs/docs/<name>.md. */
export const DOC_PAGES = ['getting-started', 'concepts', 'team', 'run', 'commands', 'ci', 'existing-sops', 'recovery', 'security'];

/** Head tags that keep search engines away before launch. */
export function robotsHead(launched) {
  return launched ? [] : [{ tag: 'meta', attrs: { name: 'robots', content: 'noindex' } }];
}

/** The robots.txt body. */
export function robotsTxt(launched) {
  return launched
    ? `User-agent: *\nAllow: /\n\nSitemap: ${SITE_URL}/sitemap-index.xml\n`
    : 'User-agent: *\nDisallow: /\n';
}
