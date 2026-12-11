import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { page, source, textOf, openingTags, contrast, tokenValues, dist } from './helpers.mjs';
import { LAUNCHED, SITE_URL, robotsHead, robotsTxt } from '../src/site.config.mjs';

test('homepage first screen', () => {
  const home = page('/');
  const text = textOf(home);
  assert.ok(home.includes('<h1>Team secrets that live in <em>your repo,</em> unlocked by <em>your fingerprint.</em></h1>'));
  assert.ok(text.includes("Klavo keeps your team's secrets encrypted in git with SOPS. Your key comes from your password manager, and Touch ID or Windows Hello approves every unlock. No key files on disk."));
  assert.ok(home.includes('<code id="install-npm">npm i -g @klavo/cli</code>'), 'install command is selectable text');
  for (const label of [
    'In your repo', 'Secrets sit next to your code', 'On your laptop', 'Your password manager unlocks',
    'Touch ID approves. No key file ever touches your disk.', 'In your process', 'Your app gets the values',
    'klavo run -g staging -- npm run dev',
  ]) assert.ok(text.includes(label), `missing ${label}`);
  assert.ok(text.includes('Nothing else to run: no vault server no SaaS no cloud KMS'), text);
  assert.equal(home.split('<s>').length - 1, 3);
  assert.ok(home.includes('<a href="/docs/">Docs</a>'));
  assert.ok(home.includes('href="/#how"'));
  assert.ok(home.includes('href="https://github.com/rustware/klavo"'));
  assert.ok(home.includes('rel="icon" href="/favicon.svg"'));
});

test('homepage sections', () => {
  const home = page('/');
  for (const id of ['how', 'tui', 'install']) assert.ok(home.includes(`id="${id}"`), `missing #${id}`);
  for (const s of ['cargo install klavo', 'npx @klavo/cli', 'https://github.com/rustware/klavo/releases',
    'href="/docs/getting-started/"', 'href="/docs/existing-sops/"', 'install-npm-2', 'install-cargo'])
    assert.ok(home.includes(s), `missing ${s}`);
});

test('homepage accessibility basics', () => {
  const home = page('/');
  assert.ok(home.includes('<html lang="en">'));
  assert.equal(openingTags(home, 'h1').length, 1, 'exactly one h1');
  assert.ok(home.includes('<a class="skip" href="#main">') && home.includes('<main id="main">'));
  const figures = home.split('<figure').slice(1).map((f) => f.slice(0, f.indexOf('</figure>')));
  assert.ok(figures.length >= 2, 'hero demo and TUI are figures');
  for (const f of figures) {
    const caption = f.slice(f.indexOf('<figcaption'));
    assert.ok(f.includes('<figcaption') && textOf(caption).length > 20, 'caption describes the drawing');
    assert.ok(f.includes('aria-hidden="true"'), 'drawing is hidden');
  }
  const presInFigures = figures.reduce((n, f) => n + openingTags(f, 'pre').length, 0);
  assert.equal(openingTags(home, 'pre').length, presInFigures, 'every terminal <pre> sits in a captioned figure');
  for (const pre of openingTags(home, 'pre')) assert.ok(pre.includes('tabindex="-1"'), pre);
  for (const b of home.split('<button').slice(1)) {
    assert.ok(b.slice(b.indexOf('>') + 1, b.indexOf('</button>')).trim(), 'button has text');
  }
  for (const img of openingTags(home, 'img')) assert.ok(img.includes('alt='), img);
  for (const s of home.split('<s>').slice(1)) {
    assert.ok(s.startsWith('<span class="visually-hidden">no </span>'), s.slice(0, 60));
  }
});

test('not found page', () => {
  const p = page('/404.html');
  assert.ok(p.includes('<title>Page not found · Klavo</title>'));
  assert.ok(!p.includes('rel="canonical"') && !p.includes('og:url'), 'no canonical URL');
  assert.match(p, /<meta name="robots" content="noindex"\s*\/?>/, 'never indexed');
  assert.ok(p.includes('href="/"') && p.includes('href="/docs/"'));
  assert.ok(textOf(p).includes('This page doesn’t exist.'));
});

test('focus ring is visible in both schemes', () => {
  const tokens = source('src/styles/tokens.css');
  const home = source('src/styles/home.css');
  assert.ok((tokens + home).includes(':focus-visible { outline: 2px solid var(--focus)'), 'focus ring uses --focus');
  const focus = tokenValues(tokens, '--focus');
  const bg = tokenValues(tokens, '--bg');
  assert.deepEqual([focus.length, bg.length], [2, 2], `${focus} ${bg}`);
  focus.forEach((f, i) => assert.ok(contrast(f, bg[i]) >= 3, `focus ring ${f} on ${bg[i]} needs 3:1`));
});

test('robots follow the LAUNCHED switch', () => {
  assert.deepEqual(robotsHead(false), [{ tag: 'meta', attrs: { name: 'robots', content: 'noindex' } }]);
  assert.deepEqual(robotsHead(true), []);
  assert.match(robotsTxt(false), /Disallow: \//);
  assert.match(robotsTxt(true), /Allow: \//);
  assert.match(robotsTxt(true), /Sitemap: https:\/\/klavo\.dev\/sitemap-index\.xml/);
});

test('pages follow the LAUNCHED switch', () => {
  assert.equal(/<meta name="robots" content="noindex"\s*\/?>/.test(page('/')), !LAUNCHED);
  assert.equal(readFileSync(new URL('robots.txt', dist), 'utf8'), robotsTxt(LAUNCHED));
});

test('wrangler config serves the 404 page', () => {
  const config = JSON.parse(source('wrangler.jsonc').replace(/^\s*\/\/.*$/gm, ''));
  assert.equal(config.assets.directory, './dist');
  assert.equal(config.assets.not_found_handling, '404-page');
  assert.equal(config.main, undefined, 'assets only, no Worker script');
  assert.equal(config.workers_dev, true);
  assert.equal(config.preview_urls, false, 'no preview URLs');
  assert.equal(config.previews, undefined, 'no pull request previews');
});

test('wrangler config serves the site domain', () => {
  const config = JSON.parse(source('wrangler.jsonc').replace(/^\s*\/\/.*$/gm, ''));
  assert.deepEqual(config.routes, [{ pattern: new URL(SITE_URL).host, custom_domain: true }]);
});

test('no font or script comes from another host', () => {
  const home = page('/');
  for (const tag of [...openingTags(home, 'link'), ...openingTags(home, 'script')]) {
    const url = (tag.match(/\s(?:href|src)="([^"]*)"/) || [])[1];
    if (url === undefined || /rel="canonical"/.test(tag)) continue;
    assert.ok(url.startsWith('/') && !url.startsWith('//'), tag);
  }
});
