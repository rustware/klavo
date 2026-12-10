// Navigation should feel instant: hashed files are cached for good, fonts are preloaded,
// and hovered links are fetched (or prerendered) before the click.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { page, openingTags, dist } from './helpers.mjs';

const PAGES = ['/', '/404.html', '/docs/', '/docs/run/'];
const YEAR = 'public, max-age=31536000, immutable';
// Long enough to cover hover-to-click, so a prefetched page opens from the browser cache.
const PAGE = 'public, max-age=30';

/** The rules in dist/_headers, as { pattern: { header: value } }. */
function headerRules() {
  const rules = {};
  let current;
  for (const line of readFileSync(new URL('_headers', dist), 'utf8').split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    if (!/^\s/.test(line)) rules[(current = line.trim())] = {};
    else {
      const [name, ...value] = line.trim().split(':');
      rules[current][name.trim()] = value.join(':').trim();
    }
  }
  return rules;
}

/** The URLs of the scripts, stylesheets and preloads a page loads. */
function loadedUrls(html) {
  const urls = [];
  for (const tag of openingTags(html, 'script')) {
    const src = (tag.match(/\ssrc="([^"]*)"/) || [])[1];
    if (src) urls.push(src);
  }
  for (const tag of openingTags(html, 'link')) {
    if (!/rel="(stylesheet|preload|modulepreload)"/.test(tag)) continue;
    urls.push(tag.match(/\shref="([^"]*)"/)[1]);
  }
  return urls;
}

const exists = (url) => existsSync(new URL(url.replace(/^\//, ''), dist));

test('hashed files are cached for a year, pages for 30 seconds', () => {
  const rules = headerRules();
  assert.deepEqual(Object.keys(rules).sort(), ['/', '/_astro/*', '/docs/*', '/pagefind/fragment/*', '/pagefind/index/*']);
  for (const pattern of ['/_astro/*', '/pagefind/fragment/*', '/pagefind/index/*']) assert.equal(rules[pattern]['Cache-Control'], YEAR, pattern);
  for (const pattern of ['/', '/docs/*']) assert.equal(rules[pattern]['Cache-Control'], PAGE, pattern);
});

test('every script, stylesheet and preload a page loads has a hashed name', () => {
  for (const path of PAGES) {
    const urls = loadedUrls(page(path));
    assert.ok(urls.length > 0, path);
    for (const url of urls) {
      assert.match(url, /^\/_astro\//, `${path} loads ${url}`);
      assert.ok(exists(url), `${path} loads missing ${url}`);
    }
  }
});

test('fonts have hashed names', () => {
  // Small stylesheets are inlined into the pages, so look in both.
  const css = readdirSync(new URL('_astro/', dist)).filter((f) => f.endsWith('.css'));
  const sources = [...css.map((f) => readFileSync(new URL(`_astro/${f}`, dist), 'utf8')), ...PAGES.map(page)];
  const fonts = [...new Set(sources.flatMap((text) => [...text.matchAll(/url\(([^)]*\.woff2)\)/g)].map((m) => m[1])))];
  assert.ok(fonts.length >= 3, 'the three font files');
  for (const url of fonts) {
    assert.match(url, /^\/_astro\//, url);
    assert.ok(exists(url), url);
  }
  assert.deepEqual(readdirSync(new URL('fonts/', dist)).filter((f) => f.endsWith('.woff2')), [], 'no unhashed copies');
});

test('every page preloads the body font', () => {
  for (const path of PAGES) {
    const preload = openingTags(page(path), 'link').find((tag) => /rel="preload"/.test(tag) && /inter-latin/.test(tag));
    assert.ok(preload, path);
    assert.match(preload, /as="font"/);
    assert.match(preload, /crossorigin/);
  }
});

test('hovered links are prefetched with fetch(), in every browser', () => {
  const read = (f) => readFileSync(new URL(`_astro/${f}`, dist), 'utf8');
  const scripts = readdirSync(new URL('_astro/', dist)).filter((f) => f.endsWith('.js'));
  // Astro's own prefetch uses <link rel="prefetch">, which Firefox skips when network.prefetch-next is off.
  assert.deepEqual(scripts.filter((f) => read(f).includes('astroPrefetch')), [], "Astro's link prefetch is off");
  // Inline, so it runs without waiting for another request.
  for (const path of PAGES) {
    const inline = [...page(path).matchAll(/<script type="module">([\s\S]*?)<\/script>/g)].map((m) => m[1]);
    assert.ok(inline.some((js) => js.includes('pointerover') && js.includes('focusin') && js.includes('fetch(')), path);
  }
});

test('Chrome prerenders a link once it is hovered', () => {
  const expected = { prerender: [{ where: { href_matches: '/*' }, eagerness: 'moderate' }] };
  for (const path of PAGES) {
    const blocks = [...page(path).matchAll(/<script type="speculationrules">([^<]*)<\/script>/g)];
    assert.equal(blocks.length, 1, path);
    assert.deepEqual(JSON.parse(blocks[0][1]), expected, path);
  }
});
