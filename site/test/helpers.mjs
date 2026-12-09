// Helpers for the site tests. They read the built site in dist/, so run them after `astro build`.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const siteRoot = fileURLToPath(new URL('..', import.meta.url));
export const dist = new URL('../dist/', import.meta.url);

/** Reads a source file relative to site/. */
export function source(relPath) {
  return readFileSync(new URL(`../${relPath}`, import.meta.url), 'utf8');
}

/** The built HTML for a site path: '/', '/404.html' or '/docs/x/'. */
export function page(sitePath) {
  let rel = sitePath.replace(/^\//, '');
  if (rel === '' || rel.endsWith('/')) rel += 'index.html';
  return readFileSync(new URL(rel, dist), 'utf8');
}

/** Text with tags removed and whitespace collapsed, for asserting on copy. */
export function textOf(html) {
  return html.replace(/<[^>]*>/g, '').split(/\s+/).filter(Boolean).join(' ');
}

/** The opening tags in `html` named `name`, e.g. every `<pre ...>`. */
export function openingTags(html, name) {
  return [...html.matchAll(new RegExp(`<${name}(?=[\\s>])[^>]*>`, 'g'))].map((m) => m[0]);
}

/** WCAG contrast ratio between two #rrggbb colors. */
export function contrast(a, b) {
  const lum = (hex) => {
    const h = hex.replace('#', '');
    const c = (i) => {
      const v = parseInt(h.slice(i, i + 2), 16) / 255;
      return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * c(0) + 0.7152 * c(2) + 0.0722 * c(4);
  };
  const [x, y] = [lum(a), lum(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

/** The values a custom property is given in a stylesheet, in order (light first, then dark). */
export function tokenValues(css, name) {
  return [...css.matchAll(new RegExp(`${name}:\\s*([^;]+);`, 'g'))].map((m) => m[1].trim());
}
