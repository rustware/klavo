import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { page, source, contrast, tokenValues } from './helpers.mjs';
import { DOC_PAGES, LAUNCHED } from '../src/site.config.mjs';

const DOCS_DIR = 'src/content/docs/docs';
const docFiles = () => readdirSync(new URL(`../${DOCS_DIR}/`, import.meta.url)).filter((f) => f.endsWith('.md'));
const docPaths = () => ['/docs/', ...DOC_PAGES.map((n) => `/docs/${n}/`)];
const NOINDEX = /<meta name="robots" content="noindex"\s*\/?>/;

/** Source text outside fenced code blocks. */
function prose(md) {
  return md.split(/^```.*$/m).filter((_, i) => i % 2 === 0).join('\n');
}

test('every doc has its URL', () => {
  assert.deepEqual(DOC_PAGES, ['getting-started', 'concepts', 'team', 'run', 'commands', 'ci', 'existing-sops', 'recovery', 'security']);
  for (const p of docPaths()) assert.ok(page(p).includes('<h1'), p);
});

test('sidebar follows the docs order', () => {
  const html = page('/docs/');
  const start = html.indexOf('<nav class="sidebar');
  assert.ok(start >= 0, 'sidebar nav');
  const nav = html.slice(start, html.indexOf('</nav>', start));
  const hrefs = [...nav.matchAll(/href="(\/docs\/[^"]*)"/g)].map((m) => m[1]);
  assert.deepEqual(hrefs, docPaths());
  const firstLabel = nav.match(/href="\/docs\/"[^>]*>\s*(?:<[^>]+>\s*)*([^<]+)/)[1].trim();
  assert.equal(firstLabel, 'Overview');
});

test('doc titles come from front matter', () => {
  for (const f of docFiles()) {
    const md = source(`${DOCS_DIR}/${f}`);
    assert.match(md, /^---\ntitle: .+\n/, f);
    assert.match(md.split('\n---\n')[0], /\ndescription: .+/, f);
    const body = md.slice(md.indexOf('\n---\n', 4) + 5);
    assert.ok(!/^# /m.test(prose(body)), `${f} still has a # heading`);
  }
  assert.match(page('/docs/existing-sops/'), /<h1[^>]*>Adopting an existing \.sops\.yaml<\/h1>/);
});

test('relative doc links become site URLs', () => {
  assert.ok(page('/docs/').includes('href="/docs/getting-started/"'));
  for (const p of docPaths()) {
    // Absolute links (the "Edit page" link to GitHub) may end in .md; site-relative ones may not.
    assert.ok(!/href="(?!https?:)[^"]*\.md(#[^"]*)?"/.test(page(p)), `${p} links to a .md file`);
  }
});

test('doc sources link only to sibling .md files that exist', () => {
  const files = new Set(docFiles());
  for (const f of files) {
    const md = prose(source(`${DOCS_DIR}/${f}`));
    assert.ok(!md.includes('](../'), `${f} links outside the docs folder`);
    for (const [, target] of md.matchAll(/\]\(([^)#\s]+\.md)(#[^)]*)?\)/g)) {
      assert.ok(files.has(target), `${f} links to missing ${target}`);
    }
  }
});

test('alerts render as callouts', () => {
  // security.md's warning stays after launch, unlike the index's "not released yet" note.
  assert.ok(page('/docs/security/').includes('markdown-alert-warning'));
  assert.ok(source('src/styles/starlight.css').includes('.markdown-alert'));
});

test('edit link points at the source on GitHub', () => {
  assert.ok(page('/docs/run/').includes('https://github.com/rustware/klavo/edit/main/site/src/content/docs/docs/run.md'));
});

test('no theme toggle', () => {
  for (const p of docPaths()) assert.ok(!page(p).includes('starlight-theme-select'), p);
});

test('docs header uses the Klavo logo', () => {
  const html = page('/docs/');
  assert.ok(html.includes('M11.2 8H20.5'), 'logo-1 mark');
  assert.ok(html.includes('<a class="logo" href="/"'), 'logo links home');
});

test('doc pages follow the LAUNCHED switch', () => {
  for (const p of docPaths()) assert.equal(NOINDEX.test(page(p)), !LAUNCHED, p);
});

test('starlight theme maps the focus token in both schemes', () => {
  const css = source('src/styles/starlight.css');
  assert.match(css, /:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--focus\)/);
  assert.match(css, /--sl-color-bg:\s*var\(--bg\)/);
  const tokens = source('src/styles/tokens.css');
  const [focus, bg] = [tokenValues(tokens, '--focus'), tokenValues(tokens, '--bg')];
  focus.forEach((f, i) => assert.ok(contrast(f, bg[i]) >= 3, `${f} on ${bg[i]}`));
});

test('every doc file is in the sidebar', () => {
  // A page missing from DOC_PAGES would be published but unreachable from the sidebar.
  const pages = docFiles().filter((f) => f !== 'README.md').map((f) => f.replace(/\.md$/, '')).sort();
  assert.deepEqual(pages, [...DOC_PAGES].sort());
});
