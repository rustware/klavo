import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  thirdPartyInHtml, thirdPartyInCss, thirdPartyInJs, JS_URL_ALLOWLIST,
  personalData, missingCommands, brokenLocalLinks,
} from '../scripts/checks.mjs';

const ALL_COMMANDS = ['klavo init', 'klavo onboard', 'klavo whoami', 'klavo add', 'klavo remove', 'klavo grant',
  'klavo revoke', 'klavo group', 'klavo machine add', 'klavo sync', 'klavo status', 'klavo set', 'klavo edit',
  'klavo run', 'klavo key', 'klavo completions'];

test('third-party requests in HTML are caught in every form', () => {
  for (const html of [
    '<img src="https://x.test/a.png" alt="">',
    '<img src="HTTPS://x.test/a.png" alt="">',
    '<img src=" https://x.test/a.png" alt="">',
    '<img srcset="/a.png 1x, https://x.test/b.png 2x" src="/a.png" alt="">',
    '<script src="//x.test/a.js"></script>',
    '<link rel="stylesheet" href="https://x.test/a.css">',
    '<link rel="preload" href="https://x.test/f.woff2" as="font">',
    '<link rel="preconnect" href="https://x.test">',
    '<link rel="dns-prefetch" href="//x.test">',
    '<video poster="https://x.test/p.jpg"></video>',
    '<object data="https://x.test/x.swf"></object>',
    '<svg><image href="https://x.test/x.png"/></svg>',
    '<div style="background:url(https://x.test/a.png)"></div>',
    '<style>@import "https://x.test/a.css"</style>',
    '<meta http-equiv="refresh" content="0; url=https://x.test/">',
    '<script>fetch("https://x.test")</script>',
    '<script>import("https://x.test/m.js")</script>',
  ]) {
    assert.equal(thirdPartyInHtml(html).length, 1, html);
  }
});

test('navigation links and metadata are not requests', () => {
  assert.deepEqual(thirdPartyInHtml(
    '<a href="https://github.com/rustware/klavo">GitHub</a><link rel="canonical" href="https://klavo.dev/">'
    + '<meta property="og:url" content="https://klavo.dev/"><link rel="sitemap" href="/sitemap-index.xml">',
  ), []);
});

test('third-party requests in CSS are caught', () => {
  for (const css of ['url(//x.test/a)', '@font-face { src: url(https://x.test/a.woff2) }', '@import "https://x.test/a.css";',
    'a { background: image-set("https://x.test/x.png" 1x) }', 'a { background: URL(//x.test/x.png) }']) {
    assert.equal(thirdPartyInCss(css).length, 1, css);
  }
  assert.deepEqual(thirdPartyInCss('/* url(https://x.test) */ a { b: url(/fonts/a.woff2) }'), []);
});

test('an unlisted URL in a JS file is reported', () => {
  const found = thirdPartyInJs('a("https://cdn.test/x.js")', JS_URL_ALLOWLIST);
  assert.equal(found.length, 1);
  assert.match(found[0], /https:\/\/cdn\.test\/x\.js/);
  assert.deepEqual(thirdPartyInJs('createElementNS("http://www.w3.org/2000/svg")', JS_URL_ALLOWLIST), []);
});

test('personal data is caught', () => {
  for (const text of ['see /Users/someone/x', 'C:\\Users\\x', 'mail a.person@example.org today', 'path /home/someone']) {
    assert.ok(personalData(text).length >= 1, text);
  }
  assert.deepEqual(personalData('> app@1.4.0 dev, Co-Authored-By noreply@anthropic.com'), []);
});

test('every command has a heading', () => {
  const doc = ALL_COMMANDS.map((c) => `## \`${c}\`\n\ntext\n`).join('\n');
  assert.deepEqual(missingCommands(doc), []);
  const problems = missingCommands(doc.replace('## `klavo sync`', 'klavo sync'));
  assert.equal(problems.length, 1);
  assert.match(problems[0], /klavo sync/);
});

test('broken site-relative links and anchors are caught', () => {
  const files = new Map([
    ['index.html', '<h2 id="how">How</h2>'],
    ['docs/index.html', '<h1 id="_top">Docs</h1>'],
    ['site.js', ''],
  ]);
  const html = '<a href="/docs/">ok</a><a href="/#how">ok</a><script src="/site.js"></script>'
    + '<a href="#local">same page</a><a href="https://x.test/">external</a>';
  assert.deepEqual(brokenLocalLinks('index.html', html + '<b id="local"></b>', files), []);
  assert.equal(brokenLocalLinks('index.html', '<a href="/nope/">x</a>', files).length, 1);
  assert.equal(brokenLocalLinks('index.html', '<a href="/#nope">x</a>', files).length, 1);
  assert.equal(brokenLocalLinks('index.html', '<img src="/missing.png" alt="">', files).length, 1);
});

test('allowlist entries match whole URLs, not prefixes', () => {
  assert.equal(thirdPartyInJs('a("https://pagead.test/x.js")', ['https://p']).length, 1);
  assert.deepEqual(thirdPartyInJs('new URL(e, "https://p")', ['https://p']), []);
});

test('inline data: images in CSS are not requests', () => {
  assert.deepEqual(thirdPartyInCss(`a{background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'%3E")}`), []);
  assert.deepEqual(thirdPartyInCss("a{mask:url('data:image/svg+xml,<svg xmlns=\"http://www.w3.org/2000/svg\"/>')}"), []);
  assert.equal(thirdPartyInCss('a{background:url("data:x") , url(https://x.test/a.png)}').length, 1);
});

test('more request forms in scripts are caught', () => {
  for (const js of [
    's.src="//cdn.test/a.js"',
    "new WebSocket('wss://live.test/socket')",
    "new WebSocket('ws://live.test/socket')",
    '{"u":"https:\\/\\/cdn.test\\/a.js"}',
  ]) {
    assert.equal(thirdPartyInJs(js, JS_URL_ALLOWLIST).length, 1, js);
  }
  // Comments and regex-free code that merely contain `//` aren't URLs.
  assert.deepEqual(thirdPartyInJs('a = b // comment\nc = "a//b"', JS_URL_ALLOWLIST), []);
});

test('event handlers and pings in HTML are checked', () => {
  assert.equal(thirdPartyInHtml('<img src="/a.png" alt="" onerror="fetch(\'https://x.test/\')">').length, 1);
  assert.equal(thirdPartyInHtml('<a href="/" ping="https://x.test/track">x</a>').length, 1);
});
