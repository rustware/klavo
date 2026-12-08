// Checks run on every build (see check.mjs). Each returns a list of problems, empty when fine.

/** `<link rel>` values that point somewhere without the browser fetching it. */
export const NAVIGATION_RELS = ['canonical', 'alternate', 'author', 'license', 'help', 'search', 'sitemap', 'me', 'next', 'prev'];

/**
 * URLs that may appear in built JavaScript because nothing ever fetches them.
 * Each entry matches one whole URL, not a prefix, and says why it is harmless.
 * Anything else that looks like a URL fails the build: after a dependency
 * upgrade, read the new one in context before adding it here.
 */
export const JS_URL_ALLOWLIST = [
  // XML namespace names, used to create SVG elements. Identifiers, never fetched.
  'http://www.w3.org/2000/svg',
  'http://www.w3.org/1999/xlink',
  // Starlight's and Pagefind's search UI: a dummy base for `new URL(path, base).pathname`.
  'https://p',
  // Pagefind: a dummy base for parsing result URLs (`new URL(`https://example.com${…}`)`).
  'https://example.com${normalized}',
  'https://example.com${anchored_url}',
  // …and the regex literals that strip that base again (/^https:\/\/example\.com/), as the JS check tokenizes them.
  'https:\\/\\/example.com/,',
  'https:\\/\\/example',
  // Pagefind UI: translator credits (`thanks_to` strings), shown as text, never fetched.
  'https://github.com/pvillaverde',
  'https://github.com/dallyh',
  'https://github.com/diomed',
  'https://github.com/seokho-son',
  'https://yekta.dev',
  'https://goudarzjafari.com',
  'https://harrymkt.github.io',
  // Pagefind highlight: the bundled mark.js license comment.
  'https://markjs.io/',
  'https://git.io/vwTVl',
];

const REQUEST_ATTRS = ['src', 'poster', 'data', 'action', 'formaction', 'background', 'xlink:href'];

const isForeign = (url) => /^\s*(https?:|\/\/)/i.test(url);

function decodeEntities(s) {
  return s
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

/** Script and style bodies, and the HTML with those bodies removed. */
function splitBodies(html) {
  const scripts = [];
  const styles = [];
  const rest = html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/(<script\b[^>]*>)([\s\S]*?)(<\/script>)/gi, (_, open, body, close) => {
      scripts.push(body);
      return open + close;
    })
    .replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (_, open, body, close) => {
      styles.push(body);
      return open + close;
    });
  return { scripts, styles, rest };
}

/** Opening tags with their attributes (names lowercased, values decoded). */
export function parseTags(html) {
  const tags = [];
  const tagRe = /<([a-zA-Z][\w:-]*)((?:\s+[^\s"'>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?)*)\s*\/?>/g;
  const attrRe = /([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
  for (const m of html.matchAll(tagRe)) {
    const attrs = new Map();
    for (const a of (m[2] || '').matchAll(attrRe)) {
      attrs.set(a[1].toLowerCase(), decodeEntities(a[2] ?? a[3] ?? a[4] ?? ''));
    }
    tags.push({ name: m[1].toLowerCase(), attrs });
  }
  return tags;
}

/** Every URL in a tag, and whether the browser fetches it. */
function tagUrls(tag) {
  const found = [];
  for (const [name, value] of tag.attrs) {
    if (name === 'href') {
      let navigation = tag.name === 'a' || tag.name === 'area';
      if (tag.name === 'link') {
        const rels = (tag.attrs.get('rel') || '').toLowerCase().split(/\s+/).filter(Boolean);
        navigation = rels.length > 0 && rels.every((r) => NAVIGATION_RELS.includes(r));
      }
      found.push({ url: value, request: !navigation });
    } else if (REQUEST_ATTRS.includes(name)) {
      found.push({ url: value, request: true });
    } else if (name === 'ping') {
      for (const url of value.split(/\s+/).filter(Boolean)) found.push({ url, request: true });
    } else if (name === 'srcset' || name === 'imagesrcset') {
      for (const candidate of value.split(',')) {
        const url = candidate.trim().split(/\s+/)[0];
        if (url) found.push({ url, request: true });
      }
    }
  }
  if (tag.name === 'meta' && (tag.attrs.get('http-equiv') || '').toLowerCase() === 'refresh') {
    const m = (tag.attrs.get('content') || '').match(/url=\s*['"]?([^'"]+)/i);
    if (m) found.push({ url: m[1].trim(), request: true });
  }
  return found;
}

export function thirdPartyInCss(css) {
  // Comments and inline data: images (their contents are never fetched) don't count.
  const stripped = css
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/url\(\s*(?:"data:[^"]*"|'data:[^']*'|data:[^)]*)\s*\)/gi, 'url()');
  const problems = [];
  for (const m of stripped.matchAll(/https?:\/\/[^\s"')]*|url\(\s*['"]?\/\/[^\s"')]*|["']\/\/[^\s"']*/gi)) {
    problems.push(`loads ${m[0]} from another host`);
  }
  return problems;
}

export function thirdPartyInJs(js, allow = JS_URL_ALLOWLIST) {
  const patterns = [
    /(?:https?|wss?):\/\/[^\s"'`)<>\\]*/gi, // https://host/…, wss://host/…
    /(?:https?|wss?):\\\/\\\/(?:[^\s"'`)<>\\]|\\\/)*/gi, // JSON-escaped https:\/\/host\/…
    /(?<=["'`])\/\/[a-z0-9-]+\.[a-z][^\s"'`)<>\\]*/gi, // protocol-relative "//host/…" in a string
  ];
  const problems = [];
  for (const re of patterns) {
    for (const m of js.matchAll(re)) {
      if (!allow.includes(m[0])) problems.push(`script has ${m[0]}, which may load from another host`);
    }
  }
  return problems;
}

export function thirdPartyInHtml(html, allow = JS_URL_ALLOWLIST) {
  const { scripts, styles, rest } = splitBodies(html);
  const problems = [];
  for (const tag of parseTags(rest)) {
    for (const { url, request } of tagUrls(tag)) {
      if (request && isForeign(url)) problems.push(`<${tag.name}> loads ${url.trim()} from another host`);
    }
    const style = tag.attrs.get('style');
    if (style) problems.push(...thirdPartyInCss(style));
    for (const [name, value] of tag.attrs) {
      if (name.startsWith('on')) problems.push(...thirdPartyInJs(value, allow));
    }
  }
  for (const css of styles) problems.push(...thirdPartyInCss(css));
  for (const js of scripts) problems.push(...thirdPartyInJs(js, allow));
  return problems;
}

/** Machine paths and email addresses that shouldn't be in a public repo. */
export function personalData(text) {
  const problems = [];
  for (const needle of ['/Users/', '/home/', 'C:\\Users']) {
    if (text.includes(needle)) problems.push(`contains ${needle}`);
  }
  for (const raw of text.split(/\s+/)) {
    const word = raw.replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, '');
    const at = word.indexOf('@');
    if (at <= 0) continue;
    const [user, host] = [word.slice(0, at), word.slice(at + 1)];
    const tld = host.split('.').pop();
    if (host.includes('.') && /^[a-z]{2,}$/i.test(tld) && !user.startsWith('noreply')) {
      problems.push(`contains an email address: ${word}`);
    }
  }
  return problems;
}

/** Every Klavo command needs a heading in the command reference. */
export const COMMANDS = ['klavo init', 'klavo onboard', 'klavo whoami', 'klavo add', 'klavo remove', 'klavo grant',
  'klavo revoke', 'klavo group', 'klavo machine add', 'klavo sync', 'klavo status', 'klavo set', 'klavo edit',
  'klavo run', 'klavo key', 'klavo completions'];

export function missingCommands(commandsMd) {
  const headings = commandsMd.split('\n').filter((l) => l.startsWith('#'));
  return COMMANDS.filter((c) => !headings.some((h) => h.includes(c))).map((c) => `no heading for \`${c}\``);
}

/**
 * Site-relative links and resources whose file or #anchor doesn't exist.
 * `files` maps each built file (relative to dist/, e.g. 'docs/index.html') to its contents.
 */
export function brokenLocalLinks(fromFile, html, files) {
  const problems = [];
  const ids = (h) => new Set(parseTags(splitBodies(h).rest).map((t) => t.attrs.get('id')).filter(Boolean));
  for (const tag of parseTags(splitBodies(html).rest)) {
    for (const { url } of tagUrls(tag)) {
      const u = url.trim();
      if (!u || isForeign(u) || /^[a-z][a-z0-9+.-]*:/i.test(u)) continue;
      const [pathAndQuery, hash] = u.split('#');
      const path = pathAndQuery.split('?')[0];
      let target = fromFile;
      if (path) {
        if (!path.startsWith('/')) continue; // the site uses root-relative links only
        let rel = decodeURIComponent(path.slice(1));
        if (rel === '' || rel.endsWith('/')) rel += 'index.html';
        if (!files.has(rel)) {
          problems.push(`links to ${u}, which doesn't exist`);
          continue;
        }
        target = rel;
      }
      const targetHtml = path ? files.get(target) : html;
      if (hash && target.endsWith('.html') && !ids(targetHtml).has(decodeURIComponent(hash))) {
        problems.push(`links to ${u}, but #${hash} doesn't exist`);
      }
    }
  }
  return problems;
}
