// Runs after `astro build`: fails the build if the site would load anything from
// another host, links to something that doesn't exist, holds personal data, or
// leaves a command undocumented. See checks.mjs for the rules.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  brokenLocalLinks, missingCommands, personalData, thirdPartyInCss, thirdPartyInHtml, thirdPartyInJs,
} from './checks.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const dist = join(root, 'dist');

function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

const problems = [];
const report = (file, list) => list.forEach((p) => problems.push(`${file}: ${p}`));

// The built site.
const files = new Map();
for (const path of walk(dist)) {
  const rel = relative(dist, path).split(sep).join('/');
  if (/\.(html|css|js|mjs)$/.test(rel)) files.set(rel, readFileSync(path, 'utf8'));
  else files.set(rel, '');
}
for (const [rel, text] of files) {
  if (rel.endsWith('.html')) {
    report(`dist/${rel}`, thirdPartyInHtml(text));
    report(`dist/${rel}`, brokenLocalLinks(rel, text, files));
  } else if (rel.endsWith('.css')) {
    report(`dist/${rel}`, thirdPartyInCss(text));
  } else if (/\.m?js$/.test(rel)) {
    report(`dist/${rel}`, [...new Set(thirdPartyInJs(text))]);
  }
}

// The sources people write.
for (const dir of ['src/content/docs', 'src/pages', 'src/layouts', 'src/components']) {
  for (const path of walk(join(root, dir))) {
    report(relative(root, path), personalData(readFileSync(path, 'utf8')));
  }
}
const commands = 'src/content/docs/docs/commands.md';
report(commands, missingCommands(readFileSync(join(root, commands), 'utf8')));

if (problems.length) {
  console.error(`Site checks failed:\n${problems.map((p) => `  ${p}`).join('\n')}`);
  process.exit(1);
}
console.log(`Site checks passed (${files.size} files).`);
