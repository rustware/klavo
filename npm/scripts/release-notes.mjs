// Prints the notes of one version from the changelog:
//
//   node release-notes.mjs <version> [CHANGELOG.md]
//
// The notes are everything under the heading `## <version>` (or
// `## [<version>]`, with anything after it, such as a date) up to the next
// `## ` heading.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// The section's text, or `null` when there is no such section or it is empty.
export function releaseNotes(changelog, version) {
  const lines = changelog.split(/\r?\n/);
  const isHeading = (line) => line.startsWith("## ");
  const start = lines.findIndex((line) => {
    if (!isHeading(line)) {
      return false;
    }
    const [name] = line.slice(3).trim().split(/\s+/);
    return name === version || name === `[${version}]`;
  });
  if (start === -1) {
    return null;
  }
  const rest = lines.slice(start + 1);
  const end = rest.findIndex(isHeading);
  const body = (end === -1 ? rest : rest.slice(0, end)).join("\n").trim();
  return body === "" ? null : `${body}\n`;
}

function main() {
  const [version, given] = process.argv.slice(2);
  if (version === undefined) {
    process.stderr.write("usage: release-notes.mjs <version> [CHANGELOG.md]\n");
    process.exit(1);
  }
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const file = given ?? path.join(root, "CHANGELOG.md");
  const notes = fs.existsSync(file)
    ? releaseNotes(fs.readFileSync(file, "utf8"), version)
    : null;
  if (notes === null) {
    process.stderr.write(
      `release-notes: ${path.basename(file)} has no notes under a heading \`## ${version}\`\n`,
    );
    process.exit(1);
  }
  process.stdout.write(notes);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
