// Checks that every place a version is written agrees:
//
//   node check-version.mjs [tag]
//
// The version in the workspace `Cargo.toml` is the one that counts. The npm
// launcher and each platform package it depends on must have the same one,
// and a release tag must be `v` followed by it. Prints the version, or the
// disagreements.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { platformPackages } from "./pack.mjs";

const LAUNCHER = "npm/klavo/package.json";

// The `version` of the `[workspace.package]` table, or `null`.
function workspaceVersion(cargoToml) {
  let inTable = false;
  for (const line of cargoToml.split(/\r?\n/)) {
    const header = line.match(/^\s*\[([^\]]+)\]\s*(#.*)?$/);
    if (header) {
      inTable = header[1].trim() === "workspace.package";
      continue;
    }
    const version = inTable && line.match(/^\s*version\s*=\s*"([^"]+)"/);
    if (version) {
      return version[1];
    }
  }
  return null;
}

// `cargoToml` and `launcherJson` are the files' texts; `tag` is optional.
export function checkVersions({ cargoToml, launcherJson, tag }) {
  const version = workspaceVersion(cargoToml);
  if (version === null) {
    return {
      version,
      problems: ["Cargo.toml: no version in [workspace.package]"],
    };
  }

  const problems = [];
  const launcher = JSON.parse(launcherJson);
  if (launcher.version !== version) {
    problems.push(
      `${LAUNCHER}: version is ${launcher.version}, Cargo.toml has ${version}`,
    );
  }

  const dependencies = launcher.optionalDependencies ?? {};
  const expected = platformPackages();
  for (const name of expected) {
    if (!(name in dependencies)) {
      problems.push(`${LAUNCHER}: optionalDependencies is missing ${name}`);
    } else if (dependencies[name] !== version) {
      problems.push(
        `${LAUNCHER}: optionalDependencies has ${name} at ` +
          `${dependencies[name]}, Cargo.toml has ${version}`,
      );
    }
  }
  for (const name of Object.keys(dependencies)) {
    if (!expected.includes(name)) {
      problems.push(
        `${LAUNCHER}: optionalDependencies has ${name}, ` +
          "which isn't a Klavo platform package",
      );
    }
  }

  if (tag !== undefined && tag !== `v${version}`) {
    problems.push(
      `tag: ${tag}, but Cargo.toml has ${version} (the tag would be v${version})`,
    );
  }
  return { version, problems };
}

function main() {
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const { version, problems } = checkVersions({
    cargoToml: fs.readFileSync(path.join(root, "Cargo.toml"), "utf8"),
    launcherJson: fs.readFileSync(path.join(root, LAUNCHER), "utf8"),
    tag: process.argv[2],
  });
  if (problems.length > 0) {
    process.stderr.write(`${problems.join("\n")}\n`);
    process.exit(1);
  }
  process.stdout.write(`${version}\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
