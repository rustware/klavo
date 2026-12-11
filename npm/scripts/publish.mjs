// Publishes the npm packages of a release from their tarballs:
//
//   node publish.mjs --dir <dir> --version <version> [--dry-run]
//
// `--dir` holds the seven tarballs `npm pack` made. The platform packages go
// first and the launcher last, because the launcher depends on them. A
// package that is already on npm at this version is left alone, so a release
// that failed halfway can be run again. With `--dry-run` npm goes through
// each publish without uploading anything.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { launcherName, platformPackages } from "./pack.mjs";

// The file `npm pack` writes for a package: `@klavo/linux-x64` at 1.2.3 is
// `klavo-linux-x64-1.2.3.tgz`.
function tarballName(name, version) {
  return `${name.replace(/^@/, "").replace("/", "-")}-${version}.tgz`;
}

const realNpm = {
  // The version npm has for `name@version`, or "" when it has none.
  view(spec) {
    const ran = spawnSync("npm", ["view", spec, "version"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      // npm is a .cmd file on Windows, which only a shell can start.
      shell: process.platform === "win32",
    });
    return ran.status === 0 ? ran.stdout.trim() : "";
  },
  publish(args) {
    const ran = spawnSync("npm", args, {
      stdio: "inherit",
      shell: process.platform === "win32",
    });
    return ran.status ?? 1;
  },
};

export function publishAll({ dir, version, dryRun, npm = realNpm, log = console.log }) {
  const packages = [...platformPackages(), launcherName()].map((name) => ({
    name,
    // Absolute: npm reads `folder/file.tgz` as a GitHub repository.
    file: path.resolve(dir, tarballName(name, version)),
  }));
  const missing = packages.filter(({ file }) => !fs.existsSync(file));
  if (missing.length > 0) {
    throw new Error(
      missing.map(({ name, file }) => `no tarball for ${name}: expected ${file}`).join("\n"),
    );
  }

  log(`Publishing klavo ${version}${dryRun ? " (dry run)" : ""}`);
  for (const { name, file } of packages) {
    if (npm.view(`${name}@${version}`) === version) {
      log(`${name} ${version} is already on npm.`);
      continue;
    }
    const status = npm.publish([
      "publish",
      file,
      "--access",
      "public",
      dryRun ? "--dry-run" : "--provenance",
    ]);
    if (status !== 0) {
      throw new Error(`npm didn't publish ${name} ${version}`);
    }
  }
}

function main() {
  const { values } = parseArgs({
    options: {
      dir: { type: "string" },
      version: { type: "string" },
      "dry-run": { type: "boolean", default: false },
    },
  });
  for (const option of ["dir", "version"]) {
    if (values[option] === undefined) {
      throw new Error(
        `--${option} is missing\n` +
          "usage: publish.mjs --dir <dir> --version <version> [--dry-run]",
      );
    }
  }
  publishAll({ dir: values.dir, version: values.version, dryRun: values["dry-run"] });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`publish: ${error.message}\n`);
    process.exit(1);
  }
}
