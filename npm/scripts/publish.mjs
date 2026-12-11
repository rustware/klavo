// Publishes the npm packages of a release from their tarballs:
//
//   node publish.mjs --dir <dir> --version <version> [--dry-run | --check]
//
// `--dir` holds the seven tarballs `npm pack` made. The platform packages go
// first and the launcher last, because the launcher depends on them. A
// package that is already on npm at this version is left alone, so a release
// that failed halfway can be run again. With `--dry-run` npm goes through
// each publish without uploading anything.
//
// No token is kept anywhere: npm trusts the release workflow itself, which
// npm calls trusted publishing. In GitHub Actions npm asks GitHub for a
// signed statement of which workflow is running, and the registry takes a
// publish from the workflow that the package's settings on npmjs.com name.
// With `--check` the script asks the registry about every package the same
// way and publishes nothing, so a release stops before any of it is out when
// a package's settings are missing.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";

import { isMain } from "./entry.mjs";
import { launcherName, platformPackages } from "./pack.mjs";

const REGISTRY = "https://registry.npmjs.org";
// Who the statement from GitHub is addressed to.
const AUDIENCE = "npm:registry.npmjs.org";
// The oldest npm and Node that trusted publishing works with, from npm's
// documentation.
const NEEDS = { npm: "11.5.1", node: "22.14.0" };
// How long GitHub or npm may take to answer, in milliseconds.
const PATIENCE = 30_000;

// The file `npm pack` writes for a package: `@klavo/linux-x64` at 1.2.3 is
// `klavo-linux-x64-1.2.3.tgz`.
function tarballName(name, version) {
  return `${name.replace(/^@/, "").replace("/", "-")}-${version}.tgz`;
}

// Whether `version` (like 1.2.3) is older than `than`, or isn't a version.
function older(version, than) {
  const numbers = (text) => text.split("-")[0].split(".").map(Number);
  const [have, need] = [numbers(version), numbers(than)];
  for (let i = 0; i < need.length; i += 1) {
    if (have[i] !== need[i]) {
      return !(have[i] > need[i]);
    }
  }
  return false;
}

const realNpm = {
  // npm's own version, or "" when npm can't be run.
  version() {
    const ran = spawnSync("npm", ["--version"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      shell: process.platform === "win32",
    });
    return ran.status === 0 ? ran.stdout.trim() : "";
  },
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

// The packages of a release in the order they are published, each with its
// tarball in `dir`. Throws when a tarball isn't there.
function tarballs(dir, version) {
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
  return packages;
}

export function publishAll({ dir, version, dryRun, npm = realNpm, log = console.log }) {
  const packages = tarballs(dir, version);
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
      // npm adds the provenance by itself when it publishes as a trusted
      // publisher. Asking for it makes a publish without it fail.
      dryRun ? "--dry-run" : "--provenance",
    ]);
    if (status !== 0) {
      throw new Error(`npm didn't publish ${name} ${version}`);
    }
  }
}

// One question to GitHub or npm: the answer's status, and what it said when
// it refused.
async function ask(fetch, url, options) {
  let answer;
  try {
    answer = await fetch(url, {
      ...options,
      headers: { Accept: "application/json", ...options.headers },
      signal: AbortSignal.timeout(PATIENCE),
    });
  } catch (error) {
    return { status: 0, said: error.message };
  }
  let body = null;
  try {
    body = await answer.json();
  } catch {
    // Not JSON: the status has to do.
  }
  return { status: answer.status, body, said: body?.message ?? "" };
}

// Asks npm whether it would take each package of the release from the
// workflow this runs in, and publishes nothing. Throws with every package npm
// refused. What it can't see is which commands a package's settings allow the
// workflow: `npm publish` has to be one of them.
export async function checkTrustedPublishing({
  dir,
  version,
  npm = realNpm,
  env = process.env,
  nodeVersion = process.versions.node,
  fetch = globalThis.fetch,
  log = console.log,
}) {
  const packages = tarballs(dir, version);

  const npmVersion = npm.version();
  const tools = [];
  if (older(npmVersion, NEEDS.npm)) {
    tools.push(
      `npm is ${npmVersion || "missing"}; trusted publishing needs ${NEEDS.npm} or later`,
    );
  }
  if (older(nodeVersion, NEEDS.node)) {
    tools.push(`Node is ${nodeVersion}; trusted publishing needs ${NEEDS.node} or later`);
  }
  if (tools.length > 0) {
    throw new Error(tools.join("\n"));
  }

  // GitHub Actions sets these two in a job that may ask for the statement.
  const { ACTIONS_ID_TOKEN_REQUEST_URL: url, ACTIONS_ID_TOKEN_REQUEST_TOKEN: token } = env;
  if (!url || !token) {
    throw new Error(
      "GitHub gave this job no way to state which workflow it is: " +
        "the job needs the permission `id-token: write`",
    );
  }
  const request = new URL(url);
  request.searchParams.set("audience", AUDIENCE);
  const stated = await ask(fetch, request.href, {
    headers: { Authorization: `Bearer ${token}` },
  });
  const statement = stated.status === 200 ? stated.body?.value : undefined;
  if (!statement) {
    throw new Error(
      `GitHub didn't state which workflow this is: it answered ${stated.status} ${stated.said}`.trim(),
    );
  }

  const refused = [];
  for (const { name } of packages) {
    if (npm.view(`${name}@${version}`) === version) {
      log(`${name} ${version} is already on npm.`);
      continue;
    }
    // The same request npm makes before a publish. Its answer holds a
    // short-lived token for this package, which is left unused.
    const answer = await ask(
      fetch,
      `${REGISTRY}/-/npm/v1/oidc/token/exchange/package/${name.replace("/", "%2f")}`,
      { method: "POST", headers: { Authorization: `Bearer ${statement}` } },
    );
    if (answer.status === 201) {
      log(`npm trusts this workflow for ${name}.`);
    } else {
      refused.push(`${name}: npm answered ${answer.status} ${answer.said}`.trim());
    }
  }
  if (refused.length > 0) {
    throw new Error(
      `${refused.join("\n")}\n` +
        "On npmjs.com, the settings of each of these packages must name this " +
        "repository, this workflow's file and this job's environment as a trusted publisher.",
    );
  }
}

async function main() {
  const { values } = parseArgs({
    options: {
      dir: { type: "string" },
      version: { type: "string" },
      "dry-run": { type: "boolean", default: false },
      check: { type: "boolean", default: false },
    },
  });
  const usage = "usage: publish.mjs --dir <dir> --version <version> [--dry-run | --check]";
  for (const option of ["dir", "version"]) {
    if (values[option] === undefined) {
      throw new Error(`--${option} is missing\n${usage}`);
    }
  }
  if (values.check && values["dry-run"]) {
    throw new Error(`--check and --dry-run don't go together\n${usage}`);
  }
  if (values.check) {
    await checkTrustedPublishing({ dir: values.dir, version: values.version });
  } else {
    publishAll({ dir: values.dir, version: values.version, dryRun: values["dry-run"] });
  }
}

if (isMain(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(`publish: ${error.message}\n`);
    process.exit(1);
  });
}
