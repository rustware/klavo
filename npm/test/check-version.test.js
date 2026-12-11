"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const script = path.join(__dirname, "..", "scripts", "check-version.mjs");
const load = () => import("../scripts/check-version.mjs");

const NAMES = [
  "@klavo/darwin-arm64",
  "@klavo/darwin-x64",
  "@klavo/linux-arm64",
  "@klavo/linux-x64",
  "@klavo/win32-arm64",
  "@klavo/win32-x64",
];

function cargo(version) {
  return `[workspace]\nmembers = ["crates/klavo"]\n\n[workspace.package]\nversion = "${version}"\nedition = "2024"\n\n[workspace.dependencies]\nage = { version = "0.11" }\n`;
}

function launcher(version, change = (deps) => deps) {
  const optionalDependencies = change(
    Object.fromEntries(NAMES.map((name) => [name, version])),
  );
  return JSON.stringify({ name: "@klavo/cli", version, optionalDependencies });
}

test("the tag must match every version", async () => {
  const { checkVersions } = await load();

  const good = checkVersions({
    cargoToml: cargo("0.1.0"),
    launcherJson: launcher("0.1.0"),
    tag: "v0.1.0",
  });
  assert.deepEqual(good, { version: "0.1.0", problems: [] });

  const noTag = checkVersions({
    cargoToml: cargo("0.1.0"),
    launcherJson: launcher("0.1.0"),
  });
  assert.deepEqual(noTag.problems, []);

  const launcherBehind = checkVersions({
    cargoToml: cargo("0.1.0"),
    launcherJson: launcher("0.0.9"),
  });
  assert.equal(launcherBehind.version, "0.1.0");
  assert.ok(
    launcherBehind.problems.some(
      (p) => p.includes("npm/klavo/package.json") && p.includes("0.0.9"),
    ),
    launcherBehind.problems.join("\n"),
  );

  const oneDependency = checkVersions({
    cargoToml: cargo("0.1.0"),
    launcherJson: launcher("0.1.0", (deps) => ({
      ...deps,
      "@klavo/linux-x64": "0.0.9",
    })),
  });
  assert.equal(oneDependency.problems.length, 1);
  assert.match(oneDependency.problems[0], /@klavo\/linux-x64/);
  assert.match(oneDependency.problems[0], /0\.0\.9/);

  const wrongTag = checkVersions({
    cargoToml: cargo("0.1.0"),
    launcherJson: launcher("0.1.0"),
    tag: "v0.1.1",
  });
  assert.equal(wrongTag.problems.length, 1);
  assert.match(wrongTag.problems[0], /tag/);
  assert.match(wrongTag.problems[0], /v0\.1\.1/);

  const tagWithoutV = checkVersions({
    cargoToml: cargo("0.1.0"),
    launcherJson: launcher("0.1.0"),
    tag: "0.1.0",
  });
  assert.equal(tagWithoutV.problems.length, 1);
});

test("the launcher must depend on exactly the platform packages", async () => {
  const { checkVersions } = await load();

  const missing = checkVersions({
    cargoToml: cargo("0.1.0"),
    launcherJson: launcher("0.1.0", (deps) => {
      const { "@klavo/win32-arm64": _dropped, ...rest } = deps;
      return rest;
    }),
  });
  assert.equal(missing.problems.length, 1);
  assert.match(missing.problems[0], /@klavo\/win32-arm64/);

  const extra = checkVersions({
    cargoToml: cargo("0.1.0"),
    launcherJson: launcher("0.1.0", (deps) => ({
      ...deps,
      "left-pad": "0.1.0",
    })),
  });
  assert.equal(extra.problems.length, 1);
  assert.match(extra.problems[0], /left-pad/);
});

test("a Cargo.toml without a workspace version is a problem", async () => {
  const { checkVersions } = await load();
  const result = checkVersions({
    cargoToml: '[package]\nname = "x"\nversion = "9.9.9"\n',
    launcherJson: launcher("0.1.0"),
  });
  assert.equal(result.version, null);
  assert.match(result.problems[0], /Cargo\.toml/);
});

test("the repository's own versions agree", async () => {
  const { checkVersions } = await load();
  const root = path.join(__dirname, "..", "..");
  const result = checkVersions({
    cargoToml: fs.readFileSync(path.join(root, "Cargo.toml"), "utf8"),
    launcherJson: fs.readFileSync(
      path.join(root, "npm", "klavo", "package.json"),
      "utf8",
    ),
  });
  assert.deepEqual(result.problems, []);
});

test("the command prints the version, or the problems and fails", () => {
  const ok = spawnSync(process.execPath, [script], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /^\d+\.\d+\.\d+\n$/);

  const bad = spawnSync(process.execPath, [script, "v99.0.0"], {
    encoding: "utf8",
  });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /tag/);
  assert.equal(bad.stdout, "");
});
