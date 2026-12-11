"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const script = path.join(__dirname, "..", "scripts", "publish.mjs");
const load = () => import("../scripts/publish.mjs");

const PLATFORMS = [
  "darwin-arm64",
  "darwin-x64",
  "linux-x64",
  "linux-arm64",
  "win32-x64",
  "win32-arm64",
];

function scratch(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-publish-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

// A folder of empty files named as `npm pack` names the release's tarballs.
function fakeTarballs(root, version, skip) {
  const dir = path.join(root, "npm-dist");
  fs.mkdirSync(dir);
  const names = [
    ...PLATFORMS.map((platform) => `klavo-${platform}-${version}.tgz`),
    `klavo-cli-${version}.tgz`,
  ];
  for (const name of names) {
    if (name !== skip) fs.writeFileSync(path.join(dir, name), "");
  }
  return dir;
}

// Stands in for npm: records what it is asked, and says `published` are
// already on the registry.
function fakeNpm(published = []) {
  const calls = [];
  return {
    calls,
    view(spec) {
      calls.push(["view", spec]);
      return published.includes(spec) ? spec.slice(spec.lastIndexOf("@") + 1) : "";
    },
    publish(args) {
      calls.push(["publish", ...args]);
      return 0;
    },
  };
}

test("the platform packages are published first and the launcher last", async (t) => {
  const { publishAll } = await load();
  const dir = fakeTarballs(scratch(t), "1.2.3");
  const npm = fakeNpm();
  publishAll({ dir, version: "1.2.3", dryRun: false, npm, log: () => {} });

  const published = npm.calls.filter(([what]) => what === "publish");
  assert.equal(published.length, 7);
  assert.deepEqual(
    published.map(([, , file]) => path.basename(file)),
    [
      ...PLATFORMS.map((platform) => `klavo-${platform}-1.2.3.tgz`),
      "klavo-cli-1.2.3.tgz",
    ],
  );
  for (const [, ...args] of published) {
    // npm reads `folder/file.tgz` as a GitHub repository; an absolute path
    // can only be a file.
    assert.ok(path.isAbsolute(args[1]), args[1]);
    assert.deepEqual(
      [args[0], ...args.slice(2)],
      ["publish", "--access", "public", "--provenance"],
    );
  }
});

test("a dry run asks npm for a dry run, without provenance", async (t) => {
  const { publishAll } = await load();
  const dir = fakeTarballs(scratch(t), "1.2.3");
  const npm = fakeNpm();
  publishAll({ dir, version: "1.2.3", dryRun: true, npm, log: () => {} });
  const published = npm.calls.filter(([what]) => what === "publish");
  assert.equal(published.length, 7);
  for (const [, ...args] of published) {
    assert.deepEqual(args.slice(2), ["--access", "public", "--dry-run"]);
  }
});

test("a package that is already on npm is left alone", async (t) => {
  const { publishAll } = await load();
  const dir = fakeTarballs(scratch(t), "1.2.3");
  const npm = fakeNpm(["@klavo/darwin-arm64@1.2.3", "@klavo/linux-x64@1.2.3"]);
  const said = [];
  publishAll({
    dir,
    version: "1.2.3",
    dryRun: false,
    npm,
    log: (line) => said.push(line),
  });

  assert.deepEqual(
    npm.calls.filter(([what]) => what === "view").map(([, spec]) => spec),
    [
      ...PLATFORMS.map((platform) => `@klavo/${platform}@1.2.3`),
      "@klavo/cli@1.2.3",
    ],
  );
  const published = npm.calls
    .filter(([what]) => what === "publish")
    .map(([, , file]) => path.basename(file));
  assert.equal(published.length, 5);
  assert.ok(!published.includes("klavo-darwin-arm64-1.2.3.tgz"));
  assert.ok(!published.includes("klavo-linux-x64-1.2.3.tgz"));
  assert.ok(said.some((line) => /@klavo\/darwin-arm64.*already/.test(line)));
});

test("nothing is published when a tarball is missing", async (t) => {
  const { publishAll } = await load();
  const dir = fakeTarballs(scratch(t), "1.2.3", "klavo-win32-arm64-1.2.3.tgz");
  const npm = fakeNpm();
  assert.throws(
    () => publishAll({ dir, version: "1.2.3", dryRun: false, npm, log: () => {} }),
    /klavo-win32-arm64-1\.2\.3\.tgz/,
  );
  assert.deepEqual(npm.calls, []);
});

test("a publish that fails stops the rest", async (t) => {
  const { publishAll } = await load();
  const dir = fakeTarballs(scratch(t), "1.2.3");
  const npm = fakeNpm();
  let count = 0;
  npm.publish = () => (++count === 2 ? 1 : 0);
  assert.throws(
    () => publishAll({ dir, version: "1.2.3", dryRun: false, npm, log: () => {} }),
    /@klavo\/darwin-x64/,
  );
  assert.equal(count, 2);
});

test("the command rehearses a publish of real tarballs with npm itself", async (t) => {
  const { packAll, targets } = await import("../scripts/pack.mjs");
  const root = scratch(t);
  for (const [target, { exe }] of Object.entries(targets)) {
    fs.mkdirSync(path.join(root, "binaries", target), { recursive: true });
    fs.writeFileSync(path.join(root, "binaries", target, exe), target);
  }
  packAll({
    version: "1.2.3",
    binaries: path.join(root, "binaries"),
    out: path.join(root, "out"),
  });
  const shell = process.platform === "win32";
  // No registry can be reached, so nothing here could publish for real.
  const env = {
    ...process.env,
    npm_config_registry: "http://127.0.0.1:1",
    npm_config_fetch_retries: "0",
    npm_config_userconfig: path.join(root, "no-npmrc"),
  };
  fs.mkdirSync(path.join(root, "npm-dist"));
  for (const name of fs.readdirSync(path.join(root, "out"))) {
    const packed = spawnSync(
      "npm",
      ["pack", `./out/${name}`, "--pack-destination", "npm-dist"],
      { cwd: root, env, shell, encoding: "utf8" },
    );
    assert.equal(packed.status, 0, packed.stderr);
  }

  // A relative folder, as the release workflow passes it.
  const ran = spawnSync(
    process.execPath,
    [script, "--dir", "npm-dist", "--version", "1.2.3", "--dry-run"],
    { cwd: root, env, encoding: "utf8" },
  );
  assert.equal(ran.status, 0, ran.stderr);
  assert.match(ran.stdout, /Publishing klavo 1\.2\.3 \(dry run\)/);

  const real = spawnSync(
    process.execPath,
    [script, "--dir", "npm-dist", "--version", "9.9.9", "--dry-run"],
    { cwd: root, env, encoding: "utf8" },
  );
  assert.equal(real.status, 1);
  assert.match(real.stderr, /klavo-cli-9\.9\.9\.tgz/);
});
