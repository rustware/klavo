"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { packageFor, binaryName } = require("../klavo/lib/platform.js");

const script = path.join(__dirname, "..", "scripts", "pack.mjs");
const load = () => import("../scripts/pack.mjs");

const RUST_TARGETS = [
  "aarch64-apple-darwin",
  "x86_64-apple-darwin",
  "x86_64-unknown-linux-musl",
  "aarch64-unknown-linux-musl",
  "x86_64-pc-windows-msvc",
  "aarch64-pc-windows-msvc",
];

// A binaries folder as the release build leaves it: one folder per Rust
// target holding that target's binary. `skip` leaves one target out.
function binaries(root, skip) {
  const dir = path.join(root, "binaries");
  for (const target of RUST_TARGETS) {
    if (target === skip) continue;
    const exe = target.includes("windows") ? "klavo.exe" : "klavo";
    fs.mkdirSync(path.join(dir, target), { recursive: true });
    // Mode 0644: packing must set the executable bit itself.
    fs.writeFileSync(path.join(dir, target, exe), `binary for ${target}`, {
      mode: 0o644,
    });
  }
  return dir;
}

function scratch(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-pack-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test("the targets are the six release targets, one package each", async () => {
  const { targets } = await load();
  assert.deepEqual(Object.keys(targets).sort(), [...RUST_TARGETS].sort());
  const names = new Set();
  for (const [target, { platform, arch, exe }] of Object.entries(targets)) {
    const name = packageFor(platform, arch);
    assert.notEqual(name, null, target);
    names.add(name);
    assert.equal(exe, binaryName(platform), target);
  }
  assert.equal(names.size, 6);
});

test("packing writes one package per platform and the launcher", async (t) => {
  const { packAll, targets } = await load();
  const root = scratch(t);
  const out = path.join(root, "out");
  packAll({ version: "1.2.3", binaries: binaries(root), out });

  for (const [target, { platform, arch, exe }] of Object.entries(targets)) {
    const dir = path.join(out, `${platform}-${arch}`);
    const manifest = JSON.parse(
      fs.readFileSync(path.join(dir, "package.json"), "utf8"),
    );
    assert.deepEqual(manifest, {
      name: `@klavo/${platform}-${arch}`,
      version: "1.2.3",
      description: `The Klavo binary for ${platform}-${arch}`,
      homepage: "https://klavo.dev",
      repository: {
        type: "git",
        url: "git+https://github.com/rustware/klavo.git",
        directory: "npm/klavo",
      },
      license: "MIT OR Apache-2.0",
      os: [platform],
      cpu: [arch],
      files: ["bin", "LICENSE-MIT", "LICENSE-APACHE"],
      preferUnplugged: true,
    });
    const binary = path.join(dir, "bin", exe);
    assert.equal(fs.readFileSync(binary, "utf8"), `binary for ${target}`);
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(binary).mode & 0o777, 0o755, target);
    }
    assert.deepEqual(fs.readdirSync(path.join(dir, "bin")), [exe]);
    for (const file of ["README.md", "LICENSE-MIT", "LICENSE-APACHE"]) {
      assert.ok(fs.statSync(path.join(dir, file)).size > 0, `${target} ${file}`);
    }
    // The readme sends people to the package they should install.
    assert.match(
      fs.readFileSync(path.join(dir, "README.md"), "utf8"),
      /npmjs\.com\/package\/@klavo\/cli\b/,
    );
  }

  const launcher = JSON.parse(
    fs.readFileSync(path.join(out, "klavo", "package.json"), "utf8"),
  );
  assert.equal(launcher.name, "@klavo/cli");
  assert.equal(launcher.version, "1.2.3");
  for (const { platform, arch } of Object.values(targets)) {
    assert.equal(
      launcher.optionalDependencies[`@klavo/${platform}-${arch}`],
      "1.2.3",
    );
  }
  assert.equal(Object.keys(launcher.optionalDependencies).length, 6);
  for (const file of [
    "bin/klavo.js",
    "lib/platform.js",
    "README.md",
    "LICENSE-MIT",
    "LICENSE-APACHE",
  ]) {
    assert.ok(fs.existsSync(path.join(out, "klavo", file)), file);
  }
  assert.equal(fs.readdirSync(out).length, 7);
});

// What `npm publish` would upload from a packed folder.
function tarballFiles(dir) {
  const packed = spawnSync("npm", ["pack", "--dry-run", "--json"], {
    cwd: dir,
    encoding: "utf8",
    // npm is a .cmd file on Windows, which only a shell can start.
    shell: process.platform === "win32",
  });
  assert.equal(packed.status, 0, packed.stderr);
  return JSON.parse(packed.stdout)[0]
    .files.map((file) => file.path)
    .sort();
}

test("the tarballs hold the program, the readme and both licences", async (t) => {
  const { packAll } = await load();
  const root = scratch(t);
  const out = path.join(root, "out");
  packAll({ version: "1.2.3", binaries: binaries(root), out });

  assert.deepEqual(tarballFiles(path.join(out, "linux-x64")), [
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "README.md",
    "bin/klavo",
    "package.json",
  ]);
  assert.deepEqual(tarballFiles(path.join(out, "win32-x64")), [
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "README.md",
    "bin/klavo.exe",
    "package.json",
  ]);
  assert.deepEqual(tarballFiles(path.join(out, "klavo")), [
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "README.md",
    "bin/klavo.js",
    "lib/platform.js",
    "package.json",
  ]);
});

test("the command packs, and names a target whose binary is missing", (t) => {
  const root = scratch(t);
  const run = (dir, out) =>
    spawnSync(
      process.execPath,
      [script, "--version", "1.2.3", "--binaries", dir, "--out", out],
      { encoding: "utf8" },
    );

  const ok = run(binaries(root), path.join(root, "out"));
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(fs.readdirSync(path.join(root, "out")).length, 7);

  const other = scratch(t);
  const bad = run(
    binaries(other, "aarch64-unknown-linux-musl"),
    path.join(other, "out"),
  );
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /aarch64-unknown-linux-musl/);
});

test("the command refuses a version that isn't one, and missing options", (t) => {
  const root = scratch(t);
  const dir = binaries(root);
  const badVersion = spawnSync(
    process.execPath,
    [script, "--version", "v1.2.3", "--binaries", dir, "--out", path.join(root, "o")],
    { encoding: "utf8" },
  );
  assert.equal(badVersion.status, 1);
  assert.match(badVersion.stderr, /version/);

  const noOut = spawnSync(
    process.execPath,
    [script, "--version", "1.2.3", "--binaries", dir],
    { encoding: "utf8" },
  );
  assert.equal(noOut.status, 1);
  assert.match(noOut.stderr, /--out/);
});
