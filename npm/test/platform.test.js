"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const test = require("node:test");

const {
  packageFor,
  binaryName,
  binaryPath,
  explainMissing,
} = require("../klavo/lib/platform.js");

test("every supported platform has a package", () => {
  for (const platform of ["darwin", "linux", "win32"]) {
    for (const arch of ["arm64", "x64"]) {
      assert.equal(packageFor(platform, arch), `@klavo/${platform}-${arch}`);
    }
  }
});

test("other platforms have none", () => {
  assert.equal(packageFor("linux", "ia32"), null);
  assert.equal(packageFor("freebsd", "x64"), null);
  assert.equal(packageFor("__proto__", "x64"), null);
});

test("the binary has .exe on Windows only", () => {
  assert.equal(binaryName("win32"), "klavo.exe");
  assert.equal(binaryName("linux"), "klavo");
  assert.equal(binaryName("darwin"), "klavo");
});

test("the binary sits in the platform package's bin folder", () => {
  const root = path.join(path.sep, "x", "@klavo", "linux-x64");
  const resolve = (request) => {
    assert.equal(request, "@klavo/linux-x64/package.json");
    return path.join(root, "package.json");
  };
  assert.equal(
    binaryPath("linux", "x64", resolve),
    path.join(root, "bin", "klavo"),
  );
});

test("a package that isn't installed is reported as missing", () => {
  const resolve = () => {
    throw new Error("Cannot find module");
  };
  assert.throws(() => binaryPath("linux", "x64", resolve), {
    code: "KLAVO_NO_PACKAGE",
  });
});

test("an unsupported platform is reported as missing", () => {
  assert.throws(() => binaryPath("freebsd", "x64", () => "/never"), {
    code: "KLAVO_NO_PACKAGE",
  });
});

test("the message for a skipped package names it and the other installs", () => {
  assert.equal(
    explainMissing("linux", "x64"),
    "klavo: no Klavo binary for linux-x64.\n" +
      "The npm package installs it through the optional dependency @klavo/linux-x64; " +
      "it may have been skipped (for example with --omit=optional), or this " +
      "node_modules folder was copied or mounted from another operating system.\n" +
      "Install Klavo with `cargo install klavo`, or download it from " +
      "https://github.com/rustware/klavo/releases.\n",
  );
});

test("the message for an unsupported platform says there is no build", () => {
  assert.equal(
    explainMissing("freebsd", "x64"),
    "klavo: no Klavo binary for freebsd-x64.\n" +
      "Klavo has no build for this platform.\n" +
      "Install Klavo with `cargo install klavo`, or download it from " +
      "https://github.com/rustware/klavo/releases.\n",
  );
});
