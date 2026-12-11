"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const scripts = path.join(__dirname, "..", "scripts");

// The scripts folder behind a link, as a checkout under a linked folder or a
// linked `node_modules` would have it. A junction needs no special rights on
// Windows; elsewhere Node makes an ordinary symlink.
function linkedScripts(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-entry-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const link = path.join(root, "linked");
  fs.symlinkSync(scripts, link, "junction");
  return link;
}

function run(script, args = []) {
  return spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });
}

test("check-version runs when it is started through a link", (t) => {
  const ran = run(path.join(linkedScripts(t), "check-version.mjs"));
  assert.equal(ran.status, 0, ran.stderr);
  assert.match(ran.stdout, /^\d+\.\d+\.\d+\S*\n$/);
});

// Started with nothing to do, each of these says what it needs and fails.
// Before, through a link, they did nothing and ended as if all was well.
for (const [name, complaint] of [
  ["pack.mjs", /^pack: --version is missing/],
  ["publish.mjs", /^publish: --dir is missing/],
  ["release-notes.mjs", /^usage: release-notes\.mjs/],
]) {
  test(`${name} runs when it is started through a link`, (t) => {
    const ran = run(path.join(linkedScripts(t), name));
    assert.equal(ran.status, 1);
    assert.match(ran.stderr, complaint);
  });
}

test("a script that is only imported doesn't run", async () => {
  const { isMain } = await import("../scripts/entry.mjs");
  const { pathToFileURL } = require("node:url");
  const module = pathToFileURL(path.join(scripts, "pack.mjs")).href;
  assert.equal(isMain(module, path.join(scripts, "pack.mjs")), true);
  assert.equal(isMain(module, path.join(scripts, "publish.mjs")), false);
  assert.equal(isMain(module, path.join(scripts, "no-such-file.mjs")), false);
  assert.equal(isMain(module, undefined), false);
});
