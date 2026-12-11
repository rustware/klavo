"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const script = path.join(__dirname, "..", "scripts", "release-notes.mjs");
const load = () => import("../scripts/release-notes.mjs");

const CHANGELOG = `# Changelog

Notable changes to Klavo.

## 0.2.0 - 2027-01-05

- Second thing.

### Fixed

- A fix.

## [0.1.10] - 2026-12-20

- Tenth patch.

## 0.1.0 - 2026-12-11

First release.

- First thing.
`;

test("the notes are the body of the version's section", async () => {
  const { releaseNotes } = await load();
  assert.equal(
    releaseNotes(CHANGELOG, "0.2.0"),
    "- Second thing.\n\n### Fixed\n\n- A fix.\n",
  );
  assert.equal(
    releaseNotes(CHANGELOG, "0.1.0"),
    "First release.\n\n- First thing.\n",
  );
});

test("a version in brackets is found", async () => {
  const { releaseNotes } = await load();
  assert.equal(releaseNotes(CHANGELOG, "0.1.10"), "- Tenth patch.\n");
});

test("a version is matched whole, with its dots", async () => {
  const { releaseNotes } = await load();
  // Neither `0.1.1` (a prefix of 0.1.10) nor `0x1x0` has a section.
  assert.equal(releaseNotes(CHANGELOG, "0.1.1"), null);
  assert.equal(releaseNotes(CHANGELOG, "0x1x0"), null);
  assert.equal(releaseNotes(CHANGELOG, "9.9.9"), null);
});

test("a section with nothing in it has no notes", async () => {
  const { releaseNotes } = await load();
  assert.equal(releaseNotes("## 0.3.0\n\n## 0.2.0\n\n- Thing.\n", "0.3.0"), null);
});

test("the command prints the notes, or says there are none and fails", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-notes-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "CHANGELOG.md");
  fs.writeFileSync(file, CHANGELOG);

  const ok = spawnSync(process.execPath, [script, "0.1.0", file], {
    encoding: "utf8",
  });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout, "First release.\n\n- First thing.\n");

  const bad = spawnSync(process.execPath, [script, "9.9.9", file], {
    encoding: "utf8",
  });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /9\.9\.9/);
  assert.equal(bad.stdout, "");
});
