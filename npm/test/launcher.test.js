"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { packageFor, binaryName } = require("../klavo/lib/platform.js");

const unix = process.platform !== "win32";
const launcherSource = path.join(__dirname, "..", "klavo");

// A folder with the launcher installed in `node_modules`, and, with
// `withBinary`, the platform package next to it. Its "binary" is a copy of
// Node, so a test hands it a script through the launcher: `-e <script>`.
function install(withBinary) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "klavo-npm-"));
  const modules = path.join(root, "node_modules");
  fs.cpSync(launcherSource, path.join(modules, "klavo"), { recursive: true });
  if (withBinary) {
    const name = packageFor(process.platform, process.arch);
    const dir = path.join(modules, ...name.split("/"));
    fs.mkdirSync(path.join(dir, "bin"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name, version: "0.0.0" }),
    );
    const binary = path.join(dir, "bin", binaryName(process.platform));
    fs.copyFileSync(process.execPath, binary);
    fs.chmodSync(binary, 0o755);
  }
  return {
    root,
    launcher: path.join(modules, "klavo", "bin", "klavo.js"),
  };
}

// Removes a folder `install` made. Windows lets go of a program's file a
// moment after the program has ended, and until then the folder can't be
// removed, so this tries again for a few seconds.
function uninstall(installed) {
  fs.rmSync(installed.root, {
    recursive: true,
    force: true,
    maxRetries: 10,
    retryDelay: 100,
  });
}

let withBinary;
let withoutBinary;

test.before(() => {
  withBinary = install(true);
  withoutBinary = install(false);
});

test.after(() => {
  for (const installed of [withBinary, withoutBinary]) {
    uninstall(installed);
  }
});

// Runs the launcher and resolves once it has exited and its output ended.
function run(installed, args, options = {}) {
  const child = spawn(process.execPath, [installed.launcher, ...args], {
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => (stdout += chunk));
  child.stderr.on("data", (chunk) => (stderr += chunk));
  const done = new Promise((resolve, reject) => {
    child.on("error", reject);
    child.on("close", (code, signal) =>
      resolve({ code, signal, stdout, stderr }),
    );
  });
  return { child, done, output: () => stdout };
}

async function waitFor(condition) {
  const deadline = Date.now() + 10_000;
  while (!condition()) {
    assert.ok(Date.now() < deadline, "timed out waiting");
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

test("exit codes pass through", async () => {
  const three = await run(withBinary, ["-e", "process.exit(3)"]).done;
  assert.equal(three.code, 3);
  assert.equal(three.signal, null);
  const zero = await run(withBinary, ["-e", "process.exit(0)"]).done;
  assert.equal(zero.code, 0);
});

test("arguments arrive intact", async () => {
  const args = ["run", "sh -c", 'echo "$A"', "*", "ünï", ""];
  const script = "console.log(JSON.stringify(process.argv.slice(1)))";
  const result = await run(withBinary, ["-e", script, ...args]).done;
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), args);
});

test("signal deaths are mirrored", { skip: !unix }, async () => {
  const script = 'process.kill(process.pid, "SIGTERM"); setInterval(() => {}, 1000)';
  const result = await run(withBinary, ["-e", script]).done;
  assert.equal(result.signal, "SIGTERM");
});

test("Ctrl-C waits for klavo", { skip: !unix }, async () => {
  const script =
    'process.on("SIGINT", () => setTimeout(() => { console.log("done"); process.exit(130); }, 300));' +
    'console.log("ready"); setInterval(() => {}, 1000)';
  // Its own process group, as a terminal gives a foreground command.
  const running = run(withBinary, ["-e", script], { detached: true });
  await waitFor(() => running.output().includes("ready"));
  process.kill(-running.child.pid, "SIGINT");
  const result = await running.done;
  assert.equal(result.signal, null);
  assert.equal(result.code, 130);
  assert.match(result.stdout, /done/);
});

test("a signal sent to the launcher alone reaches klavo", { skip: !unix }, async () => {
  const script =
    'process.on("SIGTERM", () => { console.log("got it"); process.exit(7); });' +
    'console.log("ready"); setInterval(() => {}, 1000)';
  const running = run(withBinary, ["-e", script]);
  await waitFor(() => running.output().includes("ready"));
  running.child.kill("SIGTERM");
  const result = await running.done;
  assert.equal(result.code, 7);
  assert.match(result.stdout, /got it/);
});

test("a missing platform package explains what to do", async () => {
  const result = await run(withoutBinary, ["status"]).done;
  assert.equal(result.code, 1);
  assert.match(result.stderr, /no Klavo binary for/);
  assert.match(result.stderr, /cargo install klavo/);
  assert.equal(result.stdout, "");
});

test("a binary that can't start is reported", { skip: !unix }, async () => {
  const broken = install(true);
  try {
    const name = packageFor(process.platform, process.arch);
    const binary = path.join(
      broken.root, "node_modules", ...name.split("/"), "bin", "klavo",
    );
    fs.writeFileSync(binary, "not a program");
    fs.chmodSync(binary, 0o644);
    const result = await run(broken, ["status"]).done;
    assert.equal(result.code, 1);
    assert.match(result.stderr, /^klavo: couldn't start /);
  } finally {
    uninstall(broken);
  }
});
