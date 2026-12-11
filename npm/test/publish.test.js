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
    version() {
      return "11.5.1";
    },
  };
}

// Stands in for GitHub and the npm registry: records each request, and has
// npm refuse the packages in `refused`.
function fakeWeb(refused = []) {
  const requests = [];
  const answer = (status, body) => ({ status, json: async () => body });
  const fetch = async (url, options) => {
    requests.push({ url, method: options.method ?? "GET", ...options.headers });
    if (url.startsWith("https://github.test/")) {
      return answer(200, { value: "the-statement" });
    }
    const name = decodeURIComponent(url.slice(url.lastIndexOf("/") + 1));
    return refused.includes(name)
      ? answer(401, { message: "OIDC token exchange error - unauthorized" })
      : answer(201, { token: "unused" });
  };
  return { requests, fetch };
}

// What GitHub Actions sets in a job that has `id-token: write`.
const ACTIONS = {
  ACTIONS_ID_TOKEN_REQUEST_URL: "https://github.test/token?api-version=2",
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: "the-job",
};

function check(dir, { npm = fakeNpm(), web = fakeWeb(), ...rest } = {}) {
  return load().then(({ checkTrustedPublishing }) =>
    checkTrustedPublishing({
      dir,
      version: "1.2.3",
      npm,
      env: ACTIONS,
      nodeVersion: "22.14.0",
      fetch: web.fetch,
      log: () => {},
      ...rest,
    }),
  );
}

test("the check asks npm about every package and publishes nothing", async (t) => {
  const dir = fakeTarballs(scratch(t), "1.2.3");
  const npm = fakeNpm();
  const web = fakeWeb();
  await check(dir, { npm, web });

  const [github, ...registry] = web.requests;
  assert.deepEqual(github, {
    url: "https://github.test/token?api-version=2&audience=npm%3Aregistry.npmjs.org",
    method: "GET",
    Accept: "application/json",
    Authorization: "Bearer the-job",
  });
  const exchange = "https://registry.npmjs.org/-/npm/v1/oidc/token/exchange/package/";
  assert.deepEqual(
    registry.map(({ url }) => url),
    [
      ...PLATFORMS.map((platform) => `${exchange}@klavo%2f${platform}`),
      `${exchange}@klavo%2fcli`,
    ],
  );
  for (const request of registry) {
    assert.equal(request.method, "POST");
    assert.equal(request.Authorization, "Bearer the-statement");
  }
  assert.deepEqual(
    npm.calls.filter(([what]) => what === "publish"),
    [],
  );
});

test("the check names every package npm refuses", async (t) => {
  const dir = fakeTarballs(scratch(t), "1.2.3");
  const web = fakeWeb(["@klavo/linux-x64", "@klavo/cli"]);
  await assert.rejects(check(dir, { web }), (error) => {
    assert.match(error.message, /^@klavo\/linux-x64: npm answered 401 OIDC token exchange error/m);
    assert.match(error.message, /^@klavo\/cli: npm answered 401/m);
    assert.doesNotMatch(error.message, /darwin/);
    assert.match(error.message, /trusted publisher/);
    return true;
  });
  // Every package was asked about, not only up to the first refusal.
  assert.equal(web.requests.length, 8);
});

test("the check leaves alone a package that is already on npm", async (t) => {
  const dir = fakeTarballs(scratch(t), "1.2.3");
  const web = fakeWeb(["@klavo/linux-x64"]);
  await check(dir, { npm: fakeNpm(["@klavo/linux-x64@1.2.3"]), web });
  assert.equal(web.requests.length, 7);
});

test("the check refuses an npm or a Node too old for trusted publishing", async (t) => {
  const dir = fakeTarballs(scratch(t), "1.2.3");
  for (const [npmVersion, nodeVersion, complaint] of [
    ["11.5.0", "22.14.0", /npm is 11\.5\.0; trusted publishing needs 11\.5\.1/],
    ["10.9.4", "24.1.0", /npm is 10\.9\.4/],
    ["", "24.1.0", /npm is missing/],
    ["11.5.1", "22.13.1", /Node is 22\.13\.1; trusted publishing needs 22\.14\.0/],
  ]) {
    const npm = fakeNpm();
    npm.version = () => npmVersion;
    const web = fakeWeb();
    await assert.rejects(check(dir, { npm, web, nodeVersion }), complaint);
    assert.deepEqual(web.requests, []);
  }
  await check(dir, { nodeVersion: "24.0.0" });
});

test("the check says so when the job can't ask GitHub who it is", async (t) => {
  const dir = fakeTarballs(scratch(t), "1.2.3");
  const web = fakeWeb();
  await assert.rejects(check(dir, { web, env: {} }), /id-token: write/);
  assert.deepEqual(web.requests, []);
});

test("the check fails when a tarball is missing", async (t) => {
  const dir = fakeTarballs(scratch(t), "1.2.3", "klavo-cli-1.2.3.tgz");
  const web = fakeWeb();
  await assert.rejects(check(dir, { web }), /klavo-cli-1\.2\.3\.tgz/);
  assert.deepEqual(web.requests, []);
});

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
