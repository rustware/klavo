// Builds the npm packages of a release from its binaries:
//
//   node pack.mjs --version <version> --binaries <dir> --out <dir>
//
// `--binaries` holds one folder per Rust target, named as the target, with
// that target's binary inside. `--out` gets one folder per platform package
// and `klavo/` for the launcher (`@klavo/cli`), each ready for `npm publish`.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import platformLib from "../klavo/lib/platform.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.join(here, "..", "..");
const launcherDir = path.join(here, "..", "klavo");
const LICENCES = ["LICENSE-MIT", "LICENSE-APACHE"];

// Each Rust target a release is built for, and the npm platform it serves.
export const targets = {
  "aarch64-apple-darwin": { platform: "darwin", arch: "arm64", exe: "klavo" },
  "x86_64-apple-darwin": { platform: "darwin", arch: "x64", exe: "klavo" },
  "x86_64-unknown-linux-musl": { platform: "linux", arch: "x64", exe: "klavo" },
  "aarch64-unknown-linux-musl": { platform: "linux", arch: "arm64", exe: "klavo" },
  "x86_64-pc-windows-msvc": { platform: "win32", arch: "x64", exe: "klavo.exe" },
  "aarch64-pc-windows-msvc": { platform: "win32", arch: "arm64", exe: "klavo.exe" },
};

// The npm names of the platform packages, in the order of `targets`.
export function platformPackages() {
  return Object.values(targets).map(({ platform, arch }) =>
    platformLib.packageFor(platform, arch),
  );
}

function launcherManifest() {
  return JSON.parse(
    fs.readFileSync(path.join(launcherDir, "package.json"), "utf8"),
  );
}

// The npm name of the launcher: the package people install.
export function launcherName() {
  return launcherManifest().name;
}

function writeJson(file, value) {
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`);
}

function copyLicences(dir) {
  for (const name of LICENCES) {
    fs.copyFileSync(path.join(repoRoot, name), path.join(dir, name));
  }
}

// Writes the package for one target into `<out>/<platform>-<arch>/`.
export function packPlatform({ target, version, binary, out }) {
  const { platform, arch, exe } = targets[target];
  const name = platformLib.packageFor(platform, arch);
  const launcher = launcherManifest();
  const dir = path.join(out, `${platform}-${arch}`);
  fs.mkdirSync(path.join(dir, "bin"), { recursive: true });

  writeJson(path.join(dir, "package.json"), {
    name,
    version,
    description: `The Klavo binary for ${platform}-${arch}`,
    homepage: launcher.homepage,
    repository: launcher.repository,
    license: launcher.license,
    os: [platform],
    cpu: [arch],
    // npm adds a readme by itself, but only a licence named plain LICENSE.
    files: ["bin", ...LICENCES],
    preferUnplugged: true,
  });

  const installed = path.join(dir, "bin", exe);
  fs.copyFileSync(binary, installed);
  fs.chmodSync(installed, 0o755);

  fs.writeFileSync(
    path.join(dir, "README.md"),
    `# ${name}\n\nThe Klavo binary for ${platform}-${arch}. ` +
      `Install [\`${launcher.name}\`](https://www.npmjs.com/package/${launcher.name}) instead: ` +
      "it picks the right package for your machine.\n",
  );
  copyLicences(dir);
  return dir;
}

// Writes the launcher into `<out>/klavo/`, at `version`.
function packLauncher({ version, out }) {
  const manifest = launcherManifest();
  const dir = path.join(out, "klavo");
  fs.mkdirSync(dir, { recursive: true });
  for (const entry of manifest.files) {
    fs.cpSync(path.join(launcherDir, entry), path.join(dir, entry), {
      recursive: true,
    });
  }
  manifest.files = [...manifest.files, ...LICENCES];
  manifest.version = version;
  manifest.optionalDependencies = Object.fromEntries(
    platformPackages().map((name) => [name, version]),
  );
  writeJson(path.join(dir, "package.json"), manifest);
  copyLicences(dir);
  return dir;
}

// Packs every platform package and the launcher. Nothing is written unless
// every target's binary is there.
export function packAll({ version, binaries, out }) {
  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`\`${version}\` isn't a version like 1.2.3`);
  }
  if (fs.existsSync(out) && fs.readdirSync(out).length > 0) {
    throw new Error(`${out} isn't empty`);
  }
  const found = Object.entries(targets).map(([target, { exe }]) => ({
    target,
    binary: path.join(binaries, target, exe),
  }));
  const missing = found.filter(({ binary }) => !fs.existsSync(binary));
  if (missing.length > 0) {
    const lines = missing.map(
      ({ target, binary }) => `no binary for ${target}: expected ${binary}`,
    );
    throw new Error(lines.join("\n"));
  }
  for (const { target, binary } of found) {
    packPlatform({ target, version, binary, out });
  }
  packLauncher({ version, out });
}

function main() {
  const { values } = parseArgs({
    options: {
      version: { type: "string" },
      binaries: { type: "string" },
      out: { type: "string" },
    },
  });
  for (const option of ["version", "binaries", "out"]) {
    if (values[option] === undefined) {
      throw new Error(
        `--${option} is missing\n` +
          "usage: pack.mjs --version <version> --binaries <dir> --out <dir>",
      );
    }
  }
  packAll(values);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`pack: ${error.message}\n`);
    process.exit(1);
  }
}
