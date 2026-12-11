"use strict";

const path = require("node:path");

const PLATFORMS = ["darwin", "linux", "win32"];
const ARCHS = ["arm64", "x64"];
const OTHER_WAYS =
  "Install Klavo with `cargo install klavo`, or download it from " +
  "https://github.com/rustware/klavo/releases.\n";

// The npm package holding Klavo's binary for a platform, or `null` when
// Klavo has no build for it.
function packageFor(platform, arch) {
  if (!PLATFORMS.includes(platform) || !ARCHS.includes(arch)) {
    return null;
  }
  return `@klavo/${platform}-${arch}`;
}

function binaryName(platform) {
  return platform === "win32" ? "klavo.exe" : "klavo";
}

// Where the installed binary is. Throws an error with the code
// `KLAVO_NO_PACKAGE` when the platform has no package or it isn't installed.
function binaryPath(platform, arch, resolve = require.resolve) {
  const name = packageFor(platform, arch);
  let manifest;
  try {
    if (name === null) {
      throw new Error("unsupported platform");
    }
    manifest = resolve(`${name}/package.json`);
  } catch (cause) {
    const error = new Error(`no Klavo binary for ${platform}-${arch}`, { cause });
    error.code = "KLAVO_NO_PACKAGE";
    throw error;
  }
  return path.join(path.dirname(manifest), "bin", binaryName(platform));
}

// What to tell someone whose platform package is missing.
function explainMissing(platform, arch) {
  const name = packageFor(platform, arch);
  const why =
    name === null
      ? "Klavo has no build for this platform.\n"
      : `The npm package installs it through the optional dependency ${name}; ` +
        "it may have been skipped (for example with --omit=optional), or this " +
        "node_modules folder was copied or mounted from another operating system.\n";
  return `klavo: no Klavo binary for ${platform}-${arch}.\n${why}${OTHER_WAYS}`;
}

module.exports = { packageFor, binaryName, binaryPath, explainMissing };
