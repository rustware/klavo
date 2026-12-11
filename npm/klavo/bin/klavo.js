#!/usr/bin/env node
"use strict";

// Runs the Klavo binary for this platform and ends the way it ends.

const { spawn } = require("node:child_process");
const os = require("node:os");

const { binaryPath, explainMissing } = require("../lib/platform.js");

function main() {
  let binary;
  try {
    binary = binaryPath(process.platform, process.arch);
  } catch (error) {
    if (error.code !== "KLAVO_NO_PACKAGE") {
      throw error;
    }
    process.stderr.write(explainMissing(process.platform, process.arch));
    process.exitCode = 1;
    return;
  }

  const child = spawn(binary, process.argv.slice(2), {
    stdio: "inherit",
    windowsHide: false,
  });

  // A terminal sends Ctrl-C (SIGINT) and Ctrl-\ (SIGQUIT) to Klavo as well:
  // Klavo decides what they mean, and this process waits for it. Sent to this
  // process alone, those two aren't passed on. SIGTERM and SIGHUP are: sent
  // to this process alone they reach Klavo once, and sent to the whole
  // process group they reach it twice, from the sender and from here.
  const windows = process.platform === "win32";
  const waited = windows ? ["SIGINT", "SIGBREAK"] : ["SIGINT", "SIGQUIT"];
  const passed = windows ? [] : ["SIGTERM", "SIGHUP"];
  for (const signal of waited) {
    process.on(signal, () => {});
  }
  for (const signal of passed) {
    process.on(signal, () => child.kill(signal));
  }

  child.on("error", (error) => {
    process.stderr.write(`klavo: couldn't start ${binary}: ${error.message}\n`);
    process.exit(1);
  });

  child.on("exit", (code, signal) => {
    if (signal === null) {
      process.exit(code);
    }
    // End by the same signal, so the caller sees what Klavo saw.
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
    // Only reached if the signal is ignored here.
    setTimeout(() => process.exit(128 + (os.constants.signals[signal] || 0)), 100);
  });
}

main();
