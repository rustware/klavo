// Tells a script that was started from one that was only imported.

import fs from "node:fs";
import { fileURLToPath } from "node:url";

// Whether the module at `moduleUrl` (its `import.meta.url`) is the script
// Node was started with. Node gives a module its real path, and gives the
// path it was started with as it was typed, so a script started through a
// link has two different paths: both are followed to the file they name.
export function isMain(moduleUrl, started = process.argv[1]) {
  if (!started) {
    return false;
  }
  try {
    return fs.realpathSync(started) === fs.realpathSync(fileURLToPath(moduleUrl));
  } catch {
    // `started` names no file: Node was started some other way.
    return false;
  }
}
