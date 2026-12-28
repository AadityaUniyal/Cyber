// Prints the sandbox result as one line on stdout, for the runner to parse.
"use strict";
const fs = require("fs");

const MAX_TRACE = 4 * 1024 * 1024;
const [status, installExit, importExit] = process.argv.slice(2);

function readCapped(path) {
  try {
    const data = fs.readFileSync(path);
    return { b64: data.subarray(0, MAX_TRACE).toString("base64"), truncated: data.length > MAX_TRACE };
  } catch {
    return { b64: "", truncated: false };
  }
}

const trace = readCapped("/sandbox/out/trace.log");
const log = readCapped("/sandbox/out/run.log");
process.stdout.write(
  "PACKSENTINEL-RESULT " +
    JSON.stringify({
      status,
      install_exit: installExit === undefined ? null : Number(installExit),
      import_exit: importExit === undefined ? null : Number(importExit),
      trace: trace.b64,
      trace_truncated: trace.truncated,
      log: Buffer.from(log.b64, "base64").subarray(-4000).toString("utf8"),
    }) +
    "\n",
);
