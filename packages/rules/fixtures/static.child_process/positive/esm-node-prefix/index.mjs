import { spawn } from "node:child_process";
export const run = (cmd) => spawn(cmd, { stdio: "inherit" });
