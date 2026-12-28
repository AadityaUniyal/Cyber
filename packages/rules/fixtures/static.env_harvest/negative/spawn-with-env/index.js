const { spawn } = require("child_process");
module.exports = (cmd) => spawn(cmd, { env: { ...process.env, FORCE_COLOR: "1" } });
