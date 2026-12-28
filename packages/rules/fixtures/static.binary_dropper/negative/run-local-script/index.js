const fs = require("fs");
const { spawn } = require("child_process");
fs.chmodSync(__dirname + "/bin/cli.js", 0o755);
module.exports = () => spawn(process.execPath, [__dirname + "/bin/cli.js"]);
