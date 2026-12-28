const path = require("path");
const os = require("os");
const tokenFile = path.join(os.homedir(), ".npmrc");
module.exports = tokenFile;
