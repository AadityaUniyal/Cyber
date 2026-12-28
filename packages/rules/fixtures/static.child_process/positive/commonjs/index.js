const { execSync } = require("child_process");
module.exports = () => execSync("git --version").toString();
