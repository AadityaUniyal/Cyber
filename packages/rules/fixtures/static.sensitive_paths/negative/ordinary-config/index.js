const path = require("path");
const config = path.join(process.cwd(), ".myapprc");
const sshLikeName = "assh-helper"; // contains "ssh" but is not the .ssh directory
module.exports = { config, sshLikeName, docs: "see https://example.com/npmrc-docs" };
