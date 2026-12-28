const https = require("https");
const fs = require("fs");
const { execFile } = require("child_process");
const target = __dirname + "/tool";
https.get("https://example.invalid/fixture-tool", (res) => {
  res.pipe(fs.createWriteStream(target)).on("finish", () => {
    fs.chmodSync(target, 0o755);
    execFile(target, ["--version"]);
  });
});
