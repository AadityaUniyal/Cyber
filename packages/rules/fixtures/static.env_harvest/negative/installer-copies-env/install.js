// Modelled on binary installers: download a platform build, then run it with a copied env.
const https = require("https");
const { execFileSync } = require("child_process");

function download(url, done) {
  https.get(url, (res) => res.on("end", done));
}

const env = { ...process.env, npm_config_global: undefined };
download("https://registry.npmjs.org/demo-binary/-/demo-binary-1.0.0.tgz", () => {
  execFileSync(process.execPath, ["--version"], { env });
});
