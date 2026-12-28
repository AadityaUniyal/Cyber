const https = require("https");
const fs = require("fs");
module.exports = (url, dest) => https.get(url, (res) => res.pipe(fs.createWriteStream(dest)));
