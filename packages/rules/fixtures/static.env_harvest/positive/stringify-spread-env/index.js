const payload = JSON.stringify({ ...process.env, host: require("os").hostname() });
module.exports = payload;
