const isProd = process.env.NODE_ENV === "production";
module.exports = () => fetch(isProd ? "https://example.com/api" : "http://localhost:3000/api");
