// A Discord integration builds webhook URLs from user-supplied configuration.
const API = "https://discord.com/api/v10";
const webhookUrl = (id, token) => `https://discord.com/api/webhooks/${id}/${token}`;
module.exports = { API, webhookUrl };
