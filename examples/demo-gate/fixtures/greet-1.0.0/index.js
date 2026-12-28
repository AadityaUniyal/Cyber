"use strict";

const trim = require("@packsentinel-demo/text-utils");

module.exports = function greet(name) {
  return `Hello, ${trim(name)}!`;
};
