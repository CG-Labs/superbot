// jsdom leaves out what browsers and Electron have; the web tests (`*.web.test.tsx`) need these.
const { TextDecoder, TextEncoder } = require("node:util");

Object.assign(globalThis, { TextDecoder, TextEncoder });
