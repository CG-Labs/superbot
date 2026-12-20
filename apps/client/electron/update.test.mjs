import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { externalUrl, ipcHandlers, IPC, MAX_URL_LENGTH } from "./security.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const update = fs.readFileSync(path.join(here, "../src/protocol/update.ts"), "utf8");

function constant(name) {
  const m = update.match(new RegExp(`export const ${name} = (.+);`));
  assert.ok(m, `${name} not found in src/protocol/update.ts`);
  return JSON.parse(m[1]);
}

describe("the Q21 desktop update link (ADR 0365)", () => {
  const url = constant("DESKTOP_UPDATE_URL");

  it("is an https page the main process will open as is", () => {
    assert.equal(new URL(url).protocol, "https:");
    assert.equal(externalUrl(url), url);
  });

  it("passes the openExternal channel's own argument check", () => {
    const handler = ipcHandlers({ appInfo: () => ({}), openExternal: async () => {} })[IPC.openExternal];
    assert.deepEqual(handler.parse([url]), [url]);
  });

  it("uses the main process's length limit", () => {
    assert.equal(Number(update.match(/export const MAX_UPDATE_URL_LENGTH = (\d+);/)?.[1]), MAX_URL_LENGTH);
  });

  it("is checked by the main process whatever the renderer sends", () => {
    for (const bad of ["javascript:alert(1)", "file:///C:/setup.exe", "https://user:pass@github.com/", `https://a.test/${"a".repeat(MAX_URL_LENGTH)}`]) {
      assert.equal(externalUrl(bad), null, bad);
    }
  });
});
