import fs from "fs";
import path from "path";
import type { VersionGate } from "../protocol/client";
import { decodeUpdateRequired } from "../protocol/decode";
import type { UpdateRequired } from "../protocol/schema";
import { DESKTOP_UPDATE_URL, desktopBridge, guidanceFor, MAX_UPDATE_URL_LENGTH, safeUpdateUrl, updatePathFor } from "../protocol/update";

/** Runs electron/preload.cjs as the sandbox does, with a stand-in for `electron`. */
function loadPreload() {
  const source = fs.readFileSync(path.resolve(__dirname, "../../electron/preload.cjs"), "utf8");
  const exposed: Record<string, unknown> = {};
  const invoked: unknown[][] = [];
  const electron = {
    contextBridge: { exposeInMainWorld: (key: string, api: unknown) => (exposed[key] = api) },
    ipcRenderer: { invoke: async (...args: unknown[]) => void invoked.push(args) },
  };
  new Function("require", source)((name: string) => {
    if (name !== "electron") throw new Error(`preload required ${name}`);
    return electron;
  });
  return { window: exposed, invoked };
}

const OLDER: UpdateRequired = {
  code: "update_required",
  error: "This Server speaks protocol 1.1. This app speaks 1.0.",
  serverVersion: "1.1",
  clientVersion: "1.0",
  direction: "client_older",
  action: "update_client",
  readOnlyFormats: [],
};

describe("safeUpdateUrl", () => {
  it("accepts the desktop download page", () => {
    expect(safeUpdateUrl(DESKTOP_UPDATE_URL)).toBe(DESKTOP_UPDATE_URL);
    expect(new URL(DESKTOP_UPDATE_URL).protocol).toBe("https:");
  });

  it.each([
    ["plain http", "http://github.com/CG-Labs/superbot/releases/latest"],
    ["javascript", "javascript:alert(1)"],
    ["file", "file:///C:/Windows/System32/calc.exe"],
    ["data", "data:text/html,<script>alert(1)</script>"],
    ["a custom scheme", "ms-settings:windowsupdate"],
    ["the app scheme", "app://superbot/"],
    ["credentials", "https://user:pass@github.com/"],
    ["a username", "https://user@github.com/"],
    ["no host", "https://"],
    ["a relative path", "/releases/latest"],
    ["too long", `https://github.com/${"a".repeat(MAX_UPDATE_URL_LENGTH)}`],
    ["not a string", 42],
    ["nothing", undefined],
  ])("refuses %s", (_why, url) => {
    expect(safeUpdateUrl(url)).toBeNull();
  });
});

describe("updatePathFor", () => {
  it("reloads the web app from its Server", () => {
    const reload = jest.fn();
    const p = updatePathFor({ os: "web", scope: { location: { reload } } });
    expect(p.kind).toBe("web");
    if (p.kind === "web") p.reload();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("offers only guidance on a phone or with no way to reload", () => {
    expect(updatePathFor({ os: "ios", scope: {} }).kind).toBe("native");
    expect(updatePathFor({ os: "web", scope: {} }).kind).toBe("native");
  });

  it("opens the download page through the real preload bridge, on its one channel", async () => {
    const { window, invoked } = loadPreload();
    expect(Object.isFrozen(window.superbotDesktop)).toBe(true);
    const p = updatePathFor({ os: "web", scope: window, reload: () => {} });
    expect(p).toMatchObject({ kind: "desktop", url: DESKTOP_UPDATE_URL });
    if (p.kind === "desktop") await p.open();
    expect(invoked).toEqual([["superbot:open-external", DESKTOP_UPDATE_URL]]);
  });

  it.each(["http://github.com/CG-Labs/superbot/releases/latest", "javascript:alert(1)", "file:///C:/setup.exe", null])(
    "falls back to guidance, and opens nothing, for %s",
    (updateUrl) => {
      const { window, invoked } = loadPreload();
      expect(updatePathFor({ os: "web", scope: window, updateUrl })).toEqual({ kind: "desktop-manual" });
      expect(invoked).toEqual([]);
    },
  );

  it("doesn't take a half-made bridge for the desktop app", () => {
    expect(desktopBridge({ superbotDesktop: { openExternal: () => Promise.resolve() } })).toBeNull();
    expect(desktopBridge({ superbotDesktop: "yes" })).toBeNull();
    expect(desktopBridge(null)).toBeNull();
  });

  it("never opens a link botd sent", async () => {
    const { window, invoked } = loadPreload();
    const decoded = decodeUpdateRequired({ ...OLDER, updateUrl: "https://evil.test/setup.exe" });
    expect(decoded.ok && Object.keys(decoded.value)).not.toContain("updateUrl");
    const p = updatePathFor({ os: "windows", scope: window });
    if (p.kind === "desktop") await p.open();
    expect(invoked).toEqual([["superbot:open-external", DESKTOP_UPDATE_URL]]);
  });
});

describe("guidanceFor", () => {
  it("asks an older client to update", () => {
    expect(guidanceFor(OLDER, "1.0")).toMatchObject({ action: "update_client", serverVersion: "1.1", title: "Update SuperBot to keep working here" });
    expect(guidanceFor(OLDER, "1.0").detail).toContain("This Server speaks protocol 1.1; this app speaks 1.0.");
  });

  it("asks a newer client to wait on the Server's administrator", () => {
    const newer: UpdateRequired = { ...OLDER, serverVersion: "1.0", clientVersion: "1.1", direction: "client_newer", action: "contact_server_admin" };
    expect(guidanceFor(newer, "1.1")).toMatchObject({ action: "contact_server_admin", title: "This Server needs an update" });
    const gate: VersionGate = { match: "client_newer", serverVersion: "1.0", clientVersion: "1.1", action: "contact_server_admin" };
    expect(guidanceFor(gate, "1.1").action).toBe("contact_server_admin");
  });

  it("follows the direction, not a contradicting action", () => {
    expect(guidanceFor({ ...OLDER, action: "contact_server_admin" }, "1.0").action).toBe("update_client");
  });

  it("still guides when the 426 couldn't be read", () => {
    expect(guidanceFor(null, "1.0")).toMatchObject({ action: "update_client", serverVersion: null });
    expect(guidanceFor(null, "1.0").detail).toContain("different protocol versions");
  });
});
