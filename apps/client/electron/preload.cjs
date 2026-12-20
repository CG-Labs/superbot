// Runs sandboxed in each window before the app (ADR 0354). A sandboxed preload can't
// require local files, so the channels are repeated from security.mjs; a test checks they match.
"use strict";

const { contextBridge, ipcRenderer } = require("electron");

const CHANNELS = Object.freeze({
  appInfo: "superbot:app-info",
  openExternal: "superbot:open-external",
});

/**
 * `window.superbotDesktop`: the only way the app reaches the main process. The renderer
 * never gets `ipcRenderer` or a channel name; the main process checks every call again.
 *
 * @typedef {{ name: string, version: string, platform: string }} AppInfo
 * @type {{ appInfo(): Promise<AppInfo>, openExternal(url: string): Promise<void> }}
 */
const api = Object.freeze({
  appInfo: () => ipcRenderer.invoke(CHANNELS.appInfo),
  openExternal: (url) =>
    typeof url === "string"
      ? ipcRenderer.invoke(CHANNELS.openExternal, url)
      : Promise.reject(new TypeError("openExternal needs a URL string")),
});

contextBridge.exposeInMainWorld("superbotDesktop", api);
