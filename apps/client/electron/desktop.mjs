// Applies security.mjs to the running app. Electron is passed in, so tests can drive this
// with fakes and check what every window and the main process actually get.
import { pathToFileURL } from "node:url";
import {
  APP_ENTRY,
  APP_SCHEME,
  PRIVILEGED_SCHEME,
  guardContents,
  ipcHandlers,
  registerIpc,
  resolveAppFile,
  windowOptions,
} from "./security.mjs";

export function startDesktop(electron, { dist, preload, platform = process.platform }) {
  const { app, BrowserWindow, ipcMain, net, protocol, shell } = electron;

  app.enableSandbox();
  protocol.registerSchemesAsPrivileged([PRIVILEGED_SCHEME]);

  const appContents = new Set();
  const isAppContents = (contents) => appContents.has(contents.id);
  const openExternal = (url) => shell.openExternal(url);

  app.on("web-contents-created", (_event, contents) => guardContents(contents, openExternal));

  function createWindow() {
    const win = new BrowserWindow(windowOptions(preload));
    const id = win.webContents.id;
    appContents.add(id);
    win.on("closed", () => appContents.delete(id));
    void win.loadURL(APP_ENTRY);
    return win;
  }

  app.on("window-all-closed", () => {
    if (platform !== "darwin") app.quit();
  });

  return app.whenReady().then(() => {
    protocol.handle(APP_SCHEME, (request) => {
      if (request.method !== "GET" && request.method !== "HEAD") return new Response(null, { status: 405 });
      const file = resolveAppFile(request.url, dist);
      return file ? net.fetch(pathToFileURL(file).href) : new Response("Not found", { status: 404 });
    });
    const appInfo = () => ({ name: app.getName(), version: app.getVersion(), platform });
    registerIpc(ipcMain, ipcHandlers({ appInfo, openExternal }), isAppContents);
    createWindow();
    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });
}
