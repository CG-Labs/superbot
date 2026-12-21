// Applies security.mjs to the running app. Electron is passed in, so tests can drive this
// with fakes and check what every window and the main process actually get.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { safeStorageStore } from "./credentials.mjs";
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
import { createVault, sessionActions } from "./sessions.mjs";
import { createTransport, withTransport } from "./transport.mjs";

export function startDesktop(electron, { dist, preload, platform = process.platform }) {
  const { app, BrowserWindow, ipcMain, net, protocol, safeStorage, shell } = electron;

  // One instance only: two would share the credential store and overwrite each other's index.
  if (!app.requestSingleInstanceLock()) {
    app.quit();
    return Promise.resolve();
  }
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

  app.on("second-instance", () => {
    const [win] = BrowserWindow.getAllWindows();
    if (!win) return;
    if (win.isMinimized()) win.restore();
    win.focus();
  });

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
    // Sessions live in the OS credential store and only the main process reads them (ADR 0372).
    const credentials = safeStorageStore({ safeStorage, dir: path.join(app.getPath("userData"), "credentials"), platform });
    const fetch = (url, init) => net.fetch(url, init);
    const vault = createVault({ store: credentials, fetch });
    // Every protocol v1 request and stream runs here with the vault's token (ADR 0375).
    const transport = createTransport({
      vault,
      fetch,
      windows: () => BrowserWindow.getAllWindows().map((w) => w.webContents).filter((c) => isAppContents(c)),
      clientBuild: `${{ win32: "windows", darwin: "macos" }[platform] ?? "linux"}/${app.getVersion()}`,
    });
    const session = withTransport(sessionActions({ vault, openExternal, fetch }), transport);
    registerIpc(ipcMain, ipcHandlers({ appInfo, openExternal, session, transport }), isAppContents);
    createWindow();
    app.on("activate", () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });
}
