import { app, BrowserWindow, ipcMain, net, protocol, safeStorage, shell } from "electron";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startDesktop } from "./desktop.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

void startDesktop(
  { app, BrowserWindow, ipcMain, net, protocol, safeStorage, shell },
  { dist: path.join(__dirname, "..", "dist"), preload: path.join(__dirname, "preload.cjs") },
);
