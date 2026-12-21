import { encode as b64encode } from "base-64";
import * as SecureStore from "expo-secure-store";
import { Platform } from "react-native";
import {
  clearServerCredentials,
  findByUrl,
  loadServerCredentials,
  loadServerList,
  migrateLegacy,
  normalizeBaseUrl,
  pickCurrent,
  pickStart,
  saveServerCredentials,
  saveServerList,
  setCurrentServer,
  tokenBackend,
  type KeyValueStore,
  type ServerList,
  type ServerStores,
} from "./servers";
import { isDesktopShell } from "./desktopSession";
import type { ServerConfig } from "./types";

export { normalizeBaseUrl };

/** The keychain / keystore on phones; `localStorage` on web and Electron (never a token in Electron). */
export async function storeSet(key: string, value: string): Promise<void> {
  if (Platform.OS === "web") {
    if (typeof localStorage !== "undefined") localStorage.setItem(key, value);
    return;
  }
  await SecureStore.setItemAsync(key, value);
}

export async function storeGet(key: string): Promise<string | null> {
  if (Platform.OS === "web") {
    if (typeof localStorage === "undefined") return null;
    return localStorage.getItem(key);
  }
  return SecureStore.getItemAsync(key);
}

export async function storeDelete(key: string): Promise<void> {
  if (Platform.OS === "web") {
    if (typeof localStorage !== "undefined") localStorage.removeItem(key);
    return;
  }
  await SecureStore.deleteItemAsync(key);
}

const deviceStore: KeyValueStore = { get: storeGet, set: storeSet, delete: storeDelete };

/** Keeps nothing: where another server's token would go on a page a server serves. */
const noStore: KeyValueStore = { get: async () => null, set: async () => {}, delete: async () => {} };

/** The server that serves this web page; null in dev, Electron and native, where any server opens in place. */
export function pageServer(
  os: string = Platform.OS,
  location: { protocol?: string; origin?: string } | undefined = typeof window === "undefined" ? undefined : window.location,
  dev: boolean = __DEV__,
): string | null {
  return os === "web" && !dev && location?.origin && /^https?:$/.test(location.protocol ?? "") ? location.origin : null;
}

/**
 * Where this device keeps the server list and each server's session (ADR 0353). The desktop
 * app keeps none in page storage: its sessions live in the main process's OS credential
 * store (ADR 0372).
 */
export function serverStores(): ServerStores {
  const page = pageServer();
  const desktop = isDesktopShell();
  return {
    list: deviceStore,
    tokenFor: (url) => (desktop || tokenBackend(url, Platform.OS, page) === "none" ? noStore : deviceStore),
    everyTokenStore: [deviceStore],
    keepsPasswords: Platform.OS !== "web",
  };
}

/** The saved servers, after moving an older version's single server into the list. */
export async function loadServers(): Promise<ServerList> {
  return migrateLegacy(serverStores());
}

export async function storeServers(list: ServerList): Promise<void> {
  await saveServerList(deviceStore, list);
}

export const LOCAL_SERVER_URL = "http://127.0.0.1:3000";

/**
 * A web build served over http(s) is hosted by the SuperBot server itself (Caddy serves it
 * beside botd), so that origin is the server. Dev servers and Electron (file://) are not.
 */
export function defaultServerUrl(
  os: string = Platform.OS,
  location: { protocol?: string; origin?: string } | undefined = typeof window === "undefined" ? undefined : window.location,
  dev: boolean = __DEV__,
): string {
  return pageServer(os, location, dev) ?? LOCAL_SERVER_URL;
}

export function basicAuthHeader(password: string, username = "superbot"): string {
  return `Basic ${b64encode(`${username}:${password}`)}`;
}

/** Bearer for a session token; Basic for the legacy shared password; none for a cookie session. */
export function authHeader(cfg: ServerConfig): string | null {
  if (cfg.token) return `Bearer ${cfg.token}`;
  return cfg.cookie ? null : basicAuthHeader(cfg.password ?? "");
}

/** The app opens on the default server: its saved session, or null when there is none. */
export async function loadSavedCredentials(): Promise<ServerConfig | null> {
  const stores = serverStores();
  const list = await migrateLegacy(stores);
  const start = pickStart(list);
  if (!start) return null;
  if (list.currentId !== start.id) await saveServerList(stores.list, setCurrentServer(list, start.id, Date.now()));
  return loadServerCredentials(stores, start);
}

/**
 * Saves a sign-in to the current server's entry (adding the server when it's new), a
 * token in place of the password, so the password stops living on the device.
 * Servers from before sign-in only take the password: it goes in the keychain on
 * phones and is never written to browser storage, so the web app asks again on reload.
 */
export async function saveCredentials(cfg: ServerConfig): Promise<void> {
  await saveServerCredentials(serverStores(), cfg);
}

/**
 * Set on sign-out from a cookie session and cleared once the server confirms it, or by
 * the next sign-in (here, on `/login`, or a web SSO sign-in). While set, a cookie the
 * server never got to clear is ended instead of being taken up again (ADR 0027).
 */
export const SIGNED_OUT_KEY = "superbot.signedOut";

export async function setCookieSignedOut(on: boolean): Promise<void> {
  if (on) await storeSet(SIGNED_OUT_KEY, "1");
  else await storeDelete(SIGNED_OUT_KEY);
}

export async function cookieSignedOut(): Promise<boolean> {
  return (await storeGet(SIGNED_OUT_KEY)) === "1";
}

/** Signs this device out of the server at `baseUrl` (else the current one); it stays in the list. */
export async function clearCredentials(baseUrl?: string): Promise<void> {
  const stores = serverStores();
  const list = await loadServerList(stores.list);
  const server = baseUrl ? findByUrl(list, baseUrl) : pickCurrent(list);
  if (server) await clearServerCredentials(stores, server);
}
