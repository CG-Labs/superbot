import * as Crypto from "expo-crypto";
import type { ServerConfig } from "./types";

/** One server the app remembers (ADR 0353). Holds no secrets: sessions are kept per server under `tokenKey`. */
export interface SavedServer {
  /** Random and local to this device. */
  id: string;
  /** Normalised base URL, the key for spotting duplicates. */
  url: string;
  /** "Work"; the host until renamed. */
  name: string;
  /** The last account email, to fill in sign-in. */
  email?: string;
  addedAt: number;
  lastUsedAt?: number;
}

export interface ServerList {
  servers: SavedServer[];
  /** The server the app opens on. */
  defaultId: string | null;
  /** The server on screen. */
  currentId: string | null;
}

export const EMPTY_LIST: ServerList = { servers: [], defaultId: null, currentId: null };

export const SERVERS_KEY = "superbot.servers";
export const DEFAULT_SERVER_KEY = "superbot.defaultServer";
export const CURRENT_SERVER_KEY = "superbot.currentServer";
export const tokenKey = (id: string) => `superbot.token.${id}`;
/** A shared password from before sign-in (ADR 0012), on phones only. */
export const passwordKey = (id: string) => `superbot.password.${id}`;

/** The single-server keys of earlier versions, moved into the list once. */
export const LEGACY_SERVER_KEY = "superbot.server";
export const LEGACY_TOKEN_KEY = "superbot.token";
export const LEGACY_PASSWORD_KEY = "superbot.password";
/** The server picked on first run's sign-in screen, and the last email used there (no secrets); the sign-in screen keeps them. */
export const SIGN_IN_SERVER_KEY = "superbot.signInServer";
export const signInEmailKey = (url: string) => `superbot.email.${url.replace(/[^A-Za-z0-9._-]/g, "_")}`;

export function normalizeBaseUrl(input: string): string {
  const trimmed = input.trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(trimmed)) {
    return `http://${trimmed}`;
  }
  return trimmed;
}

/** A URL in one spelling: scheme and host lower-case, default ports and trailing slashes dropped. */
export function normalizeServerUrl(input: string): string {
  const base = normalizeBaseUrl(input);
  const m = /^(https?):\/\/([^/?#]+)(.*)$/i.exec(base);
  if (!m) return base;
  const scheme = m[1].toLowerCase();
  let host = m[2].toLowerCase();
  if ((scheme === "https" && host.endsWith(":443")) || (scheme === "http" && host.endsWith(":80"))) host = host.replace(/:\d+$/, "");
  return `${scheme}://${host}${m[3]}`;
}

/** The host (and port) to show beside a server's name. */
export function hostOf(url: string): string {
  return normalizeServerUrl(url).replace(/^https?:\/\//, "");
}

export function sameServer(a: string, b: string): boolean {
  return normalizeServerUrl(a) === normalizeServerUrl(b);
}

export function findByUrl(list: ServerList, url: string): SavedServer | undefined {
  return list.servers.find((s) => sameServer(s.url, url));
}

let made = 0;

export function newServerId(): string {
  const bytes = Crypto.getRandomBytes(5);
  return `${Date.now().toString(36)}${(made++).toString(36)}${Array.from(bytes, (b) => b.toString(36).padStart(2, "0")).join("")}`;
}

/**
 * Adds a server, or finds the one already saved at the same URL. The first server
 * becomes the default.
 */
export function addServer(
  list: ServerList,
  url: string,
  opts: { now: number; id?: string; name?: string; email?: string },
): { list: ServerList; server: SavedServer; existed: boolean } {
  const existing = findByUrl(list, url);
  if (existing) return { list, server: existing, existed: true };
  const normalized = normalizeServerUrl(url);
  const server: SavedServer = {
    id: opts.id ?? newServerId(),
    url: normalized,
    name: opts.name?.trim() || hostOf(normalized),
    addedAt: opts.now,
    ...(opts.email ? { email: opts.email } : {}),
  };
  return {
    list: { ...list, servers: [...list.servers, server], defaultId: list.defaultId ?? server.id },
    server,
    existed: false,
  };
}

export function updateServer(list: ServerList, id: string, patch: Partial<Omit<SavedServer, "id" | "url">>): ServerList {
  if (!list.servers.some((s) => s.id === id)) return list;
  return { ...list, servers: list.servers.map((s) => (s.id === id ? { ...s, ...patch } : s)) };
}

/** A blank name goes back to the host. */
export function renameServer(list: ServerList, id: string, name: string): ServerList {
  const s = list.servers.find((x) => x.id === id);
  if (!s) return list;
  return updateServer(list, id, { name: name.trim().slice(0, 64) || hostOf(s.url) });
}

/** Forgets a server. Removing the default makes the first left the default; removing the current one moves to the default. */
export function removeServer(list: ServerList, id: string): ServerList {
  const servers = list.servers.filter((s) => s.id !== id);
  if (servers.length === list.servers.length) return list;
  const defaultId = list.defaultId === id || !servers.some((s) => s.id === list.defaultId) ? (servers[0]?.id ?? null) : list.defaultId;
  const currentId = list.currentId === id || !servers.some((s) => s.id === list.currentId) ? defaultId : list.currentId;
  return { servers, defaultId, currentId };
}

export function setDefaultServer(list: ServerList, id: string): ServerList {
  return list.servers.some((s) => s.id === id) ? { ...list, defaultId: id } : list;
}

export function setCurrentServer(list: ServerList, id: string, now: number): ServerList {
  if (!list.servers.some((s) => s.id === id)) return list;
  return { ...updateServer(list, id, { lastUsedAt: now }), currentId: id };
}

/** The server on screen: the current one, else the default, else the first. */
export function pickCurrent(list: ServerList): SavedServer | null {
  const by = (id: string | null) => (id ? list.servers.find((s) => s.id === id) : undefined);
  return by(list.currentId) ?? by(list.defaultId) ?? list.servers[0] ?? null;
}

/** Where the app opens: the default server, else whichever was on screen. */
export function pickStart(list: ServerList): SavedServer | null {
  const by = (id: string | null) => (id ? list.servers.find((s) => s.id === id) : undefined);
  return by(list.defaultId) ?? pickCurrent(list);
}

function isServer(v: unknown): v is SavedServer {
  const s = v as SavedServer;
  return !!s && typeof s.id === "string" && typeof s.url === "string" && typeof s.name === "string" && typeof s.addedAt === "number";
}

/** Reads what was stored, dropping anything malformed. */
export function parseList(raw: string | null, defaultId: string | null, currentId: string | null): ServerList {
  let servers: SavedServer[] = [];
  try {
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    if (Array.isArray(parsed)) servers = parsed.filter(isServer);
  } catch {
    servers = [];
  }
  const has = (id: string | null) => (id && servers.some((s) => s.id === id) ? id : null);
  return { servers, defaultId: has(defaultId) ?? servers[0]?.id ?? null, currentId: has(currentId) };
}

/** Async key-value storage: the keychain on phones, browser storage on web. */
export interface KeyValueStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface ServerStores {
  /** For the list, the default and current ids, and phone passwords. */
  list: KeyValueStore;
  /** Where a server's session token lives. */
  tokenFor(url: string): KeyValueStore;
  /** Every place a token may have been kept, all cleared on sign-out. */
  everyTokenStore?: KeyValueStore[];
  /** False on web: passwords are never written to browser storage. */
  keepsPasswords: boolean;
}

/**
 * Where a server's token is kept. A web page a server serves keeps only that server's
 * session; every other server opens on its own origin, so this page never holds its token.
 */
export function tokenBackend(url: string, os: string, pageServer: string | null): "device" | "none" {
  if (os !== "web" || !pageServer) return "device";
  return sameServer(url, pageServer) ? "device" : "none";
}

export async function loadServerList(store: KeyValueStore): Promise<ServerList> {
  const [raw, def, cur] = await Promise.all([store.get(SERVERS_KEY), store.get(DEFAULT_SERVER_KEY), store.get(CURRENT_SERVER_KEY)]);
  return parseList(raw, def, cur);
}

export async function saveServerList(store: KeyValueStore, list: ServerList): Promise<void> {
  await store.set(SERVERS_KEY, JSON.stringify(list.servers));
  if (list.defaultId) await store.set(DEFAULT_SERVER_KEY, list.defaultId);
  else await store.delete(DEFAULT_SERVER_KEY);
  if (list.currentId) await store.set(CURRENT_SERVER_KEY, list.currentId);
  else await store.delete(CURRENT_SERVER_KEY);
}

/**
 * Moves the single saved server of earlier versions into the list, as the default and
 * current server, keeping its session. Old keys go only once the new ones are written.
 * With neither, the server picked on the sign-in screen becomes the first one, unless the
 * list was saved empty on purpose (its last server removed).
 */
export async function migrateLegacy(stores: ServerStores, now: number = Date.now()): Promise<ServerList> {
  const list = await loadServerList(stores.list);
  const url = await stores.list.get(LEGACY_SERVER_KEY);
  if (!url) return list.servers.length || (await stores.list.get(SERVERS_KEY)) != null ? list : adoptSignInServer(stores, now);
  if (list.servers.length) {
    // An earlier start wrote the list but stopped before cleaning up.
    if (findByUrl(list, url)) await deleteLegacy(stores);
    return list;
  }
  const token = await stores.list.get(LEGACY_TOKEN_KEY);
  const password = await stores.list.get(LEGACY_PASSWORD_KEY);
  const added = addServer(EMPTY_LIST, url, { now });
  const next = setCurrentServer(setDefaultServer(added.list, added.server.id), added.server.id, now);
  if (token) await stores.tokenFor(added.server.url).set(tokenKey(added.server.id), token);
  if (password != null && stores.keepsPasswords) await stores.list.set(passwordKey(added.server.id), password);
  await saveServerList(stores.list, next);
  await deleteLegacy(stores);
  return next;
}

async function adoptSignInServer(stores: ServerStores, now: number): Promise<ServerList> {
  const picked = (await stores.list.get(SIGN_IN_SERVER_KEY))?.trim();
  if (!picked || !/^https?:\/\/[^/\s]+/i.test(picked)) return EMPTY_LIST;
  const email = (await stores.list.get(signInEmailKey(picked))) || (await stores.list.get(signInEmailKey(normalizeServerUrl(picked)))) || undefined;
  const added = addServer(EMPTY_LIST, picked, { now, email });
  const next = setCurrentServer(setDefaultServer(added.list, added.server.id), added.server.id, now);
  await saveServerList(stores.list, next);
  return next;
}

async function deleteLegacy(stores: ServerStores): Promise<void> {
  await stores.list.delete(LEGACY_TOKEN_KEY);
  await stores.list.delete(LEGACY_PASSWORD_KEY);
  await stores.list.delete(LEGACY_SERVER_KEY);
}

/** A server's saved session (or phone password), or null when signed out of it. */
export async function loadServerCredentials(stores: ServerStores, server: SavedServer): Promise<ServerConfig | null> {
  const token = await stores.tokenFor(server.url).get(tokenKey(server.id));
  if (token) return { baseUrl: server.url, token };
  if (!stores.keepsPasswords) return null;
  const password = await stores.list.get(passwordKey(server.id));
  return password == null ? null : { baseUrl: server.url, password };
}

/**
 * Saves a sign-in to its server's entry, adding the server when it's new, and makes it
 * current. A token replaces any password, so the password stops living on the device.
 */
export async function saveServerCredentials(stores: ServerStores, cfg: ServerConfig, now: number = Date.now()): Promise<{ list: ServerList; server: SavedServer }> {
  const added = addServer(await migrateLegacy(stores, now), cfg.baseUrl, { now });
  // A stray secret of the single-server versions is superseded by any new sign-in.
  await stores.list.delete(LEGACY_TOKEN_KEY);
  await stores.list.delete(LEGACY_PASSWORD_KEY);
  const list = setCurrentServer(added.list, added.server.id, now);
  const server = list.servers.find((s) => s.id === added.server.id) ?? added.server;
  const tokens = stores.tokenFor(server.url);
  if (cfg.token) await tokens.set(tokenKey(server.id), cfg.token);
  else await tokens.delete(tokenKey(server.id));
  await stores.list.delete(passwordKey(server.id));
  if (!cfg.token && cfg.password != null && stores.keepsPasswords) await stores.list.set(passwordKey(server.id), cfg.password);
  await saveServerList(stores.list, list);
  return { list, server };
}

/** Signs this device out of one server, keeping it in the list. Its token goes from every store it might be in. */
export async function clearServerCredentials(stores: ServerStores, server: SavedServer): Promise<void> {
  const all = new Set([stores.tokenFor(server.url), ...(stores.everyTokenStore ?? [])]);
  for (const store of all) await store.delete(tokenKey(server.id));
  await stores.list.delete(passwordKey(server.id));
}
