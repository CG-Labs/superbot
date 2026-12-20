// Q21: what a window shows and offers when its Protocol Version doesn't match the Server's
// (ADR 0354 decision 6, ADR 0365). botd never sends a link; each client updates through its
// own trusted channel. The web app reloads from its Server; the desktop app opens its download
// page in the system browser through the preload bridge (ADR 0358).
import type { VersionGate } from "./client";
import { expectedAction } from "./decode";
import type { UpdateAction, UpdateRequired } from "./schema";

/** Where the desktop app sends people for a matching build, until the signed Windows updater lands. */
export const DESKTOP_UPDATE_URL = "https://github.com/CG-Labs/superbot/releases/latest";

/** The same limit the main process applies to `openExternal` (ADR 0358). */
export const MAX_UPDATE_URL_LENGTH = 2048;

export interface DesktopAppInfo {
  name: string;
  version: string;
  platform: string;
}

/** `window.superbotDesktop`, which `electron/preload.cjs` exposes and nothing else does. */
export interface DesktopBridge {
  appInfo(): Promise<DesktopAppInfo>;
  openExternal(url: string): Promise<void>;
}

/** The desktop bridge when this page runs in the desktop app, else null. */
export function desktopBridge(scope: unknown = globalThis): DesktopBridge | null {
  const api = (scope as { superbotDesktop?: unknown } | null)?.superbotDesktop as Partial<DesktopBridge> | undefined;
  if (!api || typeof api !== "object" || typeof api.openExternal !== "function" || typeof api.appInfo !== "function") return null;
  return api as DesktopBridge;
}

/**
 * An update link the app may hand to the system browser: `https:` only, with a host and no
 * credentials. Stricter than the main process, which also lets plain `http:` pages through.
 */
export function safeUpdateUrl(url: unknown): string | null {
  if (typeof url !== "string" || url.length > MAX_UPDATE_URL_LENGTH) return null;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || !u.hostname || u.username || u.password) return null;
  return u.href;
}

export type UpdatePath =
  /** The web app at `/app/`: its Server serves the matching build, so a reload updates it. */
  | { kind: "web"; reload: () => void }
  /** The desktop app: its build is on disk, so it opens the download page in the system browser. */
  | { kind: "desktop"; url: string; open: () => Promise<void> }
  /** The desktop app with no safe link to offer: guidance only. */
  | { kind: "desktop-manual" }
  /** Anything else, such as the Expo phone app: guidance only. */
  | { kind: "native" };

export function updatePathFor({
  os,
  scope = globalThis,
  updateUrl = DESKTOP_UPDATE_URL,
  reload,
}: {
  os: string;
  scope?: unknown;
  updateUrl?: unknown;
  reload?: () => void;
}): UpdatePath {
  const bridge = desktopBridge(scope);
  if (bridge) {
    const url = safeUpdateUrl(updateUrl);
    return url ? { kind: "desktop", url, open: () => bridge.openExternal(url) } : { kind: "desktop-manual" };
  }
  if (os === "web") {
    const location = (scope as { location?: { reload?: () => void } } | null)?.location;
    const doReload = reload ?? (location && typeof location.reload === "function" ? () => location.reload!() : null);
    if (doReload) return { kind: "web", reload: doReload };
  }
  return { kind: "native" };
}

export interface UpdateGuidance {
  /** Who must act: this person updating the app, or the Server's administrator. */
  action: UpdateAction;
  serverVersion: string | null;
  clientVersion: string;
  title: string;
  detail: string;
}

/**
 * What to tell the person, from a `426` or `update_required` record, or from discovery. Null
 * (botd said 426 in a form this build couldn't read) still shuts the gate, with plain guidance.
 */
export function guidanceFor(source: UpdateRequired | VersionGate | null, clientVersion: string): UpdateGuidance {
  const serverVersion = source?.serverVersion ?? null;
  const direction = source && "direction" in source ? source.direction : source && "match" in source ? source.match : null;
  const action: UpdateAction = (direction && expectedAction(direction)) ?? "update_client";
  const versions = serverVersion ? `This Server speaks protocol ${serverVersion}; this app speaks ${clientVersion}.` : "This app and this Server speak different protocol versions.";
  const readOnly = "You can still read what's here. Sending, decisions and live work stay off until they match.";
  if (action === "contact_server_admin") {
    return { action, serverVersion, clientVersion, title: "This Server needs an update", detail: `${versions} Ask the Server's administrator to update it. ${readOnly}` };
  }
  return { action, serverVersion, clientVersion, title: "Update SuperBot to keep working here", detail: `${versions} ${readOnly}` };
}
