// The desktop app's sessions as the page sees them (ADR 0372). Sign-in, the tokens and the
// OS credential store all live in Electron's main process; the page only asks for actions
// through `window.superbotDesktop` and gets status views back, never a token.

/** The app's own origin in Electron (ADR 0358). */
const DESKTOP_PROTOCOL = "app:";
const DESKTOP_HOST = "superbot";

/** Whether this page is the desktop app, which must never keep a session in page storage. */
export function isDesktopShell(
  location: { protocol?: string; host?: string } | undefined = typeof window === "undefined" ? undefined : window.location,
): boolean {
  return location?.protocol === DESKTOP_PROTOCOL && location.host === DESKTOP_HOST;
}

export interface DesktopAccountRef {
  serverId: string;
  accountId: string;
}

export interface DesktopSessionAccount extends DesktopAccountRef {
  server: string;
  name: string | null;
  email: string | null;
  expiresAt: number | null;
  active: boolean;
}

export interface DesktopSessionStatus {
  /** False when the OS has no secure credential store, so nothing can be kept. */
  available: boolean;
  locked: boolean;
  active: DesktopAccountRef | null;
  accounts: DesktopSessionAccount[];
}

/** The session calls of `window.superbotDesktop`, as `electron/preload.cjs` exposes them. */
export interface DesktopSessionBridge {
  sessionStatus(): Promise<DesktopSessionStatus>;
  signIn(request: { server: string; provider: string; label?: string }): Promise<DesktopSessionStatus>;
  cancelSignIn(): Promise<DesktopSessionStatus>;
  switchAccount(account: DesktopAccountRef): Promise<DesktopSessionStatus>;
  lockSession(): Promise<DesktopSessionStatus>;
  unlockSession(): Promise<DesktopSessionStatus>;
  signOut(account: DesktopAccountRef): Promise<DesktopSessionStatus>;
  purgeSessions(): Promise<DesktopSessionStatus>;
}

const CALLS: (keyof DesktopSessionBridge)[] = ["sessionStatus", "signIn", "cancelSignIn", "switchAccount", "lockSession", "unlockSession", "signOut", "purgeSessions"];

/** The desktop session bridge when this page runs in the desktop app, else null. */
export function desktopSession(scope: unknown = globalThis): DesktopSessionBridge | null {
  const api = (scope as { superbotDesktop?: unknown } | null)?.superbotDesktop as Partial<DesktopSessionBridge> | undefined;
  if (!api || typeof api !== "object" || CALLS.some((k) => typeof api[k] !== "function")) return null;
  return api as DesktopSessionBridge;
}
