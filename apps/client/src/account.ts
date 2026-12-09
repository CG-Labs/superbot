import { ApiError } from "./api";
import { friendlyError } from "./errors";
import type { MyIdentities, MySession } from "./types";

/** The server's answer when this sign-in is too old for the change (ADR 0353). */
export function needsReauth(err: unknown): boolean {
  return err instanceof ApiError && err.status === 403 && err.code === "reauth_required";
}

/** Plain words for a password change that failed; the server's messages pass through. */
export function passwordError(err: unknown): string {
  if (err instanceof ApiError && err.code === "wrong_password") return "Your current password is wrong.";
  return friendlyError(err);
}

/** Providers you could link and haven't yet, in the server's order. */
export function linkable(data: MyIdentities): MyIdentities["providers"] {
  const linked = new Set(data.identities.map((i) => i.provider));
  return data.providers.filter((p) => !linked.has(p.id));
}

/**
 * Whether removing identity `id` would leave no way in: no other identity at a provider that
 * still works, no password that signs in (`passwordsOn` false when the server has password
 * sign-in off), and not the owner with break-glass sign-in on. The server has the last word (409).
 */
export function isLastWayIn(data: MyIdentities, id: string, passwordsOn = true): boolean {
  return !(data.password && passwordsOn) && !data.breakGlass && !data.identities.some((i) => i.id !== id && i.working !== false);
}

/** This device first, then the most recently used. */
export function sortSessions(list: MySession[]): MySession[] {
  return [...list].sort((a, b) => Number(b.current) - Number(a.current) || b.lastSeenAt - a.lastSeenAt);
}

const BROWSERS: [RegExp, string][] = [
  [/Edg\//, "Edge"],
  [/OPR\/|Opera/, "Opera"],
  [/Firefox\//, "Firefox"],
  [/Chrome\//, "Chrome"],
  [/Safari\//, "Safari"],
];
const SYSTEMS: [RegExp, string][] = [
  [/iPhone|iPad|iOS/, "iOS"],
  [/Android/, "Android"],
  [/Mac OS X|Macintosh/, "macOS"],
  [/Windows/, "Windows"],
  [/CrOS/, "ChromeOS"],
  [/Linux/, "Linux"],
];

/** "Chrome on macOS", "botctl", …: a short name for the browser or app a session came from. */
export function userAgentName(ua: string | null | undefined): string | null {
  if (!ua) return null;
  const app = /^(botctl|superbot[\w-]*)\b/i.exec(ua)?.[1];
  if (app) return app;
  const browser = BROWSERS.find(([re]) => re.test(ua))?.[1];
  const system = SYSTEMS.find(([re]) => re.test(ua))?.[1];
  if (browser && system) return `${browser} on ${system}`;
  return browser ?? system ?? null;
}

/** What to call a session: its label, else its browser or app, else what kind it is. */
export function sessionName(s: MySession): string {
  const label = s.label?.trim();
  if (label) return label;
  return userAgentName(s.userAgent) ?? (s.kind === "cookie" ? "Browser" : "App");
}
