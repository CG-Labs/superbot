import { ApiError } from "./api";
import { normalizeBaseUrl, storeGet, storeSet } from "./auth";
import { ssoProviderList, type SsoProvider } from "./sso";

/** Who may create an account on a server (`ACCOUNT_SIGNUP`, ADR 0353). */
export type SignupPolicy = "off" | "approval" | "domains" | "open";

/** What a server's sign-in screen offers, from `GET /api/auth/options`. */
export interface AuthOptions {
  /** Email and password sign-in is on. */
  password: boolean;
  signup: SignupPolicy;
  /** The server can send email (verification and reset links). */
  email: boolean;
  /** The owner's server password works under Owner recovery. */
  breakGlass: boolean;
  providers: SsoProvider[];
}

/** The server decides; the app only shows the rule. */
export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 256;
export const PASSWORD_HINT = `At least ${PASSWORD_MIN} characters.`;

const SIGNUP: readonly SignupPolicy[] = ["off", "approval", "domains", "open"];

export function parseAuthOptions(raw: unknown): AuthOptions {
  const o = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  return {
    password: o.password !== false,
    signup: SIGNUP.includes(o.signup as SignupPolicy) ? (o.signup as SignupPolicy) : "off",
    email: o.email === true,
    breakGlass: o.breakGlass === true,
    providers: ssoProviderList(o.providers),
  };
}

/** How long finding a server may take before the app says it didn't answer. */
export const SERVER_TIMEOUT_MS = 10_000;

/** The server didn't answer in time. */
export class ServerTimeout extends Error {
  constructor(url: string) {
    super(`${serverHost(url)} didn't answer in ${Math.round(SERVER_TIMEOUT_MS / 1000)} seconds. Check the address and your connection.`);
    this.name = "ServerTimeout";
  }
}

const OLDER_SERVER = [401, 404, 405];

async function fetchWithin(url: string, base: string, timeoutMs: number): Promise<Response> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    return await fetch(url, { signal: ctl.signal });
  } catch (err) {
    throw ctl.signal.aborted ? new ServerTimeout(base) : err;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The server's sign-in options, or null when it is older than ADR 0353 and has no such
 * route. Throws `ServerTimeout` when it doesn't answer, an `ApiError` for any other failed
 * reply, and whatever `fetch` throws when it can't be reached.
 */
export async function fetchAuthOptions(baseUrl: string, timeoutMs = SERVER_TIMEOUT_MS): Promise<AuthOptions | null> {
  const base = normalizeBaseUrl(baseUrl);
  const res = await fetchWithin(`${base}/api/auth/options`, base, timeoutMs);
  // Older servers have no such route; the oldest check auth before routing, so answer 401.
  if (OLDER_SERVER.includes(res.status)) return null;
  if (!res.ok) throw new ApiError(`${serverHost(base)} had a problem (HTTP ${res.status}). Try again in a moment.`, res.status);
  const data = await res.json().catch(() => null);
  return data && typeof data === "object" ? parseAuthOptions(data) : null;
}

const HOST = /^(?:[a-z0-9-]+(?:\.[a-z0-9-]+)*|\[[0-9a-f:.]+\])(?::\d{1,5})?$/i;
const LOCAL = /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d+)?(?:\/|$)/i;

/**
 * A typed server address as a URL: `bot.example.com` becomes `https://bot.example.com`,
 * and `localhost` or `127.0.0.1` get `http://`. Null when it can't be an address.
 */
export function serverAddress(input: string): string | null {
  let s = input.trim().replace(/\/+$/, "");
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `${LOCAL.test(s) ? "http" : "https"}://${s}`;
  const m = /^(https?):\/\/([^/?#\s]+)(\/[^?#\s]*)?$/i.exec(s);
  if (!m || !HOST.test(m[2])) return null;
  return `${m[1].toLowerCase()}://${m[2].toLowerCase()}${(m[3] ?? "").replace(/\/+$/, "")}`;
}

/** `https://bot.example.com/x` -> `bot.example.com`. */
export function serverHost(url: string): string {
  return url.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split("/")[0];
}

/**
 * Checks there's a SuperBot server at a typed address before signing in to it. Servers
 * older than `/api/auth/options` are found by `/healthz`; their options are null.
 */
export async function findServer(input: string, timeoutMs = SERVER_TIMEOUT_MS): Promise<{ url: string; options: AuthOptions | null }> {
  const url = serverAddress(input);
  if (!url) throw new Error("Enter your server's address, like bot.example.com.");
  try {
    const options = await fetchAuthOptions(url, timeoutMs);
    if (options) return { url, options };
    const health = await fetchWithin(`${url}/healthz`, url, timeoutMs);
    if (health.ok) return { url, options: null };
  } catch (err) {
    if (err instanceof ServerTimeout || (err instanceof ApiError && err.status >= 500)) throw err;
    // Unreachable, or not a server at all.
  }
  throw new Error(`Can't find a SuperBot server at ${serverHost(url)}.`);
}

async function post(baseUrl: string, path: string, body: Record<string, string>): Promise<{ status: number; data: Record<string, unknown> | null }> {
  const res = await fetch(`${normalizeBaseUrl(baseUrl)}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (res.ok) return { status: res.status, data };
  const message = typeof data?.error === "string" ? data.error : null;
  const code = typeof data?.code === "string" ? data.code : undefined;
  if (res.status === 429) throw new ApiError(message ?? "Too many tries. Wait a few minutes and try again.", 429, code);
  throw new ApiError(message ?? `HTTP ${res.status}`, res.status, code);
}

/** "verify": a link went to the email. "pending": an admin approves the account first. */
export type SignupOutcome = "verify" | "pending";

export async function signUp(baseUrl: string, body: { name: string; email: string; password: string }): Promise<SignupOutcome> {
  try {
    const { data } = await post(baseUrl, "/api/auth/signup", body);
    return data?.status === "verify" ? "verify" : "pending";
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) throw new ApiError("This server doesn't take new accounts. Ask an admin to invite you.", 404);
    throw err;
  }
}

export async function verifyEmail(baseUrl: string, token: string): Promise<void> {
  await post(baseUrl, "/api/auth/verify", { token });
}

export async function resendVerification(baseUrl: string, email: string): Promise<void> {
  await post(baseUrl, "/api/auth/verify/resend", { email });
}

/** Whether the server emailed a reset link; false when it can't send email. */
export async function forgotPassword(baseUrl: string, email: string): Promise<{ emailed: boolean }> {
  const { data } = await post(baseUrl, "/api/auth/password/forgot", { email });
  return { emailed: data?.emailed !== false };
}

export async function resetPassword(baseUrl: string, token: string, password: string): Promise<void> {
  await post(baseUrl, "/api/auth/password/reset", { token, password });
}

/** The token in a reset or verify link: `#token=…` on the web, `?token=…` natively. */
export function linkToken(hash: string | null | undefined, query: string | string[] | null | undefined): string | null {
  const fromHash = hash?.includes("token=") ? new URLSearchParams(hash.replace(/^#/, "")).get("token") : null;
  const raw = fromHash ?? (Array.isArray(query) ? query[0] : query) ?? "";
  return /^[A-Za-z0-9_-]{8,512}$/.test(raw) ? raw : null;
}

/**
 * A reset or verify link the server sent: `<PUBLIC_URL>/app/reset#token=…` or `/app/verify#token=…`.
 * Opened in the app as a universal link, its origin names the server the token belongs to.
 */
export function serverLink(url: string): { step: "reset" | "verify"; server: string; token: string } | null {
  const m = /^(https:\/\/[^/?#\s]+(?:\/[^?#\s]*?)??)\/(?:app\/)?(reset|verify)\/?(?:\?[^#]*)?(#.*)?$/i.exec(url.trim());
  if (!m) return null;
  const server = serverAddress(m[1]);
  const token = linkToken(m[3], null);
  return server && token ? { step: m[2].toLowerCase() as "reset" | "verify", server, token } : null;
}

// Set only from a link the system opened over https (see app/+native-intent.tsx), never from
// a route's parameters, which any app or page could craft.
let linkServer: { token: string; server: string } | null = null;

export function noteLinkServer(token: string, server: string): void {
  linkServer = { token, server };
}

/** The server named by the https link that carried `token`, if the app was opened with one. */
export function linkServerFor(token: string | null): string | null {
  return token && linkServer?.token === token ? linkServer.server : null;
}

// Not secret: the server picked on the first run, and the last email used on each server.
const SERVER_KEY = "superbot.signInServer";
const emailKey = (url: string) => `superbot.email.${url.replace(/[^A-Za-z0-9._-]/g, "_")}`;

export async function rememberedServer(): Promise<string | null> {
  return (await storeGet(SERVER_KEY).catch(() => null)) || null;
}

export async function rememberServer(url: string): Promise<void> {
  await storeSet(SERVER_KEY, url).catch(() => {});
}

export async function rememberedEmail(url: string): Promise<string> {
  return (await storeGet(emailKey(url)).catch(() => null)) ?? "";
}

export async function rememberEmail(url: string, email: string): Promise<void> {
  await storeSet(emailKey(url), email).catch(() => {});
}
