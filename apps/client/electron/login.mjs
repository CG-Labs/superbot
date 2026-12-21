// Main-process sign-in for the desktop app (ADR 0372): the system browser, PKCE S256 and a
// 256-bit state, a loopback callback, and the one-use code traded at botd's session exchange
// (ADR 0367). The renderer only ever asks for a sign-in and sees its outcome, never the code,
// the verifier or the token. Nothing here imports Electron, so it runs under `node --test`.
import crypto from "node:crypto";
import { listenForCallback } from "./callback.mjs";

export const CLIENT = "windows";
export const START_PATH = "/api/auth/session/start";
export const EXCHANGE_PATH = "/api/auth/session/exchange";
export const SESSION_PATH = "/api/auth/session";
/** How long the system browser has to come back. */
export const SIGN_IN_TIMEOUT_MS = 5 * 60 * 1000;
const EXCHANGE_TIMEOUT_MS = 30 * 1000;
const REVOKE_TIMEOUT_MS = 10 * 1000;
const MAX_SERVER_LENGTH = 2048;

const b64url = (buf) => Buffer.from(buf).toString("base64url");

/** RFC 7636 verifier (43 characters from 32 random bytes) and its S256 challenge. */
export function newPkce(random = crypto.randomBytes) {
  const verifier = b64url(random(32));
  const challenge = b64url(crypto.createHash("sha256").update(verifier, "ascii").digest());
  return { verifier, challenge, method: "S256" };
}

/** 256 bits; botd wants at least 128 (22 to 128 URL-safe characters). */
export function newState(random = crypto.randomBytes) {
  return b64url(random(32));
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "[::1]"]);

/**
 * The base URL of a Server the main process may send a session to, or null: `https`, or
 * plain `http` only to a loopback IP literal (a local botd). No credentials, query or
 * fragment; trailing slashes go.
 */
export function serverBase(input) {
  if (typeof input !== "string" || !input || input.length > MAX_SERVER_LENGTH) return null;
  let u;
  try {
    u = new URL(input);
  } catch {
    return null;
  }
  if (u.username || u.password || u.search || u.hash || input.includes("#") || input.includes("?")) return null;
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname))) return null;
  if (!u.hostname) return null;
  const path = u.pathname.replace(/\/+$/, "");
  return `${u.origin}${path}`;
}

/** A Server's ID in the credential store: its base URL, hashed, so it's a fixed-shape key. */
export function serverId(base) {
  return crypto.createHash("sha256").update(base, "utf8").digest("hex").slice(0, 32);
}

const PROVIDER = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const isProvider = (p) => typeof p === "string" && PROVIDER.test(p);
/** What the session list calls this device; botd masks secrets and clips it to 60. */
export const isLabel = (l) => typeof l === "string" && l.length > 0 && l.length <= 60 && !/[\u0000-\u001f\u007f]/.test(l);

export function startUrl(base, { provider, redirectUri, challenge, state, label }) {
  const u = new URL(`${base}${START_PATH}`);
  u.searchParams.set("provider", provider);
  u.searchParams.set("client", CLIENT);
  u.searchParams.set("redirect_uri", redirectUri);
  u.searchParams.set("code_challenge", challenge);
  u.searchParams.set("code_challenge_method", "S256");
  u.searchParams.set("state", state);
  if (label) u.searchParams.set("label", label);
  return u.href;
}

export class SignInError extends Error {
  constructor(message, code = "sign_in_failed") {
    super(message);
    this.name = "SignInError";
    this.code = code;
  }
}

const TOKEN = /^[A-Za-z0-9_-]{16,512}$/;
const ACCOUNT_ID = (id) => typeof id === "string" && id.length > 0 && id.length <= 256;
const str = (v, max = 320) => (typeof v === "string" && v.length <= max ? v : null);
const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** The exchange's answer, checked; anything else is refused before it is kept. */
export function readExchange(body) {
  if (!body || typeof body !== "object") return null;
  const { user, session, token, client } = body;
  if (client !== CLIENT || typeof token !== "string" || !TOKEN.test(token)) return null;
  if (!user || typeof user !== "object" || !ACCOUNT_ID(user.id)) return null;
  if (!session || typeof session !== "object" || !ACCOUNT_ID(session.id) || session.userId !== user.id) return null;
  return {
    token,
    account: { id: user.id, name: str(user.name), email: str(user.email) },
    session: { id: session.id, expiresAt: num(session.endsAt) ?? num(session.expiresAt) },
  };
}

/** Fixed messages by status: botd's own text could echo what was sent, so none of it reaches the page. */
function refusal(status) {
  if (status === 401) return new SignInError("That sign-in expired or was already used. Sign in again.", "unauthorized");
  if (status === 400) return new SignInError("The server couldn't use that sign-in request. Try again.", "invalid_request");
  if (status === 403) return new SignInError("The server refused the sign-in.", "forbidden");
  if (status >= 500) return new SignInError("The server couldn't finish signing in. Try again later.", "server_error");
  return new SignInError("The server refused the sign-in. Sign in again.", "refused");
}

/** Trades the one-use code once. Errors never carry the code, verifier or token. */
export async function exchangeCode(base, { code, verifier, redirectUri, state, label }, { fetch, signal }) {
  const body = { code, codeVerifier: verifier, redirectUri, state, client: CLIENT };
  if (label) body.label = label;
  let res;
  try {
    res = await fetch(`${base}${EXCHANGE_PATH}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(body),
      redirect: "error",
      signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(EXCHANGE_TIMEOUT_MS)]) : AbortSignal.timeout(EXCHANGE_TIMEOUT_MS),
    });
  } catch {
    throw new SignInError("Couldn't reach the server to finish signing in.", "network");
  }
  if (res.status === 429) throw new SignInError("Too many failed sign-ins. Try again later.", "rate_limited");
  if (!res.ok) throw refusal(res.status);
  let parsed;
  try {
    parsed = readExchange(await res.json());
  } catch {
    parsed = null;
  }
  if (!parsed) throw new SignInError("The server's answer wasn't a desktop session.", "bad_response");
  return parsed;
}

/** Ends a session at its Server; best effort, the local copy goes either way. */
export async function revokeSession(base, token, { fetch }) {
  try {
    await fetch(`${base}${SESSION_PATH}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(REVOKE_TIMEOUT_MS),
    });
  } catch {
    // Offline or gone: the session expires on its own.
  }
}

/**
 * One whole sign-in: listen on loopback, open the system browser at botd's start, wait for
 * the code with our state, trade it once. Resolves `{ base, token, account, session }` for the
 * vault; the caller never hands that to the renderer.
 */
export async function signIn({ server, provider, label }, { openExternal, fetch, listen = listenForCallback, signal, timeoutMs = SIGN_IN_TIMEOUT_MS, random }) {
  const base = serverBase(server);
  if (!base) throw new SignInError("That server address can't be used for sign-in.", "invalid_request");
  if (!isProvider(provider)) throw new SignInError("That sign-in provider isn't valid.", "invalid_request");
  if (label !== undefined && !isLabel(label)) throw new SignInError("That device name isn't valid.", "invalid_request");
  const pkce = newPkce(random);
  const state = newState(random);
  const callback = await listen({ state, timeoutMs, signal });
  try {
    await openExternal(startUrl(base, { provider, redirectUri: callback.redirectUri, challenge: pkce.challenge, state, label }));
    const code = await callback.code;
    return { base, ...(await exchangeCode(base, { code, verifier: pkce.verifier, redirectUri: callback.redirectUri, state, label }, { fetch, signal })) };
  } finally {
    callback.close();
  }
}
