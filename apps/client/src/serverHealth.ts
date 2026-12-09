import { authHeader } from "./auth";
import { normalizeBaseUrl } from "./servers";
import type { ServerConfig } from "./types";

/**
 * How a saved server is doing (ADR 0353): `pending` is an account waiting for an admin's
 * approval. A server from before ADR 0353 (no `/api/auth/options`) that answers is OK:
 * its sign-in screen just offers the code sign-in.
 */
export type ServerHealth = "ok" | "signed_out" | "unreachable" | "pending";

/** How often servers other than the one on screen are checked. */
export const HEALTH_POLL_MS = 5 * 60_000;

/** The words beside the dot, so the state is never colour alone. Undefined is not checked yet. */
export function healthLabel(h: ServerHealth | undefined): string {
  switch (h) {
    case "ok":
      return "OK";
    case "signed_out":
      return "Signed out";
    case "unreachable":
      return "Can't reach";
    case "pending":
      return "Waiting for approval";
    default:
      return "Checking";
  }
}

/** What each request came back with: an HTTP status, or null when it never got an answer. */
export interface HealthProbe {
  healthz: number | null;
  /** Null as well when there was no session to check. */
  me: number | null;
  meBody?: unknown;
  signedIn: boolean;
}

function isPending(body: unknown): boolean {
  const b = body as { pending?: unknown; code?: unknown; status?: unknown } | null;
  return !!b && (b.pending === true || b.code === "account_pending" || b.status === "pending");
}

/** Worst first: can't reach, then signed out or waiting, else OK. */
export function classifyHealth(p: HealthProbe): ServerHealth {
  if (p.healthz == null || p.healthz >= 500) return "unreachable";
  if (!p.signedIn || p.me === 401) return "signed_out";
  if (p.me === 403 && isPending(p.meBody)) return "pending";
  if (p.me == null) return "unreachable";
  return "ok";
}

type Fetch = (url: string, init?: RequestInit) => Promise<Response>;

/** Checks one server: `GET /healthz` (no auth), then the session's `GET /api/auth/me`. */
export async function checkServerHealth(
  baseUrl: string,
  cfg: ServerConfig | null,
  fetchFn: Fetch = (u, i) => fetch(u, i),
  timeoutMs = 8000,
): Promise<ServerHealth> {
  const base = normalizeBaseUrl(baseUrl);
  const get = async (path: string, headers?: Record<string, string>, cookie = false) => {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const res = await fetchFn(`${base}${path}`, { headers, signal: ctl.signal, ...(cookie ? { credentials: "same-origin" as const } : {}) });
      return { status: res.status, body: await res.json().catch(() => null) };
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  };
  const healthz = await get("/healthz");
  if (!healthz) return "unreachable";
  const signedIn = !!(cfg && (cfg.token || cfg.cookie || cfg.password != null));
  const auth = cfg ? authHeader(cfg) : null;
  const me = signedIn ? await get("/api/auth/me", auth ? { Authorization: auth } : undefined, !!cfg?.cookie) : null;
  return classifyHealth({ healthz: healthz.status, me: me?.status ?? null, meBody: me?.body, signedIn });
}

/**
 * For a server that opens on its own page (web, ADR 0353): only whether it answers. Its
 * session lives on its own origin, and an opaque answer needs no CORS from it.
 */
export async function checkServerReachable(baseUrl: string, fetchFn: Fetch = (u, i) => fetch(u, i), timeoutMs = 8000): Promise<ServerHealth> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    await fetchFn(`${normalizeBaseUrl(baseUrl)}/healthz`, { mode: "no-cors", signal: ctl.signal });
    return "ok";
  } catch {
    return "unreachable";
  } finally {
    clearTimeout(timer);
  }
}
