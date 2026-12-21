// The loopback redirect for main-process sign-in (ADR 0372, RFC 8252 7.3). It listens on
// 127.0.0.1 only, on a port the OS picks, for one GET to one path carrying our state, and
// stops listening once the code has come.
import crypto from "node:crypto";
import http from "node:http";
import { SignInError } from "./login.mjs";

export const CALLBACK_HOST = "127.0.0.1";
/** Operators list `http://127.0.0.1/superbot/auth` (no port) in SSO_APP_REDIRECTS. */
export const CALLBACK_PATH = "/superbot/auth";

const CODE = /^sbh_[A-Za-z0-9_-]{1,124}$/;
const ERROR = /^[a-z_]{1,64}$/;
const MAX_URL = 2048;

function sameSecret(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/**
 * What to do with one request to the listener: `{ status, outcome }` where outcome is
 * `code` (with the code), `error` (botd or the IdP refused), or `reject` (not our callback;
 * keep waiting). Only an exact GET to our path and host, with our state, settles anything.
 */
export function checkCallback({ method, url, host }, { state, port, path = CALLBACK_PATH, used = false }) {
  if (method !== "GET") return { status: 405, outcome: "reject" };
  // A page that rebinds its own name to 127.0.0.1 still sends its own Host.
  if (host !== `${CALLBACK_HOST}:${port}`) return { status: 400, outcome: "reject" };
  if (typeof url !== "string" || url.length > MAX_URL || !url.startsWith("/")) return { status: 400, outcome: "reject" };
  let u;
  try {
    u = new URL(url, `http://${CALLBACK_HOST}:${port}`);
  } catch {
    return { status: 400, outcome: "reject" };
  }
  if (u.pathname !== path) return { status: 404, outcome: "reject" };
  const keys = [...u.searchParams.keys()];
  if (new Set(keys).size !== keys.length || keys.some((k) => !["code", "state", "error"].includes(k))) return { status: 400, outcome: "reject" };
  const got = u.searchParams.get("state");
  if (!got || !sameSecret(got, state)) return { status: 400, outcome: "reject" };
  if (used) return { status: 400, outcome: "reject" };
  const error = u.searchParams.get("error");
  const code = u.searchParams.get("code");
  if (error !== null && code === null) return { status: 200, outcome: "error", error: ERROR.test(error) ? error : "access_denied" };
  if (code === null || error !== null || !CODE.test(code)) return { status: 400, outcome: "reject" };
  return { status: 200, outcome: "code", code };
}

const PAGE_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  Connection: "close",
};

function page(title, text) {
  return `<!doctype html><html lang="en"><meta charset="utf-8"><title>${title}</title><body><h1>${title}</h1><p>${text}</p></body></html>`;
}

/**
 * Starts the listener. Resolves `{ redirectUri, code, close }` once it's bound: `code` settles
 * with the first valid callback (or fails on botd's error, the timeout or `signal`), and the
 * listener closes as it settles, so the code can't be delivered twice.
 */
export function listenForCallback({ state, timeoutMs, signal, path = CALLBACK_PATH, createServer = http.createServer }) {
  return new Promise((resolveListen, rejectListen) => {
    let settled = false;
    let resolveCode;
    let rejectCode;
    const code = new Promise((res, rej) => {
      resolveCode = res;
      rejectCode = rej;
    });
    code.catch(() => {});
    let port = 0;
    const server = createServer((req, res) => {
      const verdict = checkCallback({ method: req.method, url: req.url, host: req.headers.host }, { state, port, path, used: settled });
      if (verdict.outcome === "reject") {
        res.writeHead(verdict.status, PAGE_HEADERS).end(page("Not a SuperBot sign-in", "This address only finishes a sign-in SuperBot started."));
        return;
      }
      const ok = verdict.outcome === "code";
      res.writeHead(200, PAGE_HEADERS).end(ok ? page("Signed in", "You can close this tab and go back to SuperBot.") : page("Sign-in didn't finish", "Go back to SuperBot and try again."));
      if (ok) finish(() => resolveCode(verdict.code));
      else finish(() => rejectCode(new SignInError("The sign-in was refused or cancelled in the browser.", verdict.error)));
    });
    const timer = setTimeout(() => finish(() => rejectCode(new SignInError("The sign-in took too long. Try again.", "timeout"))), timeoutMs);
    const onAbort = () => finish(() => rejectCode(new SignInError("The sign-in was cancelled.", "cancelled")));
    function close() {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      server.close();
      server.closeAllConnections?.();
    }
    function finish(settle) {
      if (settled) return;
      settled = true;
      settle();
      close();
    }
    if (signal?.aborted) {
      clearTimeout(timer);
      rejectListen(new SignInError("The sign-in was cancelled.", "cancelled"));
      return;
    }
    signal?.addEventListener("abort", onAbort, { once: true });
    server.on("error", () => {
      if (!port) {
        close();
        rejectListen(new SignInError("Couldn't listen for the browser's answer.", "listen_failed"));
      }
    });
    server.listen(0, CALLBACK_HOST, () => {
      port = server.address().port;
      resolveListen({ redirectUri: `http://${CALLBACK_HOST}:${port}${path}`, code, close: () => finish(() => rejectCode(new SignInError("The sign-in was cancelled.", "cancelled"))) });
    });
  });
}
