import { normalizeBaseUrl } from "./auth";

/** `scheme://host[:port]` of the server, lowercase. */
export function serverOrigin(baseUrl: string): string {
  const m = /^(https?:\/\/[^/?#\\@]+)(?:[/?#]|$)/i.exec(normalizeBaseUrl(baseUrl));
  if (!m) throw new Error("Bad server address");
  return m[1].toLowerCase();
}

const ORIGIN = /^(https?):\/\/([a-z0-9.-]+|\[[0-9a-f:.]+\])(?::(\d{1,5}))?$/;

function splitOrigin(origin: string): { scheme: string; host: string; port: string } | null {
  const m = ORIGIN.exec(origin.toLowerCase());
  if (!m) return null;
  const port = m[3] ?? "";
  if (port && (Number(port) < 1 || Number(port) > 65535)) return null;
  return { scheme: m[1], host: m[2], port };
}

/**
 * Turns the `url` from GET /api/bots/:id/screen into an absolute live-view link.
 * Only `/screen/<port>/...` paths on the server's own host and scheme are accepted, so a
 * bad response can't point the frame at another site. The port may differ: screens are
 * served from their own origin, so a page there never runs as the app (ADR 0351). Older
 * servers send a path on the app's origin. The link carries voxl's per-screen token, never
 * the server password.
 */
export function resolveScreenUrl(baseUrl: string, url: string): string {
  const origin = serverOrigin(baseUrl);
  const server = splitOrigin(origin);
  if (!server) throw new Error("Bad server address");
  let target: string;
  let path: string;
  if (url.startsWith("/") && !url.startsWith("//")) {
    target = origin;
    path = url;
  } else {
    const m = /^(https?:\/\/[^/?#\\@]+)(\/.*)?$/i.exec(url);
    const screen = m && splitOrigin(m[1]);
    if (!m || !screen || screen.scheme !== server.scheme || screen.host !== server.host) {
      throw new Error("Screen link is not on this server");
    }
    target = `${screen.scheme}://${screen.host}${screen.port ? `:${screen.port}` : ""}`;
    path = m[2] ?? "";
  }
  if (!/^\/screen\/\d+\/[^\\]*$/.test(path)) throw new Error("Unexpected screen link");
  return target + path;
}

/** Whether the native live view may navigate to `url`: only pages on `origin`, the screen's own. */
export function isAllowedScreenNavigation(origin: string, url: string): boolean {
  if (url === "about:blank" || url.startsWith("blob:") || url.startsWith("data:")) return true;
  return url.toLowerCase().startsWith(`${origin.toLowerCase()}/`);
}
