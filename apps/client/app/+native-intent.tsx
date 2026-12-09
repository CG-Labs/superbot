import { noteLinkServer, serverLink } from "../src/accounts";

/**
 * A reset or verify link opened in the app over https (`<PUBLIC_URL>/app/verify#token=…`) names
 * its server by its origin: keep that, and open the route with the token (ADR 0353).
 */
export function redirectSystemPath({ path }: { path: string; initial: boolean }): string | null {
  try {
    const link = serverLink(path);
    if (!link) return path;
    noteLinkServer(link.token, link.server);
    return `/${link.step}?token=${encodeURIComponent(link.token)}`;
  } catch {
    return path;
  }
}
