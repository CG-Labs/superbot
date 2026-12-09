import { checkServerHealth, checkServerReachable, classifyHealth, healthLabel } from "../serverHealth";

const BASE = "https://bot.example.com";

type Routes = Record<string, number | "down" | { status: number; body: unknown }>;

function fakeFetch(routes: Routes) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const fn = jest.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const r = routes[url.slice(BASE.length)] ?? 404;
    if (r === "down") throw new TypeError("Network request failed");
    const { status, body } = typeof r === "number" ? { status: r, body: {} } : r;
    return { status, ok: status < 400, json: async () => body } as Response;
  });
  return { fn, calls };
}

describe("server health", () => {
  it("is OK when the server answers and the session is good", async () => {
    const { fn, calls } = fakeFetch({ "/healthz": 200, "/api/auth/me": 200 });
    expect(await checkServerHealth(BASE, { baseUrl: BASE, token: "sbs_t" }, fn)).toBe("ok");
    expect(calls[0].init?.headers).toBeUndefined();
    const me = calls.find((c) => c.url.endsWith("/api/auth/me"));
    expect((me?.init?.headers as Record<string, string>).Authorization).toBe("Bearer sbs_t");
  });

  it("can't reach a server that doesn't answer", async () => {
    const { fn } = fakeFetch({ "/healthz": "down" });
    expect(await checkServerHealth(BASE, { baseUrl: BASE, token: "sbs_t" }, fn)).toBe("unreachable");
  });

  it("is signed out on a 401, or with no session saved", async () => {
    expect(await checkServerHealth(BASE, { baseUrl: BASE, token: "sbs_t" }, fakeFetch({ "/healthz": 200, "/api/auth/me": 401 }).fn)).toBe("signed_out");
    const { fn, calls } = fakeFetch({ "/healthz": 200 });
    expect(await checkServerHealth(BASE, null, fn)).toBe("signed_out");
    expect(calls.some((c) => c.url.endsWith("/api/auth/me"))).toBe(false);
  });

  it("calls a server from before account sign-in OK, without asking for its sign-in options", async () => {
    const { fn, calls } = fakeFetch({ "/healthz": 200, "/api/auth/options": 404, "/api/auth/me": 200 });
    expect(await checkServerHealth(BASE, { baseUrl: BASE, token: "sbs_t" }, fn)).toBe("ok");
    expect(calls.some((c) => c.url.endsWith("/api/auth/options"))).toBe(false);
  });

  it("waits for approval on a pending account", async () => {
    const { fn } = fakeFetch({ "/healthz": 200, "/api/auth/me": { status: 403, body: { code: "account_pending" } } });
    expect(await checkServerHealth(BASE, { baseUrl: BASE, token: "sbs_t" }, fn)).toBe("pending");
  });

  it("checks this page's own server with the browser's cookie", async () => {
    const { fn, calls } = fakeFetch({ "/healthz": 200, "/api/auth/me": 200 });
    expect(await checkServerHealth(BASE, { baseUrl: BASE, cookie: true }, fn)).toBe("ok");
    expect(calls.find((c) => c.url.endsWith("/api/auth/me"))?.init?.credentials).toBe("same-origin");
  });

  it("puts the worst state first", () => {
    expect(classifyHealth({ healthz: 503, me: 401, signedIn: true })).toBe("unreachable");
    expect(classifyHealth({ healthz: 200, me: 401, signedIn: true })).toBe("signed_out");
    expect(classifyHealth({ healthz: 200, me: 200, signedIn: true })).toBe("ok");
  });

  it("names every state in words", () => {
    expect(["ok", "signed_out", "unreachable", "pending", undefined].map((h) => healthLabel(h as never))).toEqual([
      "OK",
      "Signed out",
      "Can't reach",
      "Waiting for approval",
      "Checking",
    ]);
  });
});

describe("checkServerReachable", () => {
  it("only asks whether a server on its own page answers, without CORS or credentials", async () => {
    const fn = jest.fn(async () => ({ status: 0 }) as Response);
    expect(await checkServerReachable(BASE, fn)).toBe("ok");
    expect(fn).toHaveBeenCalledWith(`${BASE}/healthz`, expect.objectContaining({ mode: "no-cors" }));
    expect(await checkServerReachable(BASE, jest.fn(async () => Promise.reject(new TypeError("Failed to fetch"))))).toBe("unreachable");
  });
});
