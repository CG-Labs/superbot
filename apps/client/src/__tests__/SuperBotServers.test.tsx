import { act, renderHook, waitFor } from "@testing-library/react-native";
import { Platform } from "react-native";
import { connectSse } from "../sse";
import { SuperBotProvider, useSuperBot } from "../SuperBotContext";

jest.mock("expo-secure-store", () => ({ setItemAsync: jest.fn(), getItemAsync: jest.fn(async () => null), deleteItemAsync: jest.fn() }));
jest.mock("../sse", () => ({ connectSse: jest.fn(() => ({ close: jest.fn() })) }));

const A = "https://a.example.com";
const B = "https://b.example.com";
const store = new Map<string, string>();
/** Tokens each server still accepts. */
const valid: Record<string, Set<string>> = {};
/** The browser holds a session cookie for A, which A fails to end on sign-out. */
let cookieA = false;
/** When set, A's history requests wait until the test releases them. */
let holdA: ((v: unknown) => void) | null = null;
let holdingA = false;
/** When set, B's `/api/state` waits until the test releases it. */
let holdB: (() => void) | null = null;
let holdingB = false;
type Call = { url: string; method: string };
let calls: Call[] = [];

function respond(status: number, body: unknown) {
  return Promise.resolve({ ok: status < 400, status, json: async () => body });
}

const state = (name: string) => ({
  me: { name, email: `${name.toLowerCase()}@example.com` },
  harnesses: ["claude"],
  defaultHarness: "claude",
  bots: [{ id: `${name}-bot`, name, color: "#fff", shape: "waddle", harness: "claude", primary: true, hidden: false, unread: false, working: false }],
});

const os = Platform.OS;
beforeEach(() => {
  Platform.OS = "web";
  store.clear();
  (globalThis as { localStorage?: unknown }).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  };
  valid[A] = new Set(["sbs_a"]);
  valid[B] = new Set();
  (connectSse as jest.Mock).mockClear();
  cookieA = false;
  holdingA = false;
  holdA = null;
  holdingB = false;
  holdB = null;
  calls = [];
  globalThis.fetch = jest.fn((url: string, init: RequestInit = {}) => {
    const origin = new URL(url).origin === A ? A : B;
    const path = url.slice(origin.length);
    calls.push({ url, method: init.method ?? "GET" });
    const token = (((init.headers ?? {}) as Record<string, string>).Authorization ?? "").replace("Bearer ", "");
    const cookie = origin === A && !token && cookieA;
    if (path === "/api/auth/logout") return cookie ? respond(500, {}) : respond(200, { ok: true });
    if (cookie && path === "/api/auth/me") return respond(200, { session: { id: "s1" } });
    if (cookie && path === "/api/state") return respond(200, state("Ada"));
    if (origin === A && holdingA && path.endsWith("/messages")) return new Promise((r) => (holdA = r));
    if (path === "/api/auth/login") {
      valid[origin].add("sbs_b");
      return respond(200, { token: "sbs_b" });
    }
    if (path === "/healthz" || path === "/api/auth/options") return respond(200, { ok: true });
    const ok = valid[origin].has(token);
    if (origin === B && holdingB && path === "/api/state") {
      return new Promise((r) => (holdB = () => r({ ok, status: ok ? 200 : 401, json: async () => (ok ? state("Bob") : {}) })));
    }
    if (path === "/api/state") return ok ? respond(200, state(origin === A ? "Ada" : "Bob")) : respond(401, {});
    if (path === "/api/auth/me") return respond(ok ? 200 : 401, {});
    return respond(200, {});
  }) as unknown as typeof fetch;
});
afterEach(() => {
  Platform.OS = os;
});

/** Serves this page from A, as a real server does; returns the tab's navigations. */
function servePageFromA(on: boolean) {
  const g = globalThis as { window?: { location?: unknown }; __DEV__?: boolean };
  const assign = jest.fn();
  if (!on) {
    g.__DEV__ = true;
    if (g.window) delete g.window.location;
    return assign;
  }
  g.__DEV__ = false;
  g.window = g.window ?? {};
  g.window.location = { protocol: "https:", origin: A, assign };
  return assign;
}

const servers = () => JSON.parse(store.get("superbot.servers") ?? "[]") as { id: string; url: string }[];

it("moves the saved server into the list, adds and switches servers, and signs out of one without touching the other", async () => {
  store.set("superbot.server", A);
  store.set("superbot.token", "sbs_a");
  const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
  await waitFor(() => expect(result.current.api?.baseUrl).toBe(A));
  expect(store.has("superbot.token")).toBe(false);
  expect(result.current.servers.map((s) => s.url)).toEqual([A]);
  const a = result.current.servers[0];
  expect(store.get(`superbot.token.${a.id}`)).toBe("sbs_a");
  await waitFor(() => expect(result.current.serverHealth[a.id]).toBe("ok"));
  await waitFor(() => expect(result.current.currentServer?.email).toBe("ada@example.com"));

  // Adding B: the sign-in screen shows while A stays open.
  await act(() => result.current.addServer(B));
  expect(result.current.signingIn).toEqual({ url: B });
  expect(result.current.api?.baseUrl).toBe(A);
  const streamA = (connectSse as jest.Mock).mock.results[0].value;
  await act(() => result.current.login(B, "sbc_good"));
  expect(result.current.signingIn).toBeNull();
  expect(result.current.api?.baseUrl).toBe(B);
  expect(streamA.close).toHaveBeenCalled();
  expect(result.current.bots.map((b) => b.id)).toEqual(["Bob-bot"]);
  expect(servers().map((s) => s.url)).toEqual([A, B]);
  expect(result.current.currentServer?.url).toBe(B);
  expect(result.current.defaultServerId).toBe(a.id);

  // B ends its session elsewhere; switching back to it goes to its sign-in, and A is untouched.
  await act(() => result.current.switchServer(a.id));
  expect(result.current.api?.baseUrl).toBe(A);
  valid[B].clear();
  const b = result.current.servers.find((s) => s.url === B)!;
  await act(() => result.current.switchServer(b.id));
  expect(result.current.serverHealth[b.id]).toBe("signed_out");
  expect(result.current.signingIn).toEqual({ url: B, email: "bob@example.com" });
  expect(result.current.api?.baseUrl).toBe(A);
  expect(store.get(`superbot.token.${a.id}`)).toBe("sbs_a");
  expect(store.has(`superbot.token.${b.id}`)).toBe(false);
  await act(async () => result.current.cancelSignIn());
  expect(result.current.signingIn).toBeNull();

  // Removing the current server signs out of it and opens the default (here, the one left).
  await act(() => result.current.setDefaultServer(b.id));
  await act(() => result.current.removeServer(a.id));
  expect(servers().map((s) => s.url)).toEqual([B]);
  expect(store.has(`superbot.token.${a.id}`)).toBe(false);
  expect(result.current.api).toBeNull();
  expect(result.current.signingIn).toEqual({ url: B, email: "bob@example.com" });

  await act(() => result.current.removeServer(b.id));
  expect(result.current.servers).toEqual([]);
  expect(result.current.signingIn).toBeNull();
  await unmount();
});

it("on a page A serves, opens B on its own page and never holds B's token", async () => {
  const assign = servePageFromA(true);
  try {
    store.set("superbot.servers", JSON.stringify([{ id: "a", url: A, name: "A", addedAt: 1 }, { id: "b", url: B, name: "B", addedAt: 2 }]));
    store.set("superbot.defaultServer", "a");
    cookieA = true;
    const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(result.current.api?.config.cookie).toBe(true));
    expect(result.current.opensElsewhere(B)).toBe(true);
    expect(result.current.opensElsewhere(A)).toBe(false);

    await act(() => result.current.switchServer("b"));
    expect(assign).toHaveBeenLastCalledWith(`${B}/app/`);
    expect(result.current.api?.baseUrl).toBe(A);

    // Signing in to a new server happens on its own page, not here.
    const C = "https://c.example.com";
    await act(() => result.current.login(C, "sbc_good"));
    expect(assign).toHaveBeenLastCalledWith(`${C}/app/`);
    expect(servers().map((s) => s.url)).toEqual([A, B, C]);
    // An email and password are never sent to another server from here either.
    const D = "https://d.example.com";
    await act(() => result.current.loginWithPassword(D, "ada@example.com", "a long passphrase here"));
    expect(assign).toHaveBeenLastCalledWith(`${D}/app/`);
    expect(calls.some((c) => new URL(c.url).origin === D && !c.url.endsWith("/healthz"))).toBe(false);
    expect(servers().map((s) => s.url)).toEqual([A, B, C, D]);
    expect(calls.some((c) => [B, C].includes(new URL(c.url).origin) && !c.url.endsWith("/healthz"))).toBe(false);
    expect([...store.keys()].some((k) => k.startsWith("superbot.token."))).toBe(false);

    // Other servers are only checked for an answer, without CORS or credentials.
    await act(() => result.current.checkServers("b"));
    expect((globalThis.fetch as jest.Mock).mock.calls.find(([u]) => u === `${B}/healthz`)?.[1]).toMatchObject({ mode: "no-cors" });
    expect(result.current.serverHealth.b).toBe("ok");
    await unmount();
  } finally {
    servePageFromA(false);
  }
});

it("signing out of the page's own server ends its cookie and keeps it signed out", async () => {
  servePageFromA(true);
  try {
    store.set("superbot.servers", JSON.stringify([{ id: "a", url: A, name: "A", addedAt: 1 }]));
    store.set("superbot.defaultServer", "a");
    cookieA = true;
    const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(result.current.api?.config.cookie).toBe(true));
    await act(() => result.current.logout());
    expect(calls.some((c) => c.method === "POST" && c.url === `${A}/api/auth/logout`)).toBe(true);
    // A failed to end the cookie: the mark stays, and even without it A isn't taken up again in this run.
    expect(store.get("superbot.signedOut")).toBe("1");
    store.delete("superbot.signedOut");
    await act(() => result.current.switchServer("a"));
    expect(result.current.api).toBeNull();
    expect(result.current.signingIn?.url).toBe(A);
    await unmount();
  } finally {
    servePageFromA(false);
  }
});

it("clears a signed-out server's token from every store", async () => {
  store.set("superbot.server", A);
  store.set("superbot.token", "sbs_a");
  const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
  await waitFor(() => expect(result.current.api?.baseUrl).toBe(A));
  const a = result.current.servers[0];
  await act(() => result.current.login(B, "sbc_good"));
  await act(() => result.current.signOutServer(a.id));
  expect(store.has(`superbot.token.${a.id}`)).toBe(false);
  expect(calls.some((c) => c.method === "POST" && c.url === `${A}/api/auth/logout`)).toBe(true);
  await act(() => result.current.switchServer(a.id));
  expect(result.current.api?.baseUrl).toBe(B);
  expect(result.current.signingIn?.url).toBe(A);
  await unmount();
});

it("drops late answers and events from a server switched away from", async () => {
  store.set("superbot.server", A);
  store.set("superbot.token", "sbs_a");
  const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
  await waitFor(() => expect(result.current.api?.baseUrl).toBe(A));
  const onEventA = (connectSse as jest.Mock).mock.calls[0][2] as (e: unknown) => void;
  holdingA = true;
  let loading: Promise<void> = Promise.resolve();
  await act(async () => {
    loading = result.current.loadMessages("Ada-bot");
  });
  await act(() => result.current.login(B, "sbc_good"));
  expect(result.current.api?.baseUrl).toBe(B);

  await act(async () => {
    holdA?.({ ok: true, status: 200, json: async () => [{ id: 1, botId: "Ada-bot", role: "bot", text: "late", at: 1 }] });
    await loading;
  });
  await act(async () => onEventA({ type: "bot", bot: { ...state("Ada").bots[0], id: "Ada-late" } }));
  expect(result.current.messages["Ada-bot"]).toBeUndefined();
  expect(result.current.bots.map((b) => b.id)).toEqual(["Bob-bot"]);
  await unmount();
});

it("puts the list back and says so when saving it fails", async () => {
  store.set("superbot.server", A);
  store.set("superbot.token", "sbs_a");
  const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
  await waitFor(() => expect(result.current.servers).toHaveLength(1));
  const a = result.current.servers[0];
  const ls = (globalThis as { localStorage: { setItem: (k: string, v: string) => void } }).localStorage;
  const setItem = ls.setItem;
  ls.setItem = (k, v) => {
    if (k === "superbot.servers") throw new Error("quota exceeded");
    setItem(k, v);
  };
  let error: unknown;
  await act(async () => {
    await result.current.renameServer(a.id, "Work").catch((e) => (error = e));
  });
  expect((error as Error).message).toBe("Couldn't save your servers on this device. Try again.");
  expect(result.current.servers[0].name).toBe(a.name);
  await unmount();
});

describe.each([
  ["signing out of", "signOutServer"],
  ["removing", "removeServer"],
] as const)("%s a server while it is still opening", (_what, action) => {
  it("cancels that open, so its late answer neither reopens it nor brings it back", async () => {
    store.set("superbot.server", A);
    store.set("superbot.token", "sbs_a");
    const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(result.current.api?.baseUrl).toBe(A));
    await act(() => result.current.login(B, "sbc_good"));
    const a = result.current.servers.find((s) => s.url === A)!;
    const b = result.current.servers.find((s) => s.url === B)!;
    await act(() => result.current.switchServer(a.id));
    expect(result.current.api?.baseUrl).toBe(A);

    holdingB = true;
    let opening: Promise<void> = Promise.resolve();
    await act(async () => {
      opening = result.current.switchServer(b.id);
    });
    await waitFor(() => expect(holdB).not.toBeNull());
    await act(() => result.current[action](b.id));
    // B still accepts the token: only the cancel keeps it from opening.
    valid[B].add("sbs_b");
    await act(async () => {
      holdB?.();
      await opening;
    });

    expect(result.current.api?.baseUrl).toBe(A);
    expect(result.current.bots.map((x) => x.id)).toEqual(["Ada-bot"]);
    expect(store.has(`superbot.token.${b.id}`)).toBe(false);
    if (action === "removeServer") expect(servers().map((s) => s.url)).toEqual([A]);
    else expect(servers().map((s) => s.url)).toEqual([A, B]);
    await unmount();
  });
});
