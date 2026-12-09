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
  calls = [];
  globalThis.fetch = jest.fn((url: string, init: RequestInit = {}) => {
    const origin = url.startsWith(A) ? A : B;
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
    if (path === "/api/state") return ok ? respond(200, state(origin === A ? "Ada" : "Bob")) : respond(401, {});
    if (path === "/api/auth/me") return respond(ok ? 200 : 401, {});
    return respond(200, {});
  }) as unknown as typeof fetch;
});
afterEach(() => {
  Platform.OS = os;
});

function setSession(on: boolean) {
  const session = new Map<string, string>();
  const g = globalThis as { sessionStorage?: unknown; window?: { location?: unknown } };
  if (!on) {
    delete g.sessionStorage;
    if (g.window) delete g.window.location;
    return session;
  }
  g.sessionStorage = {
    getItem: (k: string) => session.get(k) ?? null,
    setItem: (k: string, v: string) => void session.set(k, v),
    removeItem: (k: string) => void session.delete(k),
  };
  g.window = g.window ?? {};
  g.window.location = { protocol: "https:", origin: A };
  return session;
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

it("never brings back a session for a server signed out of after switching away", async () => {
  // This page is A's: A signs in with the browser's cookie, and B's token stays in the tab.
  const session = setSession(true);
  try {
    store.set("superbot.servers", JSON.stringify([{ id: "b", url: B, name: "B", addedAt: 1 }, { id: "a", url: A, name: "A", addedAt: 2 }]));
    store.set("superbot.defaultServer", "b");
    session.set("superbot.token.b", "sbs_b");
    valid[B].add("sbs_b");
    cookieA = true;
    const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(result.current.api?.baseUrl).toBe(B));
    await act(() => result.current.switchServer("a"));
    expect(result.current.api?.config.cookie).toBe(true);
    await act(() => result.current.switchServer("b"));
    expect(result.current.api?.baseUrl).toBe(B);

    await act(() => result.current.signOutServer("a"));
    expect(calls.some((c) => c.method === "POST" && c.url === `${A}/api/auth/logout`)).toBe(true);
    expect(store.get("superbot.signedOut")).toBe("1");
    // Even with the cookie still alive and a token written back behind the app's back, A stays signed out.
    store.set("superbot.signedOut", "");
    store.set("superbot.token.a", "sbs_a");
    await act(() => result.current.switchServer("a"));
    expect(result.current.api?.baseUrl).toBe(B);
    expect(result.current.signingIn?.url).toBe(A);
    expect(result.current.serverHealth.a).toBe("signed_out");
    await unmount();
  } finally {
    setSession(false);
  }
});

it("clears a signed-out server's token from every store", async () => {
  store.set("superbot.server", A);
  store.set("superbot.token", "sbs_a");
  const session = setSession(false);
  const { result, unmount } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
  await waitFor(() => expect(result.current.api?.baseUrl).toBe(A));
  const a = result.current.servers[0];
  await act(() => result.current.login(B, "sbc_good"));
  await act(() => result.current.signOutServer(a.id));
  expect(store.has(`superbot.token.${a.id}`)).toBe(false);
  expect(session.size).toBe(0);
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
