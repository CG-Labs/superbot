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
  globalThis.fetch = jest.fn((url: string, init: RequestInit = {}) => {
    const origin = url.startsWith(A) ? A : B;
    const path = url.slice(origin.length);
    const token = (((init.headers ?? {}) as Record<string, string>).Authorization ?? "").replace("Bearer ", "");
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
