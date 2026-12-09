import { act, renderHook, waitFor } from "@testing-library/react-native";
import { Platform } from "react-native";
import { clearCredentials, cookieSignedOut, defaultServerUrl, loadSavedCredentials, saveCredentials, setCookieSignedOut } from "../auth";
import { connectSse } from "../sse";
import { SuperBotProvider, useSuperBot } from "../SuperBotContext";
import type { Message, Routine, SseEvent } from "../types";

jest.mock("../auth", () => {
  let signedOut = false;
  return {
    ...jest.requireActual("../auth"),
    loadSavedCredentials: jest.fn(async () => ({ baseUrl: "https://bots.example.com", password: "hunter2" })),
    saveCredentials: jest.fn(),
    clearCredentials: jest.fn(),
    defaultServerUrl: jest.fn(() => "http://127.0.0.1:3000"),
    setCookieSignedOut: jest.fn(async (on: boolean) => {
      signedOut = on;
    }),
    cookieSignedOut: jest.fn(async () => signedOut),
  };
});
jest.mock("../sse", () => ({ connectSse: jest.fn(() => ({ close: jest.fn() })) }));

const BASE = "https://bots.example.com";
const bot = (id: string, primary = false, unread = false, handoffId: number | null = null) => ({
  id,
  name: id === "b1" ? "Ada" : "Bob",
  color: "#f5f5f5",
  shape: "waddle",
  harness: "claude",
  primary,
  hidden: false,
  unread,
  handoff: handoffId,
  working: false,
});
const handoff: Message = {
  id: 12,
  botId: "b2",
  role: "bot",
  text: "",
  question: { title: "Log in to the bank", options: ["Done", "I can't right now"], handoff: true },
  at: 2,
};
const history: Message[] = [{ id: 11, botId: "b2", role: "bot", text: "Starting", at: 1 }, handoff];
const routine: Routine = { id: "r1", bot_id: "b2", name: "Digest", cron: "0 9 * * *", instruction: "Sum up", enabled: true };

type Call = { url: string; method: string; body?: unknown; headers: Record<string, string> };
let calls: Call[] = [];
let failAnswer = false;
let bobUnread = false;
let bobHandoff: number | null = null;
/** When set, Bob's history request waits until the test calls it. */
let releaseHistory: (() => void) | null = null;
let holdHistory = false;
/** The server's /api/auth/login: absent (an old server), or the token it hands out. */
let loginToken: string | null = null;
let permissions: string[] | undefined;
/** Bob's Bot ACL fields, as a server with ADR 0017 sends them. */
let bobAcl: Record<string, unknown> = {};
/** When set, the server doesn't answer a logout until the test calls `releaseLogout`. */
let stallLogout = false;
let releaseLogout: () => void = () => {};
/** Bob's access was revoked: gone from the state, and his history is a 404. */
let bobHidden = false;
/** Bob's history request fails with a 500. */
let bobHistoryFails = false;
let adaHistory: Message[] = [];
/** The browser holds a session cookie from the server's sign-in page. */
let cookieMe = false;
/** The server's logout fails with a 502. */
let failLogout = false;
/** The server's logout sends the browser on to a SAML IdP's sign-out page. */
let idpLogout: string | undefined;
const TOKEN = "sbs_" + "a".repeat(64);

function respond(status: number, body: unknown) {
  return Promise.resolve({ ok: status < 400, status, json: async () => body });
}

beforeEach(() => {
  calls = [];
  failAnswer = false;
  bobUnread = false;
  bobHandoff = null;
  holdHistory = false;
  releaseHistory = null;
  loginToken = null;
  permissions = undefined;
  bobAcl = {};
  stallLogout = false;
  bobHidden = false;
  bobHistoryFails = false;
  adaHistory = [];
  cookieMe = false;
  failLogout = false;
  idpLogout = undefined;
  void setCookieSignedOut(false);
  (setCookieSignedOut as jest.Mock).mockClear();
  (connectSse as jest.Mock).mockClear();
  (saveCredentials as jest.Mock).mockClear();
  (clearCredentials as jest.Mock).mockClear();
  (loadSavedCredentials as jest.Mock).mockImplementation(async () => ({ baseUrl: BASE, password: "hunter2" }));
  globalThis.fetch = jest.fn((url: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url, method, body, headers: (init.headers ?? {}) as Record<string, string> });
    const path = url.slice(BASE.length);
    const auth = ((init.headers ?? {}) as Record<string, string>).Authorization ?? "";
    if (path === "/api/auth/login" && method === "POST") {
      if (!loginToken) return respond(405, {});
      const ok = body.password === "hunter2" || body.code === "sbc_good";
      return ok ? respond(200, { token: loginToken, user: { id: "u1" } }) : respond(401, { error: "Wrong password." });
    }
    if (path === "/api/auth/me") return cookieMe ? respond(200, { session: { id: "s1" }, landing: "/app/" }) : respond(401, {});
    if (path === "/api/auth/logout") {
      if (stallLogout) return new Promise((resolve) => (releaseLogout = () => resolve(respond(200, { ok: true }))));
      if (failLogout) return respond(502, {});
      cookieMe = false;
      return respond(200, idpLogout ? { ok: true, logoutUrl: idpLogout } : { ok: true });
    }
    if (loginToken && auth !== `Bearer ${loginToken}`) return respond(401, { error: "Login required" });
    if (path === "/api/state") {
      const bob = { ...bot("b2", false, bobUnread, bobHandoff), ...bobAcl };
      return respond(200, { me: { name: "Me", permissions }, harnesses: ["claude"], defaultHarness: "claude", bots: bobHidden ? [bot("b1", true)] : [bot("b1", true), bob] });
    }
    if (path === "/api/bots/b1/messages" && method === "GET") return respond(200, adaHistory);
    if (path === "/api/bots/b2/messages" && method === "GET") {
      if (bobHidden) return respond(404, { error: "Bot not found" });
      if (bobHistoryFails) return respond(500, { error: "boom" });
      if (!holdHistory) return respond(200, history);
      return new Promise((resolve) => {
        releaseHistory = () => resolve(respond(200, history));
      });
    }
    if (path === "/api/bots/b2/messages" && method === "POST") {
      return failAnswer ? respond(500, { error: "boom" }) : respond(202, { id: 13, botId: "b2", role: "user", text: body.text, at: 3 });
    }
    if (path === "/api/bots/b2/screen") return respond(200, { url: "/screen/6901/?token=voxl" });
    if (path === "/api/bots/b2/routines" && method === "POST") return respond(201, { ...routine, ...body });
    if (path === "/api/routines/r1" && method === "PATCH") return respond(200, { ...routine, ...body });
    if (path === "/api/routines/r1" && method === "DELETE") return respond(200, { ok: true });
    if (path === "/api/bots/b2/access" && method === "PATCH") {
      return respond(200, { botId: "b2", owner: { id: "u1", name: "Me", email: null }, visibility: body.visibility, access: "manage", grants: [] });
    }
    if (path.endsWith("/read")) return respond(200, { ok: true });
    return respond(404, { error: `unexpected ${method} ${path}` });
  }) as unknown as typeof fetch;
});

async function connected() {
  const hook = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
  await waitFor(() => expect(hook.result.current.api).not.toBeNull());
  const onEvent = (connectSse as jest.Mock).mock.calls[0][2] as (e: SseEvent) => void;
  return { ...hook, emit: (e: SseEvent) => act(() => onEvent(e)) };
}

describe("signing in on the server's own pages (ADR 0027)", () => {
  const os = Platform.OS;
  beforeEach(() => {
    Platform.OS = "web";
    (loadSavedCredentials as jest.Mock).mockImplementation(async () => null);
    (defaultServerUrl as jest.Mock).mockReturnValue(BASE);
  });
  afterEach(() => {
    Platform.OS = os;
    (defaultServerUrl as jest.Mock).mockReturnValue("http://127.0.0.1:3000");
  });

  it("opens the app with the browser's session cookie, never saving it", async () => {
    cookieMe = true;
    const { result } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(result.current.api).not.toBeNull());
    expect(result.current.api?.config).toEqual({ baseUrl: BASE, cookie: true });
    const state = calls.find((c) => c.url === `${BASE}/api/state`);
    expect(state?.headers.Authorization).toBeUndefined();
    expect(saveCredentials).not.toHaveBeenCalled();

    await act(() => result.current.logout());
    expect(result.current.api).toBeNull();
    expect(calls.some((c) => c.url === `${BASE}/api/auth/logout` && c.method === "POST")).toBe(true);
    await waitFor(() => expect(setCookieSignedOut).toHaveBeenLastCalledWith(false));
  });

  it("stays signed out after a sign-out the server never saw", async () => {
    cookieMe = true;
    failLogout = true;
    const first = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(first.result.current.api).not.toBeNull());
    await act(() => first.result.current.logout());
    await waitFor(() => expect(calls.some((c) => c.url === `${BASE}/api/auth/logout`)).toBe(true));
    expect(await cookieSignedOut()).toBe(true);
    await first.unmount();

    // A reload with the cookie still live ends it again instead of taking it up.
    calls = [];
    const reload = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(reload.result.current.ready).toBe(true));
    expect(reload.result.current.api).toBeNull();
    expect(calls.map((c) => `${c.method} ${c.url.slice(BASE.length)}`)).toEqual(["POST /api/auth/logout"]);
    expect(await cookieSignedOut()).toBe(true);
  });

  it("clears the signed-out mark once the server ends the cookie", async () => {
    await setCookieSignedOut(true);
    cookieMe = true;
    const { result } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(setCookieSignedOut).toHaveBeenLastCalledWith(false));
    expect(result.current.api).toBeNull();
    expect(cookieMe).toBe(false);
  });

  it("goes on to the SAML IdP's sign-out page when the server sends one", async () => {
    const realLocation = window.location;
    const assign = jest.fn();
    Object.defineProperty(window, "location", { value: { assign }, configurable: true });
    try {
      cookieMe = true;
      idpLogout = "https://idp.example/slo?SAMLRequest=x";
      const { result } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
      await waitFor(() => expect(result.current.api).not.toBeNull());
      await act(() => result.current.logout());
      await waitFor(() => expect(assign).toHaveBeenCalledWith(idpLogout));
      expect(setCookieSignedOut).toHaveBeenLastCalledWith(false);
    } finally {
      Object.defineProperty(window, "location", { value: realLocation, configurable: true });
    }
  });

  it("shows sign-in when there is no cookie, and doesn't look for one in dev or the desktop app", async () => {
    const { result } = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(result.current.ready).toBe(true));
    expect(result.current.api).toBeNull();

    calls = [];
    cookieMe = true;
    (defaultServerUrl as jest.Mock).mockReturnValue("http://127.0.0.1:3000");
    const dev = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(dev.result.current.ready).toBe(true));
    expect(dev.result.current.api).toBeNull();
    expect(calls).toEqual([]);
  });
});

describe("SuperBotProvider", () => {
  it("tracks a live handoff for a Bot whose chat isn't loaded, then loads its full history", async () => {
    const { result, emit } = await connected();

    await emit({ type: "message", message: handoff });
    expect(result.current.handoffs.b2?.id).toBe(12);
    expect(result.current.messages.b2).toBeUndefined();

    await act(() => result.current.loadMessages("b2"));
    expect(result.current.messages.b2.map((m) => m.id)).toEqual([11, 12]);
  });

  it("finds open handoffs of unread Bots on connect without marking them read", async () => {
    bobUnread = true;
    const { result } = await connected();

    await waitFor(() => expect(result.current.handoffs.b2?.id).toBe(12));
    expect(result.current.messages.b2).toHaveLength(2);
    expect(calls.some((c) => c.url.endsWith("/api/bots/b2/read"))).toBe(false);
    expect(calls.some((c) => c.url.endsWith("/api/bots/b1/messages"))).toBe(false);

    await act(() => result.current.loadMessages("b2"));
    expect(calls.filter((c) => c.url.endsWith("/api/bots/b2/messages") && c.method === "GET")).toHaveLength(1);
    expect(calls.some((c) => c.url.endsWith("/api/bots/b2/read"))).toBe(true);
  });

  it("finds a handoff the user read but never answered", async () => {
    bobHandoff = 12;
    const { result } = await connected();
    await waitFor(() => expect(result.current.handoffs.b2?.id).toBe(12));
    expect(calls.some((c) => c.url.endsWith("/api/bots/b2/read"))).toBe(false);
  });

  it("keeps live messages that arrive while a history is loading", async () => {
    bobUnread = true;
    holdHistory = true;
    const { result, emit } = await connected();
    await waitFor(() => expect(releaseHistory).not.toBeNull());

    const reply: Message = { id: 13, botId: "b2", role: "user", text: "Done already", at: 3 };
    await emit({ type: "message", message: reply });
    await act(async () => releaseHistory?.());

    await waitFor(() => expect(result.current.messages.b2?.map((m) => m.id)).toEqual([11, 12, 13]));
    expect(result.current.handoffs.b2).toBeUndefined();
  });

  it("answers a handoff on its own Bot and clears it", async () => {
    const { result, emit } = await connected();
    await act(() => result.current.loadMessages("b2"));
    expect(result.current.handoffs.b2?.id).toBe(12);

    await act(() => result.current.answerQuestion(result.current.handoffs.b2, 0));
    const post = calls.find((c) => c.method === "POST" && c.url.endsWith("/api/bots/b2/messages"));
    expect(post?.body).toEqual({ text: "Done", answer: { messageId: 12, option: 0 } });
    expect(result.current.handoffs.b2).toBeUndefined();
    expect(result.current.messages.b2.find((m) => m.id === 12)?.question?.picked).toBe(0);

    await emit({ type: "message", message: handoff });
    expect(result.current.messages.b2).toHaveLength(2);
  });

  it("restores the handoff when answering fails", async () => {
    const { result } = await connected();
    await act(() => result.current.loadMessages("b2"));
    failAnswer = true;

    let error: unknown;
    await act(async () => {
      await result.current.answerQuestion(handoff, 0).catch((e) => (error = e));
    });
    expect((error as Error).message).toBe("boom");
    expect(result.current.handoffs.b2?.id).toBe(12);
    expect(result.current.messages.b2.find((m) => m.id === 12)?.question?.picked).toBeNull();
  });

  it("clears a handoff once the user sends a later message", async () => {
    const { result, emit } = await connected();
    await emit({ type: "message", message: handoff });
    await emit({ type: "message", message: { id: 20, botId: "b2", role: "user", text: "later", at: 5 } });
    expect(result.current.handoffs.b2).toBeUndefined();
  });

  it("gets the screen link with the auth header, never in the URL", async () => {
    const { result } = await connected();
    let url = "";
    await act(async () => {
      url = await result.current.fetchScreenUrl("b2");
    });
    expect(url).toBe("https://bots.example.com/screen/6901/?token=voxl");
    const req = calls.find((c) => c.url.endsWith("/screen"));
    expect(req?.headers.Authorization).toMatch(/^Basic /);
    expect(url).not.toContain("hunter2");
    expect(req?.url).not.toContain("hunter2");
  });

  it("creates, edits, and deletes routines", async () => {
    const { result } = await connected();
    await act(async () => {
      await result.current.createRoutine("b2", { name: " Digest ", cron: "0 9 * * *", instruction: "Sum up", enabled: true });
      await result.current.updateRoutine(routine, { name: "Digest", cron: "0 8 * * 1-5", instruction: "Sum up", enabled: false });
      await result.current.updateRoutine(routine, { name: "Digest", cron: "0 9 * * *", instruction: "Sum up", enabled: true });
      await result.current.deleteRoutine("r1");
    });
    const routineCalls = calls.filter((c) => c.url.includes("routine")).map((c) => [c.method, c.url.slice(BASE.length), c.body]);
    expect(routineCalls).toEqual([
      ["POST", "/api/bots/b2/routines", { name: "Digest", cron: "0 9 * * *", instruction: "Sum up", enabled: true }],
      ["PATCH", "/api/routines/r1", { cron: "0 8 * * 1-5", enabled: false }],
      ["DELETE", "/api/routines/r1", undefined],
    ]);
  });

  it("swaps a saved password for a session token and stops storing the password", async () => {
    loginToken = TOKEN;
    const { result } = await connected();
    const login = calls.find((c) => c.url.endsWith("/api/auth/login"));
    expect(login?.body).toEqual({ password: "hunter2", session: "token", label: "SuperBot app" });
    expect(saveCredentials).toHaveBeenCalledWith({ baseUrl: BASE, token: TOKEN });
    const state = calls.find((c) => c.url.endsWith("/api/state"));
    expect(state?.headers.Authorization).toBe(`Bearer ${TOKEN}`);
    expect((connectSse as jest.Mock).mock.calls[0][1]).toEqual({ Authorization: `Bearer ${TOKEN}` });

    await act(() => result.current.logout());
    expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/api/auth/logout") && c.headers.Authorization === `Bearer ${TOKEN}`)).toBe(true);
    expect(clearCredentials).toHaveBeenCalled();
  });

  it("signs in with a one-time code", async () => {
    loginToken = TOKEN;
    (loadSavedCredentials as jest.Mock).mockImplementation(async () => null);
    const hook = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(hook.result.current.ready).toBe(true));
    let error: unknown;
    await act(async () => {
      await hook.result.current.login(BASE, "sbc_bad").catch((e) => (error = e));
    });
    expect((error as Error).message).toBe("Wrong password.");
    await act(() => hook.result.current.login(BASE, " sbc_good "));
    const login = calls.filter((c) => c.url.endsWith("/api/auth/login")).pop();
    expect(login?.body).toEqual({ code: "sbc_good", session: "token", label: "SuperBot app" });
    expect(login?.headers.Authorization).toBeUndefined();
    expect(saveCredentials).toHaveBeenCalledWith({ baseUrl: BASE, token: TOKEN });
    expect(hook.result.current.api).not.toBeNull();
  });

  it("signs in to an account with email and password (ADR 0353)", async () => {
    loginToken = TOKEN;
    (loadSavedCredentials as jest.Mock).mockImplementation(async () => null);
    const hook = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(hook.result.current.ready).toBe(true));
    await expect(hook.result.current.loginWithPassword(BASE, " ", "x")).rejects.toThrow("Enter your email and password.");
    await act(() => hook.result.current.loginWithPassword(BASE, " ada@example.com ", "hunter2"));
    const login = calls.filter((c) => c.url.endsWith("/api/auth/login")).pop();
    expect(login?.body).toEqual({ email: "ada@example.com", password: "hunter2", session: "token", label: "SuperBot app" });
    expect(saveCredentials).toHaveBeenCalledWith({ baseUrl: BASE, token: TOKEN });
    expect(hook.result.current.api).not.toBeNull();
  });

  it("keeps using the password on servers from before sign-in", async () => {
    const { result } = await connected();
    expect(saveCredentials).not.toHaveBeenCalled();
    expect(calls.find((c) => c.url.endsWith("/api/state"))?.headers.Authorization).toMatch(/^Basic /);
    let error: unknown;
    await act(async () => {
      await result.current.login(BASE, "sbc_code").catch((e) => (error = e));
    });
    expect((error as Error).message).toMatch("doesn't support sign-in codes");
  });

  it("forgets a session the server ended", async () => {
    loginToken = TOKEN;
    (loadSavedCredentials as jest.Mock).mockImplementation(async () => ({ baseUrl: BASE, token: "sbs_revoked" }));
    const hook = await renderHook(() => useSuperBot(), { wrapper: SuperBotProvider });
    await waitFor(() => expect(hook.result.current.ready).toBe(true));
    expect(hook.result.current.api).toBeNull();
    expect(hook.result.current.error).toBe("Your session ended. Sign in again.");
    expect(clearCredentials).toHaveBeenCalled();
  });

  it("signs out on the device even when the server doesn't answer", async () => {
    loginToken = TOKEN;
    stallLogout = true;
    (loadSavedCredentials as jest.Mock).mockImplementation(async () => ({ baseUrl: BASE, token: TOKEN }));
    const { result } = await connected();
    await act(() => result.current.logout());
    expect(result.current.api).toBeNull();
    expect(clearCredentials).toHaveBeenCalled();
    releaseLogout();
  });

  it("returns to sign-in when the session is revoked while the app is open", async () => {
    loginToken = TOKEN;
    (loadSavedCredentials as jest.Mock).mockImplementation(async () => ({ baseUrl: BASE, token: TOKEN }));
    const { result } = await connected();
    loginToken = "sbs_" + "b".repeat(64);
    const onError = (connectSse as jest.Mock).mock.calls[0][4] as () => void;
    await act(async () => onError());
    await waitFor(() => expect(result.current.api).toBeNull());
    expect(result.current.error).toBe("Your session ended. Sign in again.");
    expect(clearCredentials).toHaveBeenCalled();
  });

  it("doesn't mark chats read for read-only users", async () => {
    permissions = ["account", "read", "review"];
    bobUnread = true;
    const { result } = await connected();
    await waitFor(() => expect(result.current.canWrite).toBe(false));
    await act(() => result.current.loadMessages("b2"));
    expect(calls.some((c) => c.url.endsWith("/read"))).toBe(false);
  });

  it("doesn't mark read a Bot the user can only view", async () => {
    bobUnread = true;
    bobAcl = { owner: { id: "u2", name: "Grace" }, visibility: "private", access: "view" };
    const { result } = await connected();
    expect(result.current.canOnBot(result.current.bots[1], "operate")).toBe(false);
    await act(() => result.current.loadMessages("b2"));
    expect(calls.some((c) => c.url.endsWith("/read"))).toBe(false);
  });

  it("shares and unshares a Bot", async () => {
    bobAcl = { owner: { id: "u1", name: "Me" }, visibility: "shared", access: "manage" };
    const { result } = await connected();
    await act(() => result.current.setBotVisibility("b2", "private"));
    const patch = calls.find((c) => c.method === "PATCH" && c.url.endsWith("/api/bots/b2/access"));
    expect(patch?.body).toEqual({ visibility: "private" });
    expect(result.current.bots.find((b) => b.id === "b2")?.visibility).toBe("private");
  });

  it("forgets a Bot's chat once access to it is revoked", async () => {
    const { result, emit } = await connected();
    await act(() => result.current.loadMessages("b2"));
    expect(result.current.handoffs.b2?.id).toBe(12);

    bobHidden = true;
    const before = calls.length;
    await emit({ type: "resync" });
    await waitFor(() => expect(result.current.bots.map((b) => b.id)).toEqual(["b1"]));
    expect(result.current.messages.b2).toBeUndefined();
    expect(result.current.handoffs.b2).toBeUndefined();
    expect(calls.slice(before).some((c) => c.url.endsWith("/api/bots/b2/messages"))).toBe(false);
  });

  it("keeps reloading other chats when one fails", async () => {
    const { result, emit } = await connected();
    await act(() => result.current.loadMessages("b2"));
    await act(() => result.current.loadMessages("b1"));

    bobHistoryFails = true;
    adaHistory = [{ id: 20, botId: "b1", role: "bot", text: "While you were away", at: 5 }];
    await emit({ type: "resync" });
    await waitFor(() => expect(result.current.messages.b1?.map((m) => m.id)).toEqual([20]));
    expect(result.current.messages.b2.map((m) => m.id)).toEqual([11, 12]);
  });
});
