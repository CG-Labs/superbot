import {
  fetchAuthOptions,
  findServer,
  forgotPassword,
  linkToken,
  parseAuthOptions,
  resendVerification,
  resetPassword,
  serverAddress,
  serverHost,
  serverLink,
  ServerTimeout,
  signUp,
  verifyEmail,
} from "../accounts";
import { ApiError, MfaRequired, signInWithPassword } from "../api";

jest.mock("expo-web-browser", () => ({ openAuthSessionAsync: jest.fn(), maybeCompleteAuthSession: jest.fn() }));

const BASE = "https://bots.example.com";
const realFetch = globalThis.fetch;
type Reply = { status?: number; body?: unknown } | Error;

/** Answers each request by its path; records what was sent. */
function server(route: (path: string) => Reply) {
  const mock = jest.fn(async (url: string) => {
    const r = route(url.replace(/^https?:\/\/[^/]+/, ""));
    if (r instanceof Error) throw r;
    const status = r.status ?? 200;
    return { ok: status >= 200 && status < 300, status, json: async () => r.body ?? {} };
  });
  globalThis.fetch = mock as unknown as typeof fetch;
  return mock;
}
const sent = (mock: jest.Mock, i = 0) => ({ url: mock.mock.calls[i][0], init: mock.mock.calls[i][1] as RequestInit, body: JSON.parse(String(mock.mock.calls[i][1].body)) });

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("serverAddress", () => {
  it.each([
    ["bot.example.com", "https://bot.example.com"],
    ["  Bot.Example.com/ ", "https://bot.example.com"],
    ["bot.example.com:8443/superbot/", "https://bot.example.com:8443/superbot"],
    ["http://bot.lan:3000", "http://bot.lan:3000"],
    ["https://bot.example.com", "https://bot.example.com"],
    ["localhost:3000", "http://localhost:3000"],
    ["127.0.0.1:3000", "http://127.0.0.1:3000"],
    ["[::1]:3000", "http://[::1]:3000"],
  ])("reads %p as %p", (input, url) => {
    expect(serverAddress(input)).toBe(url);
  });

  it.each(["", "   ", "ftp://bot.example.com", "bot example.com", "user@bot.example.com", "https://", "bot.example.com?x=1"])("refuses %p", (input) => {
    expect(serverAddress(input)).toBeNull();
  });

  it("names the host", () => {
    expect(serverHost("https://bot.example.com:8443/superbot")).toBe("bot.example.com:8443");
  });
});

describe("auth options", () => {
  it("reads the server's options, keeping only real providers", async () => {
    server(() => ({ body: { password: true, signup: "approval", email: true, breakGlass: false, providers: [{ id: "google", label: "Google", type: "google" }, { id: "../x" }] } }));
    await expect(fetchAuthOptions(BASE)).resolves.toEqual({
      password: true,
      signup: "approval",
      email: true,
      breakGlass: false,
      providers: [{ id: "google", label: "Google", type: "google" }],
    });
  });

  it.each([401, 404, 405])("is null on a server from before the route (HTTP %p)", async (status) => {
    server(() => ({ status, body: { error: "Not found" } }));
    await expect(fetchAuthOptions(BASE)).resolves.toBeNull();
  });

  it("reports any other failed reply instead of taking it for an older server", async () => {
    server(() => ({ status: 502 }));
    await expect(fetchAuthOptions(BASE)).rejects.toThrow("bots.example.com had a problem (HTTP 502). Try again in a moment.");
    await expect(findServer("bots.example.com")).rejects.toThrow("bots.example.com had a problem (HTTP 502).");
  });

  it("falls back to safe defaults for odd values", () => {
    expect(parseAuthOptions({ signup: "everyone", providers: "x" })).toEqual({ password: true, signup: "off", email: false, breakGlass: false, providers: [] });
  });
});

describe("findServer", () => {
  it("adds https:// and checks the options", async () => {
    const mock = server(() => ({ body: { signup: "off" } }));
    const found = await findServer("bot.example.com");
    expect(found.url).toBe("https://bot.example.com");
    expect(found.options?.signup).toBe("off");
    expect(mock.mock.calls[0][0]).toBe("https://bot.example.com/api/auth/options");
  });

  it("finds an older server by its health check", async () => {
    server((p) => (p === "/healthz" ? { body: "ok" } : { status: 404 }));
    await expect(findServer("old.example.com")).resolves.toEqual({ url: "https://old.example.com", options: null });
  });

  it("says plainly when nothing answers", async () => {
    server(() => new TypeError("Network request failed"));
    await expect(findServer("nope.example.com")).rejects.toThrow("Can't find a SuperBot server at nope.example.com.");
    server(() => ({ status: 404 }));
    await expect(findServer("blog.example.com")).rejects.toThrow("Can't find a SuperBot server at blog.example.com.");
  });

  it("gives up on a server that never answers, and says so", async () => {
    const signals: AbortSignal[] = [];
    globalThis.fetch = jest.fn(
      (_url: string, init: RequestInit = {}) =>
        new Promise((_, reject) => {
          signals.push(init.signal as AbortSignal);
          init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
        }),
    ) as unknown as typeof fetch;
    const err = await findServer("slow.example.com", 10).catch((e) => e);
    expect(err).toBeInstanceOf(ServerTimeout);
    expect(err.message).toBe("slow.example.com didn't answer in 10 seconds. Check the address and your connection.");
    expect(signals[0].aborted).toBe(true);
    await expect(fetchAuthOptions("https://slow.example.com", 10)).rejects.toBeInstanceOf(ServerTimeout);
  });

  it("times out the health check too", async () => {
    globalThis.fetch = jest.fn((url: string, init: RequestInit = {}) =>
      url.endsWith("/api/auth/options")
        ? Promise.resolve({ ok: false, status: 404, json: async () => ({}) })
        : new Promise((_, reject) => init.signal?.addEventListener("abort", () => reject(new Error("aborted")))),
    ) as unknown as typeof fetch;
    await expect(findServer("old.example.com", 10)).rejects.toBeInstanceOf(ServerTimeout);
  });

  it("asks for an address it can read", async () => {
    await expect(findServer("not a url")).rejects.toThrow("like bot.example.com");
  });
});

describe("signInWithPassword", () => {
  it("asks for a session token with the email and password", async () => {
    const mock = server(() => ({ body: { token: "sbs_1", user: {}, session: {} } }));
    await expect(signInWithPassword(BASE, "ada@example.com", "correct horse battery")).resolves.toEqual({ baseUrl: BASE, token: "sbs_1" });
    const { url, body } = sent(mock);
    expect(url).toBe(`${BASE}/api/auth/login`);
    expect(body).toEqual({ email: "ada@example.com", password: "correct horse battery", session: "token", label: "SuperBot app" });
  });

  it("hands the two-factor challenge on, as with codes", async () => {
    server(() => ({ status: 401, body: { error: "Enter the code.", mfa: "totp", challenge: "sbm_1" } }));
    const err = await signInWithPassword(BASE, "ada@example.com", "x".repeat(12)).catch((e) => e);
    expect(err).toBeInstanceOf(MfaRequired);
    expect(err.challenge).toBe("sbm_1");
  });

  it.each([
    [401, { error: "Wrong email or password." }, "Wrong email or password.", undefined],
    [401, {}, "Wrong email or password.", undefined],
    [403, { error: "Your account is waiting for an admin.", code: "account_pending" }, "Your account is waiting for an admin.", "account_pending"],
    [403, { error: "Verify your email first.", code: "email_unverified" }, "Verify your email first.", "email_unverified"],
    [429, {}, "Too many sign-ins. Try again later.", undefined],
  ])("on %p %p says %p", async (status, body, message, code) => {
    server(() => ({ status, body }));
    const err = await signInWithPassword(BASE, "ada@example.com", "x".repeat(12)).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toBe(message);
    expect(err.code).toBe(code);
  });
});

describe("accounts", () => {
  it("signs up and says what happens next", async () => {
    const mock = server(() => ({ status: 202, body: { status: "verify" } }));
    await expect(signUp(BASE, { name: "Ada", email: "ada@example.com", password: "x".repeat(12) })).resolves.toBe("verify");
    expect(sent(mock)).toMatchObject({ url: `${BASE}/api/auth/signup`, body: { name: "Ada", email: "ada@example.com" } });
    server(() => ({ status: 202, body: { status: "pending" } }));
    await expect(signUp(BASE, { name: "Ada", email: "ada@example.com", password: "x".repeat(12) })).resolves.toBe("pending");
  });

  it("explains sign-up that's off, and passes the server's reasons through", async () => {
    server(() => ({ status: 404 }));
    await expect(signUp(BASE, { name: "A", email: "a@b.c", password: "x".repeat(12) })).rejects.toThrow("doesn't take new accounts");
    server(() => ({ status: 400, body: { error: "That password is too common." } }));
    await expect(signUp(BASE, { name: "A", email: "a@b.c", password: "x".repeat(12) })).rejects.toThrow("That password is too common.");
  });

  it("verifies, resends, and resets with the token", async () => {
    const mock = server(() => ({ body: { ok: true } }));
    await verifyEmail(BASE, "sbv_abc12345");
    await resendVerification(BASE, "ada@example.com");
    await resetPassword(BASE, "sbr_abc12345", "y".repeat(12));
    expect([0, 1, 2].map((i) => [sent(mock, i).url, sent(mock, i).body])).toEqual([
      [`${BASE}/api/auth/verify`, { token: "sbv_abc12345" }],
      [`${BASE}/api/auth/verify/resend`, { email: "ada@example.com" }],
      [`${BASE}/api/auth/password/reset`, { token: "sbr_abc12345", password: "y".repeat(12) }],
    ]);
    server(() => ({ status: 400, body: { error: "That link has expired." } }));
    await expect(verifyEmail(BASE, "sbv_old12345")).rejects.toThrow("That link has expired.");
  });

  it("tells whether a reset link was emailed", async () => {
    server(() => ({ status: 202, body: { emailed: true } }));
    await expect(forgotPassword(BASE, "ada@example.com")).resolves.toEqual({ emailed: true });
    server(() => ({ status: 202, body: { emailed: false } }));
    await expect(forgotPassword(BASE, "ada@example.com")).resolves.toEqual({ emailed: false });
  });
});

describe("serverLink", () => {
  it("takes the server from the origin of a link the server sent", () => {
    expect(serverLink("https://bot.example.com/app/verify#token=sbv_abc12345")).toEqual({ step: "verify", server: "https://bot.example.com", token: "sbv_abc12345" });
    expect(serverLink("https://bot.example.com:8443/sb/app/reset#token=sbr_abc12345")).toEqual({ step: "reset", server: "https://bot.example.com:8443/sb", token: "sbr_abc12345" });
  });

  it("ignores other links, plain http, and links without a token", () => {
    expect(serverLink("superbot://verify#token=sbv_abc12345")).toBeNull();
    expect(serverLink("http://bot.example.com/app/verify#token=sbv_abc12345")).toBeNull();
    expect(serverLink("https://bot.example.com/app/verify")).toBeNull();
    expect(serverLink("https://bot.example.com/app/home")).toBeNull();
  });
});

describe("linkToken", () => {
  it("reads the token from the web's fragment or the app's query", () => {
    expect(linkToken("#token=sbr_abc12345", undefined)).toBe("sbr_abc12345");
    expect(linkToken("token=sbv_abc12345", undefined)).toBe("sbv_abc12345");
    expect(linkToken(undefined, "sbr_abc12345")).toBe("sbr_abc12345");
    expect(linkToken(undefined, ["sbr_abc12345"])).toBe("sbr_abc12345");
  });

  it("ignores anything that isn't a token", () => {
    expect(linkToken("#code=sbc_1", undefined)).toBeNull();
    expect(linkToken(undefined, "<script>")).toBeNull();
    expect(linkToken(undefined, undefined)).toBeNull();
  });
});
