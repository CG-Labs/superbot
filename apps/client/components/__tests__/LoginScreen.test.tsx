import React from "react";
import { Platform } from "react-native";
import { render, screen, userEvent, waitFor } from "@testing-library/react-native";
import { LoginScreen, signInErrorMessage } from "../LoginScreen";
import { defaultServerUrl, LOCAL_SERVER_URL } from "../../src/auth";
import * as accounts from "../../src/accounts";
import { ApiError, MfaRequired } from "../../src/api";
import { themes } from "../../src/theme";

type NodeCrypto = {
  createHash(alg: string): { update(data: string): { digest(enc: string): string } };
  randomBytes(n: number): Uint8Array;
};

const mockCtx: Record<string, unknown> = {};
const mockStore = new Map<string, string>();
let mockScheme: "light" | "dark" | null = null;
jest.mock("react-native/Libraries/Utilities/useColorScheme", () => ({ __esModule: true, default: () => mockScheme }));
jest.mock("../../src/SuperBotContext", () => ({ useSuperBot: () => mockCtx }));
jest.mock("expo-secure-store", () => ({
  getItemAsync: async (k: string) => mockStore.get(k) ?? null,
  setItemAsync: async (k: string, v: string) => void mockStore.set(k, v),
  deleteItemAsync: async (k: string) => void mockStore.delete(k),
}));
jest.mock("../../src/auth", () => ({ ...jest.requireActual("../../src/auth"), defaultServerUrl: jest.fn(() => "http://127.0.0.1:3000") }));
jest.mock("expo-crypto", () => {
  const c = jest.requireActual<NodeCrypto>("crypto");
  return {
    CryptoDigestAlgorithm: { SHA256: "SHA-256" },
    CryptoEncoding: { BASE64: "base64" },
    getRandomBytes: (n: number) => new Uint8Array(c.randomBytes(n)),
    digestStringAsync: async (_alg: string, data: string) => c.createHash("sha256").update(data).digest("base64"),
  };
});
jest.mock("expo-web-browser", () => ({ openAuthSessionAsync: jest.fn(), maybeCompleteAuthSession: jest.fn() }));

const SERVER_KEY = "superbot.signInServer";
const realFetch = globalThis.fetch;
const os = Platform.OS;
type Reply = { status?: number; body?: unknown } | Error;
type Call = { url: string; method: string; body?: Record<string, unknown> };
let calls: Call[] = [];

/** A server answering by path; `options` null is a server from before ADR 0353. */
function serve(o: { options?: Record<string, unknown> | null; providers?: unknown; routes?: Record<string, Reply> } = {}) {
  const options = o.options === undefined ? { password: true, signup: "off", email: true, breakGlass: false, providers: [] } : o.options;
  calls = [];
  globalThis.fetch = jest.fn(async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    calls.push({ url, method, body: init.body ? JSON.parse(String(init.body)) : undefined });
    const path = url.replace(/^https?:\/\/[^/]+/, "");
    const r: Reply =
      o.routes?.[path] ??
      (path === "/api/auth/options" ? (options ? { body: options } : { status: 404 }) : path === "/api/auth/sso" ? { body: { providers: o.providers ?? [] } } : { status: 404 });
    if (r instanceof Error) throw r;
    const status = r.status ?? 200;
    return { ok: status >= 200 && status < 300, status, json: async () => r.body ?? {} };
  }) as unknown as typeof fetch;
}
const posted = (path: string) => calls.filter((c) => c.method === "POST" && c.url.endsWith(path));

beforeEach(() => {
  mockStore.clear();
  mockStore.set(SERVER_KEY, LOCAL_SERVER_URL);
  Object.assign(mockCtx, {
    login: jest.fn(),
    loginWithPassword: jest.fn(async () => {}),
    loginSecondFactor: jest.fn(),
    loginWithSso: jest.fn(async () => {}),
    error: null,
  });
});
afterEach(() => {
  globalThis.fetch = realFetch;
  mockScheme = null;
  Platform.OS = os;
  (defaultServerUrl as jest.Mock).mockReturnValue(LOCAL_SERVER_URL);
});

describe("signInErrorMessage", () => {
  const url = "https://bots.example";
  it.each([
    [new TypeError("Failed to fetch"), `Can't reach a SuperBot server at ${url}. Check the server URL and your connection.`],
    [new TypeError("Network request failed"), `Can't reach a SuperBot server at ${url}. Check the server URL and your connection.`],
    [new TypeError("Load failed"), `Can't reach a SuperBot server at ${url}. Check the server URL and your connection.`],
    [new ApiError("HTTP 502", 502), `The server at ${url} had a problem (HTTP 502). Try again in a moment.`],
    [new ApiError("Wrong password.", 401), "Wrong password."],
    [new ApiError("Too many failed sign-ins. Try again later.", 429), "Too many failed sign-ins. Try again later."],
    [new Error("A sign-in code or password is required"), "A sign-in code or password is required"],
    ["odd", "Sign-in failed. Try again."],
  ])("explains %p", (err, message) => {
    expect(signInErrorMessage(err, url)).toBe(message);
  });
});

describe("the first run", () => {
  it("asks where the server is, adds https://, and checks it before going on", async () => {
    mockStore.clear();
    serve({ options: { password: true, signup: "approval", providers: [] } });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    expect(await screen.findByText("Where is your SuperBot?")).toBeOnTheScreen();
    expect(screen.getByText("The address your admin gave you, like bot.example.com")).toBeOnTheScreen();

    await user.type(screen.getByLabelText("Server address"), "bot.example.com");
    await user.press(screen.getByText("Continue"));
    expect(await screen.findByText("Sign in to SuperBot")).toBeOnTheScreen();
    expect(screen.getByText("bot.example.com")).toBeOnTheScreen();
    expect(calls[0].url).toBe("https://bot.example.com/api/auth/options");
    expect(mockStore.get(SERVER_KEY)).toBe("https://bot.example.com");
  });

  it("names a server that doesn't answer in time, and tries again when asked", async () => {
    serve();
    jest.spyOn(accounts, "fetchAuthOptions").mockRejectedValueOnce(new accounts.ServerTimeout(LOCAL_SERVER_URL));
    const user = userEvent.setup();
    await render(<LoginScreen />);
    expect(await screen.findByRole("alert")).toHaveTextContent("127.0.0.1:3000 didn't answer in 10 seconds. Check the address and your connection.");
    expect(screen.queryByLabelText("Sign-in code or password")).not.toBeOnTheScreen();
    await user.press(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByLabelText("Email")).toBeOnTheScreen();
  });

  it("shows a server error or a network failure instead of the older sign-in", async () => {
    serve({ routes: { "/api/auth/options": { status: 502 } } });
    await render(<LoginScreen />);
    expect(await screen.findByRole("alert")).toHaveTextContent("127.0.0.1:3000 had a problem (HTTP 502). Try again in a moment.");
    expect(screen.queryByLabelText("Sign-in code or password")).not.toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Try again" })).toBeOnTheScreen();
  });

  it("reaches out again when the person confirms the same server", async () => {
    globalThis.fetch = jest.fn(async () => Promise.reject(new TypeError("Network request failed"))) as unknown as typeof fetch;
    const user = userEvent.setup();
    await render(<LoginScreen />);
    expect(await screen.findByRole("alert")).toHaveTextContent(`Can't reach a SuperBot server at ${LOCAL_SERVER_URL}. Check the server URL and your connection.`);
    serve();
    await user.press(screen.getByRole("button", { name: "Change server" }));
    await user.press(screen.getByText("Continue"));
    expect(await screen.findByLabelText("Email")).toBeOnTheScreen();
  });

  it("drops the last server's buttons when switching to another", async () => {
    globalThis.fetch = jest.fn(async (url: string) => {
      const old = url.startsWith(LOCAL_SERVER_URL);
      const path = url.replace(/^https?:\/\/[^/]+/, "");
      if (path === "/api/auth/options") return { ok: !old, status: old ? 404 : 200, json: async () => ({ password: true, signup: "off", providers: [] }) };
      if (path === "/api/auth/sso") return { ok: true, status: 200, json: async () => ({ providers: [{ id: "okta", label: "Okta", type: "oidc" }] }) };
      return { ok: false, status: 404, json: async () => ({}) };
    }) as unknown as typeof fetch;
    const user = userEvent.setup();
    await render(<LoginScreen />);
    expect(await screen.findByText("Continue with Okta")).toBeOnTheScreen();
    await user.press(screen.getByRole("button", { name: "Change server" }));
    await user.clear(screen.getByLabelText("Server address"));
    await user.type(screen.getByLabelText("Server address"), "bot.example.com");
    await user.press(screen.getByText("Continue"));
    expect(await screen.findByLabelText("Email")).toBeOnTheScreen();
    expect(screen.queryByText("Continue with Okta")).not.toBeOnTheScreen();
  });

  it("doesn't carry a typed password over to another server", async () => {
    serve();
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.type(await screen.findByLabelText("Password"), "typed-for-the-first-server");
    await user.press(screen.getByRole("button", { name: "Change server" }));
    await user.clear(screen.getByLabelText("Server address"));
    await user.type(screen.getByLabelText("Server address"), "bot.example.com");
    await user.press(screen.getByText("Continue"));
    expect(await screen.findByLabelText("Password")).toHaveDisplayValue("");
  });

  it("says plainly when there's no server at the address", async () => {
    mockStore.clear();
    globalThis.fetch = jest.fn(async () => Promise.reject(new TypeError("Network request failed"))) as unknown as typeof fetch;
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.type(await screen.findByLabelText("Server address"), "nope.example.com");
    await user.press(screen.getByText("Continue"));
    expect(await screen.findByRole("alert")).toHaveTextContent("Can't find a SuperBot server at nope.example.com.");
    expect(screen.getByText("Where is your SuperBot?")).toBeOnTheScreen();
  });

  it("goes back to the server step from Change server, with the full saved address", async () => {
    serve();
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.press(await screen.findByRole("button", { name: "Change server" }));
    expect(screen.getByText("Where is your SuperBot?")).toBeOnTheScreen();
    expect(screen.getByLabelText("Server address")).toHaveDisplayValue(LOCAL_SERVER_URL);
    await user.press(screen.getByText("Cancel"));
    expect(screen.getByText("Sign in to SuperBot")).toBeOnTheScreen();
  });

  it("skips the step on the web build a server serves, and names that server", async () => {
    mockStore.clear();
    Platform.OS = "web";
    (defaultServerUrl as jest.Mock).mockReturnValue("https://bot.example.com");
    serve();
    await render(<LoginScreen />);
    expect(await screen.findByLabelText("Email")).toBeOnTheScreen();
    expect(screen.getByText("bot.example.com")).toBeOnTheScreen();
    expect(screen.queryByText("Where is your SuperBot?")).not.toBeOnTheScreen();
    expect(calls[0].url).toBe("https://bot.example.com/api/auth/options");
  });

  it("opens on a server being added or signed back in to, with a way back to the others", async () => {
    mockStore.clear();
    serve();
    const onCancel = jest.fn();
    const user = userEvent.setup();
    await render(<LoginScreen initialServer="https://bot.example.com" onCancel={onCancel} cancelLabel="Go to Home" />);
    expect(await screen.findByLabelText("Email")).toBeOnTheScreen();
    expect(screen.getByText("bot.example.com")).toBeOnTheScreen();
    expect(calls[0].url).toBe("https://bot.example.com/api/auth/options");
    await user.press(screen.getByText("Go to Home"));
    expect(onCancel).toHaveBeenCalled();
  });
});

describe("signing in", () => {
  it("leads with providers in a fixed order, then email and password", async () => {
    serve({
      options: {
        password: true,
        signup: "off",
        providers: [
          { id: "apple", label: "Apple", type: "apple" },
          { id: "github", label: "GitHub", type: "github" },
          { id: "google", label: "Google", type: "google" },
          { id: "entra", label: "Microsoft", type: "entra" },
        ],
      },
    });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await screen.findByText("Sign in with Apple");
    const labels = screen.getAllByText(/^(Continue|Sign in) with /).map((n) => n.props.children);
    expect(labels).toEqual(["Continue with Microsoft", "Continue with Google", "Continue with GitHub", "Sign in with Apple"]);
    expect(screen.getByText("or")).toBeOnTheScreen();
    await user.press(screen.getByText("Continue with Google"));
    expect(mockCtx.loginWithSso).toHaveBeenCalledWith(LOCAL_SERVER_URL, "google");

    await user.type(screen.getByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("Password"), "correct horse battery");
    await user.press(screen.getByRole("button", { name: "Sign in" }));
    expect(mockCtx.loginWithPassword).toHaveBeenCalledWith(LOCAL_SERVER_URL, "ada@example.com", "correct horse battery");
  });

  it("shows and hides the password", async () => {
    serve();
    const user = userEvent.setup();
    await render(<LoginScreen />);
    const field = await screen.findByLabelText("Password");
    expect(field.props.secureTextEntry).toBe(true);
    await user.press(screen.getByRole("button", { name: "Show password" }));
    expect(screen.getByLabelText("Password").props.secureTextEntry).toBe(false);
    expect(screen.getByRole("button", { name: "Hide password" })).toBeOnTheScreen();
  });

  it("has no provider buttons or divider when the server has none, and no Create account when sign-up is off", async () => {
    serve();
    await render(<LoginScreen />);
    await screen.findByLabelText("Email");
    expect(screen.queryByText(/^Continue with /)).not.toBeOnTheScreen();
    expect(screen.queryByText("or")).not.toBeOnTheScreen();
    expect(screen.queryByText("Create an account")).not.toBeOnTheScreen();
    expect(screen.getByText("Forgot password?")).toBeOnTheScreen();
    expect(screen.getByText("Link a device with a code")).toBeOnTheScreen();
  });

  it("offers Create an account when the server allows sign-up", async () => {
    serve({ options: { password: true, signup: "approval", providers: [] } });
    await render(<LoginScreen />);
    expect(await screen.findByRole("button", { name: "Create an account" })).toBeOnTheScreen();
  });

  it("fills in the last email used on this server", async () => {
    mockStore.set("superbot.email.http___127.0.0.1_3000", "ada@example.com");
    serve();
    await render(<LoginScreen />);
    await waitFor(() => expect(screen.getByLabelText("Email")).toHaveDisplayValue("ada@example.com"));
  });

  it("says a pending account is waiting, and offers a new link to an unverified one", async () => {
    serve({ routes: { "/api/auth/verify/resend": { status: 202 } } });
    mockCtx.loginWithPassword = jest
      .fn()
      .mockRejectedValueOnce(new ApiError("Verify your email first. We sent you a link.", 403, "email_unverified"))
      .mockRejectedValueOnce(new ApiError("Your account is waiting for an admin.", 403, "account_pending"));
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.type(await screen.findByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("Password"), "x".repeat(12));
    await user.press(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Verify your email first. We sent you a link.");
    await user.press(screen.getByText("Send the link again"));
    expect(posted("/api/auth/verify/resend")[0].body).toEqual({ email: "ada@example.com" });
    expect(await screen.findByText("We sent a new link to ada@example.com.")).toBeOnTheScreen();

    await user.press(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Your account is waiting for an admin.");
    expect(screen.queryByText("Send the link again")).not.toBeOnTheScreen();
  });

  it("shows why the last session ended", async () => {
    serve();
    mockCtx.error = "Your session ended. Sign in again.";
    await render(<LoginScreen />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Your session ended. Sign in again.");
  });
});

describe("creating an account", () => {
  const fill = async (user: ReturnType<typeof userEvent.setup>, password = "correct horse battery") => {
    await user.press(await screen.findByRole("button", { name: "Create an account" }));
    expect(screen.getByText("Create your account")).toBeOnTheScreen();
    expect(screen.getByText("At least 12 characters.")).toBeOnTheScreen();
    await user.type(screen.getByLabelText("Name"), "Ada Lovelace");
    await user.type(screen.getByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("Password"), password);
    await user.press(screen.getByRole("button", { name: "Create account" }));
  };

  it("asks to check the inbox when the server sends a link, with Resend", async () => {
    serve({ options: { password: true, signup: "open", email: true, providers: [] }, routes: { "/api/auth/signup": { status: 202, body: { status: "verify" } }, "/api/auth/verify/resend": { status: 202 } } });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await fill(user);
    expect(await screen.findByText("Check your inbox")).toBeOnTheScreen();
    expect(screen.getByText("We sent a link to ada@example.com.")).toBeOnTheScreen();
    expect(posted("/api/auth/signup")[0].body).toEqual({ name: "Ada Lovelace", email: "ada@example.com", password: "correct horse battery" });
    await user.press(screen.getByText("Resend the link"));
    expect(await screen.findByText("We sent a new link to ada@example.com.")).toBeOnTheScreen();
    await user.press(screen.getByText("Use a different email"));
    expect(screen.getByText("Create your account")).toBeOnTheScreen();
  });

  it("says an admin will review it when sign-up needs approval", async () => {
    serve({ options: { password: true, signup: "approval", email: false, providers: [] }, routes: { "/api/auth/signup": { status: 202, body: { status: "pending" } } } });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await fill(user);
    expect(await screen.findByText("An admin will review your account")).toBeOnTheScreen();
    expect(screen.getByText("Thanks, Ada.")).toBeOnTheScreen();
    expect(screen.getByText("You can sign in here once an admin turns it on.")).toBeOnTheScreen();
  });

  it("checks the password's length before sending, and shows the server's reasons", async () => {
    serve({ options: { password: true, signup: "open", providers: [] }, routes: { "/api/auth/signup": { status: 400, body: { error: "That password is too common." } } } });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await fill(user, "short");
    expect(await screen.findByRole("alert")).toHaveTextContent("Use 12 to 256 characters for your password.");
    expect(posted("/api/auth/signup")).toHaveLength(0);
    await user.type(screen.getByLabelText("Password"), " but longer now");
    await user.press(screen.getByRole("button", { name: "Create account" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("That password is too common.");
  });
});

describe("forgot and reset", () => {
  it("says a link was sent, or to ask an admin when the server has no email", async () => {
    serve({ routes: { "/api/auth/password/forgot": { status: 202, body: { emailed: false } } } });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.press(await screen.findByText("Forgot password?"));
    expect(screen.getByText("Reset your password")).toBeOnTheScreen();
    await user.type(screen.getByLabelText("Email"), "ada@example.com");
    await user.press(screen.getByText("Send reset link"));
    expect(await screen.findByText("This server can't send email. Ask an admin for a reset link.")).toBeOnTheScreen();
    expect(posted("/api/auth/password/forgot")[0].body).toEqual({ email: "ada@example.com" });
  });

  it("says the same thing whether or not the account exists, when it can email", async () => {
    serve({ routes: { "/api/auth/password/forgot": { status: 202, body: { emailed: true } } } });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.press(await screen.findByText("Forgot password?"));
    await user.type(screen.getByLabelText("Email"), "who@example.com");
    await user.press(screen.getByText("Send reset link"));
    expect(await screen.findByText("If an account uses that email, we sent a reset link. It works for 1 hour.")).toBeOnTheScreen();
  });

  it("sets a new password from a reset link, twice, then signs in", async () => {
    serve({ routes: { "/api/auth/password/reset": { body: { ok: true } } } });
    const onSignedIn = jest.fn();
    const user = userEvent.setup();
    await render(<LoginScreen start={{ step: "reset", token: "sbr_abc12345", server: LOCAL_SERVER_URL }} onSignedIn={onSignedIn} />);
    expect(await screen.findByText("Choose a new password")).toBeOnTheScreen();
    await user.type(screen.getByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("New password"), "a brand new password");
    await user.type(screen.getByLabelText("New password again"), "a different password");
    await user.press(screen.getByText("Save and sign in"));
    expect(await screen.findByRole("alert")).toHaveTextContent("The two passwords don't match.");
    expect(posted("/api/auth/password/reset")).toHaveLength(0);

    await user.clear(screen.getByLabelText("New password again"));
    await user.type(screen.getByLabelText("New password again"), "a brand new password");
    await user.press(screen.getByText("Save and sign in"));
    await waitFor(() => expect(onSignedIn).toHaveBeenCalled());
    expect(posted("/api/auth/password/reset")[0].body).toEqual({ token: "sbr_abc12345", password: "a brand new password" });
    expect(mockCtx.loginWithPassword).toHaveBeenCalledWith(LOCAL_SERVER_URL, "ada@example.com", "a brand new password");
  });

  it("explains a reset link without a token", async () => {
    serve();
    await render(<LoginScreen start={{ step: "reset", token: null, server: LOCAL_SERVER_URL }} />);
    expect(await screen.findByText("This reset link isn't valid. Ask for a new one.")).toBeOnTheScreen();
  });
});

describe("verifying an email", () => {
  it("checks the link and offers to sign in", async () => {
    serve({ routes: { "/api/auth/verify": { body: { ok: true } } } });
    const user = userEvent.setup();
    await render(<LoginScreen start={{ step: "verify", token: "sbv_abc12345", server: LOCAL_SERVER_URL }} />);
    expect(await screen.findByText("Your email is verified")).toBeOnTheScreen();
    expect(posted("/api/auth/verify")[0].body).toEqual({ token: "sbv_abc12345" });
    await user.press(screen.getByText("Sign in"));
    expect(screen.getByText("Sign in to SuperBot")).toBeOnTheScreen();
  });

  it("sends the token only to the server the link came from", async () => {
    serve({ routes: { "/api/auth/verify": { body: { ok: true } } } });
    await render(<LoginScreen start={{ step: "verify", token: "sbv_abc12345", server: "https://bot.example.com" }} />);
    expect(await screen.findByText("Your email is verified")).toBeOnTheScreen();
    expect(posted("/api/auth/verify").map((c) => c.url)).toEqual(["https://bot.example.com/api/auth/verify"]);
    expect(screen.getByText("bot.example.com")).toBeOnTheScreen();
  });

  it("asks which server a bare link is from, with the last one filled in, before sending the token", async () => {
    mockStore.set(SERVER_KEY, "http://bot.lan:3000");
    serve({ routes: { "/api/auth/verify": { body: { ok: true } } } });
    const user = userEvent.setup();
    await render(<LoginScreen start={{ step: "verify", token: "sbv_abc12345" }} />);
    expect(await screen.findByText("Which SuperBot is this link from?")).toBeOnTheScreen();
    expect(screen.getByLabelText("Server address")).toHaveDisplayValue("http://bot.lan:3000");
    expect(screen.queryByText("Cancel")).not.toBeOnTheScreen();
    expect(posted("/api/auth/verify")).toHaveLength(0);

    await user.clear(screen.getByLabelText("Server address"));
    await user.type(screen.getByLabelText("Server address"), "other.example.com");
    await user.press(screen.getByText("Continue"));
    expect(await screen.findByText("Your email is verified")).toBeOnTheScreen();
    expect(posted("/api/auth/verify").map((c) => c.url)).toEqual(["https://other.example.com/api/auth/verify"]);
  });

  it("asks which server a bare reset link is from too", async () => {
    serve();
    await render(<LoginScreen start={{ step: "reset", token: "sbr_abc12345" }} />);
    expect(await screen.findByText("Which SuperBot is this link from?")).toBeOnTheScreen();
  });

  it("trusts the page's own server on the web build it serves", async () => {
    Platform.OS = "web";
    (defaultServerUrl as jest.Mock).mockReturnValue("https://bot.example.com");
    serve({ routes: { "/api/auth/verify": { body: { ok: true } } } });
    await render(<LoginScreen start={{ step: "verify", token: "sbv_abc12345" }} />);
    expect(await screen.findByText("Your email is verified")).toBeOnTheScreen();
    expect(posted("/api/auth/verify")[0].url).toBe("https://bot.example.com/api/auth/verify");
  });

  it("says when the link has expired", async () => {
    serve({ routes: { "/api/auth/verify": { status: 400, body: { error: "That link has expired. Sign in to get a new one." } } } });
    await render(<LoginScreen start={{ step: "verify", token: "sbv_old12345", server: LOCAL_SERVER_URL }} />);
    expect(await screen.findByText("That link didn't work")).toBeOnTheScreen();
    expect(screen.getByRole("alert")).toHaveTextContent("That link has expired. Sign in to get a new one.");
  });
});

describe("linking a device with a code", () => {
  it("opens the code field, with Owner recovery only when the server allows it", async () => {
    serve({ options: { password: true, signup: "off", breakGlass: true, providers: [] } });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.press(await screen.findByText("Link a device with a code"));
    expect(screen.getByText(/Codes start with sbc_/)).toBeOnTheScreen();
    expect(screen.getByText(/Owner recovery/)).toBeOnTheScreen();
    await user.type(screen.getByLabelText("Sign-in code or password"), "sbc_x");
    await user.press(screen.getByRole("button", { name: "Sign in" }));
    expect(mockCtx.login).toHaveBeenCalledWith(LOCAL_SERVER_URL, "sbc_x");
  });

  it("leaves Owner recovery out when break-glass is off", async () => {
    serve({ options: { password: true, signup: "off", breakGlass: false, providers: [] } });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.press(await screen.findByText("Link a device with a code"));
    expect(screen.getByLabelText("Sign-in code")).toBeOnTheScreen();
    expect(screen.queryByText(/Owner recovery/)).not.toBeOnTheScreen();
  });

  it("lands an invite link here with the code filled in, and signs in only when asked", async () => {
    serve();
    const code = "sbc_" + "cd".repeat(32);
    const user = userEvent.setup();
    await render(<LoginScreen inviteCode={code} />);
    expect(await screen.findByText(/invite code is filled in/)).toBeOnTheScreen();
    expect(screen.getByText("Link a device with a code")).toBeOnTheScreen();
    expect(mockCtx.login).not.toHaveBeenCalled();
    await user.press(screen.getByRole("button", { name: "Sign in" }));
    expect(mockCtx.login).toHaveBeenCalledWith(LOCAL_SERVER_URL, code);
  });
});

describe("a server from before account sign-in", () => {
  it("falls back to its providers and the code or password field", async () => {
    serve({
      options: null,
      providers: [
        { id: "entra", label: "Microsoft", type: "entra" },
        { id: "google", label: "Google", type: "google" },
        { id: "okta", label: "Okta", type: "oidc" },
      ],
    });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await screen.findByText("Continue with Okta");
    expect(screen.getAllByText(/^Continue with /).map((n) => n.props.children)).toEqual(["Continue with Microsoft", "Continue with Google", "Continue with Okta"]);
    expect(calls.map((c) => c.url)).toContain(`${LOCAL_SERVER_URL}/api/auth/sso`);
    expect(screen.getByLabelText("Sign-in code or password")).toBeOnTheScreen();
    expect(screen.queryByLabelText("Email")).not.toBeOnTheScreen();
    expect(screen.queryByText("Create an account")).not.toBeOnTheScreen();
    await user.press(screen.getByText("Continue with Google"));
    expect(mockCtx.loginWithSso).toHaveBeenCalledWith(LOCAL_SERVER_URL, "google");
  });

  it.each([
    ["light", "#000000", "#ffffff"],
    ["dark", "#ffffff", "#000000"],
  ] as const)("in %s mode, keeps Apple's button black or white and the others on the theme", async (scheme, bg, text) => {
    mockScheme = scheme;
    serve({ options: null, providers: [{ id: "github", label: "GitHub", type: "github" }, { id: "apple", label: "Apple", type: "apple" }] });
    await render(<LoginScreen />);

    const apple = await screen.findByText("Sign in with Apple");
    expect(apple).toHaveStyle({ color: text });
    expect(screen.getByRole("button", { name: "Sign in with Apple" })).toHaveStyle({ backgroundColor: bg });
    expect(screen.getByText("Continue with GitHub")).toHaveStyle({ color: themes[scheme].c.text });
    expect(screen.getByRole("button", { name: "Continue with GitHub" })).toHaveStyle({ backgroundColor: themes[scheme].c.raised });
    expect(screen.getByRole("button", { name: "Sign in" })).toHaveStyle({ backgroundColor: themes[scheme].c.accent });
  });

  it("says plainly when the server can't be reached, in an alert", async () => {
    serve({ options: null });
    mockCtx.login = jest.fn(async () => {
      throw new TypeError("Failed to fetch");
    });
    const user = userEvent.setup();
    await render(<LoginScreen inviteCode={"sbc_" + "e".repeat(64)} />);
    await user.press(await screen.findByRole("button", { name: "Sign in" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(`Can't reach a SuperBot server at ${LOCAL_SERVER_URL}. Check the server URL and your connection.`);
  });

  it("shows the server's own message when it turns the code down", async () => {
    serve({ options: null });
    mockCtx.login = jest.fn(async () => {
      throw new ApiError("That sign-in code has expired. Ask an admin for a new one.", 401);
    });
    const user = userEvent.setup();
    await render(<LoginScreen inviteCode={"sbc_" + "f".repeat(64)} />);
    await user.press(await screen.findByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("That sign-in code has expired. Ask an admin for a new one.");
  });
});

describe("two-factor authentication", () => {
  it("asks for the second factor, and accepts a recovery code", async () => {
    serve();
    const finish = jest.fn(async () => {});
    mockCtx.loginWithPassword = jest.fn(async () => {
      throw new MfaRequired("Enter the code from your authenticator app, or a recovery code.", "sbm_1", "totp", null);
    });
    mockCtx.loginSecondFactor = jest
      .fn()
      .mockRejectedValueOnce(new MfaRequired("That code is wrong. Try again.", "sbm_1", "totp", null))
      .mockResolvedValueOnce({ recoveryCodes: null, finish });
    const user = userEvent.setup();
    await render(<LoginScreen />);
    await user.type(await screen.findByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("Password"), "x".repeat(12));
    await user.press(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Verify")).toBeOnTheScreen();
    expect(screen.queryByTestId("mfa-setup")).not.toBeOnTheScreen();

    await user.type(screen.getByLabelText("Second factor"), "000 000");
    await user.press(screen.getByText("Verify"));
    expect(mockCtx.loginSecondFactor).toHaveBeenLastCalledWith(LOCAL_SERVER_URL, "sbm_1", { totp: "000000" });
    expect(await screen.findByText("That code is wrong. Try again.")).toBeOnTheScreen();

    await user.type(screen.getByLabelText("Second factor"), "abcde-fghij");
    await user.press(screen.getByText("Verify"));
    expect(mockCtx.loginSecondFactor).toHaveBeenLastCalledWith(LOCAL_SERVER_URL, "sbm_1", { recoveryCode: "abcde-fghij" });
    expect(finish).toHaveBeenCalled();
  });

  it("sets up an authenticator app at sign-in, then shows the recovery codes before going on", async () => {
    serve();
    const finish = jest.fn(async () => {});
    const setup = { secret: "JBSWY3DPEHPK3PXP", otpauthUrl: "otpauth://totp/SuperBot:a?secret=JBSWY3DPEHPK3PXP", qrSvg: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"></svg>' };
    mockCtx.login = jest.fn(async () => {
      throw new MfaRequired("This server requires two-factor authentication for your account.", "sbm_2", "enroll", setup);
    });
    mockCtx.loginSecondFactor = jest.fn(async () => ({ recoveryCodes: ["aaaaa-bbbbb", "ccccc-ddddd"], finish }));
    const user = userEvent.setup();
    await render(<LoginScreen inviteCode={"sbc_" + "b".repeat(64)} />);
    await user.press(await screen.findByRole("button", { name: "Sign in" }));
    expect(await screen.findByTestId("mfa-setup")).toBeOnTheScreen();
    expect(screen.getByTestId("mfa-key")).toHaveTextContent("JBSW Y3DP EHPK 3PXP");

    await user.type(screen.getByLabelText("Second factor"), "123456");
    await user.press(screen.getByText("Turn on and connect"));
    expect(mockCtx.loginSecondFactor).toHaveBeenCalledWith(LOCAL_SERVER_URL, "sbm_2", { totp: "123456" });
    expect(await screen.findByText("ccccc-ddddd")).toBeOnTheScreen();
    expect(finish).not.toHaveBeenCalled();
    await user.press(screen.getByText("I saved them. Continue"));
    expect(finish).toHaveBeenCalled();
  });
});
