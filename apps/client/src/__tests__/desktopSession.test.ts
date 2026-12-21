import { Platform } from "react-native";
import { loadSavedCredentials, saveCredentials } from "../auth";
import { desktopSession, isDesktopShell } from "../desktopSession";

jest.mock("expo-secure-store", () => ({
  setItemAsync: jest.fn(),
  getItemAsync: jest.fn(async () => null),
  deleteItemAsync: jest.fn(),
}));

describe("the desktop shell", () => {
  it("is only the app's own app://superbot origin", () => {
    expect(isDesktopShell({ protocol: "app:", host: "superbot" })).toBe(true);
    expect(isDesktopShell({ protocol: "app:", host: "other" })).toBe(false);
    expect(isDesktopShell({ protocol: "https:", host: "superbot" })).toBe(false);
    expect(isDesktopShell(undefined)).toBe(false);
  });

  it("finds the session bridge only when every call is there", () => {
    const calls = ["sessionStatus", "signIn", "cancelSignIn", "switchAccount", "lockSession", "unlockSession", "signOut", "purgeSessions"];
    const full = Object.fromEntries(calls.map((k) => [k, jest.fn()]));
    expect(desktopSession({ superbotDesktop: full })).toBe(full);
    expect(desktopSession({ superbotDesktop: { ...full, signOut: undefined } })).toBeNull();
    expect(desktopSession({})).toBeNull();
    expect(desktopSession(null)).toBeNull();
  });
});

describe("tokens in the desktop app", () => {
  const os = Platform.OS;
  const store = new Map<string, string>();
  const g = globalThis as { window?: unknown; localStorage?: unknown };
  let hadWindow = false;
  let win: unknown;
  beforeEach(() => {
    store.clear();
    hadWindow = "window" in g;
    win = g.window;
    g.localStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
    };
    Platform.OS = "web";
  });
  afterEach(() => {
    Platform.OS = os;
    if (hadWindow) g.window = win;
    else delete g.window;
  });

  it("never land in page storage on app://superbot", async () => {
    g.window = { location: { protocol: "app:", host: "superbot", origin: "null" } };
    await saveCredentials({ baseUrl: "https://bots.example.com", token: "sbs_desktop" });
    expect([...store.values()].join()).not.toContain("sbs_desktop");
    expect([...store.keys()].some((k) => k.startsWith("superbot.token"))).toBe(false);
    expect(JSON.parse(store.get("superbot.servers") ?? "[]")).toHaveLength(1);
    expect(await loadSavedCredentials()).toBeNull();
  });

  it("still do in a plain browser tab", async () => {
    g.window = { location: { protocol: "http:", host: "localhost:8081", origin: "http://localhost:8081" } };
    await saveCredentials({ baseUrl: "https://bots.example.com", token: "sbs_web" });
    expect([...store.values()]).toContain("sbs_web");
  });
});
