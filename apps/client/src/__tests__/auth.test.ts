import * as SecureStore from "expo-secure-store";
import { Platform } from "react-native";
import { clearCredentials, defaultServerUrl, LOCAL_SERVER_URL, loadSavedCredentials, pageOrigin, saveCredentials } from "../auth";

jest.mock("expo-secure-store", () => ({
  setItemAsync: jest.fn(),
  getItemAsync: jest.fn(async () => null),
  deleteItemAsync: jest.fn(),
}));

const BASE = "https://bots.example.com";
const store = new Map<string, string>();
const fakeStorage = {
  getItem: (k: string) => store.get(k) ?? null,
  setItem: (k: string, v: string) => void store.set(k, v),
  removeItem: (k: string) => void store.delete(k),
};

describe("saved credentials", () => {
  const os = Platform.OS;
  beforeEach(() => {
    store.clear();
    jest.clearAllMocks();
    (globalThis as { localStorage?: unknown }).localStorage = fakeStorage;
  });
  afterEach(() => {
    Platform.OS = os;
  });

  it("keeps a session token and drops any old password", async () => {
    Platform.OS = "web";
    store.set("superbot.password", "old");
    await saveCredentials({ baseUrl: BASE, token: "sbs_t" });
    const [server] = JSON.parse(store.get("superbot.servers") ?? "[]");
    expect(store.get(`superbot.token.${server.id}`)).toBe("sbs_t");
    expect(store.has("superbot.password")).toBe(false);
    expect(await loadSavedCredentials()).toEqual({ baseUrl: BASE, token: "sbs_t" });
  });

  it("keeps the server in the list after signing out of it", async () => {
    Platform.OS = "web";
    await saveCredentials({ baseUrl: BASE, token: "sbs_t" });
    await clearCredentials();
    expect(await loadSavedCredentials()).toBeNull();
    expect(JSON.parse(store.get("superbot.servers") ?? "[]")).toHaveLength(1);
  });

  it("keeps other servers' tokens out of a served page's long-lived storage", async () => {
    Platform.OS = "web";
    const session = new Map<string, string>();
    (globalThis as { sessionStorage?: unknown }).sessionStorage = {
      getItem: (k: string) => session.get(k) ?? null,
      setItem: (k: string, v: string) => void session.set(k, v),
      removeItem: (k: string) => void session.delete(k),
    };
    const g = globalThis as { window?: unknown };
    const hadWindow = "window" in g;
    const win = g.window;
    g.window = { location: { protocol: "https:", origin: "https://home.example.com" } };
    try {
      await saveCredentials({ baseUrl: "https://home.example.com", token: "sbs_home" });
      await saveCredentials({ baseUrl: BASE, token: "sbs_other" });
      expect([...store.values()]).toContain("sbs_home");
      expect([...store.values()]).not.toContain("sbs_other");
      expect([...session.values()]).toEqual(["sbs_other"]);
    } finally {
      if (hadWindow) g.window = win;
      else delete g.window;
      delete (globalThis as { sessionStorage?: unknown }).sessionStorage;
    }
  });

  it("never writes a password to browser storage", async () => {
    Platform.OS = "web";
    const password = crypto.randomUUID();
    await saveCredentials({ baseUrl: BASE, password });
    expect([...store.values()]).not.toContain(password);
    expect(await loadSavedCredentials()).toBeNull();
  });

  it("keeps a legacy password in the phone's keychain", async () => {
    Platform.OS = "ios";
    const password = crypto.randomUUID();
    await saveCredentials({ baseUrl: BASE, password });
    expect(SecureStore.setItemAsync).toHaveBeenCalledWith(expect.stringMatching(/^superbot\.password\./), password);
  });
});

describe("page origin", () => {
  it("is set only for a web page served over http(s)", () => {
    expect(pageOrigin("web", { protocol: "https:", origin: BASE })).toBe(BASE);
    expect(pageOrigin("web", { protocol: "file:", origin: "null" })).toBeNull();
    expect(pageOrigin("ios", { protocol: "https:", origin: BASE })).toBeNull();
  });
});

describe("default server URL", () => {
  const served = { protocol: "https:", origin: BASE };

  it("is the page's origin for a web build the server hosts", () => {
    expect(defaultServerUrl("web", served, false)).toBe(BASE);
    expect(defaultServerUrl("web", { protocol: "http:", origin: "http://localhost" }, false)).toBe("http://localhost");
  });

  it("stays local for the dev server, Electron, and native", () => {
    expect(defaultServerUrl("web", served, true)).toBe(LOCAL_SERVER_URL);
    expect(defaultServerUrl("web", { protocol: "file:", origin: "null" }, false)).toBe(LOCAL_SERVER_URL);
    expect(defaultServerUrl("web", undefined, false)).toBe(LOCAL_SERVER_URL);
    expect(defaultServerUrl("ios", served, false)).toBe(LOCAL_SERVER_URL);
  });
});
