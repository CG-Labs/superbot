import { isAllowedScreenNavigation, resolveScreenUrl, serverOrigin } from "../screen";

describe("serverOrigin", () => {
  it("keeps scheme, host, and port only", () => {
    expect(serverOrigin("https://Bots.Example.com/")).toBe("https://bots.example.com");
    expect(serverOrigin("http://127.0.0.1:3000/prefix?x=1")).toBe("http://127.0.0.1:3000");
    expect(serverOrigin("bots.example.com")).toBe("http://bots.example.com");
  });

  it("rejects user info in the address", () => {
    expect(() => serverOrigin("https://user:pass@bots.example.com")).toThrow();
  });
});

describe("resolveScreenUrl", () => {
  const base = "https://bots.example.com";

  it("resolves the server's relative link against its origin", () => {
    expect(resolveScreenUrl(base, "/screen/6901/?token=abc")).toBe("https://bots.example.com/screen/6901/?token=abc");
    expect(resolveScreenUrl(`${base}/api-prefix/`, "/screen/6902/?token=t")).toBe(
      "https://bots.example.com/screen/6902/?token=t",
    );
  });

  it("accepts an absolute link on the same origin", () => {
    expect(resolveScreenUrl(base, "https://bots.example.com/screen/6901/?token=abc")).toBe(
      "https://bots.example.com/screen/6901/?token=abc",
    );
  });

  it("accepts the screens' own origin: the server's host and scheme on another port", () => {
    expect(resolveScreenUrl(base, "https://Bots.Example.com:7443/screen/6901/?token=abc")).toBe(
      "https://bots.example.com:7443/screen/6901/?token=abc",
    );
    expect(resolveScreenUrl("http://localhost", "http://localhost:7443/screen/6901/?token=t")).toBe(
      "http://localhost:7443/screen/6901/?token=t",
    );
    expect(resolveScreenUrl("http://[::1]:3000", "http://[::1]:7443/screen/6901/?token=t")).toBe(
      "http://[::1]:7443/screen/6901/?token=t",
    );
  });

  it("never puts the server password in the link", () => {
    const url = resolveScreenUrl(base, "/screen/6901/?token=abc");
    expect(url).not.toContain("@");
    expect(url).not.toMatch(/password|authorization/i);
  });

  it.each([
    "https://evil.example/screen/6901/?token=abc",
    "https://bots.example.com.evil.example/screen/6901/",
    "https://evil.example:7443/screen/6901/?token=abc",
    "https://screens.bots.example.com/screen/6901/",
    "http://bots.example.com:7443/screen/6901/?token=abc",
    "https://bots.example.com:99999/screen/6901/",
    "https://user@bots.example.com:7443/screen/6901/",
    "https://bots.example.com:7443/api/state",
    "https://bots.example.com:7443",
    "//evil.example/screen/6901/",
    "javascript:alert(1)",
    "/api/state",
    "/screen/abc/",
    "/screen/6901/\\evil",
    "screen/6901/",
  ])("rejects %s", (url) => {
    expect(() => resolveScreenUrl(base, url)).toThrow();
  });
});

describe("isAllowedScreenNavigation", () => {
  const origin = "https://bots.example.com";

  it("allows the server's own pages and inline documents", () => {
    expect(isAllowedScreenNavigation(origin, "https://bots.example.com/screen/6901/?token=a")).toBe(true);
    expect(isAllowedScreenNavigation(origin, "about:blank")).toBe(true);
    expect(isAllowedScreenNavigation(origin, "blob:https://bots.example.com/123")).toBe(true);
  });

  it("blocks other sites, including look-alike hosts", () => {
    expect(isAllowedScreenNavigation(origin, "https://evil.example/")).toBe(false);
    expect(isAllowedScreenNavigation(origin, "https://bots.example.com.evil.example/")).toBe(false);
    expect(isAllowedScreenNavigation(origin, "http://bots.example.com/")).toBe(false);
  });

  it("keeps a screen on its own origin, off the app's", () => {
    const screens = "https://bots.example.com:7443";
    expect(isAllowedScreenNavigation(screens, "https://bots.example.com:7443/screen/6901/?token=a")).toBe(true);
    expect(isAllowedScreenNavigation(screens, "https://bots.example.com/app/")).toBe(false);
    expect(isAllowedScreenNavigation(screens, "https://bots.example.com:74430/")).toBe(false);
  });
});
