import { isLastWayIn, linkable, needsReauth, passwordError, sessionName, sortSessions, userAgentName } from "../account";
import { ApiError } from "../api";
import type { MyIdentities, MySession } from "../types";

const ids = (password: boolean, providers: string[]): MyIdentities => ({
  identities: providers.map((p, i) => ({ id: `i${i}`, provider: p, createdAt: 1 })),
  providers: [
    { id: "google", label: "Google", type: "google" },
    { id: "github", label: "GitHub", type: "github" },
    { id: "entra", label: "Microsoft", type: "entra" },
  ],
  password,
});

const s = (over: Partial<MySession>): MySession => ({ id: "s", kind: "token", method: "code", createdAt: 0, lastSeenAt: 0, endsAt: 0, current: false, ...over });

describe("account helpers", () => {
  it("knows the codes the server sends", () => {
    expect(needsReauth(new ApiError("Sign in again", 403, "reauth_required"))).toBe(true);
    expect(needsReauth(new ApiError("No", 403))).toBe(false);
    expect(passwordError(new ApiError("anything", 403, "wrong_password"))).toBe("Your current password is wrong.");
    expect(passwordError(new ApiError("Use at least 12 characters.", 400))).toBe("Use at least 12 characters.");
  });

  it("offers only providers not linked yet, in the server's order", () => {
    expect(linkable(ids(true, ["github"])).map((p) => p.id)).toEqual(["google", "entra"]);
  });

  it("keeps the last way in", () => {
    expect(isLastWayIn(ids(false, ["google"]), "i0")).toBe(true);
    expect(isLastWayIn(ids(true, ["google"]), "i0")).toBe(false);
    expect(isLastWayIn(ids(true, ["google"]), "i0", false)).toBe(true);
    expect(isLastWayIn(ids(false, ["google", "github"]), "i0")).toBe(false);
    expect(isLastWayIn({ ...ids(false, ["google"]), breakGlass: true }, "i0")).toBe(false);
  });

  it("doesn't count an identity at a provider that no longer works", () => {
    const data = ids(false, ["google", "removed"]);
    data.identities[1].working = false;
    expect(isLastWayIn(data, "i0")).toBe(true);
    expect(isLastWayIn(data, "i1")).toBe(false);
  });

  it("puts this device first, then the most recent", () => {
    const list = sortSessions([s({ id: "a", lastSeenAt: 1 }), s({ id: "b", lastSeenAt: 3 }), s({ id: "c", lastSeenAt: 2, current: true })]);
    expect(list.map((x) => x.id)).toEqual(["c", "b", "a"]);
  });

  it("names sessions by label, then browser or app, then kind", () => {
    expect(sessionName(s({ label: " Work phone " }))).toBe("Work phone");
    expect(sessionName(s({ userAgent: "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0 Safari/537.36" }))).toBe("Chrome on Windows");
    expect(sessionName(s({ kind: "cookie" }))).toBe("Browser");
    expect(sessionName(s({}))).toBe("App");
    expect(userAgentName("botctl/1.4.0")).toBe("botctl");
    expect(userAgentName("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")).toBe("Firefox on Linux");
    expect(userAgentName("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1")).toBe("Safari on iOS");
  });
});
