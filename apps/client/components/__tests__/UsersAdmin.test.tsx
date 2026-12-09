import React from "react";
import { act, render, screen, userEvent, waitFor, within } from "@testing-library/react-native";
import { UsersAdmin, matchesUser } from "../UsersAdmin";
import { ApiError, type SuperBotApi } from "../../src/api";
import { fetchSsoProviders } from "../../src/sso";
import type { AdminUser, CustomRole, SignupRequest, TeammateAccounts, TeammateRemoval } from "../../src/types";

jest.mock("../BotAvatar", () => ({ BotAvatar: () => null }));
jest.mock("../../src/sso", () => ({
  fetchSsoProviders: jest.fn(async () => [{ id: "github", label: "GitHub", type: "github" }]),
}));
const mockConfirm = jest.fn(async () => true);
jest.mock("../../src/dialogs", () => ({ confirmAsync: (...a: unknown[]) => mockConfirm(...(a as [])) }));

const BASE = "https://bots.example.com";
const CODE = "sbc_" + "ef".repeat(32);

const owner: AdminUser = {
  id: "operator",
  email: "owner@example.com",
  name: "Owner",
  role: "admin",
  status: "active",
  breakGlass: true,
  createdAt: 1,
  updatedAt: 1,
  lastLoginAt: Date.now() - 5 * 60_000,
  lastLogin: { at: Date.now() - 5 * 60_000, authMethod: "sso", idpProvider: "work", idp: "entra" },
  identities: [],
  pendingCodes: null,
};
const alex: AdminUser = {
  ...owner,
  id: "u1",
  email: "alex@example.com",
  name: "Alex",
  role: "member",
  breakGlass: false,
  lastLoginAt: null,
  identities: [{ id: "i1", provider: "github", subject: "42", email: "alex@example.com", createdAt: 1 }],
  pendingCodes: { count: 1, expiresAt: Date.now() + 3600_000 },
};

const ada: SignupRequest = {
  id: "su1",
  name: "Ada Lovelace",
  email: "ada@example.com",
  company: "Analytical Engines",
  teamSize: "2-10",
  useCase: "Nightly test triage",
  signIn: "github",
  status: "pending",
  createdAt: Date.now() - 2 * 3600_000,
  existingUser: false,
};

function fakeApi(list: AdminUser[], requests: SignupRequest[] = [], roles: CustomRole[] = []) {
  const users = list.map((u) => ({ ...u }));
  let pending = requests.map((r) => ({ ...r }));
  return {
    baseUrl: BASE,
    signups: jest.fn(async () => pending.map((r) => ({ ...r }))),
    approveSignup: jest.fn(async (id: string, b: { role: AdminUser["role"]; ttlMinutes: number }) => {
      const r = pending.find((x) => x.id === id)!;
      pending = pending.filter((x) => x.id !== id);
      const u: AdminUser = { ...alex, id: "u3", email: r.email, name: r.name, role: b.role, identities: [], pendingCodes: { count: 1, expiresAt: Date.now() + 3600_000 } };
      users.push(u);
      return { signup: { ...r, status: "approved" }, user: u, code: CODE, expiresAt: Date.now() + b.ttlMinutes * 60_000, emailed: false, sso: [{ id: "github", label: "GitHub", type: "github" }] };
    }),
    rejectSignup: jest.fn(async (id: string) => {
      const r = pending.find((x) => x.id === id)!;
      pending = pending.filter((x) => x.id !== id);
      return { ...r, status: "rejected" };
    }),
    users: jest.fn(async () => users.map((u) => ({ ...u }))),
    roles: jest.fn(async () => ({ permissions: [], builtIn: [], roles })),
    assignRole: jest.fn(async (id: string, userId: string) => {
      const r = roles.find((x) => x.id === id)!;
      Object.assign(users.find((x) => x.id === userId)!, { role: r.base, roleId: r.id, customRole: { id: r.id, name: r.name } });
      return {};
    }),
    unassignRole: jest.fn(async (_id: string, userId: string) => {
      Object.assign(users.find((x) => x.id === userId)!, { roleId: null, customRole: null });
    }),
    createUser: jest.fn(async (b: { email: string; name?: string; role: AdminUser["role"] }) => {
      const u: AdminUser = { ...alex, id: "u2", email: b.email, name: b.name ?? "x", role: b.role, identities: [], pendingCodes: null };
      users.push(u);
      return u;
    }),
    patchUser: jest.fn(async (id: string, b: Partial<AdminUser>) => {
      const u = users.find((x) => x.id === id)!;
      Object.assign(u, b, b.role ? { roleId: null, customRole: null } : {}, b.status === "active" ? { pendingApproval: false } : {});
      return u;
    }),
    rejectPending: jest.fn(async (id: string) => {
      users.splice(
        users.findIndex((x) => x.id === id),
        1,
      );
      return { erased: true };
    }),
    createLoginCode: jest.fn(async () => ({ code: CODE, expiresAt: Date.now() + 24 * 3600_000 })),
    userSessions: jest.fn(async () => [{ id: "s1", kind: "token", method: "code", label: "Phone", createdAt: 1, lastSeenAt: Date.now(), endsAt: 2 }]),
    revokeUserSessions: jest.fn(async () => ({ revoked: 1 })),
    linkIdentity: jest.fn(async () => ({})),
    unlinkIdentity: jest.fn(async () => {}),
    teammateAccounts: jest.fn(async (): Promise<TeammateAccounts | null> => null),
    removeTeammateAccount: jest.fn(async (): Promise<{ removal: TeammateRemoval | null; error?: string }> => ({ removal: null })),
    userBots: jest.fn(async () => ({
      active: true,
      bots: [{ bot: { id: "b1", name: "Scout", color: "#fff", shape: "waddle" }, owner: { id: "operator", name: "Owner" }, visibility: "private", access: "view", grant: "viewer" }],
    })),
  };
}

async function open(list: AdminUser[], requests: SignupRequest[] = [], roles: CustomRole[] = []) {
  const api = fakeApi(list, requests, roles);
  const user = userEvent.setup();
  await render(<UsersAdmin api={api as unknown as SuperBotApi} meId="operator" onBack={jest.fn()} />);
  await screen.findByLabelText("User Alex");
  return { api, user };
}

beforeEach(() => mockConfirm.mockClear());

describe("UsersAdmin", () => {
  it("lists people with role, status, linked sign-ins, waiting codes, and last sign-in", async () => {
    await open([owner, alex]);
    const row = within(screen.getByLabelText("User Alex"));
    expect(row.getByText("alex@example.com")).toBeOnTheScreen();
    expect(row.getByText("Member")).toBeOnTheScreen();
    expect(row.getByText("GitHub")).toBeOnTheScreen();
    expect(row.getByText("Code waiting")).toBeOnTheScreen();
    expect(row.getByText("Never")).toBeOnTheScreen();
    expect(within(screen.getByLabelText("User Owner")).getByText("5 min ago")).toBeOnTheScreen();
    expect(within(screen.getByLabelText("User Owner")).getByText("with SSO (work)")).toBeOnTheScreen();
  });

  it("adds a user with a code and shows the code and invite once", async () => {
    const { api, user } = await open([owner, alex]);
    await user.press(screen.getByText("Add user"));
    await user.type(screen.getByLabelText("Email"), "sam@example.com");
    await user.type(screen.getByLabelText("Name"), "Sam");
    await user.press(screen.getByRole("radio", { name: "Read-only" }));
    await user.press(screen.getByRole("radio", { name: "7 days" }));
    await user.press(screen.getAllByText("Add user").at(-1)!);

    expect(api.createUser).toHaveBeenCalledWith({ email: "sam@example.com", name: "Sam", role: "readonly" });
    expect(api.createLoginCode).toHaveBeenCalledWith("u2", 10080);
    const reveal = within(await screen.findByTestId("code-reveal"));
    expect(reveal.getByTestId("code-value")).toHaveTextContent(CODE);
    expect(reveal.getByText(/shown once/)).toBeOnTheScreen();
    expect(reveal.getByText(`${BASE}/app/#code=${CODE}`, { exact: false })).toBeOnTheScreen();

    expect(screen.queryByText(/^Scout/)).not.toBeOnTheScreen();
    await user.press(reveal.getByText("Done"));
    expect(screen.queryByTestId("code-reveal")).not.toBeOnTheScreen();
    expect(screen.queryByText(CODE)).not.toBeOnTheScreen();
    expect(await screen.findByText(/^Scout/)).toBeOnTheScreen();
  });

  it("closing the invite with Back opens the new user once, not on a later Cancel", async () => {
    const { user } = await open([owner, alex]);
    await user.press(screen.getByText("Add user"));
    await user.type(screen.getByLabelText("Email"), "sam@example.com");
    await user.press(screen.getAllByText("Add user").at(-1)!);
    await screen.findByTestId("code-reveal");
    await act(async () => screen.getByTestId("invite-modal").props.onRequestClose());
    expect(await screen.findByText(/^Scout/)).toBeOnTheScreen();
    await user.press(screen.getByLabelText("User Owner"));
    await user.press(screen.getByText("Add user"));
    await user.press(screen.getByText("Cancel"));
    expect(screen.getByText("Owner (break-glass) · ", { exact: false })).toBeOnTheScreen();
  });

  it("shows a user's plan against its limits, and what they're over", async () => {
    const plan: AdminUser["plan"] = {
      name: "starter",
      label: "Starter",
      managed: true,
      limits: { maxBots: 1, monthlyRuns: 300, dailyRoutineRuns: 24, machineType: "g6-standard-1" },
      usage: { period: "2026-11", runs: 12, bots: 2, day: "2026-11-20", routineRuns: 4 },
    };
    const { user } = await open([owner, { ...alex, plan }]);
    await user.press(screen.getByLabelText("User Alex"));
    await screen.findByText(/^Scout/);
    expect(screen.getByText("Plan and usage")).toBeOnTheScreen();
    expect(screen.getByText("Starter")).toBeOnTheScreen();
    expect(screen.getByText("Routine runs today (UTC): 4 of 24")).toBeOnTheScreen();
    expect(screen.getByText("Machine size on this plan: g6-standard-1")).toBeOnTheScreen();
    expect(screen.getByText(/Over the plan's limit for Bots/)).toBeOnTheScreen();
  });

  it("changes a role, regenerates a code, signs out, and shows Bot access", async () => {
    const { api, user } = await open([owner, alex]);
    await user.press(screen.getByLabelText("User Alex"));
    await screen.findByText(/^Scout/);
    expect(screen.getByText("Can view")).toBeOnTheScreen();

    await user.press(screen.getByRole("radio", { name: "Admin" }));
    expect(api.patchUser).toHaveBeenCalledWith("u1", { role: "admin" });

    await user.press(screen.getByRole("radio", { name: "1 hour" }));
    await user.press(screen.getByText("New code"));
    expect(mockConfirm).toHaveBeenCalled();
    expect(api.createLoginCode).toHaveBeenCalledWith("u1", 60, true);
    expect(await screen.findByTestId("code-reveal")).toBeOnTheScreen();

    await user.press(screen.getByText("Sign out everywhere"));
    expect(api.revokeUserSessions).toHaveBeenCalledWith("u1");
    expect(screen.queryByTestId("code-reveal")).toBeNull();

    await user.press(screen.getByText("Disable"));
    expect(api.patchUser).toHaveBeenCalledWith("u1", { status: "disabled" });

    await user.press(screen.getByText("Unlink"));
    expect(api.unlinkIdentity).toHaveBeenCalledWith("u1", "i1");
  });

  it("shows teammates' accounts here and removes one when asked", async () => {
    const { api, user } = await open([owner, alex]);
    const bea = { id: "u9", name: "Bea", email: "bea@example.com" };
    const me = { id: "u1", name: "Alex", email: "alex@example.com" };
    const held: TeammateRemoval = {
      id: "c1", ownerId: "u1", userId: "u8", account: "sb-t-2", reason: "disabled", files: "delete", state: "held", attempts: 1,
      lastError: null, archivedTo: null, purgeAt: Date.UTC(2030, 0, 2), createdAt: 1, doneAt: null, owner: me, teammate: { id: "u8", name: "Cy" },
    };
    api.teammateAccounts.mockResolvedValue({
      userId: "u1",
      files: "archive",
      graceDays: 30,
      accounts: [{ owner: me, teammate: bea, account: "sb-t-1", wanted: false, removal: null }],
      removals: [held],
    });
    api.removeTeammateAccount.mockResolvedValueOnce({ removal: null, error: "superbot-userctl remove failed" });
    await user.press(screen.getByLabelText("User Alex"));
    expect(await screen.findByText("Teammate accounts here")).toBeOnTheScreen();
    expect(screen.getByText(/no longer has access/)).toBeOnTheScreen();
    expect(screen.getByText(/Cy · Removed; work held until/)).toBeOnTheScreen();
    await user.press(screen.getByText("Remove"));
    expect(mockConfirm).toHaveBeenCalledWith(expect.any(String), expect.stringContaining("their work goes to the Bots' owner"), "Remove");
    expect(api.removeTeammateAccount).toHaveBeenCalledWith("u1", "u9");
    expect(await screen.findByText("Still pending: superbot-userctl remove failed")).toBeOnTheScreen();
  });

  it("says before removing a teammate's account when their work will be deleted", async () => {
    const { api, user } = await open([owner, alex]);
    const me = { id: "u1", name: "Alex", email: "alex@example.com" };
    const account = { owner: me, teammate: { id: "u9", name: "Bea" }, account: "sb-t-1", wanted: true, removal: null };
    api.teammateAccounts.mockResolvedValue({ userId: "u1", files: "delete", graceDays: 0, accounts: [account], removals: [] });
    mockConfirm.mockResolvedValueOnce(false);
    await user.press(screen.getByLabelText("User Alex"));
    await user.press(await screen.findByText("Remove"));
    expect(mockConfirm).toHaveBeenCalledWith(expect.any(String), expect.stringContaining("their work is deleted for good"), "Remove");
    expect(api.removeTeammateAccount).not.toHaveBeenCalled();
  });

  it("shows a failed load of teammate accounts with a retry", async () => {
    const { api, user } = await open([owner, alex]);
    api.teammateAccounts.mockRejectedValueOnce(new Error("Server unreachable"));
    await user.press(screen.getByLabelText("User Alex"));
    expect(await screen.findByRole("heading", { name: "Teammate accounts here" })).toBeOnTheScreen();
    expect(screen.getByRole("alert")).toHaveTextContent("Couldn't load teammate accounts. Server unreachable");
    await user.press(screen.getByRole("button", { name: "Try again" }));
    expect(api.teammateAccounts).toHaveBeenCalledTimes(2);
    await waitFor(() => expect(screen.queryByText("Teammate accounts here")).toBeNull());
  });

  it("shows no teammate accounts section when teammates have none here", async () => {
    const { user } = await open([owner, alex]);
    await user.press(screen.getByLabelText("User Alex"));
    expect(await screen.findByText(/^Scout/)).toBeOnTheScreen();
    expect(screen.queryByText("Teammate accounts here")).toBeNull();
  });

  it("shows a failed load with a retry, and still offers sign out", async () => {
    const { api, user } = await open([owner, alex]);
    api.userSessions.mockRejectedValueOnce(new Error("Server unreachable"));
    api.userBots.mockRejectedValueOnce(new Error("Server unreachable"));
    await user.press(screen.getByLabelText("User Alex"));
    expect(await screen.findByText("Couldn't load sessions. Server unreachable")).toBeOnTheScreen();
    expect(screen.getByText("Couldn't load Bot access. Server unreachable")).toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Sign Alex out everywhere" })).toBeOnTheScreen();
    await user.press(screen.getAllByRole("button", { name: "Try again" })[0]);
    expect(await screen.findByText(/^Scout/)).toBeOnTheScreen();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows skeletons while a user's sessions and Bot access load", async () => {
    const { api, user } = await open([owner, alex]);
    let sessions: (v: unknown) => void = () => {};
    api.userSessions.mockImplementationOnce(() => new Promise((r) => (sessions = r as typeof sessions)));
    api.userBots.mockImplementationOnce(() => new Promise(() => {}));
    await user.press(screen.getByLabelText("User Alex"));
    expect(screen.getByRole("progressbar", { name: "Loading Alex's sessions" })).toBeOnTheScreen();
    expect(screen.getByRole("progressbar", { name: "Loading Alex's Bot access" })).toBeOnTheScreen();
    await act(async () => sessions([]));
    expect(screen.queryByRole("progressbar", { name: "Loading Alex's sessions" })).toBeNull();
    expect(screen.getByText("Not signed in anywhere.")).toBeOnTheScreen();
  });

  it("names a user's section headings and actions for screen readers", async () => {
    const { user } = await open([owner, { ...alex, mfa: { enabled: true, enabledAt: 1 } }]);
    await user.press(screen.getByLabelText("User Alex"));
    await screen.findByText(/^Scout/);
    expect(screen.getByLabelText("User Alex")).toBeSelected();
    expect(screen.getByLabelText("User Owner")).not.toBeSelected();
    for (const h of ["Alex", "Role", "Status", "Sign-in code", "Sessions", "Two-factor authentication", "Single sign-on", "Bot access"]) {
      expect(screen.getByRole("heading", { name: h })).toBeOnTheScreen();
    }
    expect(screen.getByRole("button", { name: "Disable Alex" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "New sign-in code for Alex" })).toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Reset Alex's two-factor authentication" })).toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Unlink GitHub" })).toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Link GitHub account" })).toBeDisabled();
  });

  it("shows an action that failed in plain words", async () => {
    const { api, user } = await open([owner, alex]);
    api.patchUser.mockRejectedValueOnce(new ApiError("HTTP 500", 500));
    await user.press(screen.getByLabelText("User Alex"));
    await user.press(screen.getByRole("radio", { name: "Admin" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The server had a problem. Try again in a moment.");
  });

  it("links an SSO account by its id at the provider", async () => {
    const { api, user } = await open([owner, alex]);
    await user.press(screen.getByLabelText("User Alex"));
    await user.type(await screen.findByLabelText("Subject"), "4242");
    await user.press(screen.getByText("Link"));
    expect(api.linkIdentity).toHaveBeenCalledWith("u1", { provider: "github", subject: "4242", tenant: undefined });
  });

  it("links with the first provider when providers arrive after the user opens", async () => {
    let arrive: (p: unknown) => void = () => {};
    jest.mocked(fetchSsoProviders).mockImplementationOnce(() => new Promise((r) => (arrive = r as typeof arrive)));
    const { api, user } = await open([owner, alex]);
    await user.press(screen.getByLabelText("User Alex"));
    await act(async () => arrive([{ id: "work", label: "Work", type: "entra" }]));
    await user.type(await screen.findByLabelText("Subject"), "oid-1");
    expect(screen.getByLabelText("Tenant")).toBeOnTheScreen();
    await user.press(screen.getByText("Link"));
    expect(api.linkIdentity).toHaveBeenCalledWith("u1", { provider: "work", subject: "oid-1", tenant: undefined });
  });

  it("sends a tenant only to Entra, even after switching away from it", async () => {
    jest.mocked(fetchSsoProviders).mockResolvedValueOnce([
      { id: "work", label: "Work", type: "entra" },
      { id: "github", label: "GitHub", type: "github" },
    ]);
    const { api, user } = await open([owner, alex]);
    await user.press(screen.getByLabelText("User Alex"));
    await user.type(await screen.findByLabelText("Tenant"), "tid-1");
    await user.press(screen.getByRole("radio", { name: "GitHub" }));
    await user.type(screen.getByLabelText("Subject"), "4242");
    await user.press(screen.getByText("Link"));
    expect(api.linkIdentity).toHaveBeenCalledWith("u1", { provider: "github", subject: "4242", tenant: undefined });
  });

  it("shows SAML links by their provider and links one by its NameID", async () => {
    jest.mocked(fetchSsoProviders).mockResolvedValueOnce([{ id: "adfs", label: "Contoso", type: "saml" }]);
    const ada: AdminUser = {
      ...alex,
      identities: [{ id: "i9", provider: "adfs", idp: "saml", subject: "g-94f0-persistent", email: "alex@example.com", createdAt: 1, lastLoginAt: Date.now() }],
      lastLogin: { at: Date.now(), authMethod: "sso", idpProvider: "adfs", idp: "saml" },
    };
    const { api, user } = await open([owner, ada]);
    const row = within(screen.getByLabelText("User Alex"));
    expect(await row.findByText("Contoso")).toBeOnTheScreen();
    expect(row.getByText("with SSO (Contoso)")).toBeOnTheScreen();
    await user.press(screen.getByLabelText("User Alex"));
    expect(await screen.findByText(/^Contoso · g-94f0-persistent \(alex@example\.com\)/)).toBeOnTheScreen();
    expect(screen.queryByLabelText("Tenant")).toBeNull();
    await user.type(screen.getByPlaceholderText("NameID at the SAML IdP"), "G-1234-persistent");
    await user.press(screen.getByText("Link"));
    expect(api.linkIdentity).toHaveBeenCalledWith("u1", { provider: "adfs", subject: "G-1234-persistent", tenant: undefined });
  });

  it("gives and takes away a custom role, and shows what they can do (ADR 0132)", async () => {
    const support: CustomRole = {
      id: "r1",
      name: "Support",
      description: "",
      base: "readonly",
      builtIn: false,
      permissions: ["users.manage"],
      unknown: [],
      effective: [],
      users: 0,
      teamMembers: 0,
      createdAt: 1,
      createdBy: null,
      updatedAt: 1,
    };
    const { api, user } = await open([owner, { ...alex, permissions: ["account", "read", "review", "write", "approve"] }], [], [support]);
    await user.press(screen.getByLabelText("User Alex"));
    expect(await screen.findByText("Can do: account, read, review, write, approve")).toBeOnTheScreen();
    await user.press(screen.getByRole("radio", { name: "Support" }));
    await waitFor(() => expect(api.assignRole).toHaveBeenCalledWith("r1", "u1"));
    expect(await within(screen.getByLabelText("User Alex")).findByText("Support")).toBeOnTheScreen();
    expect(within(screen.getByLabelText("User Alex")).getByText("Read-only")).toBeOnTheScreen();
    await user.press(screen.getByRole("radio", { name: "Read-only" }));
    await waitFor(() => expect(api.patchUser).toHaveBeenCalledWith("u1", { role: "readonly" }));
    await waitFor(() => expect(within(screen.getByLabelText("User Alex")).queryByText("Support")).toBeNull());
    await user.press(screen.getByRole("radio", { name: "Support" }));
    await waitFor(() => expect(api.assignRole).toHaveBeenCalledTimes(2));
    expect(await within(screen.getByLabelText("User Alex")).findByText("Support")).toBeOnTheScreen();
    await user.press(screen.getByRole("radio", { name: "None" }));
    await waitFor(() => expect(api.unassignRole).toHaveBeenCalledWith("r1", "u1"));

    // The owner keeps admin: no custom role for it.
    await user.press(screen.getByLabelText("User Owner"));
    await act(async () => {});
    await user.press(screen.getByRole("radio", { name: "Support" }));
    expect(api.assignRole).toHaveBeenCalledTimes(2);
  });

  it("won't let you change your own or the owner's role or status", async () => {
    const { api, user } = await open([owner, alex]);
    await user.press(screen.getByLabelText("User Owner"));
    await act(async () => {});
    await user.press(screen.getByRole("radio", { name: "Member" }));
    await user.press(screen.getByText("Disable"));
    expect(api.patchUser).not.toHaveBeenCalled();
    expect(screen.getByText(/way back in/)).toBeOnTheScreen();
  });

  it("approves a request into a user and shows their code once", async () => {
    const { api, user } = await open([owner, alex], [ada]);
    const row = within(await screen.findByLabelText("Request from Ada Lovelace"));
    expect(row.getByText("ada@example.com")).toBeOnTheScreen();
    expect(screen.getByText("Requests · 1")).toBeOnTheScreen();
    await user.press(screen.getByLabelText("Request from Ada Lovelace"));
    expect(screen.getByText(/prefers GitHub/)).toBeOnTheScreen();
    expect(screen.getByRole("radio", { name: "3 days", checked: true })).toBeOnTheScreen();
    await user.press(screen.getByRole("radio", { name: "Read-only" }));
    await user.press(screen.getByText("Approve"));

    expect(api.approveSignup).toHaveBeenCalledWith("su1", { role: "readonly", ttlMinutes: 3 * 24 * 60 });
    const reveal = within(await screen.findByTestId("code-reveal"));
    expect(reveal.getByTestId("code-value")).toHaveTextContent(CODE);
    expect(screen.getByText(/link their GitHub account/)).toBeOnTheScreen();
    expect(screen.queryByText(/^Scout/)).not.toBeOnTheScreen();

    await user.press(reveal.getByText("Done"));
    expect(screen.queryByText(CODE)).not.toBeOnTheScreen();
    expect(screen.queryByTestId("signup-requests")).not.toBeOnTheScreen();
    expect(await screen.findByLabelText("User Ada Lovelace")).toBeOnTheScreen();
    expect(await screen.findByText(/^Scout/)).toBeOnTheScreen();
  });

  it("keeps the code when Back or Cancel is tried while a request is still being made", async () => {
    const { api, user } = await open([owner, alex], [ada]);
    const slow = <T,>(real: () => Promise<T>) => {
      let go: () => void = () => {};
      const gate = new Promise<void>((r) => (go = r));
      return { run: () => gate.then(real), go: () => go() };
    };

    const approve = slow(() => api.approveSignup.getMockImplementation()!("su1", { role: "member", ttlMinutes: 3 * 24 * 60 }));
    api.approveSignup.mockImplementationOnce(approve.run);
    await user.press(await screen.findByLabelText("Request from Ada Lovelace"));
    await user.press(screen.getByText("Approve"));
    await act(async () => screen.getByTestId("signup-modal").props.onRequestClose());
    await user.press(screen.getByText("Cancel"));
    await act(async () => approve.go());
    expect(within(await screen.findByTestId("code-reveal")).getByTestId("code-value")).toHaveTextContent(CODE);
    await user.press(screen.getByText("Done"));

    const code = slow(async () => ({ code: CODE, expiresAt: Date.now() + 3600_000 }));
    api.createLoginCode.mockImplementationOnce(code.run);
    await user.press(screen.getByText("Add user"));
    await user.type(screen.getByLabelText("Email"), "sam@example.com");
    await user.press(screen.getAllByText("Add user").at(-1)!);
    await act(async () => screen.getByTestId("invite-modal").props.onRequestClose());
    await user.press(screen.getByText("Cancel"));
    await act(async () => code.go());
    expect(within(await screen.findByTestId("code-reveal")).getByTestId("code-value")).toHaveTextContent(CODE);
  });

  it("rejects a request with a reason, after asking", async () => {
    const { api, user } = await open([owner, alex], [ada]);
    await user.press(await screen.findByLabelText("Request from Ada Lovelace"));
    await user.type(screen.getByLabelText("Reason"), "Not a customer");
    await user.press(screen.getByText("Reject"));
    expect(mockConfirm).toHaveBeenCalled();
    expect(api.rejectSignup).toHaveBeenCalledWith("su1", "Not a customer");
    expect(api.approveSignup).not.toHaveBeenCalled();
    await act(async () => {});
    expect(screen.queryByTestId("signup-requests")).not.toBeOnTheScreen();
  });

  it("won't approve a request whose email is a user's already", async () => {
    const { user } = await open([owner, alex], [{ ...ada, existingUser: true }]);
    expect(await screen.findByText("Has an account")).toBeOnTheScreen();
    await user.press(screen.getByLabelText("Request from Ada Lovelace"));
    expect(screen.getByText(/exists already/)).toBeOnTheScreen();
    expect(screen.queryByText("Approve")).toBeNull();
  });

  it("shows no requests on a server from before sign-ups", async () => {
    const api = fakeApi([owner, alex], [ada]);
    api.signups.mockRejectedValueOnce(new ApiError("Not found", 404));
    await render(<UsersAdmin api={api as unknown as SuperBotApi} meId="operator" onBack={jest.fn()} />);
    await screen.findByLabelText("User Alex");
    expect(screen.queryByTestId("signup-requests")).toBeNull();
    expect(screen.queryByText("Not found")).toBeNull();
  });

  it("shows a skeleton while people load, then a retry when they don't", async () => {
    const api = fakeApi([owner, alex]);
    let fail: (e: Error) => void = () => {};
    api.users.mockImplementationOnce(() => new Promise((_, reject) => (fail = reject)));
    await render(<UsersAdmin api={api as unknown as SuperBotApi} meId="operator" onBack={jest.fn()} />);
    expect(screen.getByRole("progressbar", { name: "Loading users" })).toBeOnTheScreen();
    await act(async () => fail(new TypeError("Failed to fetch")));
    expect(screen.queryByRole("progressbar", { name: "Loading users" })).toBeNull();
    expect(screen.getByRole("alert")).toHaveTextContent("Couldn't load users. Can't reach the server. Check your connection and try again.");
    await userEvent.setup().press(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByLabelText("User Alex")).toBeOnTheScreen();
    expect(api.users).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("says when there are no users yet", async () => {
    const api = fakeApi([]);
    await render(<UsersAdmin api={api as unknown as SuperBotApi} meId="operator" onBack={jest.fn()} />);
    expect(await screen.findByRole("heading", { name: "No users yet" })).toBeOnTheScreen();
  });

  it("says when a search matches nobody", async () => {
    const { user } = await open([owner, alex]);
    await user.type(screen.getByLabelText("Search people"), "zzz");
    expect(screen.getByRole("heading", { name: "Nobody matches" })).toBeOnTheScreen();
    expect(screen.queryByLabelText("User Alex")).toBeNull();
  });

  it("says Adding… on the busy invite button, and shows a failed add in plain words", async () => {
    const { api, user } = await open([owner, alex]);
    let fail: (e: Error) => void = () => {};
    api.createUser.mockImplementationOnce(() => new Promise((_, reject) => (fail = reject)));
    await user.press(screen.getByText("Add user"));
    expect(screen.getByRole("heading", { name: "Add user" })).toBeOnTheScreen();
    expect(screen.getByRole("switch", { name: "Make a sign-in code" })).toBeOnTheScreen();
    await user.type(screen.getByLabelText("Email"), "sam@example.com");
    await user.press(screen.getAllByRole("button", { name: "Add user" }).at(-1)!);
    const busy = screen.getByRole("button", { name: "Adding…" });
    expect(busy).toBeDisabled();
    expect(busy).toBeBusy();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
    await act(async () => fail(new ApiError("HTTP 500", 500)));
    expect(screen.getByRole("alert")).toHaveTextContent("The server had a problem. Try again in a moment.");
    expect(screen.getAllByRole("button", { name: "Add user" }).at(-1)).not.toBeBusy();
  });

  it("says when a user was added but their code wasn't made", async () => {
    const { api, user } = await open([owner, alex]);
    api.createLoginCode.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await user.press(screen.getByText("Add user"));
    await user.type(screen.getByLabelText("Email"), "sam@example.com");
    await user.type(screen.getByLabelText("Name"), "Sam");
    await user.press(screen.getAllByRole("button", { name: "Add user" }).at(-1)!);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Sam was added, but no code was made: Can't reach the server. Check your connection and try again. Make one from their page.",
    );
  });

  it("says Approving… on the busy approve button", async () => {
    const { api, user } = await open([owner, alex], [ada]);
    let fail: (e: Error) => void = () => {};
    api.approveSignup.mockImplementationOnce(() => new Promise((_, reject) => (fail = reject)));
    await user.press(await screen.findByLabelText("Request from Ada Lovelace"));
    expect(screen.getByRole("heading", { name: "Request for access" })).toBeOnTheScreen();
    expect(screen.getByRole("heading", { name: "Ada Lovelace" })).toBeOnTheScreen();
    await user.press(screen.getByRole("button", { name: "Approve" }));
    const busy = screen.getByRole("button", { name: "Approving…" });
    expect(busy).toBeDisabled();
    expect(busy).toBeBusy();
    expect(screen.getByRole("button", { name: "Reject" })).not.toBeBusy();
    await act(async () => fail(new ApiError("That request was already handled.", 409)));
    expect(screen.getByRole("alert")).toHaveTextContent("That request was already handled.");
    expect(screen.getByRole("button", { name: "Approve" })).toBeEnabled();
  });

  it("shows requests that didn't load with a retry", async () => {
    const api = fakeApi([owner, alex], [ada]);
    api.signups.mockRejectedValueOnce(new ApiError("HTTP 500", 500));
    await render(<UsersAdmin api={api as unknown as SuperBotApi} meId="operator" onBack={jest.fn()} />);
    await screen.findByLabelText("User Alex");
    expect(screen.getByRole("heading", { name: "Requests" })).toBeOnTheScreen();
    expect(screen.getByRole("alert")).toHaveTextContent("Couldn't load requests. The server had a problem. Try again in a moment.");
    await userEvent.setup().press(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByLabelText("Request from Ada Lovelace")).toBeOnTheScreen();
    expect(screen.getByRole("heading", { name: "Requests · 1" })).toBeOnTheScreen();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("lists accounts waiting for approval under Pending, and approves and rejects them", async () => {
    const grace: AdminUser = { ...alex, id: "u7", name: "Grace", email: "grace@example.com", status: "disabled", identities: [], pendingCodes: null, pendingApproval: true, emailVerified: true };
    const bo: AdminUser = { ...grace, id: "u8", name: "Bo", email: "bo@example.com" };
    const { api, user } = await open([owner, alex, grace, bo]);
    expect(within(screen.getByLabelText("User Grace")).getByText("Waiting for approval")).toBeOnTheScreen();
    await user.press(screen.getByRole("radio", { name: "Pending (2)" }));
    expect(screen.queryByLabelText("User Alex")).toBeNull();
    expect(screen.queryByRole("heading", { name: /Requests/ })).toBeNull();

    await user.press(within(screen.getByLabelText("Approve or reject Grace")).getByRole("button", { name: "Approve" }));
    expect(api.patchUser).toHaveBeenCalledWith("u7", { status: "active" });
    await waitFor(() => expect(screen.getByRole("radio", { name: "Pending (1)" })).toBeOnTheScreen());

    await user.press(within(screen.getByLabelText("Approve or reject Bo")).getByRole("button", { name: "Reject" }));
    expect(mockConfirm).toHaveBeenCalledWith("Reject Bo's account?", expect.stringContaining("erased"), "Reject");
    expect(api.rejectPending).toHaveBeenCalledWith("u8");
    expect(await screen.findByText("Nobody is waiting")).toBeOnTheScreen();
  });

  it("reloads instead of erasing when someone else approved the account first", async () => {
    const grace: AdminUser = { ...alex, id: "u7", name: "Grace", email: "grace@example.com", status: "disabled", identities: [], pendingCodes: null, pendingApproval: true, emailVerified: true };
    const { api, user } = await open([owner, alex, grace]);
    await user.press(screen.getByRole("radio", { name: "Pending (1)" }));
    await api.patchUser("u7", { status: "active" });
    api.rejectPending.mockRejectedValueOnce(new ApiError("This account isn't waiting for approval any more.", 409));
    await user.press(within(screen.getByLabelText("Approve or reject Grace")).getByRole("button", { name: "Reject" }));
    expect(await screen.findByText("Nobody is waiting")).toBeOnTheScreen();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("opens on Pending when asked, and hides the filter when nobody waits", async () => {
    const api = fakeApi([owner, alex]);
    await render(<UsersAdmin api={api as unknown as SuperBotApi} meId="operator" onBack={jest.fn()} initialFilter="pending" />);
    expect(await screen.findByText("Nobody is waiting")).toBeOnTheScreen();
    await userEvent.setup().press(screen.getByRole("radio", { name: "Everyone" }));
    expect(await screen.findByLabelText("User Alex")).toBeOnTheScreen();
    expect(screen.queryByRole("radio", { name: /Pending/ })).toBeNull();
  });

  it("searches by name, email, role, and provider", () => {
    expect(matchesUser(alex, "GITHUB")).toBe(true);
    expect(matchesUser(alex, "alex@")).toBe(true);
    expect(matchesUser(alex, "admin")).toBe(false);
    expect(matchesUser(owner, "")).toBe(true);
  });
});
