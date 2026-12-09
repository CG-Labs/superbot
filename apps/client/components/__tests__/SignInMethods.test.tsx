import React from "react";
import { render, screen, userEvent, within } from "@testing-library/react-native";
import { SignInMethodsCard, type SignInMethodsApi } from "../SignInMethods";
import { ApiError } from "../../src/api";
import { confirmAsync } from "../../src/dialogs";
import { primeSso, SSO_ERRORS } from "../../src/sso";
import type { AuthMe, MyIdentities } from "../../src/types";

jest.setTimeout(20_000);
jest.mock("../../src/dialogs", () => ({ confirmAsync: jest.fn(async () => true) }));
jest.mock("expo-web-browser", () => ({ openAuthSessionAsync: jest.fn(), maybeCompleteAuthSession: jest.fn() }));
jest.mock("../../src/sso", () => ({ ...jest.requireActual("../../src/sso"), primeSso: jest.fn(async () => {}) }));

const google = { id: "g1", provider: "google", label: "Google", email: "ada@example.com", createdAt: 1, lastLoginAt: null };
const providers = [
  { id: "google", label: "Google", type: "google" },
  { id: "github", label: "GitHub", type: "github" },
];

function fakeApi(over: { me?: AuthMe; ids?: MyIdentities } = {}): jest.Mocked<SignInMethodsApi> {
  let me: AuthMe = over.me ?? { user: { id: "u1", email: "ada@example.com", name: "Ada", role: "member" }, role: "member", password: { set: true, setAt: Date.now() }, emailVerified: true };
  let ids: MyIdentities = over.ids ?? { identities: [google], providers, password: !!me.password?.set };
  return {
    baseUrl: "https://bot.example.com",
    config: { baseUrl: "https://bot.example.com", token: "sbs_x" },
    authMe: jest.fn(async () => me),
    authOptions: jest.fn(async () => ({ password: true, passwordMinLength: 12 })),
    myIdentities: jest.fn(async () => ids),
    setPassword: jest.fn(async () => {
      me = { ...me, password: { set: true, setAt: Date.now() } };
      ids = { ...ids, password: true };
      return { ok: true, email: "ada@example.com", sessionsRevoked: 2 };
    }),
    linkTicket: jest.fn(async (provider: string) => ({ ticket: "sbl_t", provider, expiresAt: Date.now() + 600_000 })),
    unlinkMyIdentity: jest.fn(async (id: string) => {
      ids = { ...ids, identities: ids.identities.filter((i) => i.id !== id) };
    }),
  } as unknown as jest.Mocked<SignInMethodsApi>;
}

beforeEach(() => jest.mocked(confirmAsync).mockClear());

describe("SignInMethodsCard", () => {
  it("lists the password, each linked provider, and Link buttons for the rest", async () => {
    await render(<SignInMethodsCard api={fakeApi()} link={jest.fn()} />);
    expect(await screen.findByTestId("password-state")).toHaveTextContent(/^Set just now\.$/);
    expect(screen.getByText("ada@example.com · Last used never")).toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Remove Google" })).not.toBeDisabled();
    expect(screen.getByRole("button", { name: "Link GitHub" })).toBeOnTheScreen();
    expect(screen.queryByRole("button", { name: "Link Google" })).toBeNull();
  });

  it("keeps the last way in: Remove is off, with why", async () => {
    const api = fakeApi({ me: { user: { id: "u1", email: "ada@example.com" }, password: { set: false } }, ids: { identities: [google], providers, password: false } });
    await render(<SignInMethodsCard api={api} link={jest.fn()} />);
    expect(await screen.findByRole("button", { name: "Remove Google" })).toBeDisabled();
    expect(screen.getByText(/This is your only way to sign in/)).toBeOnTheScreen();
    expect(screen.getByTestId("password-state")).toHaveTextContent(/^Not set\./);
  });

  it("offers no password when the server has password sign-in off, and still shows one that's set", async () => {
    const api = fakeApi();
    api.authOptions.mockResolvedValue({ password: false });
    await render(<SignInMethodsCard api={api} link={jest.fn()} />);
    expect(await screen.findByTestId("password-state")).toHaveTextContent("Set just now. This server doesn't use passwords for sign-in.");
    expect(screen.queryByRole("button", { name: "Change password" })).toBeNull();
    expect(screen.getByRole("button", { name: "Remove Google" })).toBeDisabled();

    const none = fakeApi({ me: { user: { id: "u1", email: "ada@example.com" }, password: { set: false } }, ids: { identities: [google], providers, password: false } });
    none.authOptions.mockResolvedValue({ password: false });
    await render(<SignInMethodsCard api={none} link={jest.fn()} />);
    expect(await screen.findByText("This server doesn't use passwords for sign-in.")).toBeOnTheScreen();
    expect(screen.queryByRole("button", { name: "Add a password" })).toBeNull();
  });

  it("offers a password when the server is too old to say", async () => {
    const api = fakeApi();
    api.authOptions.mockRejectedValue(new Error("HTTP 404"));
    await render(<SignInMethodsCard api={api} link={jest.fn()} />);
    expect(await screen.findByRole("button", { name: "Change password" })).toBeOnTheScreen();
  });

  it("changes the password with the current one, and says which sessions ended", async () => {
    const api = fakeApi();
    api.setPassword.mockRejectedValueOnce(new ApiError("Your current password is wrong.", 403, "wrong_password"));
    const user = userEvent.setup();
    const onChanged = jest.fn();
    await render(<SignInMethodsCard api={api} link={jest.fn()} onChanged={onChanged} />);
    await user.press(await screen.findByRole("button", { name: "Change password" }));
    await user.type(screen.getByLabelText("Current password"), "old one");
    await user.type(screen.getByLabelText("New password"), "a much longer passphrase");
    await user.press(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Your current password is wrong.");
    expect(api.setPassword).toHaveBeenLastCalledWith({ password: "a much longer passphrase", current: "old one" });

    await user.press(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText("Password changed. Signed out 2 other sessions.")).toBeOnTheScreen();
    expect(onChanged).toHaveBeenCalledTimes(1);
    expect(screen.queryByLabelText("Current password")).toBeNull();
  });

  it("asks for an email with a first password, and to sign in again when the sign-in is old", async () => {
    const api = fakeApi({ me: { user: { id: "u1", email: null }, password: { set: false } }, ids: { identities: [google], providers, password: false } });
    api.setPassword.mockRejectedValueOnce(new ApiError("Sign in again, then add your password within 10 minutes.", 403, "reauth_required"));
    const signInAgain = jest.fn();
    const user = userEvent.setup();
    await render(<SignInMethodsCard api={api} link={jest.fn()} onSignInAgain={signInAgain} />);
    await user.press(await screen.findByRole("button", { name: "Add a password" }));
    expect(screen.queryByLabelText("Current password")).toBeNull();
    await user.type(screen.getByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("New password"), "a much longer passphrase");
    await user.press(screen.getByRole("button", { name: "Add password" }));
    expect(api.setPassword).toHaveBeenCalledWith({ password: "a much longer passphrase", email: "ada@example.com" });
    await user.press(within(await screen.findByTestId("reauth")).getByRole("button", { name: "Sign in again" }));
    expect(signInAgain).toHaveBeenCalled();
  });

  it("links a provider with a fresh ticket, then lists it", async () => {
    const api = fakeApi();
    const link = jest.fn(async () => "linked" as const);
    const user = userEvent.setup();
    await render(<SignInMethodsCard api={api} link={link} />);
    api.myIdentities.mockResolvedValue({ identities: [google, { ...google, id: "g2", provider: "github", label: "GitHub" }], providers, password: true });
    await user.press(await screen.findByRole("button", { name: "Link GitHub" }));
    expect(api.linkTicket).toHaveBeenCalledWith("github");
    expect(link).toHaveBeenCalledWith("github", "sbl_t");
    expect(await screen.findByText("GitHub linked. You can sign in with it now.")).toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Remove GitHub" })).toBeOnTheScreen();
  });

  it("on web, gets the ticket first and opens the provider from a second click, so the popup isn't blocked", async () => {
    const api = fakeApi();
    const link = jest.fn(async () => "linked" as const);
    const user = userEvent.setup();
    await render(<SignInMethodsCard api={api} link={link} twoStep />);
    await user.press(await screen.findByRole("button", { name: "Link GitHub" }));
    expect(api.linkTicket).toHaveBeenCalledWith("github");
    expect(primeSso).toHaveBeenCalled();
    expect(link).not.toHaveBeenCalled();
    await user.press(within(screen.getByTestId("link-continue")).getByRole("button", { name: "Continue to GitHub" }));
    expect(link).toHaveBeenCalledWith("github", "sbl_t");
    expect(await screen.findByText("GitHub linked. You can sign in with it now.")).toBeOnTheScreen();
    expect(screen.queryByTestId("link-continue")).toBeNull();
  });

  it("asks to sign in again for a link, and says when the account is someone else's", async () => {
    const api = fakeApi();
    api.linkTicket.mockRejectedValueOnce(new ApiError("Sign in again, then link it within 10 minutes.", 403, "reauth_required"));
    const link = jest.fn(async () => {
      throw new Error(SSO_ERRORS.sso_identity_taken);
    });
    const user = userEvent.setup();
    await render(<SignInMethodsCard api={api} link={link} onSignInAgain={jest.fn()} />);
    await user.press(await screen.findByRole("button", { name: "Link GitHub" }));
    expect(await screen.findByTestId("reauth")).toBeOnTheScreen();
    expect(link).not.toHaveBeenCalled();

    await user.press(screen.getByRole("button", { name: "Link GitHub" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("That account is already linked to someone else.");
    expect(screen.queryByTestId("reauth")).toBeNull();
  });

  it("removes a provider after asking", async () => {
    const api = fakeApi();
    const user = userEvent.setup();
    await render(<SignInMethodsCard api={api} link={jest.fn()} />);
    await user.press(await screen.findByRole("button", { name: "Remove Google" }));
    expect(confirmAsync).toHaveBeenCalledWith("Remove Google?", expect.any(String), "Remove");
    expect(api.unlinkMyIdentity).toHaveBeenCalledWith("g1");
    expect(await screen.findByText("Google removed.")).toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Link Google" })).toBeOnTheScreen();
  });

  it("says why a removal was refused", async () => {
    const api = fakeApi();
    api.unlinkMyIdentity.mockRejectedValueOnce(new ApiError("This is your only way to sign in. Add a password or another method first.", 409));
    const user = userEvent.setup();
    await render(<SignInMethodsCard api={api} link={jest.fn()} />);
    await user.press(await screen.findByRole("button", { name: "Remove Google" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/^This is your only way to sign in./);
  });
});
