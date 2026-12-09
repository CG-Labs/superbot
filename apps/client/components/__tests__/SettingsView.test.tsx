import React from "react";
import { act, render, screen, userEvent, within } from "@testing-library/react-native";
import { AppLockProvider, type LockStore } from "../AppLock";
import { SettingsView, type SettingsApi } from "../SettingsView";
import { AUTH_FACE, type DeviceProbe } from "../../src/appLock";

jest.setTimeout(20_000);

jest.mock("../../src/SuperBotContext", () => ({ useSuperBot: () => ({ api: {}, logout: jest.fn() }) }));
jest.mock("expo-local-authentication", () => ({}));
jest.mock("expo-web-browser", () => ({ openAuthSessionAsync: jest.fn(), maybeCompleteAuthSession: jest.fn() }));

const PROBE: DeviceProbe = { hardware: true, enrolled: true, types: [AUTH_FACE], level: 3 };

function fakeStore(): LockStore {
  let value: string | null = null;
  return {
    get: jest.fn(async () => value),
    set: jest.fn(async (v: string) => {
      value = v;
    }),
    clear: jest.fn(async () => {
      value = null;
    }),
  };
}

describe("SettingsView", () => {
  it("titles its sections and shows a skeleton while it checks the device", async () => {
    let probed: (p: DeviceProbe) => void = () => {};
    const auth = { probe: jest.fn(() => new Promise<DeviceProbe>((r) => (probed = r))), authenticate: jest.fn(async () => ({ success: true as const })) };
    await render(
      <AppLockProvider auth={auth} store={fakeStore()} os="ios">
        <SettingsView onBack={jest.fn()} />
      </AppLockProvider>,
    );
    expect(screen.getAllByRole("heading").map((h) => h.props.children).filter((c) => typeof c === "string")).toEqual(["Security", "App lock", "Appearance", "Appearance"]);
    expect(screen.getByRole("heading", { name: "App lock" })).toBeOnTheScreen();
    expect(screen.getByRole("progressbar", { name: "Loading App lock" })).toBeOnTheScreen();
    await act(async () => probed(PROBE));
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.getByText(/Ask for Face ID or your device passcode/)).toBeOnTheScreen();
    expect(screen.queryByRole("heading", { name: "Account" })).toBeNull();
  });

  it("says why App lock couldn't be saved, without a retry", async () => {
    const auth = { probe: jest.fn(async () => PROBE), authenticate: jest.fn(async () => ({ success: true as const })) };
    const store = fakeStore();
    (store.set as jest.Mock).mockRejectedValueOnce(new Error("Keychain unavailable"));
    const user = userEvent.setup();
    await render(
      <AppLockProvider auth={auth} store={store} os="ios">
        <SettingsView onBack={jest.fn()} />
      </AppLockProvider>,
    );
    await user.press(within(await screen.findByLabelText("App lock on or off")).getByRole("radio", { name: "On" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Keychain unavailable");
    expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
  });

  it("shows every section for a signed-in server, with the account's details", async () => {
    const auth = { probe: jest.fn(async () => PROBE), authenticate: jest.fn(async () => ({ success: true as const })) };
    const never = () => new Promise<never>(() => {});
    const api = {
      baseUrl: "https://bot.example.com",
      config: { baseUrl: "https://bot.example.com", token: "sbs_x" },
      authMe: jest.fn(async () => ({ user: { id: "u1", name: "Ada Lovelace", email: "ada@example.com", role: "member" as const }, role: "member" as const, password: { set: true }, emailVerified: false })),
      authOptions: jest.fn(async () => ({ password: true })),
      myIdentities: jest.fn(async () => ({ identities: [], providers: [], password: true })),
      mySessions: jest.fn(async () => []),
      mfaStatus: jest.fn(never),
      pushDevice: jest.fn(never),
      myResidency: jest.fn(never),
      myRoleRequests: jest.fn(never),
    } as unknown as SettingsApi;
    const onSignOut = jest.fn();
    const user = userEvent.setup();
    await render(
      <AppLockProvider auth={auth} store={fakeStore()} os="ios">
        <SettingsView onBack={jest.fn()} api={api} onSignOut={onSignOut} />
      </AppLockProvider>,
    );
    const sections = ["Account", "Sign-in methods", "Devices", "Security", "Notifications", "Data and privacy", "Appearance"];
    for (const name of sections) expect(screen.getAllByRole("heading", { name }).length).toBeGreaterThan(0);
    expect(await screen.findByText("Ada Lovelace")).toBeOnTheScreen();
    expect(screen.getByText("Not verified")).toBeOnTheScreen();
    expect(screen.getByText("Member")).toBeOnTheScreen();
    await user.press(screen.getByRole("button", { name: "Sign out" }));
    expect(onSignOut).toHaveBeenCalled();
  });

  it("refreshes the account and devices after a new password", async () => {
    const auth = { probe: jest.fn(async () => PROBE), authenticate: jest.fn(async () => ({ success: true as const })) };
    const never = () => new Promise<never>(() => {});
    let email: string | null = null;
    const api = {
      baseUrl: "https://bot.example.com",
      config: { baseUrl: "https://bot.example.com", token: "sbs_x" },
      authMe: jest.fn(async () => ({ user: { id: "u1", name: "Ada", email, role: "member" as const }, role: "member" as const, password: { set: !!email } })),
      authOptions: jest.fn(async () => ({ password: true })),
      myIdentities: jest.fn(async () => ({ identities: [], providers: [], password: !!email })),
      setPassword: jest.fn(async (b: { email?: string }) => {
        email = b.email ?? email;
        return { ok: true, email, sessionsRevoked: 1 };
      }),
      mySessions: jest.fn(async () => []),
      mfaStatus: jest.fn(never),
      pushDevice: jest.fn(never),
      myResidency: jest.fn(never),
      myRoleRequests: jest.fn(never),
    } as unknown as SettingsApi;
    const user = userEvent.setup();
    await render(
      <AppLockProvider auth={auth} store={fakeStore()} os="ios">
        <SettingsView onBack={jest.fn()} api={api} admin />
      </AppLockProvider>,
    );
    await user.press(await screen.findByRole("button", { name: "Add a password" }));
    await user.type(screen.getByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("New password"), "a much longer passphrase");
    await user.press(screen.getByRole("button", { name: "Add password" }));
    expect(await within(screen.getByLabelText("Account")).findByText("ada@example.com")).toBeOnTheScreen();
    expect(jest.mocked(api.mySessions)).toHaveBeenCalledTimes(2);
  });

  it("starts the cards over when the signed-in server changes", async () => {
    const auth = { probe: jest.fn(async () => PROBE), authenticate: jest.fn(async () => ({ success: true as const })) };
    const never = () => new Promise<never>(() => {});
    const server = (baseUrl: string) =>
      ({
        baseUrl,
        config: { baseUrl, token: "sbs_x" },
        authMe: jest.fn(async () => ({ user: { id: "u1", name: "Ada", email: null, role: "member" as const }, role: "member" as const, password: { set: false } })),
        authOptions: jest.fn(async () => ({ password: true })),
        myIdentities: jest.fn(async () => ({ identities: [], providers: [], password: false })),
        setPassword: jest.fn(async () => ({ ok: true })),
        mySessions: jest.fn(async () => []),
        mfaStatus: jest.fn(never),
        pushDevice: jest.fn(never),
        myResidency: jest.fn(never),
        myRoleRequests: jest.fn(never),
      }) as unknown as SettingsApi;
    const [a, b] = [server("https://a.example.com"), server("https://b.example.com")];
    const user = userEvent.setup();
    const view = (api: SettingsApi) => (
      <AppLockProvider auth={auth} store={fakeStore()} os="ios">
        <SettingsView onBack={jest.fn()} api={api} admin />
      </AppLockProvider>
    );
    await render(view(a));
    await user.press(await screen.findByRole("button", { name: "Add a password" }));
    await user.type(screen.getByLabelText("New password"), "a much longer passphrase");
    await screen.rerender(view(b));
    expect(await screen.findByRole("button", { name: "Add a password" })).toBeOnTheScreen();
    expect(screen.queryByLabelText("New password")).toBeNull();
    expect(jest.mocked(b.myIdentities)).toHaveBeenCalled();
    expect(jest.mocked(b.setPassword)).not.toHaveBeenCalled();
  });

  it("shows admins the server's sign-in, and nobody else", async () => {
    const auth = { probe: jest.fn(async () => PROBE), authenticate: jest.fn(async () => ({ success: true as const })) };
    const signIn = {
      signInSettings: jest.fn(async () => ({ providers: [], signup: { policy: "off" as const, role: "member" as const, domains: [] }, password: true, email: true, pending: 0 })),
      setProviderHidden: jest.fn(),
    };
    const { rerender } = await render(
      <AppLockProvider auth={auth} store={fakeStore()} os="ios">
        <SettingsView onBack={jest.fn()} signIn={signIn} />
      </AppLockProvider>,
    );
    expect(screen.queryByRole("heading", { name: "Server" })).toBeNull();
    await rerender(
      <AppLockProvider auth={auth} store={fakeStore()} os="ios">
        <SettingsView onBack={jest.fn()} signIn={signIn} admin />
      </AppLockProvider>,
    );
    expect(screen.getByRole("heading", { name: "Server" })).toBeOnTheScreen();
    expect(await screen.findByText("Off: only admins add people.")).toBeOnTheScreen();
  });
});
