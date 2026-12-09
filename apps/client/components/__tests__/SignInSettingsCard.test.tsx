import React from "react";
import { act, fireEvent, render, screen, userEvent, within } from "@testing-library/react-native";
import { SignInSettingsCard, signupLabel } from "../SignInSettingsCard";
import { ApiError } from "../../src/api";
import type { SignInProvider, SignInSettings } from "../../src/types";

const google: SignInProvider = { id: "google", label: "Google", type: "google", on: true, hidden: false, missing: [], redirectUri: "https://bot.example.com/api/auth/sso/google/callback" };
const github: SignInProvider = { id: "github", label: "GitHub", type: "github", on: false, hidden: false, missing: ["SSO_GITHUB_CLIENT_ID", "SSO_GITHUB_CLIENT_SECRET"], redirectUri: "https://bot.example.com/api/auth/sso/github/callback" };

function view(over: Partial<SignInSettings> = {}): SignInSettings {
  return { providers: [google, github], signup: { policy: "approval", role: "member", domains: [] }, password: true, email: false, pending: 2, ...over };
}

function fakeApi(v: SignInSettings = view()) {
  return {
    signInSettings: jest.fn(async () => v),
    setProviderHidden: jest.fn(async (id: string, hidden: boolean) => ({ ...v.providers.find((p) => p.id === id)!, hidden })),
  };
}

describe("SignInSettingsCard (ADR 0353)", () => {
  it("shows each provider, what it lacks, its redirect URI, and the sign-up policy", async () => {
    const onOpenPending = jest.fn();
    await render(<SignInSettingsCard api={fakeApi()} onOpenPending={onOpenPending} />);
    const g = within(await screen.findByLabelText("Google sign-in"));
    expect(g.getByText("On")).toBeOnTheScreen();
    expect(g.getByText(google.redirectUri!)).toBeOnTheScreen();
    expect(g.getByLabelText("Show Google on the sign-in screen")).toBeOnTheScreen();
    const gh = within(screen.getByLabelText("GitHub sign-in"));
    expect(gh.getByText("Off")).toBeOnTheScreen();
    expect(gh.getByText("Set SSO_GITHUB_CLIENT_ID, SSO_GITHUB_CLIENT_SECRET.")).toBeOnTheScreen();
    expect(gh.queryByLabelText("Show GitHub on the sign-in screen")).toBeNull();
    expect(screen.getByText("Anyone can make an account; an admin turns it on.")).toBeOnTheScreen();
    expect(screen.getByText(/ACCOUNT_SIGNUP \(off, approval, domains or open\)/)).toBeOnTheScreen();
    expect(screen.getByText(/Email is off: set SMTP_HOST/)).toBeOnTheScreen();
    expect(screen.getByText("2 accounts wait for approval.")).toBeOnTheScreen();
    await userEvent.setup().press(screen.getByRole("button", { name: "Review" }));
    expect(onOpenPending).toHaveBeenCalled();
  });

  it("hides a provider from the sign-in screen", async () => {
    const api = fakeApi();
    await render(<SignInSettingsCard api={api} />);
    const toggle = await screen.findByRole("switch", { name: "Show Google on the sign-in screen" });
    await act(async () => fireEvent(toggle, "valueChange", false));
    expect(api.setProviderHidden).toHaveBeenCalledWith("google", true);
    expect(within(screen.getByLabelText("Google sign-in")).getByText("Hidden")).toBeOnTheScreen();
  });

  it("keeps a switch locked until its own save finishes, even when another provider's finishes first", async () => {
    const microsoft: SignInProvider = { ...google, id: "microsoft", label: "Microsoft", type: "microsoft" };
    const api = fakeApi(view({ providers: [google, microsoft] }));
    let finishGoogle!: (p: SignInProvider) => void;
    api.setProviderHidden.mockImplementationOnce(() => new Promise<SignInProvider>((r) => (finishGoogle = r)));
    await render(<SignInSettingsCard api={api} />);
    const g = await screen.findByRole("switch", { name: "Show Google on the sign-in screen" });
    await act(async () => fireEvent(g, "valueChange", false));
    await act(async () => fireEvent(screen.getByRole("switch", { name: "Show Microsoft on the sign-in screen" }), "valueChange", false));
    expect(within(screen.getByLabelText("Microsoft sign-in")).getByText("Hidden")).toBeOnTheScreen();
    expect(screen.getByRole("switch", { name: "Show Google on the sign-in screen" })).toHaveProp("disabled", true);
    await act(async () => finishGoogle({ ...google, hidden: true }));
    expect(screen.getByRole("switch", { name: "Show Google on the sign-in screen" })).toHaveProp("disabled", false);
    expect(api.setProviderHidden).toHaveBeenCalledTimes(2);
  });

  it("says when it couldn't load, and tries again", async () => {
    const api = fakeApi();
    api.signInSettings.mockRejectedValueOnce(new ApiError("Server error", 500));
    await render(<SignInSettingsCard api={api} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load the sign-in settings. Server error");
    await userEvent.setup().press(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByLabelText("Google sign-in")).toBeOnTheScreen();
  });

  it("words each sign-up policy", () => {
    expect(signupLabel({ policy: "off", role: "member", domains: [] })).toMatch(/only admins/);
    expect(signupLabel({ policy: "domains", role: "member", domains: ["example.com"] })).toMatch(/example\.com/);
    expect(signupLabel({ policy: "open", role: "readonly", domains: [] })).toMatch(/Anyone who confirms/);
  });
});
