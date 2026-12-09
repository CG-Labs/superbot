import React from "react";
import { render, screen, userEvent } from "@testing-library/react-native";
import { DevicesCard, type DevicesApi } from "../DevicesCard";
import { confirmAsync } from "../../src/dialogs";
import type { MySession } from "../../src/types";

jest.setTimeout(20_000);
jest.mock("../../src/dialogs", () => ({ confirmAsync: jest.fn(async () => true) }));

const now = Date.now();
const session = (id: string, over: Partial<MySession> = {}): MySession => ({
  id,
  kind: "token",
  method: "password",
  createdAt: now - 86_400_000,
  lastSeenAt: now - 3_600_000,
  endsAt: now + 86_400_000,
  current: false,
  ...over,
});

function fakeApi(list: MySession[]): jest.Mocked<DevicesApi> {
  let live = list;
  return {
    mySessions: jest.fn(async () => live),
    revokeMySession: jest.fn(async (id: string) => {
      live = live.filter((s) => s.id !== id);
    }),
  } as unknown as jest.Mocked<DevicesApi>;
}

const sessions = [
  session("s1", { label: "Laptop CLI", lastSeenAt: now - 120_000, ip: "203.0.113.7" }),
  session("s2", { current: true, label: "SuperBot app", lastSeenAt: now }),
  session("s3", { kind: "cookie", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15", method: "sso", idpProvider: "google" }),
];

beforeEach(() => jest.mocked(confirmAsync).mockClear());

describe("DevicesCard", () => {
  it("puts this device first, then the rest with last use and place", async () => {
    await render(<DevicesCard api={fakeApi(sessions)} onSignOut={jest.fn()} />);
    const rows = await screen.findAllByTestId("device");
    expect(rows.map((r) => r.props.accessibilityLabel)).toEqual(["SuperBot app, this device", "Laptop CLI", "Safari on macOS"]);
    expect(screen.getByText("This device")).toBeOnTheScreen();
    expect(screen.getByText("Last used 2 min ago · 203.0.113.7 · signed in with password")).toBeOnTheScreen();
    expect(screen.getByText("Last used 1 h ago · signed in with SSO (google)")).toBeOnTheScreen();
  });

  it("signs another session out after asking", async () => {
    const api = fakeApi(sessions);
    const user = userEvent.setup();
    await render(<DevicesCard api={api} onSignOut={jest.fn()} />);
    await user.press(await screen.findByRole("button", { name: "Sign out Laptop CLI" }));
    expect(confirmAsync).toHaveBeenCalledWith("Sign out Laptop CLI?", expect.any(String), "Sign out");
    expect(api.revokeMySession).toHaveBeenCalledWith("s1");
    expect(await screen.findByText("Signed out Laptop CLI.")).toBeOnTheScreen();
    expect(screen.getAllByTestId("device")).toHaveLength(2);
  });

  it("signs this device out the app's way, and the rest everywhere else", async () => {
    const api = fakeApi(sessions);
    const onSignOut = jest.fn();
    const user = userEvent.setup();
    await render(<DevicesCard api={api} onSignOut={onSignOut} />);
    await user.press(await screen.findByRole("button", { name: "Sign out of this device" }));
    expect(onSignOut).toHaveBeenCalled();
    expect(api.revokeMySession).not.toHaveBeenCalled();

    await user.press(screen.getByRole("button", { name: "Sign out everywhere else" }));
    expect(api.revokeMySession.mock.calls.map((c) => c[0])).toEqual(["s1", "s3"]);
    expect(await screen.findByText("Signed out everywhere else.")).toBeOnTheScreen();
    expect(screen.getAllByTestId("device")).toHaveLength(1);
  });

  it("says what failed and offers to try again", async () => {
    const api = fakeApi(sessions);
    api.mySessions.mockRejectedValueOnce(new Error("Network request failed"));
    const user = userEvent.setup();
    await render(<DevicesCard api={api} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/^Couldn't load your devices. Can't reach the server./);
    await user.press(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findAllByTestId("device")).toHaveLength(3);
    expect(screen.queryByRole("button", { name: "Sign out of this device" })).toBeNull();
  });
});
