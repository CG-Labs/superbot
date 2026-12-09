import React from "react";
import { render, screen, userEvent, within } from "@testing-library/react-native";
import { ServersView } from "../ServersView";
import { confirmAsync } from "../../src/dialogs";
import type { SavedServer } from "../../src/servers";

const mockCtx: Record<string, unknown> = {};
jest.mock("../../src/SuperBotContext", () => ({ useSuperBot: () => mockCtx }));
jest.mock("../../src/dialogs", () => ({ confirmAsync: jest.fn(async () => true) }));

const work: SavedServer = { id: "w", url: "https://bot.example.com", name: "Work", email: "ada@example.com", addedAt: 1 };
const personal: SavedServer = { id: "p", url: "https://bots.ada.dev", name: "Personal", addedAt: 2 };
const test: SavedServer = { id: "t", url: "http://10.0.0.5:3000", name: "Test", addedAt: 3 };

function setup(servers: SavedServer[] = [work, personal, test]) {
  Object.assign(mockCtx, {
    api: {},
    servers,
    currentServer: servers[0],
    defaultServerId: servers[0]?.id ?? null,
    serverHealth: { w: "ok", p: "signed_out", t: "unreachable" },
    addServer: jest.fn(async () => {}),
    switchServer: jest.fn(async () => {}),
    checkServers: jest.fn(async () => {}),
    renameServer: jest.fn(async () => {}),
    setDefaultServer: jest.fn(async () => {}),
    signOutServer: jest.fn(async () => {}),
    removeServer: jest.fn(async () => {}),
    opensElsewhere: () => false,
  });
}

const card = (name: string) => screen.getByLabelText(new RegExp(`^${name}, `));

describe("ServersView", () => {
  beforeEach(() => jest.clearAllMocks());

  it("lists each server with URL, email, status in words, and the Default tag", async () => {
    setup();
    const onKeys = jest.fn();
    const user = userEvent.setup();
    await render(<ServersView onBack={jest.fn()} onOpenProviderKeys={onKeys} />);
    const w = within(card("Work"));
    expect(w.getByText("https://bot.example.com")).toBeOnTheScreen();
    expect(w.getByText("ada@example.com")).toBeOnTheScreen();
    expect(w.getByText("OK")).toBeOnTheScreen();
    expect(w.getByText("Default")).toBeOnTheScreen();
    expect(within(card("Personal")).getByText("Signed out")).toBeOnTheScreen();
    expect(within(card("Test")).getByText("Can't reach 10.0.0.5:3000. Check your connection, or that the server is running.")).toBeOnTheScreen();
    await user.press(w.getByRole("button", { name: "Provider keys" }));
    expect(onKeys).toHaveBeenCalled();
    expect(within(card("Personal")).queryByRole("button", { name: "Provider keys" })).toBeNull();
  });

  it("signs in to a signed-out server and retries one it can't reach", async () => {
    setup();
    const user = userEvent.setup();
    await render(<ServersView onBack={jest.fn()} onOpenProviderKeys={jest.fn()} />);
    await user.press(within(card("Personal")).getByRole("button", { name: "Sign in" }));
    expect(mockCtx.switchServer).toHaveBeenCalledWith("p");
    await user.press(within(card("Test")).getByRole("button", { name: "Try again" }));
    expect(mockCtx.checkServers).toHaveBeenCalledWith("t");
  });

  it("renames, makes default, signs out and removes after asking", async () => {
    setup();
    const user = userEvent.setup();
    await render(<ServersView onBack={jest.fn()} onOpenProviderKeys={jest.fn()} />);
    const t = within(card("Test"));
    await user.press(t.getByRole("button", { name: "Rename" }));
    await user.clear(screen.getByLabelText("New name for Test"));
    await user.type(screen.getByLabelText("New name for Test"), "Lab");
    await user.press(screen.getByRole("button", { name: "Save" }));
    expect(mockCtx.renameServer).toHaveBeenCalledWith("t", "Lab");
    await user.press(within(card("Test")).getByRole("button", { name: "Make default" }));
    expect(mockCtx.setDefaultServer).toHaveBeenCalledWith("t");
    await user.press(within(card("Work")).getByRole("button", { name: "Sign out" }));
    expect(mockCtx.signOutServer).toHaveBeenCalledWith("w");
    await user.press(within(card("Test")).getByRole("button", { name: "Remove" }));
    expect(confirmAsync).toHaveBeenCalledWith("Remove Test?", expect.stringContaining("10.0.0.5:3000"), "Remove");
    expect(mockCtx.removeServer).toHaveBeenCalledWith("t");
  });

  it("keeps a server when removing it isn't confirmed", async () => {
    setup();
    (confirmAsync as jest.Mock).mockResolvedValueOnce(false);
    const user = userEvent.setup();
    await render(<ServersView onBack={jest.fn()} onOpenProviderKeys={jest.fn()} />);
    await user.press(within(card("Work")).getByRole("button", { name: "Remove" }));
    expect(mockCtx.removeServer).not.toHaveBeenCalled();
  });

  it("offers to add a server when there are none", async () => {
    setup([]);
    const user = userEvent.setup();
    await render(<ServersView onBack={jest.fn()} onOpenProviderKeys={jest.fn()} />);
    expect(screen.getByText("No servers yet")).toBeOnTheScreen();
    await user.press(screen.getByRole("button", { name: "Add a server" }));
    expect(mockCtx.addServer).toHaveBeenCalled();
  });

  it("opens a server that lives on its own page instead of signing in or out of it here", async () => {
    setup();
    mockCtx.opensElsewhere = (url: string) => url === personal.url;
    const user = userEvent.setup();
    await render(<ServersView onBack={jest.fn()} onOpenProviderKeys={jest.fn()} />);
    const p = within(card("Personal"));
    expect(p.getByText("Opens on bots.ada.dev's own page, where you sign in to it.")).toBeOnTheScreen();
    expect(p.queryByRole("button", { name: "Sign in" })).toBeNull();
    expect(p.queryByRole("button", { name: "Sign out" })).toBeNull();
    await user.press(p.getByRole("button", { name: "Open" }));
    expect(mockCtx.switchServer).toHaveBeenCalledWith("p");
  });
});
