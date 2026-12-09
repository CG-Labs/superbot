import React from "react";
import { render, screen, userEvent } from "@testing-library/react-native";
import { ServerSwitcher } from "../ServerSwitcher";
import type { SavedServer } from "../../src/servers";

const mockCtx: Record<string, unknown> = {};
jest.mock("../../src/SuperBotContext", () => ({ useSuperBot: () => mockCtx }));

const work: SavedServer = { id: "w", url: "https://bot.example.com", name: "Work", addedAt: 1 };
const personal: SavedServer = { id: "p", url: "https://bots.ada.dev", name: "Personal", addedAt: 2 };
const test: SavedServer = { id: "t", url: "http://10.0.0.5:3000", name: "Test", addedAt: 3 };

function setup(servers: SavedServer[] = [work, personal, test]) {
  Object.assign(mockCtx, {
    servers,
    currentServer: servers[0],
    defaultServerId: "w",
    serverHealth: { w: "ok", p: "signed_out", t: "unreachable" },
    switchServer: jest.fn(async () => {}),
    addServer: jest.fn(async () => {}),
  });
}

describe("ServerSwitcher", () => {
  it("names the current server and its health in words", async () => {
    setup();
    await render(<ServerSwitcher onManage={jest.fn()} />);
    expect(screen.getByRole("button", { name: "Server: Work, OK" })).toBeOnTheScreen();
  });

  it("lists servers with host, status and the default, and switches to one", async () => {
    setup();
    const user = userEvent.setup();
    await render(<ServerSwitcher onManage={jest.fn()} />);
    await user.press(screen.getByRole("button", { name: "Server: Work, OK" }));
    expect(screen.getByRole("button", { name: "Work, bot.example.com, OK, current, default" })).toBeOnTheScreen();
    expect(screen.getByRole("button", { name: "Test, 10.0.0.5:3000, Can't reach" })).toBeOnTheScreen();
    expect(screen.getByText("bots.ada.dev · Signed out")).toBeOnTheScreen();
    await user.press(screen.getByRole("button", { name: "Personal, bots.ada.dev, Signed out" }));
    expect(mockCtx.switchServer).toHaveBeenCalledWith("p");
  });

  it("says when a server can't be reached, and keeps the list open", async () => {
    setup();
    (mockCtx.switchServer as jest.Mock).mockRejectedValueOnce(new TypeError("Network request failed"));
    const user = userEvent.setup();
    await render(<ServerSwitcher onManage={jest.fn()} />);
    await user.press(screen.getByRole("button", { name: "Server: Work, OK" }));
    await user.press(screen.getByRole("button", { name: "Test, 10.0.0.5:3000, Can't reach" }));
    expect(screen.getByText(/Can't reach 10\.0\.0\.5:3000\./)).toBeOnTheScreen();
  });

  it("still shows with one server, to add another or manage them", async () => {
    setup([work]);
    const onManage = jest.fn();
    const user = userEvent.setup();
    await render(<ServerSwitcher onManage={onManage} />);
    await user.press(screen.getByRole("button", { name: "Server: Work, OK" }));
    await user.press(screen.getByRole("button", { name: "+ Add a server" }));
    expect(mockCtx.addServer).toHaveBeenCalled();
    await user.press(screen.getByRole("button", { name: "Server: Work, OK" }));
    await user.press(screen.getByRole("button", { name: "Manage servers…" }));
    expect(onManage).toHaveBeenCalled();
  });

  it("shows nothing before any server is saved", async () => {
    setup([]);
    await render(<ServerSwitcher onManage={jest.fn()} />);
    expect(screen.queryByRole("button")).toBeNull();
  });
});
