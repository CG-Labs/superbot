import React from "react";
import { render, screen, userEvent } from "@testing-library/react-native";
import { ProtocolUpdateBanner } from "../ProtocolUpdateBanner";
import type { UpdateRequired } from "../../src/protocol/schema";
import { DESKTOP_UPDATE_URL } from "../../src/protocol/update";

const OLDER: UpdateRequired = {
  code: "update_required",
  error: "This Server speaks protocol 1.1. This app speaks 1.0.",
  serverVersion: "1.1",
  clientVersion: "1.0",
  direction: "client_older",
  action: "update_client",
  readOnlyFormats: [],
};
const NEWER: UpdateRequired = { ...OLDER, serverVersion: "1.0", clientVersion: "1.1", direction: "client_newer", action: "contact_server_admin" };

afterEach(() => {
  delete (globalThis as { superbotDesktop?: unknown }).superbotDesktop;
});

it("offers the web app a reload", async () => {
  const user = userEvent.setup();
  const reload = jest.fn();
  await render(<ProtocolUpdateBanner update={OLDER} path={{ kind: "web", reload }} />);
  expect(screen.getByTestId("protocol-update-banner")).toBeOnTheScreen();
  expect(screen.getByText("Update SuperBot to keep working here")).toBeOnTheScreen();
  expect(screen.getByText(/This Server speaks protocol 1\.1; this app speaks 1\.0\./)).toBeOnTheScreen();
  await user.press(screen.getByRole("button", { name: "Reload" }));
  expect(reload).toHaveBeenCalledTimes(1);
});

it("opens the desktop download page through the bridge it finds", async () => {
  const user = userEvent.setup();
  const openExternal = jest.fn(() => Promise.resolve());
  (globalThis as { superbotDesktop?: unknown }).superbotDesktop = { openExternal, appInfo: jest.fn() };
  await render(<ProtocolUpdateBanner update={OLDER} />);
  expect(screen.getByText("Download and install the latest SuperBot desktop app.")).toBeOnTheScreen();
  await user.press(screen.getByRole("button", { name: "Get the update" }));
  expect(openExternal).toHaveBeenCalledWith(DESKTOP_UPDATE_URL);
  expect(screen.queryByText(/Couldn't open/)).toBeNull();
});

it("names the page when the desktop app can't open it", async () => {
  const user = userEvent.setup();
  const open = jest.fn(() => Promise.reject(new Error("refused")));
  await render(<ProtocolUpdateBanner update={OLDER} path={{ kind: "desktop", url: DESKTOP_UPDATE_URL, open }} />);
  await user.press(screen.getByRole("button", { name: "Get the update" }));
  expect(await screen.findByText(`Couldn't open the download page. Visit ${DESKTOP_UPDATE_URL} in your browser.`)).toBeOnTheScreen();
});

it("only guides when there's no safe link or no way to update in place", async () => {
  const { rerender } = await render(<ProtocolUpdateBanner update={OLDER} path={{ kind: "desktop-manual" }} />);
  expect(screen.getByText("Install the latest SuperBot desktop app from your administrator.")).toBeOnTheScreen();
  expect(screen.queryByRole("button")).toBeNull();
  await rerender(<ProtocolUpdateBanner update={OLDER} path={{ kind: "native" }} />);
  expect(screen.getByText("Update SuperBot from your app store.")).toBeOnTheScreen();
  expect(screen.queryByRole("button")).toBeNull();
});

it("sends a newer client to the Server's administrator, with no update button", async () => {
  const user = userEvent.setup();
  const reload = jest.fn();
  const onCheckAgain = jest.fn();
  await render(<ProtocolUpdateBanner update={NEWER} clientVersion="1.1" path={{ kind: "web", reload }} onCheckAgain={onCheckAgain} />);
  expect(screen.getByText("This Server needs an update")).toBeOnTheScreen();
  expect(screen.getByText(/Ask the Server's administrator to update it\./)).toBeOnTheScreen();
  expect(screen.queryByRole("button", { name: "Reload" })).toBeNull();
  await user.press(screen.getByRole("button", { name: "Check again" }));
  expect(onCheckAgain).toHaveBeenCalledTimes(1);
  expect(reload).not.toHaveBeenCalled();
});

it("still guides when botd's 426 couldn't be read", async () => {
  await render(<ProtocolUpdateBanner update={null} path={{ kind: "native" }} />);
  expect(screen.getByText("Update SuperBot to keep working here")).toBeOnTheScreen();
  expect(screen.getByText(/different protocol versions/)).toBeOnTheScreen();
});
