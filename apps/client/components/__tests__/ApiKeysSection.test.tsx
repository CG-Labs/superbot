import React from "react";
import { act, fireEvent, render, screen, userEvent, waitFor } from "@testing-library/react-native";
import { ApiKeysSection } from "../ApiKeysSection";
import { ApiError } from "../../src/api";
import { confirmAsync } from "../../src/dialogs";
import type { ApiKey, ApiKeyList, NewApiKey } from "../../src/types";

jest.mock("../../src/dialogs", () => ({ confirmAsync: jest.fn(async () => true) }));
jest.mock("../../src/clipboard", () => ({ COPY_LABEL: "Copy", copyText: jest.fn(async () => true) }));

const NOW = Date.UTC(2026, 11, 9, 12);
const DAY = 86_400_000;

const LAPTOP: ApiKey = {
  id: "ak1",
  label: "Laptop CLI",
  last4: "9f3a",
  readOnly: false,
  createdAt: NOW - 3 * DAY,
  expiresAt: NOW + 27 * DAY,
  lastUsedAt: NOW - 3_600_000,
  lastUsedIp: "203.0.113.7",
  endsAt: null,
};

const KEY = `sbk_${"ab".repeat(32)}`;

function fakeApi(keys: ApiKey[] = [], limits: Partial<ApiKeyList> = {}) {
  return {
    apiKeys: jest.fn(async (): Promise<ApiKeyList> => ({ keys, max: 20, expiryChoices: [30, 90, 365], neverExpires: false, defaultExpiryDays: 90, ...limits })),
    createApiKey: jest.fn(async (b: { label: string; readOnly: boolean }): Promise<NewApiKey> => ({ ...LAPTOP, id: "ak2", label: b.label, readOnly: b.readOnly, last4: "abab", key: KEY })),
    rotateApiKey: jest.fn(async (): Promise<NewApiKey> => ({ ...LAPTOP, id: "ak3", last4: "abab", key: KEY, replaced: { id: "ak1", endsAt: NOW + 3_600_000 } })),
    revokeApiKey: jest.fn(async () => {}),
  };
}

describe("ApiKeysSection (ADR 0353)", () => {
  beforeEach(() => jest.spyOn(Date, "now").mockReturnValue(NOW));
  afterEach(() => jest.restoreAllMocks());

  it("shows nothing on a server from before API keys", async () => {
    const api = fakeApi();
    api.apiKeys.mockRejectedValueOnce(new ApiError("Not found", 404));
    const { toJSON } = await render(<ApiKeysSection api={api} />);
    await waitFor(() => expect(toJSON()).toBeNull());
  });

  it("shows a skeleton, then a retry that loads it", async () => {
    const api = fakeApi([LAPTOP]);
    let fail: (e: Error) => void = () => {};
    api.apiKeys.mockImplementationOnce(() => new Promise((_, reject) => (fail = reject)));
    await render(<ApiKeysSection api={api} />);
    expect(screen.getByRole("progressbar", { name: "Loading your API keys" })).toBeOnTheScreen();
    await act(async () => fail(new ApiError("HTTP 500", 500)));
    expect(screen.getByRole("alert")).toHaveTextContent(/Couldn't load your API keys/);
    await userEvent.setup().press(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Laptop CLI")).toBeOnTheScreen();
  });

  it("says what keys are for when there are none, and makes one shown once", async () => {
    const api = fakeApi();
    const u = userEvent.setup();
    await render(<ApiKeysSection api={api} />);
    expect(await screen.findByText("Use an API key to sign in botctl or a script without a code.")).toBeOnTheScreen();
    await u.press(screen.getByRole("button", { name: "Create an API key" }));
    expect(screen.getByRole("button", { name: "Create key" })).toBeDisabled();
    await u.type(screen.getByLabelText("Label"), "CI");
    await u.press(screen.getByRole("radio", { name: "30 days" }));
    await act(async () => fireEvent(screen.getByRole("switch", { name: "Read-only" }), "valueChange", true));
    await u.press(screen.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(api.createApiKey).toHaveBeenCalledWith({ label: "CI", expiresInDays: 30, readOnly: true }));
    expect(await screen.findByTestId("api-key-value")).toHaveTextContent(KEY);
    expect(screen.getByText("Copy it now. This key is shown once and can't be shown again.")).toBeOnTheScreen();
    await u.press(screen.getByRole("button", { name: "Copy key" }));
    expect(await screen.findByRole("button", { name: "Copied" })).toBeOnTheScreen();
    await u.press(screen.getByRole("button", { name: "I've saved it" }));
    expect(screen.queryByText(KEY)).toBeNull();
    expect(api.apiKeys).toHaveBeenCalledTimes(2);
  });

  it("lists keys by label, last four, use and expiry, and tags read-only ones", async () => {
    await render(<ApiKeysSection api={fakeApi([LAPTOP, { ...LAPTOP, id: "ak9", label: "Dashboards", readOnly: true, lastUsedAt: null, expiresAt: null }])} />);
    expect(await screen.findByText("Laptop CLI")).toBeOnTheScreen();
    expect(screen.getAllByText("…9f3a")).toHaveLength(2);
    expect(screen.getByText("Created 3 d ago · last used 1 h ago · expires in 27 days")).toBeOnTheScreen();
    expect(screen.getByText("Created 3 d ago · last used never · never expires")).toBeOnTheScreen();
    expect(screen.getAllByText("Read-only")).toHaveLength(1);
  });

  it("rotates with a grace period and shows the new key once", async () => {
    const api = fakeApi([LAPTOP]);
    const u = userEvent.setup();
    await render(<ApiKeysSection api={api} />);
    await u.press(await screen.findByRole("button", { name: "Rotate Laptop CLI" }));
    await u.press(screen.getByRole("radio", { name: "In 24 hours" }));
    await u.press(screen.getByRole("button", { name: "Make a new key" }));
    await waitFor(() => expect(api.rotateApiKey).toHaveBeenCalledWith("ak1", 1440));
    expect(await screen.findByTestId("api-key-value")).toHaveTextContent(KEY);
    expect(screen.getByText("The old key stops working in 60 minutes.")).toBeOnTheScreen();
  });

  it("revokes after asking, and not when cancelled", async () => {
    const api = fakeApi([LAPTOP]);
    const u = userEvent.setup();
    await render(<ApiKeysSection api={api} />);
    (confirmAsync as jest.Mock).mockResolvedValueOnce(false);
    await u.press(await screen.findByRole("button", { name: "Revoke Laptop CLI" }));
    expect(api.revokeApiKey).not.toHaveBeenCalled();
    await u.press(screen.getByRole("button", { name: "Revoke Laptop CLI" }));
    await waitFor(() => expect(api.revokeApiKey).toHaveBeenCalledWith("ak1"));
    expect(confirmAsync).toHaveBeenLastCalledWith('Revoke "Laptop CLI"?', expect.stringContaining("ending in 9f3a"), "Revoke");
  });

  it("says why a key couldn't be made", async () => {
    const api = fakeApi([LAPTOP]);
    api.createApiKey.mockRejectedValueOnce(new ApiError("You have 20 API keys, the most an account may. Revoke one first.", 409));
    const u = userEvent.setup();
    await render(<ApiKeysSection api={api} />);
    await u.press(await screen.findByRole("button", { name: "Create an API key" }));
    await u.type(screen.getByLabelText("Label"), "One more");
    await u.press(screen.getByRole("button", { name: "Create key" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("You have 20 API keys, the most an account may. Revoke one first.");
  });

  it("offers only the expiry choices the server allows, picking its default", async () => {
    const api = fakeApi([], { expiryChoices: [30], defaultExpiryDays: 30 });
    const u = userEvent.setup();
    await render(<ApiKeysSection api={api} />);
    await u.press(await screen.findByRole("button", { name: "Create an API key" }));
    expect(screen.getByRole("radio", { name: "30 days" })).toBeChecked();
    expect(screen.queryByRole("radio", { name: "90 days" })).toBeNull();
    expect(screen.queryByRole("radio", { name: "Never" })).toBeNull();
    await u.type(screen.getByLabelText("Label"), "CI");
    await u.press(screen.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(api.createApiKey).toHaveBeenCalledWith({ label: "CI", expiresInDays: 30, readOnly: false }));
  });

  it("offers never when the server lets you, and sends it as null", async () => {
    const api = fakeApi([], { neverExpires: true });
    const u = userEvent.setup();
    await render(<ApiKeysSection api={api} />);
    await u.press(await screen.findByRole("button", { name: "Create an API key" }));
    expect(screen.getByRole("radio", { name: "90 days" })).toBeChecked();
    await u.press(screen.getByRole("radio", { name: "Never" }));
    await u.type(screen.getByLabelText("Label"), "Ops");
    await u.press(screen.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(api.createApiKey).toHaveBeenCalledWith({ label: "Ops", expiresInDays: null, readOnly: false }));
  });
});
