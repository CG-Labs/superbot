import React from "react";
import { render } from "@testing-library/react-native";
import { router } from "expo-router";
import { AccountLink } from "../AccountLink";

let mockParams: Record<string, string | undefined> = {};
const mockLogin = jest.fn((_props: unknown) => null);
jest.mock("expo-router", () => ({ router: { replace: jest.fn() }, useLocalSearchParams: () => mockParams }));
jest.mock("../../src/SuperBotContext", () => ({ useSuperBot: () => ({ ready: true }) }));
jest.mock("../LoginScreen", () => ({ LoginScreen: (props: unknown) => mockLogin(props) }));

beforeEach(() => {
  mockLogin.mockClear();
  (router.replace as jest.Mock).mockClear();
});

describe("AccountLink", () => {
  it("takes a native link's token, drops it from the address, and opens the step", async () => {
    mockParams = { token: "sbr_abc12345" };
    await render(<AccountLink step="reset" />);
    expect(mockLogin.mock.calls[0][0]).toMatchObject({ start: { step: "reset", token: "sbr_abc12345" } });
    expect(router.replace).toHaveBeenCalledWith("/reset");
  });

  it("reads the web's #token= and keeps it after the address is cleaned", async () => {
    mockParams = { "#": "token=sbv_abc12345" };
    await render(<AccountLink step="verify" />);
    expect(router.replace).toHaveBeenCalledWith("/verify");
    mockParams = {};
    mockLogin.mockClear();
    await render(<AccountLink step="verify" />);
    expect(mockLogin.mock.calls[0][0]).toMatchObject({ start: { step: "verify", token: "sbv_abc12345" } });
  });

  it("opens the step without a token when the link has none", async () => {
    mockParams = { token: "<bad>" };
    await render(<AccountLink step="reset" />);
    expect(mockLogin.mock.calls[0][0]).toMatchObject({ start: { step: "reset", token: null } });
  });
});
