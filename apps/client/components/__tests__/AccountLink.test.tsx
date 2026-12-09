import React from "react";
import { render } from "@testing-library/react-native";
import { router } from "expo-router";
import { AccountLink } from "../AccountLink";
import { noteLinkServer } from "../../src/accounts";
import { redirectSystemPath } from "../../app/+native-intent";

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
  it("takes a native link's token, drops it from the address, and opens the step without a server", async () => {
    mockParams = { token: "sbr_abc12345" };
    await render(<AccountLink step="reset" />);
    expect(mockLogin.mock.calls[0][0]).toMatchObject({ start: { step: "reset", token: "sbr_abc12345", server: null } });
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

  it("names the server of an https link the system opened, for that token only", async () => {
    expect(redirectSystemPath({ path: "https://bot.example.com/app/verify#token=sbv_link1234", initial: true })).toBe("/verify?token=sbv_link1234");
    mockParams = { token: "sbv_link1234" };
    await render(<AccountLink step="verify" />);
    expect(mockLogin.mock.calls[0][0]).toMatchObject({ start: { step: "verify", token: "sbv_link1234", server: "https://bot.example.com" } });

    mockLogin.mockClear();
    mockParams = { token: "sbv_other123" };
    await render(<AccountLink step="verify" />);
    expect(mockLogin.mock.calls[0][0]).toMatchObject({ start: { token: "sbv_other123", server: null } });
  });

  it("follows a newer link opened while the screen is up, and keeps it once the address is cleared", async () => {
    mockParams = { token: "sbr_first1234" };
    const view = await render(<AccountLink step="reset" />);
    mockParams = { token: "sbr_second123" };
    await view.rerender(<AccountLink step="reset" />);
    expect(mockLogin.mock.calls.at(-1)?.[0]).toMatchObject({ start: { token: "sbr_second123" } });
    mockParams = {};
    await view.rerender(<AccountLink step="reset" />);
    expect(mockLogin.mock.calls.at(-1)?.[0]).toMatchObject({ start: { token: "sbr_second123" } });
  });

  it("leaves other links alone", () => {
    noteLinkServer("x", "https://a.example");
    expect(redirectSystemPath({ path: "superbot://verify?token=sbv_abc12345", initial: false })).toBe("superbot://verify?token=sbv_abc12345");
    expect(redirectSystemPath({ path: "/home", initial: false })).toBe("/home");
  });
});
