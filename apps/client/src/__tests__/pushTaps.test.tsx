import { renderHook } from "@testing-library/react-native";
import { usePushTaps } from "../pushTaps";
import type { PushDevice } from "../pushDevice";

jest.mock("expo-notifications", () => ({}));
jest.mock("expo-constants", () => ({}));
jest.mock("expo-router", () => ({ router: { push: jest.fn() } }));

it("opens what a tapped push links to, and nothing else", async () => {
  let tap: (data: unknown) => void = () => {};
  const unsubscribe = jest.fn();
  const device = {
    platform: "android",
    projectId: null,
    permission: jest.fn(),
    requestPermission: jest.fn(),
    token: jest.fn(),
    onTap: jest.fn((cb: (data: unknown) => void) => {
      tap = cb;
      return unsubscribe;
    }),
  } as unknown as PushDevice;
  const go = jest.fn();
  const { unmount } = await renderHook(() => usePushTaps(device, go));

  tap({ type: "approval", approvalId: "ap1" });
  tap({ type: "routine", botId: "b1" });
  tap({ url: "https://example.com" });
  expect(go.mock.calls).toEqual([[{ pathname: "/home", params: { approval: "ap1" } }], [{ pathname: "/home", params: { bot: "b1" } }]]);

  await unmount();
  expect(unsubscribe).toHaveBeenCalled();
});

it("switches to the push's server first, and opens nothing when that fails", async () => {
  let tap: (data: unknown) => void = () => {};
  const device = { onTap: jest.fn((cb: (data: unknown) => void) => ((tap = cb), () => {})) } as unknown as PushDevice;
  const go = jest.fn();
  const switchTo = jest.fn(async (url: string) => {
    if (url.includes("down")) throw new Error("Can't reach it");
    return !url.includes("unknown");
  });
  await renderHook(() => usePushTaps(device, go, switchTo));

  tap({ type: "approval", approvalId: "ap1", server: "https://work.example.com" });
  await Promise.resolve();
  expect(switchTo).toHaveBeenCalledWith("https://work.example.com");
  await new Promise((r) => setTimeout(r, 0));
  expect(go).toHaveBeenCalledWith({ pathname: "/home", params: { approval: "ap1" } });

  go.mockClear();
  tap({ type: "routine", botId: "b1", server: "https://down.example.com" });
  await new Promise((r) => setTimeout(r, 0));
  expect(go).not.toHaveBeenCalled();

  tap({ type: "routine", botId: "b1", server: "https://unknown.example.com" });
  await new Promise((r) => setTimeout(r, 0));
  expect(go).not.toHaveBeenCalled();

  switchTo.mockClear();
  tap({ type: "routine", botId: "b1" });
  expect(switchTo).not.toHaveBeenCalled();
  expect(go).toHaveBeenCalledWith({ pathname: "/home", params: { bot: "b1" } });
});

it("opens a push without a server field on the server in use, never switching", async () => {
  let tap: (data: unknown) => void = () => {};
  const device = { onTap: jest.fn((cb: (data: unknown) => void) => ((tap = cb), () => {})) } as unknown as PushDevice;
  const go = jest.fn();
  const switchTo = jest.fn(async () => true);
  await renderHook(() => usePushTaps(device, go, switchTo));

  tap({ type: "approval", approvalId: "ap1" });
  tap({ type: "routine", botId: "b1" });
  await new Promise((r) => setTimeout(r, 0));
  expect(switchTo).not.toHaveBeenCalled();
  expect(go.mock.calls).toEqual([[{ pathname: "/home", params: { approval: "ap1" } }], [{ pathname: "/home", params: { bot: "b1" } }]]);
});

it("keeps a tap that launched the app until the saved servers are loaded, then opens it once", async () => {
  let tap: (data: unknown) => void = () => {};
  const device = { onTap: jest.fn((cb: (data: unknown) => void) => ((tap = cb), () => {})) } as unknown as PushDevice;
  const go = jest.fn();
  let loaded = false;
  const switchTo = jest.fn(async () => loaded);
  const { rerender } = await renderHook(({ ready }: { ready: boolean }) => usePushTaps(device, go, switchTo, ready), { initialProps: { ready: false } });

  tap({ type: "approval", approvalId: "ap1", server: "https://work.example.com" });
  await new Promise((r) => setTimeout(r, 0));
  expect(switchTo).not.toHaveBeenCalled();
  expect(go).not.toHaveBeenCalled();

  loaded = true;
  await rerender({ ready: true });
  await new Promise((r) => setTimeout(r, 0));
  expect(switchTo).toHaveBeenCalledTimes(1);
  expect(go).toHaveBeenCalledTimes(1);
  expect(go).toHaveBeenCalledWith({ pathname: "/home", params: { approval: "ap1" } });

  await rerender({ ready: true });
  await new Promise((r) => setTimeout(r, 0));
  expect(go).toHaveBeenCalledTimes(1);
});
