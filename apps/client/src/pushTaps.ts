import { useEffect, useRef } from "react";
import { router } from "expo-router";
import { pushLink, pushServer, type PushLink } from "./push";
import { pushDevice, type PushDevice } from "./pushDevice";

const open = (l: PushLink) => router.push(l);

/**
 * A tapped push opens its approval or Bot (ADR 0080); sign-in and App lock still come first.
 * A push without a `server` field opens on the server in use, never another. One that names
 * a saved server opens it first (ADR 0353); one naming a server this device doesn't know,
 * or whose switch fails, opens nothing, since its ids belong to that server. Until `ready`
 * (the saved servers are loaded), the latest tap waits, so one that launched the app isn't lost.
 */
export function usePushTaps(
  device: PushDevice = pushDevice,
  go: (l: PushLink) => void = open,
  switchTo?: (server: string) => Promise<boolean>,
  ready = true,
) {
  const switchRef = useRef(switchTo);
  switchRef.current = switchTo;
  const readyRef = useRef(ready);
  readyRef.current = ready;
  const waiting = useRef<unknown>(null);

  const handle = useRef<(data: unknown) => void>(() => {});
  handle.current = (data: unknown) => {
    const link = pushLink(data);
    if (!link) return;
    const server = pushServer(data);
    const sw = switchRef.current;
    if (!server || !sw) return go(link);
    void sw(server).then(
      (known) => {
        if (known) go(link);
      },
      () => {},
    );
  };

  useEffect(
    () =>
      device.onTap((data) => {
        if (!pushLink(data)) return;
        if (readyRef.current) handle.current(data);
        else waiting.current = data;
      }),
    [device],
  );

  useEffect(() => {
    if (!ready || waiting.current == null) return;
    const data = waiting.current;
    waiting.current = null;
    handle.current(data);
  }, [ready]);
}
