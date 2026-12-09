import { useEffect, useRef } from "react";
import { router } from "expo-router";
import { pushLink, pushServer, type PushLink } from "./push";
import { pushDevice, type PushDevice } from "./pushDevice";

const open = (l: PushLink) => router.push(l);

/**
 * A tapped push opens its approval or Bot (ADR 0080); sign-in and App lock still come first.
 * A push that names its server opens that server first (ADR 0353), and nothing when switching fails.
 */
export function usePushTaps(
  device: PushDevice = pushDevice,
  go: (l: PushLink) => void = open,
  switchTo?: (server: string) => Promise<unknown>,
) {
  const switchRef = useRef(switchTo);
  switchRef.current = switchTo;
  useEffect(
    () =>
      device.onTap((data) => {
        const link = pushLink(data);
        if (!link) return;
        const server = pushServer(data);
        const sw = switchRef.current;
        if (!server || !sw) return go(link);
        void sw(server).then(
          () => go(link),
          () => {},
        );
      }),
    [device, go],
  );
}
