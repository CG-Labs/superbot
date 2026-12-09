import { useEffect, useRef } from "react";
import { router } from "expo-router";
import { pushLink, pushServer, type PushLink } from "./push";
import { pushDevice, type PushDevice } from "./pushDevice";

const open = (l: PushLink) => router.push(l);

/**
 * A tapped push opens its approval or Bot (ADR 0080); sign-in and App lock still come first.
 * A push without a `server` field opens on the server in use, never another. One that names
 * a saved server opens it first (ADR 0353); one naming a server this device doesn't know,
 * or whose switch fails, opens nothing, since its ids belong to that server.
 */
export function usePushTaps(
  device: PushDevice = pushDevice,
  go: (l: PushLink) => void = open,
  switchTo?: (server: string) => Promise<boolean>,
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
          (known) => {
            if (known) go(link);
          },
          () => {},
        );
      }),
    [device, go],
  );
}
