import { router, Stack } from "expo-router";
import { SuperBotProvider, useSuperBot } from "../src/SuperBotContext";
import { StatusBar } from "expo-status-bar";
import { AppLockProvider } from "../components/AppLock";
import { stackOptions, statusBarStyle, useMotion } from "../components/Shell";
import { ToastProvider } from "../components/Toast";
import { pushDevice } from "../src/pushDevice";
import { useTheme } from "../src/theme";
import { usePushTaps } from "../src/pushTaps";
import { installWebA11y } from "../src/webA11y";
import type { PushLink } from "../src/push";

installWebA11y();

const openLink = (l: PushLink) => router.push(l);

/** Push taps, inside the provider so a push from another saved server switches to it first; a tap that launched the app waits for the saved servers. */
function PushTaps() {
  const { switchToServerUrl, ready } = useSuperBot();
  usePushTaps(pushDevice, openLink, switchToServerUrl, ready);
  return null;
}

export default function RootLayout() {
  const t = useTheme();
  const { reduced } = useMotion();
  return (
    <SuperBotProvider>
      <PushTaps />
      <StatusBar style={statusBarStyle(t.scheme)} />
      <AppLockProvider>
        <ToastProvider>
          <Stack screenOptions={stackOptions(t, reduced)} />
        </ToastProvider>
      </AppLockProvider>
    </SuperBotProvider>
  );
}
