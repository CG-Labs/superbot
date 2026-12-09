import React, { useEffect, useState } from "react";
import { Platform } from "react-native";
import { router, useLocalSearchParams } from "expo-router";
import { linkToken, linkServerFor } from "../src/accounts";
import { useSuperBot } from "../src/SuperBotContext";
import { LoginScreen } from "./LoginScreen";
import { AppSkeleton } from "./Skeleton";

// The token outlives the route's reload once the address bar has dropped it.
const held: Record<"reset" | "verify", { token: string | null; server: string | null }> = {
  reset: { token: null, server: null },
  verify: { token: null, server: null },
};

function withServer(token: string | null) {
  return { token, server: linkServerFor(token) };
}

/**
 * A reset or verify link (ADR 0353): `/app/reset#token=…` on the web, `superbot://reset?token=…`
 * natively. The token is taken and removed from the address, then the sign-in card opens on that step.
 * The server is the link's own origin when the system opened it over https; otherwise the card
 * asks which server it is from before sending the token anywhere.
 */
export function AccountLink({ step }: { step: "reset" | "verify" }) {
  const { ready } = useSuperBot();
  const params = useLocalSearchParams<{ "#"?: string; token?: string }>();
  const hash = params["#"] ?? (Platform.OS === "web" && typeof window !== "undefined" ? window.location.hash : null);
  const inAddress = !!params.token || !!hash?.includes("token=");
  // A new link while the screen is open replaces the old one; clearing the address keeps it.
  const fresh = inAddress ? withServer(linkToken(hash, params.token)) : null;
  const [link, setLink] = useState(() => fresh ?? held[step]);

  useEffect(() => {
    if (!fresh) return;
    held[step] = fresh;
    setLink((cur) => (cur.token === fresh.token && cur.server === fresh.server ? cur : fresh));
    if (Platform.OS === "web" && typeof window !== "undefined") window.history.replaceState(null, "", window.location.pathname);
    router.replace(step === "reset" ? "/reset" : "/verify");
  }, [fresh?.token, fresh?.server, inAddress, step]);

  if (!ready) return <AppSkeleton />;
  return <LoginScreen key={`${link.token}|${link.server}`} start={{ step, token: link.token, server: link.server }} onSignedIn={() => router.replace("/home")} />;
}
