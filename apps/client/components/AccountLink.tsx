import React, { useEffect, useState } from "react";
import { Platform } from "react-native";
import { router, useLocalSearchParams } from "expo-router";
import { linkToken } from "../src/accounts";
import { useSuperBot } from "../src/SuperBotContext";
import { LoginScreen } from "./LoginScreen";
import { AppSkeleton } from "./Skeleton";

// The token outlives the route's reload once the address bar has dropped it.
const held: Record<"reset" | "verify", string | null> = { reset: null, verify: null };

/**
 * A reset or verify link (ADR 0353): `/app/reset#token=…` on the web, `superbot://reset?token=…`
 * natively. The token is taken and removed from the address, then the sign-in card opens on that step.
 */
export function AccountLink({ step }: { step: "reset" | "verify" }) {
  const { ready } = useSuperBot();
  const params = useLocalSearchParams<{ "#"?: string; token?: string }>();
  const hash = params["#"] ?? (Platform.OS === "web" && typeof window !== "undefined" ? window.location.hash : null);
  const inAddress = !!params.token || !!hash?.includes("token=");
  const [token] = useState(() => (inAddress ? linkToken(hash, params.token) : held[step]));

  useEffect(() => {
    if (!inAddress) return;
    held[step] = token;
    if (Platform.OS === "web" && typeof window !== "undefined") window.history.replaceState(null, "", window.location.pathname);
    router.replace(step === "reset" ? "/reset" : "/verify");
  }, [inAddress, step, token]);

  if (!ready) return <AppSkeleton />;
  return <LoginScreen start={{ step, token }} onSignedIn={() => router.replace("/home")} />;
}
