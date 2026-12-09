import React from "react";
import { Redirect, router } from "expo-router";
import { StyleSheet, View } from "react-native";
import { ServersView } from "../components/ServersView";
import { RouteScreen, useGoBack } from "../components/Shell";
import { PageSkeleton } from "../components/Skeleton";
import { kit } from "../components/ui";
import { useSuperBot } from "../src/SuperBotContext";
import { themedStyles } from "../src/theme";

/** Settings → Servers & keys: the servers this device remembers (ADR 0353). */
export default function ServersScreen() {
  const styles = useStyles();
  const back = useGoBack("/settings");
  const { ready, api, signingIn } = useSuperBot();
  if (!ready) {
    return (
      <View style={styles.loading}>
        <PageSkeleton />
      </View>
    );
  }
  // Adding a server, or signing back in to one, happens on the sign-in screen.
  if (!api || signingIn) return <Redirect href="/" />;
  return (
    <RouteScreen>
      <ServersView onBack={back} onOpenProviderKeys={() => router.push("/secrets")} />
    </RouteScreen>
  );
}

const useStyles = themedStyles((t) => {
  const k = kit(t);
  return StyleSheet.create({
    loading: k.center,
  });
});
