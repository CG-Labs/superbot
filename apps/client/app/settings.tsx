import React from "react";
import { Redirect, router } from "expo-router";
import { StyleSheet, View } from "react-native";
import { SettingsView } from "../components/SettingsView";
import { RouteScreen, useGoBack } from "../components/Shell";
import { PageSkeleton } from "../components/Skeleton";
import { kit } from "../components/ui";
import { useSuperBot } from "../src/SuperBotContext";
import { themedStyles } from "../src/theme";

/** Settings in sections (ADR 0353): account, sign-in methods, devices, security, notifications, data and appearance. */
export default function SettingsScreen() {
  const styles = useStyles();
  const back = useGoBack();
  const { ready, api, can, logout } = useSuperBot();
  if (!ready) {
    return (
      <View style={styles.loading}>
        <PageSkeleton />
      </View>
    );
  }
  if (!api) return <Redirect href="/" />;
  return (
    <RouteScreen>
      <SettingsView onBack={back} api={api} admin={can("admin")} onSignOut={() => void logout()} onOpenServers={() => router.push("/servers")} />
    </RouteScreen>
  );
}

const useStyles = themedStyles((t) => {
  const k = kit(t);
  return StyleSheet.create({
    loading: k.center,
  });
});
