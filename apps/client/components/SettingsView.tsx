import React, { useCallback, useEffect, useState } from "react";
import { ScrollView, StyleSheet, Text, View } from "react-native";
import { availabilityProblem, LOCK_AFTER_OPTIONS, lockAfterLabel } from "../src/appLock";
import { errorText, friendlyError } from "../src/errors";
import { ROLES } from "../src/invite";
import { themedStyles, useTheme } from "../src/theme";
import type { AuthMe } from "../src/types";
import { ApiKeysSection, type ApiKeysApi } from "./ApiKeysSection";
import { useAppLock } from "./AppLock";
import { Chips } from "./Chips";
import { DevicesCard, type DevicesApi } from "./DevicesCard";
import { InlineError } from "./ErrorState";
import { PushCard, type PushApi } from "./PushCard";
import { ResidencyCard, type ResidencyApi } from "./ResidencyCard";
import { RoleRequestsCard, type RoleRequestsApi } from "./RoleRequestsCard";
import { SignInMethodsCard, type SignInMethodsApi } from "./SignInMethods";
import { SignInSettingsCard, type SignInApi } from "./SignInSettingsCard";
import { ListSkeleton } from "./Skeleton";
import { TwoFactorCard, type MfaApi } from "./TwoFactor";
import { kit, PageHeader, PillButton } from "./ui";

export type SettingsApi = PushApi & MfaApi & ResidencyApi & RoleRequestsApi & SignInMethodsApi & DevicesApi & ApiKeysApi;

interface Props {
  onBack: () => void;
  /**
   * The signed-in server: your account, sign-in methods and devices (ADR 0353), your second
   * factor (ADR 0094), this phone's push notifications (ADR 0080), your data's residency pin
   * (ADR 0168), requests for roles (ADR 0209) and your API keys (ADR 0353).
   */
  api?: SettingsApi;
  /** Admins also set who must use two-factor authentication. */
  admin?: boolean;
  /** Signs out of this server on this device. */
  onSignOut?: () => void;
  /** Admins: the server's sign-in providers and sign-up policy (ADR 0353). */
  signIn?: SignInApi;
  /** Opens Users → Pending. */
  onOpenPending?: () => void;
  /** Servers & keys (ADR 0353): the servers this device remembers, and the current one's provider keys. */
  onOpenServers?: () => void;
}

/** Settings in sections (ADR 0353). Without a server, only what this device keeps: App lock and appearance. */
export function SettingsView({ onBack, api, admin = false, onSignOut, signIn, onOpenPending, onOpenServers }: Props) {
  const styles = useStyles();
  const [changed, setChanged] = useState(0);
  const bump = useCallback(() => setChanged((n) => n + 1), []);
  return (
    <View style={styles.root}>
      <PageHeader title="Settings" onBack={onBack} />
      <ScrollView key={serverKey(api)} contentContainerStyle={styles.body}>
        {api ? (
          <>
            <Section title="Account" />
            <AccountCard api={api} onSignOut={onSignOut} refreshKey={changed} />
            {!admin ? <RoleRequestsCard api={api} /> : null}
            <Section title="Sign-in methods" />
            <SignInMethodsCard api={api} onSignInAgain={onSignOut} onChanged={bump} />
            <ApiKeysSection api={api} />
            <Section title="Devices" />
            <DevicesCard api={api} onSignOut={onSignOut} refreshKey={changed} />
          </>
        ) : null}
        {onOpenServers ? (
          <>
            <Section title="Servers & keys" />
            <View style={styles.card}>
              <Text style={styles.dim}>The servers this device remembers, and the keys your Bots use on this one.</Text>
              <View style={styles.actions}>
                <PillButton label="Manage servers and keys" onPress={onOpenServers} />
              </View>
            </View>
          </>
        ) : null}
        <Section title="Security" />
        {api ? <TwoFactorCard api={api} admin={admin} /> : null}
        <AppLockCard />
        {api ? (
          <>
            <Section title="Notifications" />
            <PushCard api={api} />
            <Section title="Data and privacy" />
            <ResidencyCard api={api} />
          </>
        ) : null}
        <Section title="Appearance" />
        <AppearanceCard />
        {admin && signIn ? (
          <>
            <Section title="Server" />
            <SignInSettingsCard api={signIn} onOpenPending={onOpenPending} />
          </>
        ) : null}
      </ScrollView>
    </View>
  );
}

const keys = new WeakMap<object, number>();
let made = 0;

/** Changes with the signed-in server, so its cards start over: no form or reply carries across to another server. */
function serverKey(api?: object): number {
  if (!api) return 0;
  if (!keys.has(api)) keys.set(api, ++made);
  return keys.get(api)!;
}

function Section({ title }: { title: string }) {
  const styles = useStyles();
  return (
    <Text style={styles.section} role="heading">
      {title}
    </Text>
  );
}

const roleLabel = (role: AuthMe["role"]) => ROLES.find((r) => r.role === role)?.label ?? (role === "bot" ? "Bot" : role ?? "");

/** Who you are on this server: name, email and whether it's verified, and role. */
export function AccountCard({ api, onSignOut, refreshKey }: { api: Pick<SettingsApi, "authMe">; onSignOut?: () => void; refreshKey?: unknown }) {
  const styles = useStyles();
  const [me, setMe] = useState<AuthMe | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      setMe(await api.authMe());
      setLoadError(null);
    } catch (e) {
      setLoadError(errorText(e, "Couldn't load your account"));
    }
  }, [api]);
  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const u = me?.user;
  return (
    <View style={styles.card} accessibilityLabel="Account">
      <Text style={styles.cardTitle} role="heading">
        Your account
      </Text>
      {!me ? (
        loadError ? (
          <InlineError message={loadError} onRetry={load} />
        ) : (
          <ListSkeleton label="Loading your account" rows={3} />
        )
      ) : (
        <>
          <View style={styles.pair}>
            <Text style={styles.label}>Name</Text>
            <Text style={styles.text}>{u?.name || "Not set"}</Text>
          </View>
          <View style={styles.pair}>
            <Text style={styles.label}>Email</Text>
            <View style={styles.inline}>
              <Text style={styles.text}>{u?.email || "None"}</Text>
              {u?.email && me.emailVerified !== undefined ? (
                <Text style={[styles.tag, me.emailVerified ? styles.tagGood : styles.tagWarn]}>{me.emailVerified ? "Verified" : "Not verified"}</Text>
              ) : null}
            </View>
          </View>
          <View style={styles.pair}>
            <Text style={styles.label}>Role on this server</Text>
            <Text style={styles.text}>{roleLabel(me.role ?? u?.role)}</Text>
          </View>
          {onSignOut ? (
            <View style={styles.actions}>
              <PillButton label="Sign out" onPress={onSignOut} small />
            </View>
          ) : null}
        </>
      )}
    </View>
  );
}

/** The app follows the device's light or dark setting and text size (ADR 0345). */
export function AppearanceCard() {
  const styles = useStyles();
  const t = useTheme();
  return (
    <View style={styles.card} accessibilityLabel="Appearance">
      <Text style={styles.cardTitle} role="heading">
        Appearance
      </Text>
      <Text style={styles.dim}>SuperBot follows your device&apos;s light or dark setting and its text size. Change them in your device&apos;s settings.</Text>
      <Text style={styles.text} testID="appearance-now">
        Now: {t.scheme === "dark" ? "Dark" : "Light"}
      </Text>
    </View>
  );
}

/** App lock (ADR 0078): off by default, and unavailable where there are no biometrics. */
export function AppLockCard() {
  const styles = useStyles();
  const { settings, availability, enable, disable, setLockAfter } = useAppLock();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const run = async (fn: () => Promise<string | null | void>, done: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const problem = await fn();
      if (problem) setError(problem);
      else setNotice(done);
    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  if (!availability) {
    return (
      <View style={styles.card} accessibilityLabel="App lock">
        <Text style={styles.cardTitle} role="heading">
          App lock
        </Text>
        <ListSkeleton label="Loading App lock" rows={2} />
      </View>
    );
  }

  const problem = availabilityProblem(availability);
  if (availability.kind === "unsupported") {
    return (
      <View style={styles.card} accessibilityLabel="App lock">
        <Text style={styles.cardTitle} role="heading">
          App lock
        </Text>
        <Text style={styles.dim}>{problem}</Text>
      </View>
    );
  }

  const label = availability.kind === "available" || availability.kind === "not-enrolled" ? availability.label : "biometrics";
  return (
    <View style={styles.card} accessibilityLabel="App lock">
      <Text style={styles.cardTitle} role="heading">
        App lock
      </Text>
      <Text style={styles.dim}>
        Ask for {label} or your device passcode when SuperBot opens, and hide your chats in the app switcher. This is kept on this device only; signing out turns it off.
      </Text>
      {notice ? (
        <Text style={styles.good} accessibilityRole="alert">
          {notice}
        </Text>
      ) : null}
      {error ? <InlineError message={error} /> : null}
      {problem ? <Text style={styles.warn}>{settings.enabled ? `${problem} Until then, SuperBot asks for your device passcode, or for you to sign out if it has none.` : problem}</Text> : null}
      <View style={styles.field} accessibilityLabel="App lock on or off">
        <Text style={styles.label}>App lock</Text>
        <Chips
          options={[
            { value: "on", label: "On" },
            { value: "off", label: "Off" },
          ]}
          value={settings.enabled ? "on" : "off"}
          onChange={(v) => {
            if (v === "on" && !settings.enabled) void run(enable, "App lock is on.");
            if (v === "off" && settings.enabled) void run(disable, "App lock is off.");
          }}
          disabled={busy || (!settings.enabled && !!problem)}
        />
      </View>
      {settings.enabled ? (
        <View style={styles.field} accessibilityLabel="Lock after">
          <Text style={styles.label}>Lock again after leaving the app</Text>
          <Chips options={LOCK_AFTER_OPTIONS} value={settings.lockAfter} onChange={(v) => void run(() => setLockAfter(v), `Locks ${lockAfterLabel(v).toLowerCase()}.`)} disabled={busy} />
        </View>
      ) : null}
    </View>
  );
}

const useStyles = themedStyles((t) => {
  const k = kit(t);
  return StyleSheet.create({
    root: k.root,
    body: k.body,
    section: k.section,
    card: k.card,
    cardTitle: k.cardTitle,
    field: k.field,
    label: k.label,
    good: k.good,
    warn: k.warn,
    dim: k.dim,
    text: k.text,
    tag: k.tag,
    tagGood: k.tagGood,
    tagWarn: k.tagWarn,
    actions: k.actions,
    pair: { gap: t.space.xxs },
    inline: { flexDirection: "row", flexWrap: "wrap", alignItems: "center", gap: t.space.sm },
  });
});
