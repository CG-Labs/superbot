import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Text, View } from "react-native";
import { sessionName, sortSessions } from "../src/account";
import { ApiError, type SuperBotApi } from "../src/api";
import { confirmAsync } from "../src/dialogs";
import { errorText, friendlyError } from "../src/errors";
import { relativeTime, signInMethod } from "../src/invite";
import { themedStyles } from "../src/theme";
import type { MySession } from "../src/types";
import { InlineError } from "./ErrorState";
import { ListSkeleton } from "./Skeleton";
import { kit, PillButton } from "./ui";

export type DevicesApi = Pick<SuperBotApi, "mySessions" | "revokeMySession">;

interface Props {
  api: DevicesApi;
  /** Signs this device out, as Sign out does everywhere else in the app. */
  onSignOut?: () => void;
  /** Changes when another card may have ended sessions, to load them again. */
  refreshKey?: unknown;
}

/** Your sessions on this server (ADR 0353): this device first, each with Sign out. */
export function DevicesCard({ api, onSignOut, refreshKey }: Props) {
  const styles = useStyles();
  const [list, setList] = useState<MySession[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setList(sortSessions(await api.mySessions()));
      setLoadError(null);
    } catch (e) {
      setLoadError(errorText(e, "Couldn't load your devices"));
    }
  }, [api]);
  useEffect(() => {
    void load();
  }, [load, refreshKey]);

  const end = async (ids: string[], done: string) => {
    setBusy(ids.length > 1 ? "others" : ids[0]);
    setError(null);
    setNotice(null);
    const failed: unknown[] = [];
    for (const id of ids) {
      try {
        await api.revokeMySession(id);
      } catch (e) {
        // Already ended (expired, or signed out elsewhere) is what was asked for.
        if (!(e instanceof ApiError && e.status === 404)) failed.push(e);
      }
    }
    if (!failed.length) setNotice(done);
    else if (ids.length === 1) setError(friendlyError(failed[0]));
    else setError(`Couldn't sign out ${failed.length} of ${ids.length} sessions. ${friendlyError(failed[0])}`);
    setBusy(null);
    await load();
  };

  const signOut = async (s: MySession) => {
    const name = sessionName(s);
    if (s.current) {
      if (onSignOut && (await confirmAsync("Sign out of this device?", "You'll need to sign in again here.", "Sign out"))) onSignOut();
      return;
    }
    if (!(await confirmAsync(`Sign out ${name}?`, "It will need to sign in again.", "Sign out"))) return;
    await end([s.id], `Signed out ${name}.`);
  };

  const others = list?.filter((s) => !s.current) ?? [];
  const signOutOthers = async () => {
    if (!(await confirmAsync("Sign out everywhere else?", `Your ${others.length} other sessions will need to sign in again.`, "Sign out"))) return;
    await end(
      others.map((s) => s.id),
      "Signed out everywhere else.",
    );
  };

  return (
    <View style={styles.card} accessibilityLabel="Devices">
      <Text style={styles.cardTitle} role="heading">
        Devices
      </Text>
      <Text style={styles.dim}>Where you&apos;re signed in to this server.</Text>
      {notice ? (
        <Text style={styles.good} accessibilityRole="alert">
          {notice}
        </Text>
      ) : null}
      {error ? <InlineError message={error} /> : null}
      {!list ? (
        loadError ? (
          <InlineError message={loadError} onRetry={load} />
        ) : (
          <ListSkeleton label="Loading devices" rows={3} />
        )
      ) : (
        <>
          {list.map((s, i) => {
            const name = sessionName(s);
            const method = signInMethod(s.method, s.idpProvider);
            return (
              <View key={s.id} style={[styles.row, i === 0 && styles.rowFirst]} accessibilityLabel={s.current ? `${name}, this device` : name} testID="device">
                <View style={styles.grow}>
                  <View style={styles.titleLine}>
                    <Text style={styles.label}>{name}</Text>
                    {s.current ? <Text style={[styles.tag, styles.tagAccent]}>This device</Text> : null}
                  </View>
                  <Text style={styles.dim}>
                    {s.current ? "Active now" : `Last used ${relativeTime(s.lastSeenAt).toLowerCase()}`}
                    {s.ip ? ` · ${s.ip}` : ""}
                    {method ? ` · signed in with ${method}` : ""}
                  </Text>
                </View>
                {s.current && !onSignOut ? null : (
                  <PillButton
                    label={s.current ? "Sign out of this device" : `Sign out ${name}`}
                    busyLabel="Signing out…"
                    busy={busy === s.id}
                    disabled={!!busy && busy !== s.id}
                    onPress={() => void signOut(s)}
                    small
                  />
                )}
              </View>
            );
          })}
          {others.length > 1 ? (
            <View style={styles.actions}>
              <PillButton label="Sign out everywhere else" busyLabel="Signing out…" busy={busy === "others"} disabled={!!busy && busy !== "others"} onPress={() => void signOutOthers()} small />
            </View>
          ) : null}
        </>
      )}
    </View>
  );
}

const useStyles = themedStyles((t) => {
  const k = kit(t);
  return StyleSheet.create({
    card: k.card,
    cardTitle: k.cardTitle,
    row: k.row,
    rowFirst: k.rowFirst,
    label: k.label,
    dim: k.dim,
    good: k.good,
    tag: k.tag,
    tagAccent: k.tagAccent,
    actions: k.actions,
    grow: { flex: 1, minWidth: 0, gap: t.space.xxs },
    titleLine: { flexDirection: "row", flexWrap: "wrap", alignItems: "center", gap: t.space.sm },
  });
});
