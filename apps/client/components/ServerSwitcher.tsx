import React, { useState } from "react";
import { Modal, Pressable, ScrollView, StyleSheet, Text, View } from "react-native";
import { friendlyError } from "../src/errors";
import { healthLabel, type ServerHealth } from "../src/serverHealth";
import { hostOf, type SavedServer } from "../src/servers";
import { useSuperBot } from "../src/SuperBotContext";
import { hairline, themedStyles, type, useTheme, type Theme } from "../src/theme";
import { InlineError } from "./ErrorState";
import { useModalAnimation } from "./Shell";
import { kit } from "./ui";

function dotColor(t: Theme, h: ServerHealth | undefined): string | null {
  switch (h) {
    case "ok":
      return t.c.success;
    case "unreachable":
      return t.c.danger;
    case "update_needed":
    case "pending":
      return t.c.warning;
    default:
      return null;
  }
}

/**
 * A server's state as a dot. Signed out and not yet checked are hollow rings. The dot
 * itself is hidden from screen readers: callers put `healthLabel` in words beside it.
 */
export function HealthDot({ health, size = 10 }: { health: ServerHealth | undefined; size?: number }) {
  const t = useTheme();
  const fill = dotColor(t, health);
  return (
    <View
      testID={`health-dot-${health ?? "checking"}`}
      importantForAccessibility="no-hide-descendants"
      accessibilityElementsHidden
      style={{
        width: size,
        height: size,
        borderRadius: size / 2,
        backgroundColor: fill ?? "transparent",
        borderWidth: fill ? 0 : 1.5,
        borderColor: t.c.textFaint,
      }}
    />
  );
}

/** What a screen reader says for a server in the switcher. */
export function serverRowLabel(s: SavedServer, opts: { health: ServerHealth | undefined; current: boolean; isDefault: boolean }): string {
  const parts = [s.name, hostOf(s.url), healthLabel(opts.health)];
  if (opts.current) parts.push("current");
  if (opts.isDefault) parts.push("default");
  return parts.join(", ");
}

/**
 * The top of the sidebar (ADR 0353): the server on screen with its health, opening a list
 * of saved servers to switch between, add one, or manage them. With one server it still
 * shows, so adding another is easy to find.
 */
export function ServerSwitcher({ onManage }: { onManage: () => void }) {
  const { servers = [], currentServer, defaultServerId, serverHealth = {}, switchServer, addServer } = useSuperBot();
  const styles = useStyles();
  const animation = useModalAnimation();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  if (!currentServer) return null;

  const health = serverHealth[currentServer.id];
  const close = () => {
    setOpen(false);
    setError(null);
  };
  const pick = async (s: SavedServer) => {
    if (s.id === currentServer.id) return close();
    setBusy(s.id);
    setError(null);
    try {
      await switchServer(s.id);
      close();
    } catch (err) {
      setError(`Can't reach ${hostOf(s.url)}. ${friendlyError(err)}`);
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <Pressable
        style={({ pressed }) => [styles.button, pressed && styles.pressed]}
        onPress={() => setOpen(true)}
        role="button"
        aria-label={`Server: ${currentServer.name}, ${healthLabel(health)}`}
        accessibilityHint="Switch servers, add one, or manage them"
      >
        <HealthDot health={health} />
        <Text style={styles.name} numberOfLines={1}>
          {currentServer.name}
        </Text>
        {health && health !== "ok" ? (
          <Text style={styles.state} numberOfLines={1}>
            {healthLabel(health)}
          </Text>
        ) : null}
        <Text style={styles.chevron} importantForAccessibility="no" accessibilityElementsHidden>
          ⌄
        </Text>
      </Pressable>
      <Modal visible={open} transparent animationType={animation} onRequestClose={close}>
        <Pressable style={styles.backdrop} onPress={close} accessibilityLabel="Close servers" role="button">
          <Pressable style={styles.sheet} onPress={() => {}} accessible={false}>
            <ScrollView contentContainerStyle={styles.sheetBody}>
              <Text style={styles.title} role="heading">
                Servers
              </Text>
              {servers.map((s) => {
                const h = serverHealth[s.id];
                const current = s.id === currentServer.id;
                const isDefault = s.id === defaultServerId;
                return (
                  <Pressable
                    key={s.id}
                    style={({ pressed }) => [styles.row, current && styles.rowCurrent, pressed && styles.pressed]}
                    onPress={() => void pick(s)}
                    disabled={!!busy}
                    role="button"
                    aria-label={serverRowLabel(s, { health: h, current, isDefault })}
                    aria-selected={current}
                    aria-busy={busy === s.id}
                  >
                    <HealthDot health={h} />
                    <View style={styles.meta}>
                      <Text style={styles.rowName} numberOfLines={1}>
                        {s.name}
                      </Text>
                      <Text style={styles.host} numberOfLines={1}>
                        {hostOf(s.url)} · {busy === s.id ? "Opening…" : healthLabel(h)}
                      </Text>
                    </View>
                    {isDefault ? <Text style={styles.tag}>Default</Text> : null}
                    {current ? <Text style={styles.check}>✓</Text> : null}
                  </Pressable>
                );
              })}
              {error ? <InlineError message={error} /> : null}
              <View style={styles.divider} />
              <Pressable
                style={({ pressed }) => [styles.action, pressed && styles.pressed]}
                onPress={() => {
                  close();
                  void addServer();
                }}
                role="button"
              >
                <Text style={styles.actionText}>+ Add a server</Text>
              </Pressable>
              <Pressable
                style={({ pressed }) => [styles.action, pressed && styles.pressed]}
                onPress={() => {
                  close();
                  onManage();
                }}
                role="button"
              >
                <Text style={styles.actionText}>Manage servers…</Text>
              </Pressable>
            </ScrollView>
          </Pressable>
        </Pressable>
      </Modal>
    </>
  );
}

const useStyles = themedStyles((t) => {
  const k = kit(t);
  return StyleSheet.create({
    button: {
      flexDirection: "row",
      alignItems: "center",
      gap: t.space.sm,
      marginTop: t.space.sm,
      paddingHorizontal: t.space.sm,
      paddingVertical: t.space.sm,
      borderRadius: t.radius.md,
    },
    pressed: { backgroundColor: t.c.hover },
    name: { flexShrink: 1, color: t.c.text, ...type(t, "md"), fontWeight: t.font.weight.medium },
    state: { color: t.c.textMuted, ...type(t, "sm") },
    chevron: { marginLeft: "auto", color: t.c.textMuted, ...type(t, "md") },
    backdrop: k.backdrop,
    sheet: { ...k.sheet, maxWidth: 420 },
    sheetBody: { padding: t.space.lg, gap: t.space.xs },
    title: { ...k.cardTitle, marginBottom: t.space.sm },
    row: { flexDirection: "row", alignItems: "center", gap: t.space.md, padding: t.space.sm, borderRadius: t.radius.md },
    rowCurrent: { backgroundColor: t.c.selected },
    meta: { flex: 1, minWidth: 0 },
    rowName: k.strong,
    host: k.dim,
    tag: k.tag,
    check: { color: t.c.accentText, ...type(t, "md"), fontWeight: t.font.weight.semibold },
    divider: { height: hairline, backgroundColor: t.c.border, marginVertical: t.space.sm },
    action: { paddingHorizontal: t.space.sm, paddingVertical: t.space.sm, borderRadius: t.radius.md },
    actionText: { color: t.c.accentText, ...type(t, "md") },
  });
});
