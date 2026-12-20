import React, { useMemo, useState } from "react";
import { Platform, StyleSheet, Text, View } from "react-native";
import { useAnnounce } from "../src/announce";
import type { VersionGate } from "../src/protocol/client";
import { PROTOCOL_VERSION, type UpdateRequired } from "../src/protocol/schema";
import { guidanceFor, updatePathFor, type UpdatePath } from "../src/protocol/update";
import { themedStyles, type } from "../src/theme";
import { PillButton } from "./ui";

interface Props {
  /** botd's `426` body or `update_required` record, discovery's verdict, or null when the 426 couldn't be read. */
  update: UpdateRequired | VersionGate | null;
  clientVersion?: string;
  /** How this build updates; worked out from the platform when left out. */
  path?: UpdatePath;
  /** Rechecks discovery, for when the Server's administrator has upgraded it. */
  onCheckAgain?: () => void;
}

/**
 * Q21's inline update banner: names both versions, says who must act, and offers this
 * client's own update path. It never follows a link from the Server; there is none.
 */
export function ProtocolUpdateBanner({ update, clientVersion = PROTOCOL_VERSION, path, onCheckAgain }: Props) {
  const styles = useStyles();
  const guidance = guidanceFor(update, clientVersion);
  const how = useMemo(() => path ?? updatePathFor({ os: Platform.OS }), [path]);
  const [opening, setOpening] = useState(false);
  const [failed, setFailed] = useState(false);
  useAnnounce(guidance.title);

  const selfUpdate = guidance.action === "update_client";
  let hint: string | null = null;
  let button: React.ReactNode = null;
  if (selfUpdate && how.kind === "web") {
    hint = "Reload to get the version this Server serves.";
    button = <PillButton tone="primary" label="Reload" onPress={() => how.reload()} />;
  } else if (selfUpdate && how.kind === "desktop") {
    hint = failed ? `Couldn't open the download page. Visit ${how.url} in your browser.` : "Download and install the latest SuperBot desktop app.";
    const open = async () => {
      setOpening(true);
      setFailed(false);
      try {
        await how.open();
      } catch {
        setFailed(true);
      } finally {
        setOpening(false);
      }
    };
    button = <PillButton tone="primary" label="Get the update" busy={opening} busyLabel="Opening…" onPress={() => void open()} />;
  } else if (selfUpdate) {
    hint = how.kind === "desktop-manual" ? "Install the latest SuperBot desktop app from your administrator." : "Update SuperBot from your app store.";
  }

  return (
    <View accessible role="alert" aria-live="assertive" style={styles.banner} testID="protocol-update-banner">
      <View style={styles.text}>
        <Text style={styles.title}>{guidance.title}</Text>
        <Text style={styles.detail}>{guidance.detail}</Text>
        {hint ? <Text style={[styles.detail, failed && styles.failed]}>{hint}</Text> : null}
      </View>
      <View style={styles.actions}>
        {button}
        {onCheckAgain ? <PillButton small label="Check again" onPress={onCheckAgain} /> : null}
      </View>
    </View>
  );
}

const useStyles = themedStyles((t) =>
  StyleSheet.create({
    banner: {
      flexDirection: "row",
      flexWrap: "wrap",
      alignItems: "center",
      gap: t.space.md,
      marginHorizontal: t.space.lg,
      marginTop: t.space.md,
      paddingVertical: t.space.md,
      paddingHorizontal: t.space.lg,
      borderRadius: t.radius.lg,
      borderWidth: 1,
      borderColor: t.c.warning,
      backgroundColor: t.c.warningSoft,
    },
    text: { flex: 1, minWidth: 220, gap: t.space.xxs },
    title: { color: t.c.text, ...type(t, "md"), fontWeight: t.font.weight.semibold },
    detail: { color: t.c.textMuted, ...type(t, "sm") },
    failed: { color: t.c.danger },
    actions: { flexDirection: "row", alignItems: "center", gap: t.space.sm },
  }),
);
