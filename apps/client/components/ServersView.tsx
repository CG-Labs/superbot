import React, { useState } from "react";
import { ScrollView, StyleSheet, Text, TextInput, View } from "react-native";
import { confirmAsync } from "../src/dialogs";
import { friendlyError } from "../src/errors";
import { healthLabel, type ServerHealth } from "../src/serverHealth";
import { hostOf, type SavedServer } from "../src/servers";
import { useSuperBot } from "../src/SuperBotContext";
import { themedStyles } from "../src/theme";
import { EmptyState } from "./EmptyState";
import { InlineError } from "./ErrorState";
import { HealthDot } from "./ServerSwitcher";
import { Card, kit, PageHeader, PillButton, usePlaceholder } from "./ui";

/** What a server's row says beyond its state, and what to do about it. */
function stateLine(s: SavedServer, h: ServerHealth | undefined, elsewhere: boolean): string | null {
  if (elsewhere && h !== "unreachable") return `Opens on ${hostOf(s.url)}'s own page, where you sign in to it.`;
  switch (h) {
    case "unreachable":
      return `Can't reach ${hostOf(s.url)}. Check your connection, or that the server is running.`;
    case "pending":
      return "An admin will review your account.";
    default:
      return null;
  }
}

interface Props {
  onBack: () => void;
  /** The current server's personal secrets (ADR 0044), shown as Provider keys. */
  onOpenProviderKeys: () => void;
}

/** Settings → Servers & keys (ADR 0353): the servers this device remembers, and the current one's keys. */
export function ServersView({ onBack, onOpenProviderKeys }: Props) {
  const { servers, currentServer, defaultServerId, serverHealth, api, addServer, switchServer, checkServers } = useSuperBot();
  const styles = useStyles();
  const [error, setError] = useState<string | null>(null);

  return (
    <View style={styles.root}>
      <PageHeader title="Servers & keys" onBack={onBack} backText="‹ Settings" backLabel="Back to Settings" />
      <ScrollView contentContainerStyle={styles.body}>
        <Text style={styles.section} role="heading">
          Servers
        </Text>
        {servers.length === 0 ? (
          <EmptyState title="No servers yet" message="Add the address your admin gave you to sign in." action={{ label: "Add a server", onPress: () => void addServer() }} />
        ) : (
          servers.map((s) => (
            <ServerCard
              key={s.id}
              server={s}
              health={serverHealth[s.id]}
              current={!!api && s.id === currentServer?.id}
              isDefault={s.id === defaultServerId}
              onSignIn={() => void switchServer(s.id).catch((err) => setError(friendlyError(err)))}
              onRetry={() => checkServers(s.id)}
              onOpenProviderKeys={onOpenProviderKeys}
            />
          ))
        )}
        {error ? <InlineError message={error} /> : null}
        {servers.length ? <PillButton label="+ Add a server" onPress={() => void addServer()} /> : null}
      </ScrollView>
    </View>
  );
}

interface CardProps {
  server: SavedServer;
  health: ServerHealth | undefined;
  current: boolean;
  isDefault: boolean;
  onSignIn: () => void;
  onRetry: () => Promise<void>;
  onOpenProviderKeys: () => void;
}

function ServerCard({ server: s, health, current, isDefault, onSignIn, onRetry, onOpenProviderKeys }: CardProps) {
  const { renameServer, setDefaultServer, signOutServer, removeServer, opensElsewhere } = useSuperBot();
  const styles = useStyles();
  const placeholder = usePlaceholder();
  const [renaming, setRenaming] = useState(false);
  const [name, setName] = useState(s.name);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const elsewhere = !current && opensElsewhere(s.url);
  const line = stateLine(s, health, elsewhere);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(friendlyError(err));
    } finally {
      setBusy(false);
    }
  };
  const onRemove = async () => {
    const ok = await confirmAsync(`Remove ${s.name}?`, `This signs you out of ${hostOf(s.url)} on this device and forgets it. You can add it again later.`, "Remove");
    if (ok) await run(() => removeServer(s.id));
  };

  return (
    <Card accessibilityLabel={`${s.name}, ${healthLabel(health)}`}>
      <View style={styles.head}>
        <HealthDot health={health} />
        <Text style={styles.name} role="heading" numberOfLines={1}>
          {s.name}
        </Text>
        <View style={styles.tags}>
          {current ? <Text style={[styles.tag, styles.tagAccent]}>In use</Text> : null}
          {isDefault ? <Text style={styles.tag}>Default</Text> : null}
        </View>
      </View>
      <Text style={styles.dim} selectable>
        {s.url}
      </Text>
      {s.email ? <Text style={styles.dim}>{s.email}</Text> : null}
      <Text style={styles.label}>{healthLabel(health)}</Text>
      {line ? <Text style={health === "unreachable" ? styles.warn : styles.dim}>{line}</Text> : null}
      {error ? <InlineError message={error} /> : null}
      {renaming ? (
        <View style={styles.field}>
          <Text style={styles.label}>Name</Text>
          <TextInput
            style={styles.input}
            value={name}
            onChangeText={setName}
            placeholder={hostOf(s.url)}
            placeholderTextColor={placeholder}
            accessibilityLabel={`New name for ${s.name}`}
            autoFocus
            maxLength={64}
            onSubmitEditing={() => void run(async () => (await renameServer(s.id, name), setRenaming(false)))}
          />
          <View style={styles.actions}>
            <PillButton small tone="primary" label="Save" disabled={busy} onPress={() => void run(async () => (await renameServer(s.id, name), setRenaming(false)))} />
            <PillButton small label="Cancel" disabled={busy} onPress={() => (setRenaming(false), setName(s.name))} />
          </View>
        </View>
      ) : (
        <View style={styles.actions}>
          {elsewhere ? <PillButton small tone="primary" label="Open" hint={`Open ${s.name} on its own page`} onPress={onSignIn} /> : null}
          {health === "signed_out" && !elsewhere ? <PillButton small tone="primary" label="Sign in" hint={`Sign in to ${s.name}`} onPress={onSignIn} /> : null}
          {health === "unreachable" ? <PillButton small tone="primary" label="Try again" hint={`Check ${s.name} again`} onPress={() => void run(onRetry)} /> : null}
          <PillButton small label="Rename" hint={`Rename ${s.name}`} disabled={busy} onPress={() => (setName(s.name), setRenaming(true))} />
          {!isDefault ? <PillButton small label="Make default" hint={`Open ${s.name} when the app starts`} disabled={busy} onPress={() => void run(() => setDefaultServer(s.id))} /> : null}
          {health !== "signed_out" && !elsewhere ? <PillButton small label="Sign out" hint={`Sign out of ${s.name}`} disabled={busy} onPress={() => void run(() => signOutServer(s.id))} /> : null}
          <PillButton small label="Remove" hint={`Sign out of ${s.name} and forget it`} disabled={busy} onPress={() => void onRemove()} />
        </View>
      )}
      {current ? (
        <View style={styles.field}>
          <Text style={styles.label}>Provider keys</Text>
          <Text style={styles.dim}>Keys your Bots use on this server, like an OpenRouter or Anthropic key.</Text>
          <View style={styles.actions}>
            <PillButton small label="Provider keys" onPress={onOpenProviderKeys} />
          </View>
        </View>
      ) : null}
    </Card>
  );
}

const useStyles = themedStyles((t) => {
  const k = kit(t);
  return StyleSheet.create({
    root: k.root,
    body: k.body,
    section: k.section,
    head: { flexDirection: "row", alignItems: "center", gap: t.space.sm },
    name: { ...k.cardTitle, flexShrink: 1 },
    tags: { ...k.tags, marginLeft: "auto" },
    tag: k.tag,
    tagAccent: k.tagAccent,
    dim: k.dim,
    label: k.label,
    warn: k.warn,
    field: k.field,
    input: k.input,
    actions: k.actions,
  });
});
