import React, { useCallback, useEffect, useState } from "react";
import { Pressable, StyleSheet, Switch, Text, TextInput, View } from "react-native";
import { ApiError, type SuperBotApi } from "../src/api";
import { COPY_LABEL, copyText } from "../src/clipboard";
import { confirmAsync } from "../src/dialogs";
import { errorText, friendlyError } from "../src/errors";
import { formatExpiry, relativeTime } from "../src/invite";
import { themedStyles, type, useTheme } from "../src/theme";
import type { ApiKey, ApiKeyList, NewApiKey } from "../src/types";
import { Chips } from "./Chips";
import { EmptyState } from "./EmptyState";
import { InlineError } from "./ErrorState";
import { ListSkeleton } from "./Skeleton";
import { kit, PillButton, usePlaceholder } from "./ui";

export type ApiKeysApi = Pick<SuperBotApi, "apiKeys" | "createApiKey" | "rotateApiKey" | "revokeApiKey">;

type Grace = 0 | 60 | 1440;

/** The picker's value for a key that never expires. */
const NEVER = 0;
const DEFAULT_CHOICES = [30, 90, 365];
const DEFAULT_DAYS = 90;

function daysLabel(d: number): string {
  if (d === NEVER) return "Never";
  return d === 365 ? "1 year" : `${d} days`;
}

/** The lifetimes the server allows, its default first picked. */
function expiryOptions(list: ApiKeyList): { options: { value: number; label: string }[]; initial: number } {
  const days = list.expiryChoices ?? DEFAULT_CHOICES;
  const values = list.neverExpires ? [...days, NEVER] : days;
  const fallback = list.defaultExpiryDays ?? DEFAULT_DAYS;
  return { options: values.map((value) => ({ value, label: daysLabel(value) })), initial: values.includes(fallback) ? fallback : values[0] };
}

const GRACE: readonly { value: Grace; label: string }[] = [
  { value: 0, label: "Now" },
  { value: 60, label: "In 1 hour" },
  { value: 1440, label: "In 24 hours" },
];

/** "Created 3 d ago · last used 1 h ago · expires in 27 days". */
function keyLine(k: ApiKey, now: number): string {
  const ends = k.endsAt ?? k.expiresAt;
  const expiry = ends === null ? "never expires" : `${k.endsAt ? "ends" : "expires"} ${formatExpiry(ends, now)}`;
  return `Created ${relativeTime(k.createdAt, now).toLowerCase()} · last used ${relativeTime(k.lastUsedAt, now).toLowerCase()} · ${expiry}`;
}

/**
 * Your API keys (ADR 0353): long-lived keys that sign in botctl and scripts as you, without a code.
 * A new key is shown once; the server keeps only its hash and last four characters.
 * Nothing shows on a server from before API keys.
 */
export function ApiKeysSection({ api }: { api: ApiKeysApi }) {
  const styles = useStyles();
  const t = useTheme();
  const placeholder = usePlaceholder();
  const [keys, setKeys] = useState<ApiKey[] | null | undefined>(undefined);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [label, setLabel] = useState("");
  const [expiry, setExpiry] = useState<ReturnType<typeof expiryOptions>>(() => expiryOptions({ keys: [], max: 0 }));
  const [days, setDays] = useState(DEFAULT_DAYS);
  const [readOnly, setReadOnly] = useState(false);
  const [rotating, setRotating] = useState<string | null>(null);
  const [grace, setGrace] = useState<Grace>(60);
  const [shown, setShown] = useState<NewApiKey | null>(null);
  const [copied, setCopied] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoadError(null);
    try {
      const list = await api.apiKeys();
      setKeys(list.keys);
      setExpiry(expiryOptions(list));
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) setKeys(null);
      else setLoadError(errorText(e, "Couldn't load your API keys"));
    }
  }, [api]);

  useEffect(() => {
    void load();
  }, [load]);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      await load();
    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setBusy(false);
    }
  };

  const reveal = (k: NewApiKey) => {
    setShown(k);
    setCopied(null);
  };

  const startCreating = () => {
    setDays(expiry.initial);
    setCreating(true);
  };

  const create = () =>
    void run(async () => {
      reveal(await api.createApiKey({ label: label.trim(), expiresInDays: days === NEVER ? null : days, readOnly }));
      setCreating(false);
      setLabel("");
      setReadOnly(false);
    });

  const rotate = (id: string) =>
    void run(async () => {
      reveal(await api.rotateApiKey(id, grace));
      setRotating(null);
    });

  const revoke = async (k: ApiKey) => {
    const ok = await confirmAsync(`Revoke "${k.label}"?`, `The key ending in ${k.last4} stops working now. Anything using it will need a new key.`, "Revoke");
    if (ok) void run(() => api.revokeApiKey(k.id));
  };

  if (keys === null) return null;

  const title = (
    <Text style={styles.cardTitle} role="heading">
      API keys
    </Text>
  );

  if (keys === undefined) {
    return (
      <View style={styles.card} accessibilityLabel="API keys">
        {title}
        {loadError ? <InlineError message={loadError} onRetry={load} /> : <ListSkeleton label="Loading your API keys" rows={2} />}
      </View>
    );
  }

  if (shown) {
    return (
      <View style={styles.card} accessibilityLabel="API keys">
        {title}
        <View style={styles.notice}>
          <Text style={styles.warnStrong}>Copy it now. This key is shown once and can't be shown again.</Text>
        </View>
        <Text style={styles.label}>{shown.label}</Text>
        <Text style={styles.key} selectable testID="api-key-value">
          {shown.key}
        </Text>
        {shown.replaced ? (
          <Text style={styles.dim}>{shown.replaced.endsAt <= Date.now() ? "The old key stopped working." : `The old key stops working ${formatExpiry(shown.replaced.endsAt)}.`}</Text>
        ) : null}
        <Text style={styles.dim}>Use it with botctl login --key, or send it as "Authorization: Bearer" from a script.</Text>
        <View style={styles.actions}>
          <PillButton small label={copied ? "Copied" : copied === false ? "Select and copy it" : `${COPY_LABEL} key`} onPress={() => void copyText(shown.key).then(setCopied)} />
          <PillButton small tone="primary" label="I've saved it" onPress={() => setShown(null)} />
        </View>
      </View>
    );
  }

  const now = Date.now();
  const form = creating ? (
    <View style={styles.field} accessibilityLabel="New API key">
      <Text style={styles.label}>Label</Text>
      <TextInput
        style={styles.input}
        value={label}
        onChangeText={setLabel}
        placeholder="Laptop CLI"
        placeholderTextColor={placeholder}
        accessibilityLabel="Label"
        maxLength={100}
        editable={!busy}
      />
      <Text style={styles.label}>Expires after</Text>
      <Chips options={expiry.options} value={days} onChange={setDays} disabled={busy} />
      <View style={styles.switchRow}>
        <Switch value={readOnly} onValueChange={setReadOnly} disabled={busy} trackColor={{ false: t.c.borderStrong, true: t.c.accent }} accessibilityLabel="Read-only" />
        <Text style={styles.text}>Read-only: it can look, but not change anything</Text>
      </View>
      <View style={styles.actions}>
        <PillButton small label="Cancel" onPress={() => setCreating(false)} disabled={busy} />
        <PillButton small tone="primary" label="Create key" busy={busy} busyLabel="Creating…" disabled={!label.trim()} onPress={create} />
      </View>
    </View>
  ) : null;

  return (
    <View style={styles.card} accessibilityLabel="API keys">
      {title}
      {error ? <InlineError message={error} /> : null}
      {!keys.length && !creating ? (
        <EmptyState compact title="No API keys" message="Use an API key to sign in botctl or a script without a code." action={{ label: "Create an API key", onPress: startCreating }} />
      ) : (
        <>
          <Text style={styles.dim}>Keys sign in botctl and scripts as you, with your permissions. Keep them like passwords.</Text>
          {keys.map((k, i) => (
            <View key={k.id} style={[styles.row, i === 0 && styles.rowFirst]} accessibilityLabel={`API key ${k.label}`}>
              <View style={styles.rowMain}>
                <View style={styles.tags}>
                  <Text style={styles.strong}>{k.label}</Text>
                  <Text style={styles.mono}>…{k.last4}</Text>
                  {k.readOnly ? <Text style={styles.tag}>Read-only</Text> : null}
                  {k.endsAt ? <Text style={[styles.tag, styles.tagWarn]}>Rotated</Text> : null}
                </View>
                <Text style={styles.dim}>{keyLine(k, now)}</Text>
                {rotating === k.id ? (
                  <View style={styles.field} accessibilityLabel={`Rotate ${k.label}`}>
                    <Text style={styles.label}>The old key stops working</Text>
                    <Chips options={GRACE} value={grace} onChange={setGrace} disabled={busy} />
                    <View style={styles.actions}>
                      <PillButton small label="Cancel" onPress={() => setRotating(null)} disabled={busy} />
                      <PillButton small tone="primary" label="Make a new key" busy={busy} busyLabel="Rotating…" onPress={() => rotate(k.id)} />
                    </View>
                  </View>
                ) : null}
              </View>
              {rotating !== k.id ? (
                <View style={styles.actions}>
                  {!k.endsAt ? (
                    <Pressable style={({ pressed }) => [styles.btn, pressed && styles.pressed]} onPress={() => setRotating(k.id)} disabled={busy} accessibilityRole="button" accessibilityLabel={`Rotate ${k.label}`}>
                      <Text style={styles.btnText}>Rotate</Text>
                    </Pressable>
                  ) : null}
                  <Pressable style={({ pressed }) => [styles.btn, styles.danger, pressed && styles.pressed]} onPress={() => void revoke(k)} disabled={busy} accessibilityRole="button" accessibilityLabel={`Revoke ${k.label}`}>
                    <Text style={[styles.btnText, styles.dangerText]}>Revoke</Text>
                  </Pressable>
                </View>
              ) : null}
            </View>
          ))}
          {form ?? (
            <View style={styles.actions}>
              <PillButton small label="Create an API key" onPress={startCreating} disabled={busy} />
            </View>
          )}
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
    field: k.field,
    label: k.label,
    text: { ...k.text, flex: 1 },
    strong: k.strong,
    dim: k.dim,
    mono: k.mono,
    row: { ...k.row, alignItems: "flex-start", flexWrap: "wrap" },
    rowFirst: k.rowFirst,
    rowMain: { flex: 1, minWidth: 200, gap: t.space.xs },
    tags: { ...k.tags, alignItems: "center" },
    tag: k.tag,
    tagWarn: k.tagWarn,
    actions: k.actions,
    switchRow: { flexDirection: "row", alignItems: "center", gap: t.space.sm },
    input: k.input,
    notice: k.noticeWarn,
    warnStrong: { ...k.warn, fontWeight: t.font.weight.semibold },
    key: { ...k.inset, ...k.mono, ...type(t, "md") },
    btn: { ...k.btn, ...k.btnSmall },
    btnText: k.btnText,
    pressed: k.btnPressed,
    danger: k.danger,
    dangerText: k.dangerText,
  });
});
