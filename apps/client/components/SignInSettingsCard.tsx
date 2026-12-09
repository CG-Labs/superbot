import React, { useCallback, useEffect, useState } from "react";
import { StyleSheet, Switch, Text, View } from "react-native";
import type { SuperBotApi } from "../src/api";
import { COPY_LABEL, copyText } from "../src/clipboard";
import { errorText, friendlyError } from "../src/errors";
import { themedStyles, useTheme } from "../src/theme";
import type { SignInProvider, SignInSettings } from "../src/types";
import { InlineError } from "./ErrorState";
import { ListSkeleton } from "./Skeleton";
import { kit, PillButton } from "./ui";

export type SignInApi = Pick<SuperBotApi, "signInSettings" | "setProviderHidden">;

interface Props {
  api: SignInApi;
  /** Opens Users → Pending. */
  onOpenPending?: () => void;
}

/** What each sign-up policy means, for `ACCOUNT_SIGNUP`. */
export function signupLabel(s: SignInSettings["signup"]): string {
  switch (s.policy) {
    case "approval":
      return "Anyone can make an account; an admin turns it on.";
    case "domains":
      return `People with an email at ${s.domains.join(", ")} can make an account once they confirm it.`;
    case "open":
      return "Anyone who confirms their email can make an account.";
    default:
      return "Off: only admins add people.";
  }
}

function ProviderRow({ p, first, busy, onHidden }: { p: SignInProvider; first: boolean; busy: boolean; onHidden: (hidden: boolean) => void }) {
  const styles = useStyles();
  const t = useTheme();
  const [copied, setCopied] = useState(false);
  const shown = p.on && !p.hidden;
  return (
    <View style={[styles.row, first && styles.rowFirst]} accessibilityLabel={`${p.label} sign-in`}>
      <View style={styles.head}>
        <Text style={styles.strong}>{p.label}</Text>
        <Text style={[styles.tag, shown ? styles.tagGood : p.on ? styles.tagWarn : null]}>{shown ? "On" : p.on ? "Hidden" : "Off"}</Text>
      </View>
      {!p.on && p.missing.length ? <Text style={styles.dim}>Set {p.missing.join(", ")}.</Text> : null}
      {p.warning ? <Text style={styles.warn}>{p.warning}</Text> : null}
      {p.redirectUri ? (
        <View style={styles.uri}>
          <Text style={styles.faint}>Redirect URI to register</Text>
          <Text style={styles.mono} selectable>
            {p.redirectUri}
          </Text>
          <View style={styles.actions}>
            <PillButton
              small
              label={copied ? "Copied" : COPY_LABEL}
              onPress={() => {
                void copyText(p.redirectUri ?? "").then(setCopied);
              }}
              hint={`${COPY_LABEL} the redirect URI for ${p.label}`}
            />
          </View>
        </View>
      ) : null}
      {p.on ? (
        <View style={styles.switchRow}>
          <Text style={styles.label}>Show on the sign-in screen</Text>
          <Switch
            value={!p.hidden}
            disabled={busy}
            onValueChange={(v) => onHidden(!v)}
            trackColor={{ false: t.c.borderStrong, true: t.c.accent }}
            accessibilityLabel={`Show ${p.label} on the sign-in screen`}
          />
        </View>
      ) : null}
    </View>
  );
}

/**
 * Settings → Sign-in (ADR 0353), for admins: each provider, what it still needs and its
 * redirect URI, a switch to hide it, and the sign-up policy. Credentials are set on the
 * server, never here.
 */
export function SignInSettingsCard({ api, onOpenPending }: Props) {
  const styles = useStyles();
  const [view, setView] = useState<SignInSettings | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState<ReadonlySet<string>>(() => new Set());

  const load = useCallback(async () => {
    setLoadError(null);
    try {
      setView(await api.signInSettings());
    } catch (e) {
      setLoadError(errorText(e, "Couldn't load the sign-in settings"));
    }
  }, [api]);

  useEffect(() => {
    void load();
  }, [load]);

  const setHidden = async (id: string, hidden: boolean) => {
    if (saving.has(id)) return;
    setSaving((s) => new Set(s).add(id));
    setError(null);
    try {
      const p = await api.setProviderHidden(id, hidden);
      setView((v) => (v ? { ...v, providers: v.providers.map((q) => (q.id === id ? p : q)) } : v));
    } catch (e) {
      setError(friendlyError(e));
    } finally {
      setSaving((s) => {
        const next = new Set(s);
        next.delete(id);
        return next;
      });
    }
  };

  if (!view) {
    return (
      <View style={styles.card} accessibilityLabel="Sign-in">
        <Text style={styles.cardTitle} role="heading">
          Sign-in
        </Text>
        {loadError ? <InlineError message={loadError} onRetry={load} /> : <ListSkeleton label="Loading the sign-in settings" rows={3} />}
      </View>
    );
  }

  return (
    <View style={styles.card} accessibilityLabel="Sign-in">
      <Text style={styles.cardTitle} role="heading">
        Sign-in
      </Text>
      <Text style={styles.dim}>
        Set credentials in the server&apos;s .env, or secrets with botctl secret set, then restart. This screen never takes a secret.
      </Text>
      {error ? <InlineError message={error} /> : null}
      <View>
        {view.providers.map((p, i) => (
          <ProviderRow key={p.id} p={p} first={i === 0} busy={saving.has(p.id)} onHidden={(h) => void setHidden(p.id, h)} />
        ))}
      </View>
      <View style={styles.field} accessibilityLabel="Sign-up">
        <Text style={styles.label}>Sign-up</Text>
        <Text style={styles.text}>{signupLabel(view.signup)}</Text>
        {view.signup.policy !== "off" ? <Text style={styles.dim}>New accounts are {view.signup.role === "readonly" ? "read-only" : "members"}.</Text> : null}
        <Text style={styles.faint}>Change it with ACCOUNT_SIGNUP (off, approval, domains or open), ACCOUNT_SIGNUP_ROLE and ACCOUNT_SIGNUP_DOMAINS.</Text>
        {view.pending ? (
          <View style={styles.actions}>
            <Text style={styles.warn}>
              {view.pending === 1 ? "1 account waits" : `${view.pending} accounts wait`} for approval.
            </Text>
            {onOpenPending ? <PillButton small label="Review" onPress={onOpenPending} /> : null}
          </View>
        ) : null}
      </View>
      <View style={styles.field} accessibilityLabel="Password sign-in">
        <Text style={styles.label}>Email and password</Text>
        <Text style={styles.text}>{view.password ? "On." : "Off (PASSWORD_SIGNIN=0): people sign in with SSO or a code."}</Text>
        <Text style={styles.dim}>
          {view.email ? "Email is on: confirm and reset links are mailed." : "Email is off: set SMTP_HOST and SMTP_FROM to mail confirm and reset links. Until then, you approve accounts and make reset links in Users."}
        </Text>
      </View>
    </View>
  );
}

const useStyles = themedStyles((t) => {
  const k = kit(t);
  return StyleSheet.create({
    card: k.card,
    cardTitle: k.cardTitle,
    field: k.field,
    row: { ...k.row, flexDirection: "column", alignItems: "stretch", gap: t.space.xs },
    rowFirst: k.rowFirst,
    head: { flexDirection: "row", alignItems: "center", gap: t.space.sm },
    uri: { ...k.inset, gap: t.space.xs },
    switchRow: { flexDirection: "row", alignItems: "center", justifyContent: "space-between", gap: t.space.md },
    actions: k.actions,
    text: k.text,
    strong: k.strong,
    label: k.label,
    dim: k.dim,
    faint: k.faint,
    mono: k.mono,
    warn: k.warn,
    tag: k.tag,
    tagGood: k.tagGood,
    tagWarn: k.tagWarn,
  });
});
