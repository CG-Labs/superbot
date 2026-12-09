import React, { useCallback, useEffect, useState } from "react";
import { Platform, StyleSheet, Text, TextInput, View } from "react-native";
import { isLastWayIn, linkable, needsReauth, passwordError } from "../src/account";
import type { SuperBotApi } from "../src/api";
import { confirmAsync } from "../src/dialogs";
import { errorText, friendlyError } from "../src/errors";
import { relativeTime } from "../src/invite";
import { linkWithSso, primeSso, ssoLinkPageUrl, ssoSupported } from "../src/sso";
import { themedStyles } from "../src/theme";
import type { AuthMe, AuthOptions, MyIdentities, ServerConfig } from "../src/types";
import { InlineError } from "./ErrorState";
import { ListSkeleton } from "./Skeleton";
import { kit, PillButton, usePlaceholder } from "./ui";

export type SignInMethodsApi = Pick<SuperBotApi, "authMe" | "authOptions" | "setPassword" | "myIdentities" | "linkTicket" | "unlinkMyIdentity"> & {
  readonly baseUrl: string;
  readonly config: ServerConfig;
};

/** "linked" when it's done here; "away" when the page left for the provider and comes back on its own. */
export type LinkOutcome = "linked" | "away";
export type LinkFn = (provider: string, ticket: string) => Promise<LinkOutcome>;

/**
 * The same SSO flow as sign-in, with the ticket: the browser's own page on web served by the
 * server (its cookie session), else the system browser and a handoff code.
 */
export function defaultLink(api: Pick<SignInMethodsApi, "baseUrl" | "config">): LinkFn {
  return async (provider, ticket) => {
    if (api.config.cookie && Platform.OS === "web" && typeof window !== "undefined") {
      window.location.assign(ssoLinkPageUrl(api.baseUrl, provider, ticket));
      return "away";
    }
    await linkWithSso(api.baseUrl, provider, ticket);
    return "linked";
  };
}

interface Props {
  api: SignInMethodsApi;
  /** Signs out, so the person can sign in again for a change that needs a recent sign-in. */
  onSignInAgain?: () => void;
  link?: LinkFn;
  /**
   * Gets the ticket first and opens the provider from a second click. Browsers block a popup
   * that isn't opened straight from a click, so this is on for web pages with a token session.
   */
  twoStep?: boolean;
  /** After a change other cards show: a new password (and maybe email) ends other sessions. */
  onChanged?: () => void;
}

/** Your password and linked providers (ADR 0353): set or change the password, link and remove providers. */
export function SignInMethodsCard({ api, onSignInAgain, link, twoStep = Platform.OS === "web" && !api.config.cookie, onChanged }: Props) {
  const styles = useStyles();
  const placeholder = usePlaceholder();
  const [me, setMe] = useState<AuthMe | null>(null);
  const [data, setData] = useState<MyIdentities | null>(null);
  const [options, setOptions] = useState<AuthOptions | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [reauth, setReauth] = useState(false);
  const [ready, setReady] = useState<{ provider: string; label: string; ticket: string } | null>(null);

  const load = useCallback(async () => {
    try {
      // Older servers have no options; their passwords sign in.
      const [m, d, o] = await Promise.all([api.authMe(), api.myIdentities(), api.authOptions().catch(() => null)]);
      setMe(m);
      setData(d);
      setOptions(o);
      setLoadError(null);
    } catch (e) {
      setLoadError(errorText(e, "Couldn't load your sign-in methods"));
    }
  }, [api]);
  useEffect(() => {
    void load();
  }, [load]);

  const run = async (what: string, fn: () => Promise<string | null>, describe: (e: unknown) => string = friendlyError) => {
    setBusy(what);
    setError(null);
    setNotice(null);
    setReauth(false);
    setReady(null);
    try {
      const done = await fn();
      if (done) setNotice(done);
    } catch (e) {
      if (needsReauth(e)) setReauth(true);
      else setError(describe(e));
    } finally {
      setBusy(null);
    }
  };

  const hasPassword = !!(me?.password?.set ?? data?.password);
  const passwordsOn = options?.password !== false;
  const needsEmail = !me?.user?.email;
  const closeForm = () => {
    setEditing(false);
    setCurrent("");
    setNext("");
    setEmail("");
  };

  const savePassword = () =>
    run(
      "password",
      async () => {
        const r = await api.setPassword({ password: next, ...(hasPassword ? { current } : {}), ...(needsEmail && email.trim() ? { email: email.trim() } : {}) });
        closeForm();
        onChanged?.();
        await load();
        const others = r.sessionsRevoked ? ` Signed out ${r.sessionsRevoked} other session${r.sessionsRevoked === 1 ? "" : "s"}.` : "";
        return `${hasPassword ? "Password changed." : "Password added."}${others}`;
      },
      passwordError,
    );

  const remove = async (id: string, label: string) => {
    if (!(await confirmAsync(`Remove ${label}?`, `You won't be able to sign in with ${label} until you link it again.`, "Remove"))) return;
    void run(`remove:${id}`, async () => {
      await api.unlinkMyIdentity(id);
      await load();
      return `${label} removed.`;
    });
  };

  const finishLink = async (provider: string, label: string, ticket: string) => {
    const outcome = await (link ?? defaultLink(api))(provider, ticket);
    if (outcome === "away") return null;
    onChanged?.();
    await load();
    return `${label} linked. You can sign in with it now.`;
  };

  const linkProvider = (provider: string, label: string) =>
    run(`link:${provider}`, async () => {
      const { ticket } = await api.linkTicket(provider);
      if (!twoStep) return finishLink(provider, label, ticket);
      await primeSso();
      setReady({ provider, label, ticket });
      return null;
    });

  const continueLink = () => {
    if (!ready) return;
    const { provider, label, ticket } = ready;
    void run(`link:${provider}`, () => finishLink(provider, label, ticket));
  };

  const toLink = data ? linkable(data) : [];
  const canLink = ssoSupported();

  return (
    <View style={styles.card} accessibilityLabel="Sign-in methods">
      <Text style={styles.cardTitle} role="heading">
        Sign-in methods
      </Text>
      <Text style={styles.dim}>How you sign in to this server. Keep at least one.</Text>
      {notice ? (
        <Text style={styles.good} accessibilityRole="alert">
          {notice}
        </Text>
      ) : null}
      {error ? <InlineError message={error} /> : null}
      {reauth ? (
        <View style={styles.noticeWarn} testID="reauth">
          <Text style={styles.warn}>For your safety, this needs a recent sign-in. Sign in again, then come back here within 10 minutes.</Text>
          {onSignInAgain ? (
            <View style={styles.actions}>
              <PillButton label="Sign in again" onPress={onSignInAgain} small />
            </View>
          ) : null}
        </View>
      ) : null}
      {!data || !me ? (
        loadError ? (
          <InlineError message={loadError} onRetry={load} />
        ) : (
          <ListSkeleton label="Loading sign-in methods" rows={3} />
        )
      ) : (
        <>
          <View style={styles.field} accessibilityLabel="Password">
            <Text style={styles.label}>Password</Text>
            <Text style={styles.text} testID="password-state">
              {hasPassword ? `Set${me.password?.setAt ? ` ${relativeTime(me.password.setAt).toLowerCase()}` : ""}.` : passwordsOn ? "Not set. Add one to sign in with your email and a password." : ""}
              {passwordsOn ? "" : `${hasPassword ? " " : ""}This server doesn't use passwords for sign-in.`}
            </Text>
            {!passwordsOn ? null : editing ? (
              <>
                {hasPassword ? (
                  <TextInput
                    style={styles.input}
                    secureTextEntry
                    autoComplete="current-password"
                    placeholder="Current password"
                    placeholderTextColor={placeholder}
                    value={current}
                    onChangeText={setCurrent}
                    accessibilityLabel="Current password"
                  />
                ) : null}
                {!hasPassword && needsEmail ? (
                  <TextInput
                    style={styles.input}
                    inputMode="email"
                    autoCapitalize="none"
                    autoComplete="email"
                    placeholder="Email to sign in with"
                    placeholderTextColor={placeholder}
                    value={email}
                    onChangeText={setEmail}
                    accessibilityLabel="Email"
                  />
                ) : null}
                <TextInput
                  style={styles.input}
                  secureTextEntry
                  autoComplete="new-password"
                  placeholder="New password"
                  placeholderTextColor={placeholder}
                  value={next}
                  onChangeText={setNext}
                  accessibilityLabel="New password"
                />
                <Text style={styles.faint}>At least {options?.passwordMinLength ?? 12} characters. Common passwords are refused.{hasPassword ? " Your other sessions are signed out." : ""}</Text>
                <View style={styles.actions}>
                  <PillButton
                    label={hasPassword ? "Change password" : "Add password"}
                    busyLabel="Saving…"
                    tone="primary"
                    busy={busy === "password"}
                    disabled={!next || (hasPassword && !current) || (!hasPassword && needsEmail && !email.trim())}
                    onPress={() => void savePassword()}
                  />
                  <PillButton label="Cancel" onPress={closeForm} disabled={busy === "password"} />
                </View>
              </>
            ) : (
              <View style={styles.actions}>
                <PillButton label={hasPassword ? "Change password" : "Add a password"} onPress={() => (setEditing(true), setNotice(null), setReauth(false))} disabled={!!busy} small />
              </View>
            )}
          </View>

          {data.identities.map((i) => {
            const label = i.label || i.provider;
            const lastWayIn = isLastWayIn(data, i.id, passwordsOn);
            return (
              <View key={i.id} style={styles.field} accessibilityLabel={label}>
                <View style={styles.rowLine}>
                  <View style={styles.grow}>
                    <Text style={styles.label}>{label}</Text>
                    <Text style={styles.dim}>
                      {i.email ? `${i.email} · ` : ""}Last used {relativeTime(i.lastLoginAt).toLowerCase()}
                    </Text>
                  </View>
                  <PillButton
                    label={`Remove ${label}`}
                    busyLabel="Removing…"
                    busy={busy === `remove:${i.id}`}
                    disabled={lastWayIn || (!!busy && busy !== `remove:${i.id}`)}
                    hint={lastWayIn ? "Your only way to sign in" : undefined}
                    onPress={() => void remove(i.id, label)}
                    small
                  />
                </View>
                {lastWayIn ? <Text style={styles.faint}>This is your only way to sign in. Add a password or link another provider before removing it.</Text> : null}
              </View>
            );
          })}

          {toLink.length ? (
            <View style={styles.field} accessibilityLabel="Link a provider">
              <Text style={styles.label}>Link another way to sign in</Text>
              {canLink && ready ? (
                <View style={styles.actions} testID="link-continue">
                  <PillButton label={`Continue to ${ready.label}`} tone="primary" onPress={continueLink} small />
                  <PillButton label="Cancel" onPress={() => setReady(null)} small />
                </View>
              ) : canLink ? (
                <View style={styles.actions}>
                  {toLink.map((p) => (
                    <PillButton
                      key={p.id}
                      label={`Link ${p.label}`}
                      busyLabel="Linking…"
                      busy={busy === `link:${p.id}`}
                      disabled={!!busy && busy !== `link:${p.id}`}
                      onPress={() => void linkProvider(p.id, p.label)}
                      small
                    />
                  ))}
                </View>
              ) : (
                <Text style={styles.faint}>Link providers from the web or phone app; the desktop app can&apos;t open their sign-in pages.</Text>
              )}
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
    field: k.field,
    label: k.label,
    text: k.text,
    dim: k.dim,
    faint: k.faint,
    good: k.good,
    warn: k.warn,
    noticeWarn: k.noticeWarn,
    input: k.input,
    actions: k.actions,
    rowLine: { flexDirection: "row", alignItems: "center", gap: t.space.md },
    grow: { flex: 1, minWidth: 0, gap: t.space.xxs },
  });
});
