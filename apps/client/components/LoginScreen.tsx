import React, { useEffect, useState } from "react";
import { ActivityIndicator, Platform, Pressable, StyleSheet, Text, View } from "react-native";
import {
  fetchAuthOptions,
  findServer,
  forgotPassword,
  PASSWORD_HINT,
  PASSWORD_MAX,
  PASSWORD_MIN,
  rememberedEmail,
  rememberedServer,
  rememberServer,
  resendVerification,
  resetPassword,
  serverHost,
  signUp,
  verifyEmail,
  type AuthOptions,
} from "../src/accounts";
import { ApiError, MfaRequired } from "../src/api";
import { defaultServerUrl, LOCAL_SERVER_URL } from "../src/auth";
import { fetchSsoProviders, prepareSso, ssoButtonText, ssoButtonTone, ssoSorted, ssoSupported, type SsoProvider } from "../src/sso";
import { useSuperBot } from "../src/SuperBotContext";
import { themedStyles, type, useTheme, type Scheme } from "../src/theme";
import { Divider, Field, Notice, PasswordField, PrimaryButton, SignInFrame, TextButton } from "./SignInParts";
import { MfaSetupView, proofFrom, RecoveryCodes } from "./TwoFactor";

/**
 * Apple's button must be black or white with no other colour (its Human Interface
 * Guidelines), so it stays outside the design tokens: black on light, white on dark.
 */
export const APPLE_BUTTON: Record<Scheme, { bg: string; text: string }> = {
  light: { bg: "#000000", text: "#ffffff" },
  dark: { bg: "#ffffff", text: "#000000" },
};

/**
 * What to say when signing in fails. A request that never reached the server says so,
 * instead of the browser's or the phone's own wording; the server's messages pass through.
 */
export function signInErrorMessage(err: unknown, baseUrl: string): string {
  if (err instanceof ApiError) return err.status >= 500 && /^HTTP \d+$/.test(err.message) ? `The server at ${baseUrl} had a problem (${err.message}). Try again in a moment.` : err.message;
  if (err instanceof TypeError && /fetch|network|load failed/i.test(err.message)) {
    return `Can't reach a SuperBot server at ${baseUrl}. Check the server URL and your connection.`;
  }
  return err instanceof Error ? err.message : "Sign-in failed. Try again.";
}

/** A web build a server serves knows its server; the native and desktop apps ask on the first run. */
function servedByServer(): boolean {
  return Platform.OS === "web" && defaultServerUrl() !== LOCAL_SERVER_URL;
}

type Step = "server" | "signIn" | "signUp" | "inbox" | "pending" | "forgot" | "reset" | "verify" | "code";

/**
 * Where a reset or verify link (ADR 0353) starts, with the token it carried and, when the link
 * itself named it, its server. Without one, the person confirms the server before the token is sent.
 */
export type LinkStart = { step: "reset" | "verify"; token: string | null; server?: string | null };

interface LoginProps {
  inviteCode?: string | null;
  start?: LinkStart;
  onSignedIn?: () => void;
  /** The server to sign in to, e.g. one being added or signed back in to (ADR 0353). */
  initialServer?: string;
  /** Set when there's a server to go back to instead of signing in. */
  onCancel?: () => void;
  cancelLabel?: string;
}

/**
 * Account-first sign-in (ADR 0353): the server, then sign in or create an account, with
 * forgot and reset, email verification, and "Link a device with a code" one level down.
 * Servers from before it get the provider buttons and the code or password field, as before.
 * `inviteCode` fills in the code from an invite link; it is only spent on Sign in.
 */
export function LoginScreen({ inviteCode = null, start, onSignedIn, initialServer, onCancel, cancelLabel = "Cancel" }: LoginProps) {
  const { login, loginWithPassword, loginSecondFactor, loginWithSso, error: bootError } = useSuperBot();
  const styles = useStyles();
  const t = useTheme();
  // undefined while the remembered server loads; null when there is none yet.
  const [server, setServer] = useState<string | null | undefined>(() => start?.server ?? initialServer ?? (servedByServer() ? defaultServerUrl() : undefined));
  // A link's token goes only to the server it came from: its own, the page's, or one the person confirmed.
  const [confirmed, setConfirmed] = useState(() => !start || !!start.server || !!initialServer || servedByServer());
  // undefined while asking; "legacy" for a server from before ADR 0353; failed when it couldn't be asked.
  const [options, setOptions] = useState<AuthOptions | "legacy" | { failed: string } | undefined>(undefined);
  const [attempt, setAttempt] = useState(0);
  const [legacyProviders, setLegacyProviders] = useState<SsoProvider[]>([]);
  const [step, setStep] = useState<Step>(start?.step ?? (inviteCode ? "code" : "signIn"));
  const [returnTo, setReturnTo] = useState<Step>("signIn");
  const [address, setAddress] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [secret, setSecret] = useState(inviteCode ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ text: string; code?: string } | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [verified, setVerified] = useState<boolean | null>(null);
  // The second step (ADR 0094): what the server asked for, the code typed, and the
  // recovery codes from setting it up, shown before the session starts.
  const [mfa, setMfa] = useState<MfaRequired | null>(null);
  const [factor, setFactor] = useState("");
  const [saved, setSaved] = useState<{ codes: string[]; finish: () => Promise<void> } | null>(null);

  useEffect(() => {
    if (server !== undefined) return;
    let live = true;
    void rememberedServer().then((url) => {
      if (!live) return;
      setServer(url);
      if (url) setAddress((cur) => cur || url);
    });
    return () => {
      live = false;
    };
  }, [server]);

  // What this server offers; an older one without the route gets today's screen.
  useEffect(() => {
    if (!server) return;
    let live = true;
    setOptions(undefined);
    setLegacyProviders([]);
    fetchAuthOptions(server).then(
      (o) => {
        if (!live) return;
        setOptions(o ?? "legacy");
        if (o?.providers.length && ssoSupported()) prepareSso();
        if (!o && ssoSupported()) void fetchSsoProviders(server).then((list) => live && setLegacyProviders(list));
      },
      (err) => live && setOptions({ failed: signInErrorMessage(err, server) }),
    );
    void rememberedEmail(server).then((e) => live && e && setEmail((cur) => cur || e));
    return () => {
      live = false;
    };
  }, [server, attempt]);

  const go = (next: Step) => {
    setStep(next);
    setError(null);
    setInfo(null);
  };

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      if (err instanceof MfaRequired) {
        setFactor("");
        // A wrong code comes back for the same challenge: keep the setup on screen.
        if (mfa?.challenge === err.challenge) setError({ text: err.message });
        else setMfa(err);
        return;
      }
      if (mfa) {
        setMfa(null);
        setFactor("");
      }
      setError({ text: signInErrorMessage(err, server ?? ""), code: err instanceof ApiError ? err.code : undefined });
    } finally {
      setBusy(false);
    }
  };
  const signedIn = async (signIn: () => Promise<void>) => {
    await signIn();
    onSignedIn?.();
  };

  // A verify link checks itself as soon as the server is known.
  const verifyToken = start?.step === "verify" ? start.token : null;
  useEffect(() => {
    if (!server || !confirmed || !verifyToken || verified !== null) return;
    let live = true;
    verifyEmail(server, verifyToken)
      .then(() => live && setVerified(true))
      .catch((err) => {
        if (!live) return;
        setVerified(false);
        setError({ text: signInErrorMessage(err, server) });
      });
    return () => {
      live = false;
    };
  }, [server, confirmed, verifyToken, verified]);

  const onVerify = () =>
    run(async () => {
      const proof = mfa?.mode === "enroll" ? { totp: factor.replace(/\s/g, "") } : proofFrom(factor);
      if (!mfa || !proof || !server) return;
      const { recoveryCodes, finish } = await loginSecondFactor(server, mfa.challenge, proof);
      if (recoveryCodes) setSaved({ codes: recoveryCodes, finish: () => signedIn(finish) });
      else await signedIn(finish);
    });

  if (saved) {
    return (
      <SignInFrame title="Two-factor authentication is on" subtitle="One last step before you start.">
        {error ? <Notice tone="danger">{error.text}</Notice> : null}
        <RecoveryCodes codes={saved.codes} doneLabel="I saved them. Continue" onDone={() => void run(saved.finish)} />
      </SignInFrame>
    );
  }

  if (mfa) {
    const enrolling = mfa.mode === "enroll";
    return (
      <SignInFrame title={enrolling ? "Set up two-factor authentication" : "Two-factor authentication"} subtitle={mfa.message}>
        {enrolling && mfa.setup ? <MfaSetupView setup={mfa.setup} /> : null}
        <Field
          label={enrolling ? "Code from your authenticator app" : "Code from your authenticator app, or a recovery code"}
          accessibilityLabel="Second factor"
          autoCapitalize="none"
          autoCorrect={false}
          autoComplete="one-time-code"
          inputMode={enrolling ? "numeric" : "text"}
          placeholder={enrolling ? "6-digit code" : "123456 or a recovery code"}
          value={factor}
          onChangeText={setFactor}
          onSubmitEditing={onVerify}
        />
        {error ? <Notice tone="danger">{error.text}</Notice> : null}
        <PrimaryButton label={enrolling ? "Turn on and connect" : "Verify"} onPress={onVerify} busy={busy} disabled={!factor.trim()} />
        <TextButton label="Start over" onPress={() => (setMfa(null), setFactor(""), setError(null))} disabled={busy} />
      </SignInFrame>
    );
  }

  if (server === undefined) {
    return (
      <SignInFrame title="Sign in to SuperBot">
        <ActivityIndicator color={t.c.textMuted} accessibilityLabel="Loading" />
      </SignInFrame>
    );
  }

  const errorNotice = error ? <Notice tone="danger">{error.text}</Notice> : null;
  const infoNotice = info ? <Notice tone="info">{info}</Notice> : null;

  if (!server || step === "server" || !confirmed) {
    const onContinue = () =>
      run(async () => {
        const found = await findServer(address);
        await rememberServer(found.url);
        if (found.url !== server) {
          setEmail("");
          setPassword("");
          setAgain("");
        }
        setServer(found.url);
        setAttempt((a) => a + 1);
        setConfirmed(true);
        setStep(step === "server" ? returnTo : step);
      });
    const fromLink = !confirmed;
    return (
      <SignInFrame
        title={fromLink ? "Which SuperBot is this link from?" : "Where is your SuperBot?"}
        subtitle={fromLink ? "The link only works on the server that sent it. Check the address before you go on." : undefined}
      >
        <Field
          label="Server address"
          hint={fromLink ? "The server that emailed you the link, like bot.example.com" : "The address your admin gave you, like bot.example.com"}
          autoCapitalize="none"
          autoCorrect={false}
          keyboardType="url"
          inputMode="url"
          placeholder="bot.example.com"
          value={address}
          onChangeText={setAddress}
          onSubmitEditing={onContinue}
        />
        {errorNotice}
        <PrimaryButton label="Continue" onPress={onContinue} busy={busy} disabled={!address.trim()} />
        {server && confirmed ? <TextButton label="Cancel" onPress={() => go(returnTo)} disabled={busy} /> : onCancel ? <TextButton label={cancelLabel} onPress={onCancel} disabled={busy} /> : null}
      </SignInFrame>
    );
  }

  const host = serverHost(server);
  const changeServer = () => {
    setReturnTo(step);
    setAddress(server);
    go("server");
  };
  const serverLine = (
    <View style={styles.serverLine}>
      <Text style={styles.serverHost} numberOfLines={1}>
        {host}
      </Text>
      <Text style={styles.serverDot}>·</Text>
      <Pressable onPress={changeServer} accessibilityRole="button" accessibilityLabel="Change server" disabled={busy}>
        <Text style={styles.link}>Change server</Text>
      </Pressable>
    </View>
  );

  if (options === undefined) {
    return (
      <SignInFrame title="Sign in to SuperBot">
        {serverLine}
        <ActivityIndicator color={t.c.textMuted} accessibilityLabel="Loading" />
      </SignInFrame>
    );
  }

  if (options !== "legacy" && "failed" in options) {
    return (
      <SignInFrame title="Sign in to SuperBot">
        {serverLine}
        <Notice tone="danger">{options.failed}</Notice>
        <PrimaryButton label="Try again" onPress={() => setAttempt((a) => a + 1)} />
      </SignInFrame>
    );
  }

  const legacy = options === "legacy";
  const providers = ssoSupported() ? ssoSorted(legacy ? legacyProviders : options.providers) : [];
  const passwordOn = !legacy && options.password;
  const signupOn = !legacy && options.signup !== "off";
  const providerButtons = providers.length ? (
    <View style={styles.sso}>
      {providers.map((p) => (
        <SsoButton key={p.id} provider={p} disabled={busy} onPress={() => run(() => signedIn(() => loginWithSso(server, p.id)))} />
      ))}
    </View>
  ) : null;

  if (step === "code" || legacy) {
    const recovery = legacy || options.breakGlass;
    const onSubmit = () => run(() => signedIn(() => login(server, secret)));
    return (
      <SignInFrame
        title={legacy ? "Sign in to SuperBot" : "Link a device with a code"}
        subtitle={legacy ? undefined : "An admin can make a one-time code to sign in a device or the CLI. Codes start with sbc_."}
      >
        {serverLine}
        {legacy && providerButtons ? (
          <>
            {providerButtons}
            <Divider label="or" />
          </>
        ) : null}
        <Field
          label={recovery ? "Sign-in code or password" : "Sign-in code"}
          secureTextEntry
          autoCapitalize="none"
          autoCorrect={false}
          placeholder={recovery ? "sbc_… or the server password" : "sbc_…"}
          value={secret}
          onChangeText={setSecret}
          onSubmitEditing={onSubmit}
        />
        {inviteCode && secret === inviteCode ? <Notice tone="info">Your invite code is filled in. Check the server, then press Sign in.</Notice> : null}
        {error ? errorNotice : bootError && legacy ? <Notice tone="danger">{bootError}</Notice> : null}
        <PrimaryButton label="Sign in" onPress={onSubmit} busy={busy} disabled={!secret.trim()} />
        {recovery ? (
          <Text style={styles.hint}>
            <Text style={styles.hintStrong}>Owner recovery: </Text>
            the owner can sign in here with the server password.
          </Text>
        ) : null}
        <Text style={styles.hint}>The app keeps a session token, not the code or password.</Text>
        {legacy ? null : <TextButton label="Back to sign in" onPress={() => go("signIn")} disabled={busy} />}
        {legacy && onCancel ? <TextButton label={cancelLabel} onPress={onCancel} disabled={busy} /> : null}
      </SignInFrame>
    );
  }

  if (step === "signUp") {
    const onCreate = () =>
      run(async () => {
        if (!name.trim() || !email.trim()) throw new Error("Enter your name and email.");
        if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) throw new Error(`Use ${PASSWORD_MIN} to ${PASSWORD_MAX} characters for your password.`);
        const outcome = await signUp(server, { name: name.trim(), email: email.trim(), password });
        setPassword("");
        go(outcome === "verify" ? "inbox" : "pending");
      });
    return (
      <SignInFrame title="Create your account" subtitle={`on ${host}`}>
        {providerButtons}
        {providerButtons && passwordOn ? <Divider label="or" /> : null}
        {passwordOn ? (
          <>
            <Field label="Name" autoComplete="name" textContentType="name" value={name} onChangeText={setName} />
            <Field
              label="Email"
              autoCapitalize="none"
              autoCorrect={false}
              autoComplete="email"
              keyboardType="email-address"
              textContentType="emailAddress"
              value={email}
              onChangeText={setEmail}
            />
            <PasswordField label="Password" hint={PASSWORD_HINT} autoComplete="new-password" textContentType="newPassword" value={password} onChangeText={setPassword} onSubmitEditing={onCreate} />
            {errorNotice}
            <PrimaryButton label="Create account" onPress={onCreate} busy={busy} />
          </>
        ) : (
          errorNotice
        )}
        <TextButton label="Already have an account? Sign in" onPress={() => go("signIn")} disabled={busy} />
      </SignInFrame>
    );
  }

  if (step === "inbox") {
    const onResend = () =>
      run(async () => {
        await resendVerification(server, email.trim());
        setInfo(`We sent a new link to ${email.trim()}.`);
      });
    return (
      <SignInFrame title="Check your inbox" subtitle={`We sent a link to ${email.trim()}.`}>
        <Text style={styles.body}>Open it to turn on your account. The link works for 24 hours.</Text>
        {infoNotice}
        {errorNotice}
        <PrimaryButton label="Back to sign in" onPress={() => go("signIn")} />
        <TextButton label="Resend the link" onPress={onResend} disabled={busy} />
        <TextButton label="Use a different email" onPress={() => go("signUp")} disabled={busy} />
      </SignInFrame>
    );
  }

  if (step === "pending") {
    const first = name.trim().split(/\s+/)[0];
    return (
      <SignInFrame title="An admin will review your account" subtitle={first ? `Thanks, ${first}.` : "Thanks."}>
        <Text style={styles.body}>
          {options.email ? "We'll email you when it's ready. Then sign in here." : "You can sign in here once an admin turns it on."}
        </Text>
        <PrimaryButton label="Back to sign in" onPress={() => go("signIn")} />
      </SignInFrame>
    );
  }

  if (step === "forgot") {
    const onSend = () =>
      run(async () => {
        if (!email.trim()) throw new Error("Enter your email.");
        const { emailed } = await forgotPassword(server, email.trim());
        setInfo(emailed ? "If an account uses that email, we sent a reset link. It works for 1 hour." : "This server can't send email. Ask an admin for a reset link.");
      });
    return (
      <SignInFrame title="Reset your password" subtitle={host}>
        <Field
          label="Email"
          autoCapitalize="none"
          autoCorrect={false}
          autoComplete="email"
          keyboardType="email-address"
          textContentType="emailAddress"
          value={email}
          onChangeText={setEmail}
          onSubmitEditing={onSend}
        />
        {infoNotice}
        {errorNotice}
        <PrimaryButton label="Send reset link" onPress={onSend} busy={busy} />
        <TextButton label="Back to sign in" onPress={() => go("signIn")} disabled={busy} />
      </SignInFrame>
    );
  }

  if (step === "reset") {
    const token = start?.step === "reset" ? start.token : null;
    const onSave = () =>
      run(async () => {
        if (!token) return;
        if (!email.trim()) throw new Error("Enter your email.");
        if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) throw new Error(`Use ${PASSWORD_MIN} to ${PASSWORD_MAX} characters for your password.`);
        if (password !== again) throw new Error("The two passwords don't match.");
        await resetPassword(server, token, password);
        setAgain("");
        go("signIn");
        setInfo("Your password is changed.");
        await signedIn(() => loginWithPassword(server, email.trim(), password));
      });
    return (
      <SignInFrame title="Choose a new password" subtitle={host}>
        {token ? (
          <>
            <Field
              label="Email"
              autoCapitalize="none"
              autoCorrect={false}
              autoComplete="email"
              keyboardType="email-address"
              textContentType="emailAddress"
              value={email}
              onChangeText={setEmail}
            />
            <PasswordField label="New password" hint={PASSWORD_HINT} autoComplete="new-password" textContentType="newPassword" value={password} onChangeText={setPassword} />
            <PasswordField label="New password again" autoComplete="new-password" textContentType="newPassword" value={again} onChangeText={setAgain} onSubmitEditing={onSave} />
            {errorNotice}
            <PrimaryButton label="Save and sign in" onPress={onSave} busy={busy} />
          </>
        ) : (
          <Notice tone="danger">This reset link isn't valid. Ask for a new one.</Notice>
        )}
        <TextButton label={token ? "Back to sign in" : "Ask for a new link"} onPress={() => go(token ? "signIn" : "forgot")} disabled={busy} />
      </SignInFrame>
    );
  }

  if (step === "verify") {
    if (!verifyToken) {
      return (
        <SignInFrame title="That link didn't work" subtitle={host}>
          <Notice tone="danger">This verification link isn't valid. Sign in to get a new one.</Notice>
          <PrimaryButton label="Back to sign in" onPress={() => go("signIn")} />
        </SignInFrame>
      );
    }
    if (verified === null) {
      return (
        <SignInFrame title="Checking your link" subtitle={host}>
          <ActivityIndicator color={t.c.textMuted} accessibilityLabel="Checking" />
        </SignInFrame>
      );
    }
    return (
      <SignInFrame title={verified ? "Your email is verified" : "That link didn't work"} subtitle={host}>
        {verified ? <Text style={styles.body}>You can sign in now.</Text> : errorNotice}
        <PrimaryButton label={verified ? "Sign in" : "Back to sign in"} onPress={() => go("signIn")} />
      </SignInFrame>
    );
  }

  const onSignIn = () => run(() => signedIn(() => loginWithPassword(server, email, password)));
  const onResend = () =>
    run(async () => {
      await resendVerification(server, email.trim());
      setError(null);
      setInfo(`We sent a new link to ${email.trim()}.`);
    });
  return (
    <SignInFrame title="Sign in to SuperBot">
      {serverLine}
      {providerButtons}
      {providerButtons && passwordOn ? <Divider label="or" /> : null}
      {passwordOn ? (
        <>
          <Field
            label="Email"
            autoCapitalize="none"
            autoCorrect={false}
            autoComplete="email"
            keyboardType="email-address"
            textContentType="emailAddress"
            placeholder="ada@example.com"
            value={email}
            onChangeText={setEmail}
          />
          <PasswordField label="Password" autoComplete="current-password" textContentType="password" value={password} onChangeText={setPassword} onSubmitEditing={onSignIn} />
          <View style={styles.forgot}>
            <Pressable onPress={() => go("forgot")} accessibilityRole="button" disabled={busy}>
              <Text style={styles.link}>Forgot password?</Text>
            </Pressable>
          </View>
        </>
      ) : null}
      {!passwordOn && !providers.length ? <Notice tone="info">This server has no sign-in here yet. Use Link a device with a code.</Notice> : null}
      {infoNotice}
      {error ? errorNotice : bootError ? <Notice tone="danger">{bootError}</Notice> : null}
      {error?.code === "email_unverified" ? <TextButton label="Send the link again" onPress={onResend} disabled={busy} /> : null}
      {passwordOn ? <PrimaryButton label="Sign in" onPress={onSignIn} busy={busy} disabled={!email.trim() || !password} /> : null}
      {signupOn ? (
        <View style={styles.signupRow}>
          <Text style={styles.body}>New here?</Text>
          <Pressable onPress={() => go("signUp")} accessibilityRole="button" accessibilityLabel="Create an account" disabled={busy}>
            <Text style={styles.link}>Create an account</Text>
          </Pressable>
        </View>
      ) : null}
      <TextButton label="Link a device with a code" onPress={() => go("code")} disabled={busy} />
      {onCancel ? <TextButton label={cancelLabel} onPress={onCancel} disabled={busy} /> : null}
    </SignInFrame>
  );
}

/** One provider's button: a pill on the card, or Apple's own black or white. */
function SsoButton({ provider, disabled, onPress }: { provider: SsoProvider; disabled: boolean; onPress: () => void }) {
  const styles = useStyles();
  const apple = ssoButtonTone(provider) === "apple";
  const label = ssoButtonText(provider);
  return (
    <Pressable
      style={({ pressed }) => [styles.ssoBtn, apple && styles.appleBtn, disabled && styles.disabled, pressed && styles.pressed]}
      onPress={onPress}
      disabled={disabled}
      accessibilityRole="button"
      accessibilityLabel={label}
    >
      <Text style={[styles.ssoText, apple && styles.appleText]}>{label}</Text>
    </Pressable>
  );
}

const useStyles = themedStyles((t) =>
  StyleSheet.create({
    sso: { gap: t.space.sm + 2 },
    ssoBtn: {
      minHeight: 48,
      borderRadius: t.radius.pill,
      borderWidth: 1,
      borderColor: t.c.borderStrong,
      backgroundColor: t.c.raised,
      alignItems: "center",
      justifyContent: "center",
      paddingHorizontal: t.space.xl,
    },
    ssoText: { color: t.c.text, ...type(t, "md"), fontWeight: t.font.weight.semibold },
    appleBtn: { backgroundColor: APPLE_BUTTON[t.scheme].bg, borderColor: APPLE_BUTTON[t.scheme].bg },
    appleText: { color: APPLE_BUTTON[t.scheme].text },
    disabled: { opacity: 0.55 },
    pressed: { opacity: 0.75 },
    hint: { color: t.c.textFaint, ...type(t, "sm"), textAlign: "center" },
    hintStrong: { color: t.c.textMuted, fontWeight: t.font.weight.semibold },
    body: { color: t.c.textMuted, ...type(t, "md"), textAlign: "center" },
    serverLine: { flexDirection: "row", justifyContent: "center", alignItems: "center", gap: t.space.sm, marginTop: -t.space.md },
    serverHost: { color: t.c.textMuted, ...type(t, "md"), flexShrink: 1 },
    serverDot: { color: t.c.textFaint, ...type(t, "md") },
    link: { color: t.c.accentText, ...type(t, "md"), fontWeight: t.font.weight.medium },
    forgot: { alignItems: "flex-end", marginTop: -t.space.sm },
    signupRow: { flexDirection: "row", justifyContent: "center", alignItems: "center", gap: t.space.sm },
  }),
);
