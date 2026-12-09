import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { Platform, AppState as RNAppState } from "react-native";
import {
  clearCredentials,
  cookieSignedOut,
  defaultServerUrl,
  loadSavedCredentials,
  loadServers,
  LOCAL_SERVER_URL,
  pageServer,
  saveCredentials,
  serverStores,
  setCookieSignedOut,
  storeServers,
} from "./auth";
import { checkServerHealth, checkServerReachable, HEALTH_POLL_MS, type ServerHealth } from "./serverHealth";
import {
  addServer as addToList,
  clearServerCredentials,
  EMPTY_LIST,
  findByUrl,
  loadServerCredentials,
  normalizeServerUrl,
  pickCurrent,
  removeServer as removeFromList,
  renameServer as renameInList,
  sameServer,
  setCurrentServer,
  setDefaultServer as setDefaultInList,
  updateServer,
  type SavedServer,
  type ServerList,
} from "./servers";
import { hasAccess } from "./access";
import { rememberEmail } from "./accounts";
import { ApiError, cookieSession, finishSignIn, MfaRequired, signIn, signInWithPassword, SuperBotApi } from "./api";
import {
  applyHandoffHistory,
  applyHandoffMessage,
  isHandoff,
  withoutHandoff,
  withPicked,
  type HandoffMap,
} from "./handoff";
import { takeInviteCode } from "./invite";
import { createBody, patchBody, type RoutineDraft } from "./routines";
import { signInWithSso } from "./sso";
import { resolveScreenUrl } from "./screen";
import { connectSse } from "./sse";
import { endUnsent } from "./unsent";
import type {
  Approval,
  ApprovalScope,
  BotAccess,
  BotView,
  Me,
  Message,
  MfaProof,
  ModelOption,
  Policy,
  PolicyMode,
  Routine,
  ServerConfig,
  SseEvent,
  Visibility,
} from "./types";

interface SuperBotContextValue {
  ready: boolean;
  connected: boolean;
  error: string | null;
  api: SuperBotApi | null;
  me: Me;
  /** Whether this person's role may change things. The server enforces it; this hides what would fail. */
  canWrite: boolean;
  /** Whether the server lets this person do `perm` (see ADR 0012). */
  can: (perm: string) => boolean;
  /** Whether this person may do what takes `need` on the Bot (ADR 0017): view, operate (run it), or manage. */
  canOnBot: (bot: BotView | null | undefined, need: BotAccess) => boolean;
  harnesses: string[];
  defaultHarness: string;
  bots: BotView[];
  activeId: string | null;
  setActiveId: (id: string | null) => void;
  messages: Record<string, Message[]>;
  drafts: Record<string, string>;
  /** botId -> the latest handoff card the user still has to act on. */
  handoffs: HandoffMap;
  modelCache: Record<string, ModelOption[]>;
  showHidden: boolean;
  setShowHidden: (v: boolean) => void;
  filter: string;
  setFilter: (v: string) => void;
  /** A sign-in code from an invite link this page was opened with, to fill in (ADR 0021). */
  inviteCode: string | null;
  /** Keeps a code taken from the address bar, so it outlives the page that found it. */
  offerInviteCode: (code: string) => void;
  /**
   * `secret` is a one-time sign-in code, or the server password (break-glass). Throws
   * `MfaRequired` when the server wants a second factor: send it with `loginSecondFactor`.
   */
  login: (baseUrl: string, secret: string) => Promise<void>;
  /** Signs in to an account with email and password (ADR 0353); throws `MfaRequired` like `login`. */
  loginWithPassword: (baseUrl: string, email: string, password: string) => Promise<void>;
  /**
   * The second step of a sign-in (ADR 0094). `finish` starts using the session; call it
   * once any `recoveryCodes` (from setting up two-factor authentication) have been shown.
   */
  loginSecondFactor: (baseUrl: string, challenge: string, proof: MfaProof) => Promise<{ recoveryCodes: string[] | null; finish: () => Promise<void> }>;
  /** Signs in through one of the server's SSO providers, in the system browser. */
  loginWithSso: (baseUrl: string, providerId: string) => Promise<void>;
  logout: () => Promise<void>;
  refresh: (reloadMessages?: boolean) => Promise<void>;
  loadMessages: (botId: string) => Promise<void>;
  /** Sends to `botId`, or to the open Bot when it's left out. */
  sendText: (text: string, answer?: { messageId: number; option: number }, botId?: string) => Promise<void>;
  /** Answers a choice or handoff card on the card's own Bot. Rejects (and undoes) on failure. */
  answerQuestion: (message: Message, option: number) => Promise<void>;
  createBot: (body: { name: string; color: string; shape: string; harness?: string }) => Promise<BotView>;
  patchBot: (id: string, body: Record<string, unknown>) => Promise<void>;
  /** Shares the Bot with everyone, or makes it private to its owner and grants. */
  setBotVisibility: (id: string, visibility: Visibility) => Promise<void>;
  deleteBot: (id: string) => Promise<void>;
  stopBot: (id: string) => Promise<void>;
  /** `tier`: only that plan's models (admins, for a Bot on a managed plan). */
  fetchModels: (harness: string, tier?: string) => Promise<ModelOption[]>;
  fetchRoutines: (botId: string) => Promise<Routine[]>;
  toggleRoutine: (r: Routine) => Promise<void>;
  createRoutine: (botId: string, draft: RoutineDraft) => Promise<Routine>;
  updateRoutine: (r: Routine, draft: RoutineDraft) => Promise<Routine>;
  deleteRoutine: (id: string) => Promise<void>;
  /** Starts the Bot's screen; resolves to an absolute live-view link on this server. */
  fetchScreenUrl: (botId: string) => Promise<string>;
  /** Pending approvals, oldest first. */
  approvals: Approval[];
  policy: Policy | null;
  decideApproval: (id: string, approve: boolean, remember: boolean, scope?: ApprovalScope) => Promise<void>;
  setGlobalPolicy: (mode: PolicyMode) => Promise<void>;
  setBotPolicy: (botId: string, mode: PolicyMode | null) => Promise<void>;
  /** The servers this device remembers (ADR 0353); one server is a list of one. */
  servers: SavedServer[];
  currentServer: SavedServer | null;
  defaultServerId: string | null;
  /** Each server's last known state, by id; missing while it's being checked. */
  serverHealth: Record<string, ServerHealth>;
  /** Set while the sign-in screen is shown for a server other than the one in use. */
  signingIn: { url: string; email?: string } | null;
  /** Closes the sign-in screen and goes back to the server in use. */
  cancelSignIn: () => void;
  /** Opens a saved server; one this device is signed out of goes to its sign-in. On web, another server opens on its own page. Throws when it can't be reached. */
  switchServer: (id: string) => Promise<void>;
  /** Switches to the saved server at `url`, if there is one. Unknown servers are never added this way. */
  switchToServerUrl: (url: string) => Promise<boolean>;
  /** Goes to a new server's sign-in, or opens it when it's already saved. */
  addServer: (url?: string) => Promise<void>;
  renameServer: (id: string, name: string) => Promise<void>;
  setDefaultServer: (id: string) => Promise<void>;
  /** Signs this device out of one server, keeping it in the list. */
  signOutServer: (id: string) => Promise<void>;
  /** Signs out of a server and forgets it. The current one moves to the default; the last one goes to first run. */
  removeServer: (id: string) => Promise<void>;
  /** Checks one server's health now, or all of them. */
  checkServers: (id?: string) => Promise<void>;
  /** True on a web page a server serves, for any other server: it opens on its own `/app/`, where you sign in to it. */
  opensElsewhere: (url: string) => boolean;
}

const SuperBotContext = createContext<SuperBotContextValue | null>(null);

export function useSuperBot(): SuperBotContextValue {
  const ctx = useContext(SuperBotContext);
  if (!ctx) throw new Error("useSuperBot outside provider");
  return ctx;
}

/**
 * Ends the browser's cookie session; the signed-out mark stays until the server confirms. A
 * session a SAML IdP vouched for then goes to the IdP, to end its session too (ADR 0137).
 */
async function endCookieSession(client: SuperBotApi): Promise<void> {
  try {
    const idpLogout = await client.logout();
    await setCookieSignedOut(false);
    if (idpLogout && Platform.OS === "web" && typeof window !== "undefined") window.location.assign(idpLogout);
  } catch {
    // Kept signed out; the next start tries again.
  }
}

function upsertBot(list: BotView[], b: BotView): BotView[] {
  const i = list.findIndex((x) => x.id === b.id);
  if (i >= 0) {
    const next = [...list];
    next[i] = { ...next[i], ...b };
    return next;
  }
  return [...list, b];
}

function mergeMessages(base: Message[], extra: Message[]): Message[] {
  const seen = new Set(base.map((m) => m.id));
  const added = extra.filter((m) => !seen.has(m.id));
  return added.length ? [...base, ...added].sort((a, b) => a.id - b.id) : base;
}

function upsertApproval(list: Approval[], a: Approval): Approval[] {
  const rest = list.filter((x) => x.id !== a.id);
  return a.status === "pending" ? [...rest, a].sort((x, y) => x.createdAt - y.createdAt) : rest;
}

export function SuperBotProvider({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(false);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [api, setApi] = useState<SuperBotApi | null>(null);
  const [inviteCode, offerInviteCode] = useState(() => takeInviteCode());
  const [me, setMe] = useState<Me>({ name: "" });
  // Servers from before roles send no permissions; everyone could write there.
  const can = (perm: string) => !me.permissions || me.permissions.includes(perm);
  const canWrite = can("write");
  const canOnBot = (bot: BotView | null | undefined, need: BotAccess) => hasAccess(bot, need, canWrite);
  const canWriteRef = useRef(canWrite);
  canWriteRef.current = canWrite;
  const [harnesses, setHarnesses] = useState<string[]>([]);
  const [defaultHarness, setDefaultHarness] = useState("claude");
  const [bots, setBots] = useState<BotView[]>([]);
  const botsRef = useRef(bots);
  botsRef.current = bots;
  // Marking read changes the Bot for everyone, so it takes operator access to it.
  const markRead = (client: SuperBotApi, botId: string) => {
    const bot = botsRef.current.find((b) => b.id === botId);
    if (hasAccess(bot, "operate", canWriteRef.current)) void client.markRead(botId).catch(() => {});
  };
  const [activeId, setActiveId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Record<string, Message[]>>({});
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [handoffs, setHandoffs] = useState<HandoffMap>({});
  const [modelCache, setModelCache] = useState<Record<string, ModelOption[]>>({});
  const [showHidden, setShowHidden] = useState(false);
  const [filter, setFilter] = useState("");
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [serverList, setServerList] = useState<ServerList>(EMPTY_LIST);
  const serverListRef = useRef(serverList);
  serverListRef.current = serverList;
  const [serverHealth, setServerHealth] = useState<Record<string, ServerHealth>>({});
  const [signingIn, setSigningIn] = useState<{ url: string; email?: string } | null>(null);
  const sseRef = useRef<ReturnType<typeof connectSse> | null>(null);
  const clientRef = useRef<SuperBotApi | null>(null);
  /** Whether `client` is still the server in use: a late answer from one switched away from is dropped. */
  const isLive = (client: SuperBotApi) => clientRef.current === client;
  /** Bumped by each switch and sign-out, so a switch still checking its session gives way to a later one. */
  const openSeqRef = useRef(0);
  /** Servers signed out of while the app runs (normalised URLs): never reopened from a session left behind. */
  const signedOutRef = useRef(new Set<string>());
  /** The server an open is waiting on, so signing out of it can cancel that open. */
  const openingRef = useRef<string | null>(null);
  const openedRef = useRef(false);
  const messagesRef = useRef(messages);
  messagesRef.current = messages;
  /** Live messages that arrived while a Bot's history was loading; the server's snapshot may predate them. */
  const liveRef = useRef<Record<string, { waiting: number; list: Message[] }>>({});

  const applyState = useCallback((state: Awaited<ReturnType<SuperBotApi["verify"]>>) => {
    setMe(state.me);
    setHarnesses(state.harnesses);
    setDefaultHarness(state.defaultHarness);
    setBots(state.bots);
    setApprovals((state.approvals ?? []).reduce(upsertApproval, []));
    setPolicy(state.policy ?? null);
    const primary = state.bots.find((b) => b.primary);
    setActiveId((cur) => (cur && state.bots.some((b) => b.id === cur) ? cur : primary?.id ?? null));
  }, []);

  const handleSse = useCallback(
    async (evt: SseEvent) => {
      const client = clientRef.current;
      if (evt.type === "resync") {
        if (client) void refreshInternal(client, true);
        return;
      }
      if (evt.type === "message") {
        liveRef.current[evt.message.botId]?.list.push(evt.message);
        // Only extend histories already loaded; an unloaded Bot loads its full history on open.
        setMessages((prev) => {
          const list = prev[evt.message.botId];
          if (!list || list.some((m) => m.id === evt.message.id)) return prev;
          return { ...prev, [evt.message.botId]: [...list, evt.message] };
        });
        setHandoffs((h) => applyHandoffMessage(h, evt.message));
        if (evt.message.role === "bot") {
          setDrafts((d) => {
            const next = { ...d };
            delete next[evt.message.botId];
            return next;
          });
        }
        if (evt.bot) setBots((bs) => upsertBot(bs, evt.bot as BotView));
        if (evt.message.botId === activeId && client) markRead(client, evt.message.botId);
      } else if (evt.type === "bot") {
        setBots((bs) => upsertBot(bs, evt.bot));
      } else if (evt.type === "botDeleted") {
        setBots((bs) => bs.filter((b) => b.id !== evt.botId));
        setHandoffs((h) => withoutHandoff(h, evt.botId));
        setActiveId((id) => {
          if (id !== evt.botId) return id;
          const primary = bots.find((b) => b.primary);
          return primary?.id ?? null;
        });
      } else if (evt.type === "draft") {
        setDrafts((d) => ({ ...d, [evt.botId]: evt.text }));
      } else if (evt.type === "approval") {
        setApprovals((list) => upsertApproval(list, evt.approval));
      } else if (evt.type === "policy") {
        setPolicy(evt.policy);
      } else if (evt.type === "status") {
        setBots((bs) =>
          bs.map((b) =>
            b.id === evt.botId ? { ...b, working: evt.working, status: evt.status, queued: evt.queued } : b,
          ),
        );
        if (!evt.working) {
          setDrafts((d) => {
            const next = { ...d };
            delete next[evt.botId];
            return next;
          });
        }
      }
    },
    [activeId, bots],
  );
  const handleSseRef = useRef(handleSse);
  handleSseRef.current = handleSse;

  const fetchHistory = async (client: SuperBotApi, botId: string) => {
    const entry = (liveRef.current[botId] ??= { waiting: 0, list: [] });
    entry.waiting++;
    try {
      return mergeMessages(await client.messages(botId), entry.list);
    } finally {
      if (--entry.waiting === 0 && liveRef.current[botId] === entry) delete liveRef.current[botId];
    }
  };

  /** Loads unread or waiting Bots' chats in the background so their open handoffs show without opening each one. */
  const prefetchUnread = async (client: SuperBotApi, list: BotView[]) => {
    const ids = list.filter((b) => (b.unread || b.handoff != null) && !messagesRef.current[b.id]).map((b) => b.id);
    await Promise.all(
      ids.map(async (id) => {
        const history = await fetchHistory(client, id).catch(() => null);
        if (!history || !isLive(client)) return;
        setMessages((prev) => (prev[id] ? prev : { ...prev, [id]: history }));
        setHandoffs((h) => applyHandoffHistory(h, id, history));
      }),
    );
  };

  const refreshInternal = async (client: SuperBotApi, reloadMessages?: boolean) => {
    const state = await client.verify();
    if (!isLive(client)) return;
    applyState(state);
    // Drop what's cached for Bots this person can no longer see (access was revoked).
    const visible = new Set(state.bots.map((b) => b.id));
    const drop = <T,>(map: Record<string, T>) => {
      if (!Object.keys(map).some((id) => !visible.has(id))) return map;
      return Object.fromEntries(Object.entries(map).filter(([id]) => visible.has(id)));
    };
    setMessages(drop);
    setDrafts(drop);
    setHandoffs(drop);
    void prefetchUnread(client, state.bots);
    if (reloadMessages) {
      for (const id of Object.keys(messagesRef.current)) {
        if (!visible.has(id)) continue;
        // One chat failing to load mustn't stop the rest from catching up.
        const list = await fetchHistory(client, id).catch(() => null);
        if (!isLive(client)) return;
        if (!list) continue;
        setMessages((prev) => ({ ...prev, [id]: list }));
        setHandoffs((h) => applyHandoffHistory(h, id, list));
      }
    }
  };

  const startSse = useCallback(
    (client: SuperBotApi) => {
      sseRef.current?.close();
      openedRef.current = false;
      sseRef.current = connectSse(
        client.eventsUrl(),
        client.authHeaders(),
        (ev) => {
          if (clientRef.current === client) void handleSseRef.current(ev);
        },
        () => {
          if (clientRef.current !== client) return;
          if (openedRef.current) void refreshInternal(client, true);
          openedRef.current = true;
        },
        () => {
          if (clientRef.current !== client) return;
          setConnected(false);
          // A revoked session closes the stream; a quick request tells that apart from a network drop.
          if (client.hasSession) void client.verify().catch(() => {});
        },
        () => {
          if (clientRef.current === client) setConnected(true);
        },
      );
      setConnected(true);
    },
    [],
  );

  const reset = () => {
    openSeqRef.current++;
    sseRef.current?.close();
    endUnsent(clientRef.current);
    clientRef.current = null;
    setApi(null);
    offerInviteCode(null);
    setBots([]);
    setMessages({});
    setDrafts({});
    setHandoffs({});
    setApprovals([]);
    setModelCache({});
    setActiveId(null);
    setConnected(false);
  };
  const resetRef = useRef(reset);
  resetRef.current = reset;

  const markHealth = useCallback((url: string, h: ServerHealth) => {
    const s = findByUrl(serverListRef.current, url);
    if (s) setServerHealth((m) => (m[s.id] === h ? m : { ...m, [s.id]: h }));
  }, []);

  /** Reads the list back after a change, keeping the last one if storage fails. */
  const reloadServers = useCallback(async (): Promise<ServerList> => {
    try {
      const list = await loadServers();
      serverListRef.current = list;
      setServerList(list);
      return list;
    } catch {
      return serverListRef.current;
    }
  }, []);

  /** Shows the change at once and saves it; a save that fails puts the list back and throws. */
  const writeServers = async (list: ServerList) => {
    const before = serverListRef.current;
    serverListRef.current = list;
    setServerList(list);
    try {
      await storeServers(list);
    } catch {
      if (serverListRef.current === list) {
        serverListRef.current = before;
        setServerList(before);
      }
      throw new Error("Couldn't save your servers on this device. Try again.");
    }
  };

  /** Notes who is signed in to the server at `url`, adding it to the list when this browser's cookie session is new to it. */
  const noteServer = useCallback(
    async (url: string, me: Me, current: boolean) => {
      let list = await reloadServers();
      let s = findByUrl(list, url);
      if (!s) {
        const added = addToList(list, url, { now: Date.now() });
        list = added.list;
        s = added.server;
      }
      if (current) list = setCurrentServer(list, s.id, Date.now());
      if (me.email && s.email !== me.email) list = updateServer(list, s.id, { email: me.email });
      if (list !== serverListRef.current) await writeServers(list);
      setServerHealth((m) => ({ ...m, [s.id]: "ok" }));
    },
    [reloadServers],
  );

  const bootstrap = useCallback(
    async (client: SuperBotApi, verified?: Awaited<ReturnType<SuperBotApi["verify"]>>) => {
      setError(null);
      client.onSessionEnded = () => {
        if (clientRef.current !== client) return;
        resetRef.current();
        void clearCredentials(client.baseUrl);
        markHealth(client.baseUrl, "signed_out");
        setError("Your session ended. Sign in again.");
      };
      const state = verified ?? (await client.verify());
      applyState(state);
      clientRef.current = client;
      setApi(client);
      // Signed in: an invite code from the link is spent, or wasn't needed.
      offerInviteCode(null);
      startSse(client);
      void prefetchUnread(client, state.bots);
      return state;
    },
    [applyState, startSse, markHealth],
  );

  /**
   * Opens a server in place of the one in use. Its session is checked first, so a
   * failure leaves the server in use as it was; then the old event stream closes.
   */
  /** `saved`: a server from the list, which must still be there when its answer comes back. */
  const openServer = async (client: SuperBotApi, saved: boolean) => {
    const seq = ++openSeqRef.current;
    const url = normalizeServerUrl(client.baseUrl);
    openingRef.current = url;
    try {
      const state = await client.verify();
      // A later switch, or signing out of or removing this server, came first: this one gives way.
      if (seq !== openSeqRef.current || signedOutRef.current.has(url)) return null;
      if (saved && !findByUrl(serverListRef.current, url)) return null;
      if (clientRef.current) reset();
      return bootstrap(client, state);
    } finally {
      if (openingRef.current === url && seq === openSeqRef.current) openingRef.current = null;
    }
  };

  useEffect(() => {
    void (async () => {
      let saved = await loadSavedCredentials();
      // A password saved before sign-in existed is swapped for a session token, once.
      if (saved?.password && !saved.token) {
        const upgraded = await signIn(saved.baseUrl, saved.password).catch(() => null);
        if (upgraded?.token) {
          saved = upgraded;
          await saveCredentials(upgraded);
        }
      }
      // Nothing saved: the server's own sign-in page may have signed this browser in.
      if (!saved?.token && saved?.password == null) {
        const origin = defaultServerUrl();
        if (Platform.OS === "web" && origin !== LOCAL_SERVER_URL) {
          if (await cookieSignedOut()) await endCookieSession(new SuperBotApi({ baseUrl: origin, cookie: true }));
          else saved = await cookieSession(origin);
        }
      }
      await reloadServers();
      if (saved?.token || saved?.password || saved?.cookie) {
        try {
          const state = await bootstrap(new SuperBotApi(saved));
          void noteServer(saved.baseUrl, state.me, true).catch(() => {});
        } catch (err) {
          if (err instanceof ApiError && err.status === 401 && (saved.token || saved.cookie)) {
            await clearCredentials(saved.baseUrl);
            markHealth(saved.baseUrl, "signed_out");
            setError("Your session ended. Sign in again.");
          } else {
            setError(err instanceof Error ? err.message : "Connection failed");
          }
        }
      }
      setReady(true);
    })();
    return () => sseRef.current?.close();
  }, [bootstrap, reloadServers, noteServer, markHealth]);

  useEffect(() => {
    const sub = RNAppState.addEventListener("change", (s) => {
      if (s === "active" && activeId && api) markRead(api, activeId);
    });
    return () => sub.remove();
  }, [activeId, api]);

  const startSession = async (cfg: ServerConfig) => {
    // Another server's session never lives on this page; its own page signs in to it.
    if (opensElsewhere(cfg.baseUrl)) return openElsewhere(cfg.baseUrl);
    // Signing in again lifts this run's sign-out; signing out while this waits puts it back.
    signedOutRef.current.delete(normalizeServerUrl(cfg.baseUrl));
    const client = new SuperBotApi(cfg);
    const state = await openServer(client, false);
    if (!state || !isLive(client)) return;
    await saveCredentials(cfg);
    await setCookieSignedOut(false);
    setSigningIn(null);
    await noteServer(cfg.baseUrl, state.me, true).catch(() => {});
  };

  const login = async (baseUrl: string, secret: string) => {
    if (opensElsewhere(baseUrl)) return openElsewhere(baseUrl);
    if (!secret.trim()) throw new Error("A sign-in code or password is required");
    await startSession(await signIn(baseUrl, secret.trim()));
  };

  const loginWithPassword = async (baseUrl: string, email: string, password: string) => {
    if (opensElsewhere(baseUrl)) return openElsewhere(baseUrl);
    const address = email.trim();
    if (!address || !password) throw new Error("Enter your email and password.");
    let cfg: ServerConfig;
    try {
      cfg = await signInWithPassword(baseUrl, address, password);
    } catch (err) {
      if (err instanceof MfaRequired) await rememberEmail(baseUrl, address);
      throw err;
    }
    await rememberEmail(baseUrl, address);
    await startSession(cfg);
  };

  const loginSecondFactor = async (baseUrl: string, challenge: string, proof: MfaProof) => {
    const { config, recoveryCodes } = await finishSignIn(baseUrl, challenge, proof);
    return { recoveryCodes, finish: () => startSession(config) };
  };

  const loginWithSso = async (baseUrl: string, providerId: string) => {
    if (opensElsewhere(baseUrl)) return openElsewhere(baseUrl);
    await startSession(await signInWithSso(baseUrl, providerId));
  };

  // Signs out on the device first, so a slow server can't keep anyone signed in.
  const logout = async () => {
    const client = api;
    reset();
    setSigningIn(null);
    if (client) signedOutRef.current.add(normalizeServerUrl(client.baseUrl));
    await clearCredentials(client?.baseUrl);
    if (client) markHealth(client.baseUrl, "signed_out");
    if (client?.config.cookie) {
      await setCookieSignedOut(true);
      void endCookieSession(client);
    } else {
      void client?.logout().catch(() => {});
    }
  };

  const isPageServer = (url: string) => {
    const page = pageServer();
    return !!page && sameServer(url, page);
  };
  const opensElsewhere = (url: string) => !!pageServer() && !isPageServer(url);

  /** Saves a server to the list and opens its own web app in this tab; its session never comes to this page. */
  const openElsewhere = async (url: string) => {
    if (!findByUrl(serverListRef.current, url)) await writeServers(addToList(serverListRef.current, url, { now: Date.now() }).list);
    window.location.assign(`${normalizeServerUrl(url)}/app/`);
  };

  /** A server's saved session; this web page's own server uses the browser's cookie. `probe` skips asking the server for the cookie. */
  const credentialsFor = async (s: SavedServer, probe = false): Promise<ServerConfig | null> => {
    if (signedOutRef.current.has(normalizeServerUrl(s.url))) return null;
    const saved = await loadServerCredentials(serverStores(), s).catch(() => null);
    if (saved || !isPageServer(s.url) || (await cookieSignedOut())) return saved;
    return probe ? { baseUrl: s.url, cookie: true } : cookieSession(s.url);
  };

  const switchServer = async (id: string) => {
    const target = serverListRef.current.servers.find((s) => s.id === id);
    if (!target) return;
    if (api && sameServer(api.baseUrl, target.url)) {
      setSigningIn(null);
      return;
    }
    if (opensElsewhere(target.url)) return openElsewhere(target.url);
    const cfg = await credentialsFor(target);
    if (!cfg) {
      setServerHealth((m) => ({ ...m, [id]: "signed_out" }));
      setSigningIn({ url: target.url, email: target.email });
      return;
    }
    try {
      const client = new SuperBotApi(cfg);
      const state = await openServer(client, true);
      if (!state || !isLive(client)) return;
      setSigningIn(null);
      await noteServer(target.url, state.me, true).catch(() => {});
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        // That server ended its session; the others are left alone.
        await clearServerCredentials(serverStores(), target).catch(() => {});
        setServerHealth((m) => ({ ...m, [id]: "signed_out" }));
        setSigningIn({ url: target.url, email: target.email });
        return;
      }
      if (!(err instanceof ApiError)) setServerHealth((m) => ({ ...m, [id]: "unreachable" }));
      throw err;
    }
  };

  const switchToServerUrl = async (url: string) => {
    const target = findByUrl(serverListRef.current, url);
    if (!target) return false;
    await switchServer(target.id);
    return true;
  };

  const addServer = async (url?: string) => {
    const existing = url ? findByUrl(serverListRef.current, url) : undefined;
    if (existing) return switchServer(existing.id);
    if (url && opensElsewhere(url)) return openElsewhere(url);
    setError(null);
    setSigningIn({ url: url ? normalizeServerUrl(url) : "" });
  };

  const cancelSignIn = () => {
    setSigningIn(null);
    setError(null);
  };

  const renameServer = async (id: string, name: string) => {
    await writeServers(renameInList(serverListRef.current, id, name));
  };

  const setDefaultServer = async (id: string) => {
    await writeServers(setDefaultInList(serverListRef.current, id));
  };

  /** Ends a server's session on this device first, then on the server, which may not answer. */
  const endServerSession = async (s: SavedServer) => {
    const url = normalizeServerUrl(s.url);
    signedOutRef.current.add(url);
    if (openingRef.current === url) {
      openSeqRef.current++;
      openingRef.current = null;
    }
    const cfg = await loadServerCredentials(serverStores(), s).catch(() => null);
    await clearServerCredentials(serverStores(), s).catch(() => {});
    if (cfg?.token) void new SuperBotApi(cfg).logout().catch(() => {});
    // This page's own server signs in with the browser's cookie: end that too.
    if (isPageServer(s.url)) {
      await setCookieSignedOut(true);
      void endCookieSession(new SuperBotApi({ baseUrl: s.url, cookie: true }));
    }
  };

  const isCurrent = (s: SavedServer) => !!api && sameServer(api.baseUrl, s.url);

  const signOutServer = async (id: string) => {
    const s = serverListRef.current.servers.find((x) => x.id === id);
    if (!s) return;
    if (isCurrent(s)) return logout();
    await endServerSession(s);
    setServerHealth((m) => ({ ...m, [id]: "signed_out" }));
  };

  const removeServer = async (id: string) => {
    const s = serverListRef.current.servers.find((x) => x.id === id);
    if (!s) return;
    const wasCurrent = isCurrent(s) || (!api && pickCurrent(serverListRef.current)?.id === id);
    if (isCurrent(s)) await logout();
    else await endServerSession(s);
    const next = removeFromList(serverListRef.current, id);
    await writeServers(next);
    setServerHealth((m) => {
      const rest = { ...m };
      delete rest[id];
      return rest;
    });
    if (signingIn && sameServer(signingIn.url, s.url)) setSigningIn(null);
    // The default takes over; with none left, the app is back at first run.
    if (wasCurrent && next.currentId) await switchServer(next.currentId).catch((err) => setError(err instanceof Error ? err.message : "Connection failed"));
  };

  const checkServers = useCallback(async (id?: string) => {
    const list = serverListRef.current.servers.filter((s) => !id || s.id === id);
    await Promise.all(
      list.map(async (s) => {
        const h = opensElsewhereRef.current(s.url) ? await checkServerReachable(s.url) : await checkServerHealth(s.url, await credentialsForRef.current(s, true));
        setServerHealth((m) => (m[s.id] === h ? m : { ...m, [s.id]: h }));
      }),
    );
  }, []);
  const credentialsForRef = useRef(credentialsFor);
  credentialsForRef.current = credentialsFor;
  const opensElsewhereRef = useRef(opensElsewhere);
  opensElsewhereRef.current = opensElsewhere;

  // Servers are checked gently: on start, when the app comes back, and every few minutes
  // while there are others than the one on screen, whose live stream speaks for it.
  const serverIds = serverList.servers.map((s) => s.id).join(",");
  const several = serverList.servers.length > 1;
  useEffect(() => {
    if (!ready || !serverIds) return;
    void checkServers();
    const timer = several ? setInterval(() => void checkServers(), HEALTH_POLL_MS) : undefined;
    const sub = RNAppState.addEventListener("change", (s) => {
      if (s === "active") void checkServers();
    });
    return () => {
      if (timer) clearInterval(timer);
      sub.remove();
    };
  }, [ready, serverIds, several, checkServers]);

  const refresh = async (reloadMessages?: boolean) => {
    if (!api) return;
    await refreshInternal(api, reloadMessages);
  };

  const loadMessages = async (botId: string) => {
    if (!api) return;
    if (!messagesRef.current[botId]) {
      const client = api;
      const list = await fetchHistory(client, botId);
      if (!isLive(client)) return;
      setMessages((m) => ({ ...m, [botId]: list }));
      setHandoffs((h) => applyHandoffHistory(h, botId, list));
      markRead(api, botId);
    } else if (bots.find((b) => b.id === botId)?.unread) {
      // Prefetched in the background: opening it still marks it read.
      markRead(api, botId);
    }
  };

  const sendText = async (text: string, answer?: { messageId: number; option: number }, botId?: string) => {
    const id = botId ?? activeId;
    if (!api || !id || !text.trim()) return;
    await api.sendMessage(id, text.trim(), answer);
  };

  const answerQuestion = async (message: Message, option: number) => {
    const q = message.question;
    if (!api || !q || q.picked != null || option < 0 || option >= q.options.length) return;
    const setPicked = (picked: number | null) =>
      setMessages((prev) =>
        prev[message.botId] ? { ...prev, [message.botId]: withPicked(prev[message.botId], message.id, picked) } : prev,
      );
    setPicked(option);
    setHandoffs((h) => withoutHandoff(h, message.botId, message.id));
    try {
      await api.sendMessage(message.botId, q.options[option], { messageId: message.id, option });
    } catch (err) {
      if (!isLive(api)) throw err;
      setPicked(null);
      if (isHandoff(message)) setHandoffs((h) => (h[message.botId] ? h : { ...h, [message.botId]: message }));
      throw err;
    }
  };

  const createBot = async (body: { name: string; color: string; shape: string; harness?: string }) => {
    if (!api) throw new Error("Not connected");
    const client = api;
    const b = await client.createBot(body);
    if (isLive(client)) setBots((bs) => upsertBot(bs, b));
    return b;
  };

  const patchBot = async (id: string, body: Record<string, unknown>) => {
    if (!api) return;
    const client = api;
    const b = await client.patchBot(id, body);
    if (isLive(client)) setBots((bs) => upsertBot(bs, b));
  };

  const setBotVisibility = async (id: string, visibility: Visibility) => {
    if (!api) return;
    const client = api;
    const res = await client.patchBotAccess(id, { visibility });
    if (isLive(client)) setBots((bs) => bs.map((b) => (b.id === id ? { ...b, visibility: res.visibility, access: res.access } : b)));
  };

  const deleteBot = async (id: string) => {
    if (!api) return;
    await api.deleteBot(id);
  };

  const stopBot = async (id: string) => {
    if (!api) return;
    await api.stopBot(id);
  };

  const fetchModels = async (harness: string, tier?: string) => {
    const key = tier ? `${harness}?tier=${tier}` : harness;
    if (modelCache[key]) return modelCache[key];
    if (!api) return [];
    const client = api;
    const list = await client.models(harness, tier);
    if (isLive(client)) setModelCache((c) => ({ ...c, [key]: list }));
    return list;
  };

  const fetchRoutines = (botId: string) => {
    if (!api) return Promise.resolve([]);
    return api.routines(botId);
  };

  const toggleRoutine = async (r: Routine) => {
    if (!api) return;
    await api.patchRoutine(r.id, { enabled: !r.enabled });
  };

  const createRoutine = async (botId: string, draft: RoutineDraft) => {
    if (!api) throw new Error("Not connected");
    return api.createRoutine(botId, createBody(draft));
  };

  const updateRoutine = async (r: Routine, draft: RoutineDraft) => {
    if (!api) throw new Error("Not connected");
    const patch = patchBody(r, draft);
    if (!Object.keys(patch).length) return r;
    return api.patchRoutine(r.id, patch);
  };

  const deleteRoutine = async (id: string) => {
    if (!api) throw new Error("Not connected");
    await api.deleteRoutine(id);
  };

  const fetchScreenUrl = async (botId: string) => {
    if (!api) throw new Error("Not connected");
    const { url } = await api.screen(botId);
    return resolveScreenUrl(api.baseUrl, url);
  };

  const decideApproval = async (id: string, approve: boolean, remember: boolean, scope?: ApprovalScope) => {
    if (!api) return;
    const client = api;
    const a = await client.decideApproval(id, approve, remember, scope);
    if (isLive(client)) setApprovals((list) => upsertApproval(list, a));
  };

  const setGlobalPolicy = async (mode: PolicyMode) => {
    if (!api) return;
    const client = api;
    const next = await client.setGlobalPolicy(mode);
    if (isLive(client)) setPolicy(next);
  };

  const setBotPolicy = async (botId: string, mode: PolicyMode | null) => {
    if (!api) return;
    await api.setBotPolicy(botId, mode);
  };

  const value = useMemo(
    () => ({
      ready,
      connected,
      error,
      api,
      me,
      canWrite,
      can,
      canOnBot,
      harnesses,
      defaultHarness,
      bots,
      activeId,
      setActiveId,
      messages,
      drafts,
      handoffs,
      modelCache,
      showHidden,
      setShowHidden,
      filter,
      setFilter,
      inviteCode,
      offerInviteCode,
      login,
      loginWithPassword,
      loginSecondFactor,
      loginWithSso,
      logout,
      refresh,
      loadMessages,
      sendText,
      answerQuestion,
      createBot,
      patchBot,
      setBotVisibility,
      deleteBot,
      stopBot,
      fetchModels,
      fetchRoutines,
      toggleRoutine,
      createRoutine,
      updateRoutine,
      deleteRoutine,
      fetchScreenUrl,
      approvals,
      policy,
      decideApproval,
      setGlobalPolicy,
      setBotPolicy,
      servers: serverList.servers,
      currentServer: pickCurrent(serverList),
      defaultServerId: serverList.defaultId,
      serverHealth,
      signingIn,
      cancelSignIn,
      switchServer,
      switchToServerUrl,
      addServer,
      renameServer,
      setDefaultServer,
      signOutServer,
      removeServer,
      checkServers,
      opensElsewhere,
    }),
    [
      serverList,
      serverHealth,
      signingIn,
      ready,
      connected,
      error,
      api,
      me,
      harnesses,
      defaultHarness,
      bots,
      activeId,
      messages,
      drafts,
      handoffs,
      modelCache,
      showHidden,
      filter,
      approvals,
      policy,
      inviteCode,
    ],
  );

  return <SuperBotContext.Provider value={value}>{children}</SuperBotContext.Provider>;
}