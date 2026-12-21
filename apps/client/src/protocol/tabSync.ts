// Tells every open tab of the web app, on this origin, that its browser session ended or
// changed (ADR 0373), over `BroadcastChannel` and a `storage` event on a key written and
// removed at once, so a tab with only one of them still reaches the rest. Messages never carry
// a token, a user or a session: a tab that hears one drops what it holds.

/** Why a tab's session ended. `switched` is another account signed in on this origin. */
export type TabEvent = "signed_out" | "expired" | "switched";

const EVENTS: readonly TabEvent[] = ["signed_out", "expired", "switched"];

export interface TabMessage {
  v: 1;
  kind: TabEvent;
  /** The sending tab, so it ignores its own message when both paths deliver it. */
  tab: string;
  /** One per message, so a message both paths deliver is acted on once. */
  nonce: string;
}

export const TAB_CHANNEL = "superbot-session-v1";
/** The `localStorage` key of the fallback path. It only ever holds a `TabMessage` for a moment. */
export const TAB_STORAGE_KEY = "superbot.session.v1";

interface ChannelLike {
  postMessage(message: unknown): void;
  close(): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
}

interface StorageLike {
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

interface StorageEventLike {
  key: string | null;
  newValue: string | null;
  storageArea?: unknown;
}

interface EventTargetLike {
  addEventListener(type: "storage", listener: (ev: StorageEventLike) => void): void;
  removeEventListener(type: "storage", listener: (ev: StorageEventLike) => void): void;
}

/** What `TabSync` needs from the page; tests pass their own. */
export interface TabScope {
  BroadcastChannel?: new (name: string) => ChannelLike;
  localStorage?: StorageLike;
  addEventListener?: EventTargetLike["addEventListener"];
  removeEventListener?: EventTargetLike["removeEventListener"];
}

function randomId(): string {
  const c = (globalThis as { crypto?: { randomUUID?: () => string } }).crypto;
  if (c?.randomUUID) return c.randomUUID();
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
}

/** A message from another tab, or null when it isn't exactly one. */
export function decodeTabMessage(raw: unknown): TabMessage | null {
  let x = raw;
  if (typeof x === "string") {
    try {
      x = JSON.parse(x);
    } catch {
      return null;
    }
  }
  if (typeof x !== "object" || x === null) return null;
  const o = x as Record<string, unknown>;
  if (o.v !== 1 || !EVENTS.includes(o.kind as TabEvent)) return null;
  if (typeof o.tab !== "string" || !o.tab || o.tab.length > 128) return null;
  if (typeof o.nonce !== "string" || !o.nonce || o.nonce.length > 128) return null;
  return { v: 1, kind: o.kind as TabEvent, tab: o.tab, nonce: o.nonce };
}

/** The path this tab prefers; it also uses `storage` beside a channel whenever it can. */
export type TabTransport = "broadcast" | "storage" | "none";

export class TabSync {
  readonly tab: string;
  readonly transport: TabTransport;
  private readonly listeners = new Set<(kind: TabEvent) => void>();
  private readonly seen: string[] = [];
  private channel: ChannelLike | null = null;
  private storage: StorageLike | null = null;
  private readonly onStorage = (ev: StorageEventLike) => {
    if (ev.key !== TAB_STORAGE_KEY || ev.newValue === null) return;
    this.deliver(ev.newValue);
  };
  private closed = false;

  constructor(
    private readonly scope: TabScope = globalThis as unknown as TabScope,
    tab: string = randomId(),
  ) {
    this.tab = tab;
    if (typeof scope.BroadcastChannel === "function") {
      try {
        this.channel = new scope.BroadcastChannel(TAB_CHANNEL);
        this.channel.onmessage = (ev) => this.deliver(ev.data);
      } catch {
        this.channel = null;
      }
    }
    // Storage too, even with a channel: a tab whose channel failed to open can only reach the
    // others, and hear them, this way. The nonce keeps a message from acting twice.
    try {
      // Reading `localStorage` throws when the browser blocks storage.
      const storage = scope.localStorage;
      if (storage && scope.addEventListener) {
        scope.addEventListener("storage", this.onStorage);
        this.storage = storage;
      }
    } catch {
      this.storage = null;
    }
    this.transport = this.channel ? "broadcast" : this.storage ? "storage" : "none";
  }

  /** Tells every other tab. The sender's own listeners don't hear it. */
  post(kind: TabEvent): void {
    if (this.closed) return;
    const msg: TabMessage = { v: 1, kind, tab: this.tab, nonce: randomId() };
    this.remember(msg.nonce);
    if (this.channel) {
      try {
        this.channel.postMessage(msg);
      } catch {
        // A closed channel: storage may still reach the others.
      }
    }
    if (this.storage) {
      // Other tabs see the write as a `storage` event; removing it at once keeps nothing behind.
      try {
        this.storage.setItem(TAB_STORAGE_KEY, JSON.stringify(msg));
        this.storage.removeItem(TAB_STORAGE_KEY);
      } catch {
        // Storage refused (quota, private mode): this tab still ended its own session.
      }
    }
  }

  subscribe(listener: (kind: TabEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.listeners.clear();
    if (this.channel) {
      this.channel.onmessage = null;
      this.channel.close();
    }
    if (this.storage) this.scope.removeEventListener?.("storage", this.onStorage);
  }

  private deliver(raw: unknown): void {
    if (this.closed) return;
    const msg = decodeTabMessage(raw);
    if (!msg || msg.tab === this.tab || this.seen.includes(msg.nonce)) return;
    this.remember(msg.nonce);
    for (const l of [...this.listeners]) l(msg.kind);
  }

  private remember(nonce: string): void {
    this.seen.push(nonce);
    if (this.seen.length > 64) this.seen.shift();
  }
}
