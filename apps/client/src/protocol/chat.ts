// One window's composers and Read Markers over its mirror (ADR 0386). The same code runs on
// Windows, where every command crosses to the main process that holds the token (W4), and on
// the web, where it goes out with the session cookie and the CSRF header (W5). Whatever the
// window keeps beside the mirror (unsent text, pending commands) is dropped with the mirror on
// lock, sign-out or an account switch, and a command answered after that is ignored.
import { DEFAULT_RETRY, newCommandId, type RetryPolicy } from "./commands";
import { DraftComposer, type ComposerContext, type Timers } from "./composer";
import { PATTERNS } from "./decode";
import type { MirrorSync, MirrorView } from "./mirrorSync";
import { ReadTracker, type ReadContext } from "./reads";

export interface MirrorChatOptions {
  /** A pause in typing before the Draft is saved. */
  debounceMs?: number;
  /** The longest unsaved typing waits, however fast it goes on. */
  maxWaitMs?: number;
  retry?: RetryPolicy;
  newCommandId?: () => string;
  timers?: Timers;
  /** Whether the window is in the foreground; by default the page's visibility. */
  foreground?: () => boolean;
}

const realTimers: Timers = {
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
  now: () => Date.now(),
};

function pageVisible(): boolean {
  return typeof document === "undefined" || document.visibilityState !== "hidden";
}

function connected(view: MirrorView): boolean {
  return view.status === "live" || view.status === "replaying";
}

export class MirrorChat {
  readonly reads: ReadTracker;
  private readonly composers = new Map<string, DraftComposer>();
  private readonly ctx: ReadContext;
  private generation = 0;
  private controller = new AbortController();
  private wasConnected = false;
  private wasFrozen = false;
  private readonly offs: (() => void)[];

  constructor(
    readonly sync: MirrorSync,
    opts: MirrorChatOptions = {},
  ) {
    const base: ComposerContext = {
      sync,
      generation: () => this.generation,
      signal: () => this.controller.signal,
      policy: opts.retry ?? DEFAULT_RETRY,
      newCommandId: opts.newCommandId ?? newCommandId,
      timers: opts.timers ?? realTimers,
      debounceMs: opts.debounceMs ?? 600,
      maxWaitMs: opts.maxWaitMs ?? 3000,
    };
    this.ctx = { ...base, foreground: opts.foreground ?? pageVisible };
    this.reads = new ReadTracker(this.ctx);
    this.wasConnected = connected(sync.view);
    this.wasFrozen = sync.view.updateRequired;
    if (this.wasFrozen) this.controller.abort();
    this.offs = [
      sync.onClear(() => this.reset()),
      sync.onCommit((commit) => {
        for (const c of this.composers.values()) c.noteCommit(commit);
      }),
      sync.subscribe((state, view) => {
        // Q21: the gate stops command retries and lookups out in every thread, not just the stream.
        // Only the requests go: unsent text and sends whose outcome is unknown stay on screen.
        if (view.updateRequired && !this.wasFrozen) this.controller.abort();
        else if (!view.updateRequired && this.controller.signal.aborted) this.controller = new AbortController();
        this.wasFrozen = view.updateRequired;
        for (const c of this.composers.values()) c.reconcile(state);
        this.reads.reconcile(state);
        const now = connected(view);
        if (now && !this.wasConnected) {
          for (const c of this.composers.values()) c.resume();
          this.reads.resume();
        }
        this.wasConnected = now;
      }),
    ];
  }

  /** The composer of a thread, made on first use and kept for the window's session. */
  composer(threadId: string): DraftComposer {
    if (!PATTERNS.Id.test(threadId)) throw new Error("not a thread ID");
    let c = this.composers.get(threadId);
    if (!c) this.composers.set(threadId, (c = new DraftComposer(threadId, this.ctx)));
    return c;
  }

  dispose(): void {
    for (const off of this.offs) off();
    this.reset();
    for (const c of this.composers.values()) c.dispose();
    this.composers.clear();
  }

  private reset(): void {
    this.generation++;
    this.controller.abort();
    this.controller = new AbortController();
    this.wasConnected = false;
    this.wasFrozen = false;
    for (const c of this.composers.values()) c.reset();
    this.reads.reset();
  }
}
