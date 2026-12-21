import { ChannelHub, flush, SharedStorage } from "../testing/browserFakes";
import { decodeTabMessage, TAB_STORAGE_KEY, TabSync, type TabEvent, type TabScope } from "../protocol/tabSync";

function hear(sync: TabSync): TabEvent[] {
  const heard: TabEvent[] = [];
  sync.subscribe((k) => heard.push(k));
  return heard;
}

describe("TabSync", () => {
  test("uses BroadcastChannel when the browser has it, and the sender doesn't hear itself", async () => {
    const hub = new ChannelHub();
    const scope: TabScope = { BroadcastChannel: hub.ctor() };
    const [a, b, c] = [new TabSync(scope, "a"), new TabSync(scope, "b"), new TabSync(scope, "c")];
    expect([a.transport, b.transport, c.transport]).toEqual(["broadcast", "broadcast", "broadcast"]);
    const [ha, hb, hc] = [hear(a), hear(b), hear(c)];
    a.post("signed_out");
    b.post("switched");
    await flush();
    expect(ha).toEqual(["switched"]);
    expect(hb).toEqual(["signed_out"]);
    expect(hc).toEqual(["signed_out", "switched"]);
    for (const m of hub.posted) expect(Object.keys(m as object).sort()).toEqual(["kind", "nonce", "tab", "v"]);
  });

  test("falls back to storage events, leaving nothing in localStorage", async () => {
    const storage = new SharedStorage();
    const a = new TabSync(storage.tab(), "a");
    const b = new TabSync(storage.tab(), "b");
    expect([a.transport, b.transport]).toEqual(["storage", "storage"]);
    const [ha, hb] = [hear(a), hear(b)];
    a.post("expired");
    await flush();
    expect(hb).toEqual(["expired"]);
    expect(ha).toEqual([]);
    expect(storage.data.size).toBe(0);
    expect(storage.writes.map((w) => w.key)).toEqual([TAB_STORAGE_KEY]);
    expect(decodeTabMessage(storage.writes[0].value)).toMatchObject({ kind: "expired", tab: "a" });
  });

  test("a tab whose channel failed still reaches, and hears, tabs whose channel opened, each message once", async () => {
    const hub = new ChannelHub();
    const storage = new SharedStorage();
    const broken = class {
      constructor() {
        throw new Error("no channel");
      }
    } as unknown as NonNullable<TabScope["BroadcastChannel"]>;
    const a = new TabSync({ ...storage.tab(), BroadcastChannel: broken }, "a");
    const b = new TabSync({ ...storage.tab(), BroadcastChannel: hub.ctor() }, "b");
    const c = new TabSync({ ...storage.tab(), BroadcastChannel: hub.ctor() }, "c");
    expect([a.transport, b.transport, c.transport]).toEqual(["storage", "broadcast", "broadcast"]);
    const [ha, hb, hc] = [hear(a), hear(b), hear(c)];
    a.post("signed_out");
    await flush();
    expect(hb).toEqual(["signed_out"]);
    expect(hc).toEqual(["signed_out"]);
    b.post("switched");
    await flush();
    expect(ha).toEqual(["switched"]);
    expect(hc).toEqual(["signed_out", "switched"]);
    expect(storage.data.size).toBe(0);
  });

  test("a storage event for another key, a removal or junk is ignored", async () => {
    const storage = new SharedStorage();
    const a = new TabSync(storage.tab(), "a");
    const heard = hear(a);
    storage.fireOther("something.else", JSON.stringify({ v: 1, kind: "signed_out", tab: "z", nonce: "n1" }));
    storage.fireOther(TAB_STORAGE_KEY, null);
    storage.fireOther(TAB_STORAGE_KEY, "{not json");
    storage.fireOther(TAB_STORAGE_KEY, JSON.stringify({ v: 2, kind: "signed_out", tab: "z", nonce: "n2" }));
    storage.fireOther(TAB_STORAGE_KEY, JSON.stringify({ v: 1, kind: "delete_everything", tab: "z", nonce: "n3" }));
    storage.fireOther(TAB_STORAGE_KEY, JSON.stringify({ v: 1, kind: "signed_out", tab: "", nonce: "n4" }));
    expect(heard).toEqual([]);
    storage.fireOther(TAB_STORAGE_KEY, JSON.stringify({ v: 1, kind: "signed_out", tab: "z", nonce: "n5" }));
    expect(heard).toEqual(["signed_out"]);
  });

  test("a message delivered twice is acted on once", async () => {
    const storage = new SharedStorage();
    const a = new TabSync(storage.tab(), "a");
    const heard = hear(a);
    const msg = JSON.stringify({ v: 1, kind: "signed_out", tab: "z", nonce: "same" });
    storage.fireOther(TAB_STORAGE_KEY, msg);
    storage.fireOther(TAB_STORAGE_KEY, msg);
    expect(heard).toEqual(["signed_out"]);
  });

  test("without either, posting is a no-op", () => {
    const sync = new TabSync({}, "a");
    expect(sync.transport).toBe("none");
    expect(() => sync.post("signed_out")).not.toThrow();
  });

  test("a closed tab neither hears nor sends", async () => {
    const hub = new ChannelHub();
    const scope: TabScope = { BroadcastChannel: hub.ctor() };
    const a = new TabSync(scope, "a");
    const b = new TabSync(scope, "b");
    const hb = hear(b);
    b.close();
    a.post("signed_out");
    b.post("signed_out");
    await flush();
    expect(hb).toEqual([]);
    expect(hub.posted).toHaveLength(1);

    const storage = new SharedStorage();
    const s1 = new TabSync(storage.tab(), "s1");
    const s2 = new TabSync(storage.tab(), "s2");
    const h2 = hear(s2);
    s2.close();
    s1.post("expired");
    await flush();
    expect(h2).toEqual([]);
  });

  test("blocked storage leaves the tab without sync instead of throwing", () => {
    const scope = {
      get localStorage(): never {
        throw Object.assign(new Error("The operation is insecure."), { name: "SecurityError" });
      },
      addEventListener: jest.fn(),
      removeEventListener() {},
    } as unknown as TabScope;
    let sync: TabSync | null = null;
    expect(() => (sync = new TabSync(scope, "a"))).not.toThrow();
    expect(sync!.transport).toBe("none");
    expect(() => sync!.post("signed_out")).not.toThrow();
    expect(scope.addEventListener).not.toHaveBeenCalled();
    const failing = {
      BroadcastChannel: class {
        constructor() {
          throw new Error("no channel");
        }
      },
      get localStorage(): never {
        throw new Error("blocked");
      },
      addEventListener() {},
      removeEventListener() {},
    } as unknown as TabScope;
    expect(new TabSync(failing, "b").transport).toBe("none");
  });

  test("storage that refuses writes doesn't throw", () => {
    const scope: TabScope = {
      localStorage: {
        setItem() {
          throw new Error("QuotaExceededError");
        },
        removeItem() {},
      },
      addEventListener() {},
      removeEventListener() {},
    };
    expect(() => new TabSync(scope, "a").post("signed_out")).not.toThrow();
  });

  test("works over the platform's own BroadcastChannel", async () => {
    if (typeof BroadcastChannel !== "function") return;
    const scope = { BroadcastChannel } as unknown as TabScope;
    const a = new TabSync(scope, "a");
    const b = new TabSync(scope, "b");
    try {
      const got = new Promise<TabEvent>((resolve) => b.subscribe(resolve));
      a.post("switched");
      await expect(got).resolves.toBe("switched");
    } finally {
      a.close();
      b.close();
    }
  });
});
