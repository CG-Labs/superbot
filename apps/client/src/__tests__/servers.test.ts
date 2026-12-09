import {
  addServer,
  clearServerCredentials,
  EMPTY_LIST,
  hostOf,
  loadServerCredentials,
  loadServerList,
  migrateLegacy,
  normalizeServerUrl,
  parseList,
  pickCurrent,
  pickStart,
  removeServer,
  renameServer,
  saveServerCredentials,
  setCurrentServer,
  setDefaultServer,
  tokenBackend,
  type KeyValueStore,
  type ServerList,
  type ServerStores,
} from "../servers";

function memStore(): KeyValueStore & { map: Map<string, string> } {
  const map = new Map<string, string>();
  return {
    map,
    get: async (k) => map.get(k) ?? null,
    set: async (k, v) => void map.set(k, v),
    delete: async (k) => void map.delete(k),
  };
}

function stores(keepsPasswords = true): ServerStores & { mem: ReturnType<typeof memStore> } {
  const mem = memStore();
  return { mem, list: mem, tokenFor: () => mem, keepsPasswords };
}

function three(): ServerList {
  let list = EMPTY_LIST;
  for (const [id, url] of [
    ["w", "https://bot.example.com"],
    ["p", "bots.ada.dev"],
    ["t", "http://10.0.0.5:3000"],
  ]) {
    list = addServer(list, url, { now: 1, id }).list;
  }
  return list;
}

describe("server URLs", () => {
  it("normalises spelling, slashes and default ports", () => {
    expect(normalizeServerUrl(" HTTPS://Bot.Example.com:443/ ")).toBe("https://bot.example.com");
    expect(normalizeServerUrl("http://host:80")).toBe("http://host");
    expect(normalizeServerUrl("host:3000/")).toBe("http://host:3000");
    expect(normalizeServerUrl("https://host/app/")).toBe("https://host/app");
    expect(hostOf("https://bot.example.com")).toBe("bot.example.com");
  });
});

describe("the server list", () => {
  it("adds servers, the first as the default, named after the host", () => {
    const list = three();
    expect(list.servers.map((s) => [s.id, s.url, s.name])).toEqual([
      ["w", "https://bot.example.com", "bot.example.com"],
      ["p", "http://bots.ada.dev", "bots.ada.dev"],
      ["t", "http://10.0.0.5:3000", "10.0.0.5:3000"],
    ]);
    expect(list.defaultId).toBe("w");
    expect(list.currentId).toBeNull();
  });

  it("finds a duplicate by its normalised URL instead of adding it", () => {
    const list = three();
    const again = addServer(list, "HTTPS://bot.example.com/", { now: 2, id: "x" });
    expect(again.existed).toBe(true);
    expect(again.server.id).toBe("w");
    expect(again.list).toBe(list);
  });

  it("renames, and a blank name goes back to the host", () => {
    let list = renameServer(three(), "p", "  Personal ");
    expect(list.servers[1].name).toBe("Personal");
    list = renameServer(list, "p", "   ");
    expect(list.servers[1].name).toBe("bots.ada.dev");
    expect(renameServer(list, "nope", "X")).toBe(list);
  });

  it("makes another server the default, and ignores unknown ids", () => {
    const list = setDefaultServer(three(), "t");
    expect(list.defaultId).toBe("t");
    expect(setDefaultServer(list, "nope")).toBe(list);
  });

  it("picks the current server, else the default, else the first", () => {
    let list = three();
    expect(pickCurrent(list)?.id).toBe("w");
    list = setCurrentServer(list, "p", 5);
    expect(pickCurrent(list)?.id).toBe("p");
    expect(list.servers[1].lastUsedAt).toBe(5);
    expect(pickStart(list)?.id).toBe("w");
    expect(pickCurrent(EMPTY_LIST)).toBeNull();
  });

  it("moves to the default when the current server is removed", () => {
    const list = removeServer(setCurrentServer(setDefaultServer(three(), "t"), "p", 1), "p");
    expect(list.servers.map((s) => s.id)).toEqual(["w", "t"]);
    expect(list.currentId).toBe("t");
  });

  it("makes the first left the default when the default is removed, and empties when the last goes", () => {
    let list = removeServer(three(), "w");
    expect(list.defaultId).toBe("p");
    list = removeServer(removeServer(list, "p"), "t");
    expect(list).toEqual(EMPTY_LIST);
  });

  it("reads back only well-formed entries", () => {
    expect(parseList("not json", "a", "a")).toEqual(EMPTY_LIST);
    const raw = JSON.stringify([{ id: "a", url: "https://a", name: "A", addedAt: 1 }, { id: 2 }]);
    expect(parseList(raw, "zzz", "a")).toEqual({ servers: [{ id: "a", url: "https://a", name: "A", addedAt: 1 }], defaultId: "a", currentId: "a" });
  });

  it("keeps no other server's token on a web page a server serves", () => {
    expect(tokenBackend("https://home.example.com/", "web", "https://home.example.com")).toBe("device");
    expect(tokenBackend("https://other.example.com", "web", "https://home.example.com")).toBe("none");
    expect(tokenBackend("https://other.example.com", "web", null)).toBe("device");
    expect(tokenBackend("https://other.example.com", "ios", "https://home.example.com")).toBe("device");
  });
});

describe("migration from one saved server", () => {
  it("takes the server picked on the sign-in screen as the first one, with its email and no session", async () => {
    const s = stores();
    s.mem.map.set("superbot.signInServer", "https://bot.example.com");
    s.mem.map.set("superbot.email.https___bot.example.com", "ada@example.com");
    const list = await migrateLegacy(s, 10);
    expect(list.servers).toEqual([expect.objectContaining({ url: "https://bot.example.com", email: "ada@example.com" })]);
    expect(list.defaultId).toBe(list.servers[0].id);
    expect(list.currentId).toBe(list.servers[0].id);
    expect(s.mem.map.get("superbot.signInServer")).toBe("https://bot.example.com");
    expect([...s.mem.map.keys()].some((k) => k.startsWith("superbot.token."))).toBe(false);
  });

  it("leaves the sign-in screen's server alone once there is a list or an older saved server", async () => {
    const s = stores();
    s.mem.map.set("superbot.signInServer", "https://picked.example.com");
    s.mem.map.set("superbot.server", "https://bot.example.com");
    expect((await migrateLegacy(s, 10)).servers.map((x) => x.url)).toEqual(["https://bot.example.com"]);
    expect((await migrateLegacy(s, 11)).servers.map((x) => x.url)).toEqual(["https://bot.example.com"]);
    const junk = stores();
    junk.mem.map.set("superbot.signInServer", "not a url");
    expect(await migrateLegacy(junk, 10)).toEqual(EMPTY_LIST);
  });

  it("keeps a list emptied on purpose empty", async () => {
    const s = stores();
    s.mem.map.set("superbot.signInServer", "https://bot.example.com");
    s.mem.map.set("superbot.servers", "[]");
    expect(await migrateLegacy(s, 10)).toEqual(EMPTY_LIST);
  });

  it("moves the server and its token into the list, then deletes the old keys", async () => {
    const s = stores();
    s.mem.map.set("superbot.server", "https://bot.example.com");
    s.mem.map.set("superbot.token", "sbs_abc");
    const list = await migrateLegacy(s, 10);
    expect(list.servers).toHaveLength(1);
    const [server] = list.servers;
    expect(list.defaultId).toBe(server.id);
    expect(list.currentId).toBe(server.id);
    expect(s.mem.map.get(`superbot.token.${server.id}`)).toBe("sbs_abc");
    expect(["superbot.server", "superbot.token", "superbot.password"].some((k) => s.mem.map.has(k))).toBe(false);
    expect(await loadServerCredentials(s, server)).toEqual({ baseUrl: "https://bot.example.com", token: "sbs_abc" });
    expect(await loadServerList(s.mem)).toEqual(list);
  });

  it("moves a phone's legacy password too", async () => {
    const s = stores();
    s.mem.map.set("superbot.server", "https://bot.example.com");
    s.mem.map.set("superbot.password", "hunter2");
    const [server] = (await migrateLegacy(s, 10)).servers;
    expect(await loadServerCredentials(s, server)).toEqual({ baseUrl: "https://bot.example.com", password: "hunter2" });
  });

  it("keeps the old keys when writing the new ones fails", async () => {
    const s = stores();
    s.mem.map.set("superbot.server", "https://bot.example.com");
    s.mem.map.set("superbot.token", "sbs_abc");
    const failing: ServerStores = { ...s, tokenFor: () => ({ ...s.mem, set: async () => Promise.reject(new Error("keychain locked")) }) };
    await expect(migrateLegacy(failing, 10)).rejects.toThrow("keychain locked");
    expect(s.mem.map.get("superbot.token")).toBe("sbs_abc");
    expect(s.mem.map.get("superbot.server")).toBe("https://bot.example.com");
  });

  it("does nothing without an old server, and only once", async () => {
    const s = stores();
    expect(await migrateLegacy(s)).toEqual(EMPTY_LIST);
    s.mem.map.set("superbot.server", "https://bot.example.com");
    const first = await migrateLegacy(s, 10);
    const second = await migrateLegacy(s, 20);
    expect(second).toEqual(first);
  });
});

describe("per-server sessions", () => {
  it("saves a sign-in to its own server and signs out of one without touching others", async () => {
    const s = stores();
    const work = await saveServerCredentials(s, { baseUrl: "https://bot.example.com", token: "sbs_work" }, 1);
    const personal = await saveServerCredentials(s, { baseUrl: "bots.ada.dev", token: "sbs_personal" }, 2);
    expect(personal.list.servers).toHaveLength(2);
    expect(personal.list.currentId).toBe(personal.server.id);
    expect(personal.list.defaultId).toBe(work.server.id);
    await clearServerCredentials(s, work.server);
    expect(await loadServerCredentials(s, work.server)).toBeNull();
    expect(await loadServerCredentials(s, personal.server)).toEqual({ baseUrl: "http://bots.ada.dev", token: "sbs_personal" });
  });

  it("never keeps a password where passwords aren't kept", async () => {
    const s = stores(false);
    const { server } = await saveServerCredentials(s, { baseUrl: "https://bot.example.com", password: "hunter2" });
    expect([...s.mem.map.values()]).not.toContain("hunter2");
    expect(await loadServerCredentials(s, server)).toBeNull();
  });
});
