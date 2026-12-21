import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { CredentialStoreUnavailable, memoryStore, osStoreAvailable, safeStorageStore } from "./credentials.mjs";
import { fakeSafeStorage } from "./testing.mjs";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "superbot-cred-"));
const SECRET = `sbs_${"9".repeat(64)}`;

describe("the OS credential store (safeStorage)", () => {
  it("keeps only ciphertext on disk, readable back by the same OS user", async () => {
    const dir = path.join(tmp(), "credentials");
    const safeStorage = fakeSafeStorage();
    const store = safeStorageStore({ safeStorage, dir, platform: "win32" });
    await store.set("superbot/session/abc/def", SECRET);
    assert.equal(await store.get("superbot/session/abc/def"), SECRET);
    const files = fs.readdirSync(dir);
    assert.equal(files.length, 1);
    assert.match(files[0], /^[0-9a-f]{64}\.bin$/, "the file name doesn't reveal the key");
    const bytes = fs.readFileSync(path.join(dir, files[0]));
    assert.ok(!bytes.includes(SECRET) && !bytes.includes("superbot/session"));
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(path.join(dir, files[0])).mode & 0o777, 0o600);
      assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
    }
    assert.deepEqual(await store.keys(), ["superbot/session/abc/def"]);
  });

  it("can't be read by another OS user's key, and a purge clears even those files", async () => {
    const dir = tmp();
    const mine = safeStorageStore({ safeStorage: fakeSafeStorage(), dir, platform: "darwin" });
    const theirs = safeStorageStore({ safeStorage: fakeSafeStorage(), dir, platform: "darwin" });
    await theirs.set("k/1", "their-secret");
    assert.equal(await mine.get("k/1"), null);
    assert.deepEqual(await mine.keys(), []);
    fs.writeFileSync(path.join(dir, "junk.bin.abc.tmp"), "x");
    await mine.clear();
    assert.deepEqual(fs.readdirSync(dir), []);
  });

  it("keeps keys apart and deletes one without touching another", async () => {
    const store = safeStorageStore({ safeStorage: fakeSafeStorage(), dir: tmp(), platform: "win32" });
    await store.set("superbot/session/a/1", "one");
    await store.set("superbot/session/b/1", "two");
    await store.delete("superbot/session/a/1");
    assert.equal(await store.get("superbot/session/a/1"), null);
    assert.equal(await store.get("superbot/session/b/1"), "two");
  });

  it("re-encrypts when the OS asks", async () => {
    const safeStorage = fakeSafeStorage({ reencrypt: true });
    const store = safeStorageStore({ safeStorage, dir: tmp(), platform: "win32" });
    await store.set("k", "v");
    const before = safeStorage.calls;
    assert.equal(await store.get("k"), "v");
    assert.ok(safeStorage.calls >= before + 2, "decrypted, then written again");
  });

  it("refuses to keep anything without a real OS store", async () => {
    assert.equal(await osStoreAvailable(fakeSafeStorage({ available: false }), "win32"), false);
    assert.equal(await osStoreAvailable(fakeSafeStorage({ backend: "basic_text" }), "linux"), false);
    assert.equal(await osStoreAvailable(fakeSafeStorage({ backend: "unknown" }), "linux"), false);
    assert.equal(await osStoreAvailable(fakeSafeStorage({ backend: "kwallet6" }), "linux"), true);
    assert.equal(await osStoreAvailable(fakeSafeStorage({ backend: "basic_text" }), "win32"), true);
    const dir = path.join(tmp(), "credentials");
    const store = safeStorageStore({ safeStorage: fakeSafeStorage({ backend: "basic_text" }), dir, platform: "linux" });
    await assert.rejects(store.set("k", SECRET), CredentialStoreUnavailable);
    await assert.rejects(store.get("k"), CredentialStoreUnavailable);
    assert.equal(fs.existsSync(dir), false, "nothing was written");
  });

  it("refuses keys that could escape its folder", async () => {
    const store = safeStorageStore({ safeStorage: fakeSafeStorage(), dir: tmp(), platform: "win32" });
    for (const bad of ["", "a b", "a\nb", 1, "x".repeat(600)]) await assert.rejects(store.set(bad, "v"), TypeError);
  });
});

describe("the in-memory store", () => {
  it("behaves like the OS one", async () => {
    const store = memoryStore();
    await store.set("a", "1");
    assert.equal(await store.get("a"), "1");
    assert.deepEqual(await store.keys(), ["a"]);
    await store.clear();
    assert.equal(await store.get("a"), null);
  });
});
