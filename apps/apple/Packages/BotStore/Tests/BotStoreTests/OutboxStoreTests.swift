import BotAPI
@testable import BotStore
import Foundation
import Testing

@Suite("Outbox store")
struct OutboxStoreTests {
    let home = try! Fixtures.partition(server: "srv_home", account: "acct_ada")
    let work = try! Fixtures.partition(server: "srv_work", account: "acct_ada")

    private func write(_ text: String, to store: OutboxStore, _ lease: OutboxStore.Lease) async throws {
        try await store.update(lease) { outbox in
            outbox.withComposer("th_2", server: draft(3, "Book the")) { $0.edit(text, seen: $0.textEpoch) }
        }
    }

    @Test("unsynced edits survive a relaunch; clean composers aren't stored")
    func relaunch() async throws {
        let persistence = InMemoryMirrorPersistence()
        let store = OutboxStore(persistence: persistence)
        let lease = await store.takeOver(home)
        try await store.update(lease) { outbox in
            outbox.withComposer("th_1", server: draft(1, "clean", thread: "th_1")) { _ in }
        }
        #expect(persistence.partitions.isEmpty)
        try await write("Book the venue", to: store, lease)
        #expect(persistence.partitions == [home])

        let relaunched = OutboxStore(persistence: persistence)
        let outbox = await relaunched.outbox(for: home)
        #expect(outbox.composers["th_2"]?.text == "Book the venue")
        #expect(outbox.composers["th_2"]?.base == 3)
        #expect(outbox.composers["th_1"] == nil)

        // Once botd holds it, the record goes.
        let next = await relaunched.takeOver(home)
        let intent = try await relaunched.update(next) { $0.withExisting("th_2") { $0.nextSave(id: "cmd_save_0001") } ?? nil }
        let save = try #require(intent)
        try await relaunched.update(next) { $0.withExisting("th_2") { $0.saveCommitted(save.commandID, rev: 4) } }
        #expect(persistence.partitions.isEmpty)
    }

    @Test("a takeover revokes the earlier writer")
    func takeover() async throws {
        let store = OutboxStore(persistence: InMemoryMirrorPersistence())
        let old = await store.takeOver(home)
        let new = await store.takeOver(home)
        await #expect(throws: MirrorError.purged) { try await write("late", to: store, old) }
        try await write("fresh", to: store, new)
        #expect(await store.outbox(for: home).composers["th_2"]?.text == "fresh")
    }

    @Test("sign-out purges unsynced drafts on disk and in memory, and refuses writes still on their way")
    func purge() async throws {
        let persistence = InMemoryMirrorPersistence()
        let store = OutboxStore(persistence: persistence)
        let homeLease = await store.takeOver(home)
        let workLease = await store.takeOver(work)
        try await write("home secret", to: store, homeLease)
        try await write("work draft", to: store, workLease)
        var updates = await store.updates(for: home).makeAsyncIterator()
        #expect(await updates.next()?.composers["th_2"]?.text == "home secret")

        try await store.purge(.partition(home))
        #expect(await updates.next()?.isEmpty == true)
        #expect(persistence.partitions == [work])
        #expect(await store.outbox(for: home).isEmpty)
        await #expect(throws: MirrorError.purged) { try await write("late", to: store, homeLease) }
        #expect(await store.outbox(for: work).composers["th_2"]?.text == "work draft")

        try await store.purge(.everything)
        #expect(persistence.partitions.isEmpty)
        #expect(await OutboxStore(persistence: persistence).outbox(for: work).isEmpty)
    }

    @Test("a purge that can't delete its records hides them, and takes no new writes, until a retry deletes them")
    func unremovedPurge() async throws {
        let persistence = FlakyPersistence()
        let store = OutboxStore(persistence: persistence)
        try await write("old secret", to: store, await store.takeOver(home))

        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await store.purge(.partition(home)) }
        #expect(await store.hasUnremovedPurges)
        #expect(await store.outbox(for: home).isEmpty)
        let next = await store.takeOver(home)
        await #expect(throws: MirrorError.self) { try await write("new draft", to: store, next) }

        persistence.failRemoves = false
        try await store.retryPurges()
        #expect(await !store.hasUnremovedPurges)
        try await write("new draft", to: store, next)
        #expect(await OutboxStore(persistence: persistence).outbox(for: home).composers["th_2"]?.text == "new draft")
    }

    @Test("a record that can't be read is never replaced; the next read tries again")
    func unreadableRecord() async throws {
        let persistence = FlakyPersistence()
        let store = OutboxStore(persistence: persistence)
        try await write("unsynced words", to: store, await store.takeOver(home))

        let relaunched = OutboxStore(persistence: persistence)
        persistence.failReads = true
        #expect(await relaunched.outbox(for: home).isEmpty)
        let lease = await relaunched.takeOver(home)
        await #expect(throws: MirrorError.self) {
            try await relaunched.update(lease) { $0.withComposer("th_9", server: nil) { $0.edit("new", seen: 0) } }
        }
        persistence.failReads = false
        #expect(await relaunched.outbox(for: home).composers["th_2"]?.text == "unsynced words")
    }

    @Test("a record this build can't decode is kept and never replaced; signing out deletes it")
    func undecodableRecord() async throws {
        let persistence = InMemoryMirrorPersistence()
        let damaged = Data("{\"format\":2,\"outbox\":\"from a newer build\"}".utf8)
        try persistence.write(damaged, for: home)
        let store = OutboxStore(persistence: persistence)
        #expect(await store.outbox(for: home).isEmpty)
        let lease = await store.takeOver(home)
        await #expect(throws: MirrorError.self) { try await write("new words", to: store, lease) }
        #expect(try persistence.read(home) == damaged, "the record is kept as it was")

        try await store.purge(.partition(home))
        #expect(try persistence.read(home) == nil)
        try await write("new session's words", to: store, await store.takeOver(home))
        #expect(await store.outbox(for: home).composers["th_2"]?.text == "new session's words")
    }

    @Test("a purge that can't delete its records still hides them after a relaunch, then deletes them")
    func unremovedPurgeAcrossRelaunch() async throws {
        let persistence = FlakyPersistence()
        let journal = InMemoryPurgeJournal()
        let store = OutboxStore(persistence: persistence, journal: journal)
        try await write("signed-out secret", to: store, await store.takeOver(home))
        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await store.purge(.partition(home)) }

        let relaunched = OutboxStore(persistence: persistence, journal: journal)
        #expect(await relaunched.outbox(for: home).isEmpty, "hidden while the record can't be deleted")
        persistence.failRemoves = false
        #expect(await relaunched.outbox(for: home).isEmpty)
        #expect(persistence.inner.partitions.isEmpty, "deleted once it can be")
        #expect(try journal.read() == nil)
    }

    @Test("a purge whose records are gone stays in force until the journal says so, so a relaunch never deletes newer drafts")
    func journalNotCleared() async throws {
        let persistence = FlakyPersistence()
        let journal = FlakyJournal()
        let store = OutboxStore(persistence: persistence, journal: journal)
        try await write("signed-out secret", to: store, await store.takeOver(home))
        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await store.purge(.partition(home)) }

        persistence.failRemoves = false
        journal.failWrites = true
        await #expect(throws: MirrorError.self) { try await store.retryPurges() }
        #expect(persistence.inner.partitions.isEmpty, "the records are deleted")
        #expect(await store.hasUnremovedPurges, "but the journal still names the purge")
        let next = await store.takeOver(home)
        await #expect(throws: MirrorError.self) { try await write("new session's words", to: store, next) }

        journal.failWrites = false
        try await store.retryPurges()
        #expect(await !store.hasUnremovedPurges)
        #expect(try journal.read() == nil)
        try await write("new session's words", to: store, next)
        let relaunched = OutboxStore(persistence: persistence, journal: journal)
        #expect(await relaunched.outbox(for: home).composers["th_2"]?.text == "new session's words")
    }

    @Test("a new session's draft is never one an unfinished purge deletes after a relaunch")
    func newSessionAcrossRelaunch() async throws {
        let persistence = FlakyPersistence()
        let journal = InMemoryPurgeJournal()
        let store = OutboxStore(persistence: persistence, journal: journal)
        try await write("signed-out secret", to: store, await store.takeOver(home))
        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await store.purge(.partition(home)) }

        // Signed in again while the old record still can't be deleted: the new draft waits.
        let next = await store.takeOver(home)
        await #expect(throws: MirrorError.self) { try await write("new session's words", to: store, next) }
        #expect(persistence.inner.partitions == [home])

        persistence.failRemoves = false
        try await write("new session's words", to: store, next)
        let relaunched = OutboxStore(persistence: persistence, journal: journal)
        #expect(await relaunched.outbox(for: home).composers["th_2"]?.text == "new session's words")
    }
}
