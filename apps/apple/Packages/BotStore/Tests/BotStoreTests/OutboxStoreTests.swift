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

    @Test("a purge that can't delete its records hides them until a retry does, keeping newer writes")
    func unremovedPurge() async throws {
        let persistence = FlakyPersistence()
        let store = OutboxStore(persistence: persistence)
        try await write("old secret", to: store, await store.takeOver(home))

        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await store.purge(.partition(home)) }
        #expect(await store.hasUnremovedPurges)
        #expect(await store.outbox(for: home).isEmpty)

        // The next session on the partition writes while the old record still waits.
        try await write("new draft", to: store, await store.takeOver(home))
        persistence.failRemoves = false
        try await store.retryPurges()
        #expect(await !store.hasUnremovedPurges)
        #expect(await OutboxStore(persistence: persistence).outbox(for: home).composers["th_2"]?.text == "new draft")
    }
}
