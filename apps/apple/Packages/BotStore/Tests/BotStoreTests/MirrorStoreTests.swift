import BotAPI
@testable import BotStore
import Foundation
import Testing

@Suite struct MirrorStoreTests {
    private func commit(_ seq: UInt64, text: String) throws -> (Envelope, String) {
        try Wire.envelope(seq: seq, [["kind": "message.created", "message": Wire.message("m\(seq)", seq: String(seq), text: text)]])
    }

    /// A commit reaches disk as one record with its cursor before memory changes; when the write
    /// fails, memory and disk both keep the previous projection and cursor.
    @Test func aFailedWriteKeepsTheOldProjectionAndCursor() async throws {
        let persistence = FlakyPersistence()
        let store = MirrorStore(persistence: persistence)
        let partition = try Wire.partition()
        let lease = await store.lease(partition)
        try await store.rebuild(lease, from: try Wire.snapshot(), serverID: "srv_home")
        let (first, firstCursor) = try commit(11, text: "kept")
        #expect(try await store.apply(commit: first, cursor: firstCursor, lease) == .applied(sequence: 11))

        persistence.failWrites = true
        let (second, secondCursor) = try commit(12, text: "lost")
        await #expect(throws: MirrorError.self) { try await store.apply(commit: second, cursor: secondCursor, lease) }
        let held = try #require(await store.mirror(for: partition))
        #expect(held.sequence == 11 && held.cursor == "cur_ep_1_11")
        #expect(held.messages["th_1"]?.map(\.text) == ["kept"])

        let relaunched = MirrorStore(persistence: persistence.inner)
        let reloaded = try #require(await relaunched.mirror(for: partition))
        #expect(reloaded == held, "disk holds exactly what memory holds")

        persistence.failWrites = false
        #expect(try await store.apply(commit: second, cursor: secondCursor, lease) == .applied(sequence: 12), "the same commit applies once the disk works")
    }

    @Test func everyCommitIsReadBackAfterARelaunch() async throws {
        let persistence = InMemoryMirrorPersistence()
        let partition = try Wire.partition()
        do {
            let store = MirrorStore(persistence: persistence)
            let lease = await store.lease(partition)
            try await store.rebuild(lease, from: try Wire.snapshot(replies: [Wire.reply("rpl_1", text: "Hel")]))
            _ = try await store.apply(delta: try Wire.delta(offset: 3, "lo"), lease)
            let (envelope, cursor) = try commit(11, text: "x")
            _ = try await store.apply(commit: envelope, cursor: cursor, lease)
            _ = try await store.apply(delta: try Wire.delta(offset: 5, " there"), lease)
        }
        let store = MirrorStore(persistence: persistence)
        let mirror = try #require(await store.mirror(for: partition))
        #expect(mirror.sequence == 11)
        #expect(mirror.previews["rpl_1"]?.text == "Hello", "a preview is as of its last commit; deltas aren't written")
    }

    @Test func anUnreadableRecordIsDroppedAndRebuilt() async throws {
        let persistence = InMemoryMirrorPersistence()
        let partition = try Wire.partition()
        try persistence.write(Data("not json".utf8), for: partition)
        let store = MirrorStore(persistence: persistence)
        #expect(await store.mirror(for: partition) == nil)
        #expect(persistence.partitions.isEmpty)
    }

    @Test func aRecordFiledUnderAnotherPartitionIsRefused() async throws {
        let persistence = InMemoryMirrorPersistence()
        let ana = try Wire.partition()
        let bob = try Wire.partition("srv_home", "acct_bob")
        let store = MirrorStore(persistence: persistence)
        try await store.rebuild(await store.lease(ana), from: try Wire.snapshot())
        try persistence.write(try #require(try persistence.read(ana)), for: bob)
        let relaunched = MirrorStore(persistence: persistence)
        #expect(await relaunched.mirror(for: bob) == nil)
        #expect(persistence.partitions == [ana])
    }

    @Test func commitsNeedAMirror() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let lease = await store.lease(try Wire.partition())
        let (envelope, cursor) = try commit(11, text: "x")
        await #expect(throws: MirrorError.notLoaded) { try await store.apply(commit: envelope, cursor: cursor, lease) }
    }

    /// A snapshot that arrives after sign-out was for the old session: its lease is revoked, so
    /// it can't write the Account back.
    @Test func purgingRevokesInFlightWriters() async throws {
        let persistence = InMemoryMirrorPersistence()
        let store = MirrorStore(persistence: persistence)
        let partition = try Wire.partition()
        let lease = await store.lease(partition)
        try await store.rebuild(lease, from: try Wire.snapshot())
        try await store.purge(.partition(partition))
        await #expect(throws: MirrorError.purged) { try await store.rebuild(lease, from: try Wire.snapshot()) }
        let (envelope, cursor) = try commit(11, text: "x")
        await #expect(throws: MirrorError.purged) { try await store.apply(commit: envelope, cursor: cursor, lease) }
        #expect(await store.mirror(for: partition) == nil)
        #expect(persistence.partitions.isEmpty)
        try await store.rebuild(await store.lease(partition), from: try Wire.snapshot())
        #expect(await store.mirror(for: partition) != nil, "a new session's lease writes again")
    }

    @Test func purgeScopesTouchOnlyWhatTheyCover() async throws {
        let persistence = InMemoryMirrorPersistence()
        let store = MirrorStore(persistence: persistence)
        let anaHome = try Wire.partition("srv_home", "acct_ana")
        let bobHome = try Wire.partition("srv_home", "acct_bob")
        let anaWork = try Wire.partition("srv_work", "acct_ana")
        try await store.rebuild(await store.lease(anaHome), from: try Wire.snapshot())
        try await store.rebuild(await store.lease(bobHome), from: try Wire.snapshot(account: "acct_bob"))
        try await store.rebuild(await store.lease(anaWork), from: try Wire.snapshot(server: "srv_work"))
        let workLease = await store.lease(anaWork)

        try await store.purge(.server(anaHome.server))
        #expect(persistence.partitions == [anaWork])
        #expect(await store.mirror(for: anaWork) != nil, "the same Account ID on another Server is another partition")
        #expect(await store.isValid(workLease))

        try await store.purge(.everything)
        #expect(persistence.partitions.isEmpty)
        #expect(await !store.isValid(workLease))
    }

    @Test func watchersSeeCommitsAndPurges() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let partition = try Wire.partition()
        let lease = await store.lease(partition)
        var updates = await store.updates(for: partition).makeAsyncIterator()
        #expect(await updates.next() == .some(nil))
        try await store.rebuild(lease, from: try Wire.snapshot())
        #expect(await updates.next()??.sequence == 10)
        let (envelope, cursor) = try commit(11, text: "x")
        _ = try await store.apply(commit: envelope, cursor: cursor, lease)
        #expect(await updates.next()??.sequence == 11)
        try await store.purge(.partition(partition))
        #expect(await updates.next() == .some(nil))
    }

    /// A purge whose records can't be deleted never reads them back: the signed-out Account's
    /// conversations stay gone until a retry deletes them.
    @Test func anUndeletedPurgeIsNeverReadBack() async throws {
        let persistence = FlakyPersistence()
        let store = MirrorStore(persistence: persistence)
        let partition = try Wire.partition()
        try await store.rebuild(await store.lease(partition), from: try Wire.snapshot())

        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await store.purge(.partition(partition)) }
        #expect(persistence.inner.partitions == [partition], "the record survived on disk")
        #expect(await store.mirror(for: partition) == nil)
        var updates = await store.updates(for: partition).makeAsyncIterator()
        #expect(await updates.next() == .some(nil))
        #expect(await store.hasUnremovedPurges)
        await #expect(throws: MirrorError.self) { try await store.retryPurges() }
        #expect(await store.mirror(for: partition) == nil)

        persistence.failRemoves = false
        try await store.retryPurges()
        #expect(await !store.hasUnremovedPurges)
        #expect(persistence.inner.partitions.isEmpty)
        #expect(await store.mirror(for: partition) == nil)
    }

    /// A fresh snapshot replaces an undeleted record of the same partition; others the purge
    /// covers stay hidden, and the retry keeps the fresh record.
    @Test func aFreshSnapshotReplacesAnUndeletedRecord() async throws {
        let persistence = FlakyPersistence()
        let store = MirrorStore(persistence: persistence)
        let ana = try Wire.partition("srv_home", "acct_ana")
        let bob = try Wire.partition("srv_home", "acct_bob")
        try await store.rebuild(await store.lease(ana), from: try Wire.snapshot())
        try await store.rebuild(await store.lease(bob), from: try Wire.snapshot(account: "acct_bob"))

        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await store.purge(.server(ana.server)) }
        let fresh = await store.lease(ana)
        try await store.rebuild(fresh, from: try Wire.snapshot(head: "20"))
        #expect(await store.mirror(for: ana)?.sequence == 20)
        #expect(await store.mirror(for: bob) == nil, "Bob's undeleted record stays hidden")

        persistence.failRemoves = false
        try await store.retryPurges()
        #expect(persistence.inner.partitions == [ana])
        #expect(await MirrorStore(persistence: persistence.inner).mirror(for: ana)?.sequence == 20)
        #expect(await store.mirror(for: bob) == nil)
    }

    /// A retry that deletes a fresh record but can't write it back says so and tries again, so
    /// the rebuilt mirror isn't left only in memory.
    @Test func aRewriteThatFailsDuringARetryIsRetried() async throws {
        let persistence = FlakyPersistence()
        let store = MirrorStore(persistence: persistence)
        let partition = try Wire.partition()
        try await store.rebuild(await store.lease(partition), from: try Wire.snapshot())

        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await store.purge(.partition(partition)) }
        try await store.rebuild(await store.lease(partition), from: try Wire.snapshot(head: "20"))

        persistence.failRemoves = false
        persistence.failWrites = true
        await #expect(throws: MirrorError.self) { try await store.retryPurges() }
        #expect(persistence.inner.partitions.isEmpty, "the old record is gone and the fresh one isn't written yet")
        #expect(await store.hasUnremovedPurges)
        #expect(await store.mirror(for: partition)?.sequence == 20)

        persistence.failWrites = false
        try await store.retryPurges()
        #expect(await !store.hasUnremovedPurges)
        #expect(await MirrorStore(persistence: persistence.inner).mirror(for: partition)?.sequence == 20)
    }

    /// Taking over a partition revokes every earlier lease on it, so a stopped writer can't
    /// overwrite its replacement.
    @Test func aTakeoverRevokesEarlierLeases() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let partition = try Wire.partition()
        let shared = await store.lease(partition)
        let first = await store.takeOver(partition)
        let second = await store.takeOver(partition)
        #expect(await !store.isValid(shared))
        #expect(await !store.isValid(first))
        try await store.rebuild(second, from: try Wire.snapshot(head: "20"))
        await #expect(throws: MirrorError.purged) { try await store.rebuild(first, from: try Wire.snapshot()) }
        #expect(await store.mirror(for: partition)?.sequence == 20)
    }

    @Test func invalidationIsClearedByARebuild() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let partition = try Wire.partition()
        let lease = await store.lease(partition)
        try await store.rebuild(lease, from: try Wire.snapshot())
        try await store.invalidate(lease)
        #expect(await store.isStale(partition))
        try await store.rebuild(lease, from: try Wire.snapshot(head: "20"))
        #expect(await !store.isStale(partition))
    }
}

@Suite struct FileMirrorPersistenceTests {
    private func temporary() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("mirror-tests-\(UUID().uuidString)", isDirectory: true)
    }

    #if canImport(Darwin)
        /// A folder that already exists is excluded from backups before the first record lands.
        @Test func anExistingFolderIsExcludedFromBackups() throws {
            let root = temporary()
            defer { try? FileManager.default.removeItem(at: root) }
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
            var url = root
            #expect(try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup != true)
            try FileMirrorPersistence(directory: root).write(Data("one".utf8), for: try Wire.partition())
            url.removeAllCachedResourceValues()
            #expect(try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)
        }
    #endif

    @Test func recordsRoundTripAndNameNoIdentifiers() throws {
        let root = temporary()
        defer { try? FileManager.default.removeItem(at: root) }
        let persistence = FileMirrorPersistence(directory: root)
        let partition = try Wire.partition()
        #expect(try persistence.read(partition) == nil)
        try persistence.write(Data("one".utf8), for: partition)
        try persistence.write(Data("two".utf8), for: partition)
        #expect(try persistence.read(partition) == Data("two".utf8))
        let path = persistence.url(for: partition).path
        #expect(!path.contains("srv-home") && !path.contains("acct_ana"))
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: persistence.url(for: partition).deletingLastPathComponent().path)
        #expect(leftovers.count == 1, "atomic writes leave no temporary files")
    }

    @Test func purgesRemoveOnlyTheirScope() throws {
        let root = temporary()
        defer { try? FileManager.default.removeItem(at: root) }
        let persistence = FileMirrorPersistence(directory: root)
        let anaHome = try Wire.partition("srv_home", "acct_ana")
        let bobHome = try Wire.partition("srv_home", "acct_bob")
        let anaWork = try Wire.partition("srv_work", "acct_ana")
        for partition in [anaHome, bobHome, anaWork] { try persistence.write(Data("x".utf8), for: partition) }

        try persistence.remove(.partition(anaHome))
        #expect(try persistence.read(anaHome) == nil)
        #expect(try persistence.read(bobHome) != nil)
        try persistence.remove(.server(bobHome.server))
        #expect(try persistence.read(bobHome) == nil)
        #expect(try persistence.read(anaWork) != nil)
        try persistence.remove(.everything)
        #expect(!FileManager.default.fileExists(atPath: root.path))
        try persistence.remove(.everything)
    }

    @Test func aStoreOnDiskSurvivesARelaunch() async throws {
        let root = temporary()
        defer { try? FileManager.default.removeItem(at: root) }
        let partition = try Wire.partition()
        let store = MirrorStore(persistence: FileMirrorPersistence(directory: root))
        try await store.rebuild(await store.lease(partition), from: try Wire.snapshot(messages: [Wire.message("m1", seq: "3", text: "Hi")]))
        let relaunched = MirrorStore(persistence: FileMirrorPersistence(directory: root))
        #expect(await relaunched.mirror(for: partition) == (await store.mirror(for: partition)))
    }
}
