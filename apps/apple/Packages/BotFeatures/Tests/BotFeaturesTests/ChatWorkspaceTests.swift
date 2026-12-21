import BotAPI
import BotAuth
import BotFeatures
import BotStore
import BotSync
import Foundation
import Testing

/// Waits until `condition` holds, for up to five seconds.
@MainActor
private func eventually(_ what: String, _ condition: @MainActor () async -> Bool) async {
    for _ in 0..<500 {
        if await condition() { return }
        try? await Task.sleep(for: .milliseconds(10))
    }
    Issue.record("timed out waiting until \(what)")
}

/// A hub that never reaches botd: every window stays offline.
private func offlineHub(_ persistence: InMemoryMirrorPersistence) -> MirrorHub {
    MirrorHub(
        store: MirrorStore(persistence: InMemoryMirrorPersistence()),
        outbox: OutboxStore(persistence: persistence),
        policy: .immediate
    ) { _ in
        try await Task.sleep(for: .seconds(3600))
        throw BotAPIError.locked
    }
}

/// The composer as windows see it (ADR 0388). Sync itself is proven in BotSync's tests.
@MainActor
@Suite struct ChatWorkspaceTests {
    @Test func windowsOnOneThreadShareOneComposer() async throws {
        let partition = AlertWorld().ada
        let workspace = ChatWorkspace(hub: offlineHub(InMemoryMirrorPersistence()), connections: ConnectionBoard())
        let left = UUID()
        let right = UUID()
        await workspace.show(partition, in: left)
        await workspace.show(partition, in: right)

        let first = try #require(await workspace.composer(for: "thr_1", on: partition))
        let second = try #require(await workspace.composer(for: "thr_1", on: partition))
        #expect(first === second)
        let other = try #require(await workspace.composer(for: "thr_2", on: partition))
        #expect(other !== first)
    }

    @Test func offlineTypingIsKeptAndSendWaits() async throws {
        let persistence = InMemoryMirrorPersistence()
        let partition = AlertWorld().ada
        let workspace = ChatWorkspace(hub: offlineHub(persistence), connections: ConnectionBoard())
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))

        composer.type("He")
        composer.type("Hello")
        #expect(composer.text == "Hello", "typing shows at once")
        await composer.flush()
        await eventually("the edit is stored") { composer.state?.text == "Hello" }
        #expect(composer.text == "Hello")
        #expect(composer.status(allowsActions: false) == .waiting)
        #expect(composer.sendBlocker(allowsActions: false) == .offline)
        #expect(await composer.send() == .blocked(.offline), "sends are never queued offline")
        #expect(persistence.partitions == [partition], "unsynced edits survive a relaunch")
    }

    /// Stored edits coming back while the person keeps typing never undo a keystroke.
    @Test func fastTypingIsNeverUndone() async throws {
        let partition = AlertWorld().ada
        let workspace = ChatWorkspace(hub: offlineHub(InMemoryMirrorPersistence()), connections: ConnectionBoard())
        let window = UUID()
        await workspace.show(partition, in: window)
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))
        var typed = ""
        for character in "The quick brown fox jumps over the lazy dog" {
            typed.append(character)
            composer.input = typed
            #expect(composer.text == typed)
            await Task.yield()
        }
        await composer.flush()
        await eventually("the last edit is stored") { composer.state?.text == typed }
        #expect(composer.text == typed)

        await workspace.close(window)
        let same = try #require(await workspace.composer(for: "thr_1", on: partition))
        #expect(same === composer, "the other window still shows it")
    }

    @Test func aRunningSyncsPhaseWins() {
        let partition = AlertWorld().ada
        let board = ConnectionBoard()
        let cursor = StreamCursor(partition: partition, sequence: 3)
        board.show(.live(cursor), for: partition)
        #expect(board.phase(for: partition) == .live(cursor))
        board.forget(partition)
        #expect(board.phase(for: partition) == .disconnected)
    }

    @Test func purgeEmptiesTheComposer() async throws {
        let persistence = InMemoryMirrorPersistence()
        let partition = AlertWorld().ada
        let hub = offlineHub(persistence)
        let workspace = ChatWorkspace(hub: hub, connections: ConnectionBoard())
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))
        composer.type("Private words")
        await composer.flush()
        await eventually("the edit is stored") { composer.state?.text == "Private words" }

        try await hub.purge(.partition(partition))
        await eventually("the composer is empty") { composer.text.isEmpty && composer.state == nil }
        #expect(persistence.partitions.isEmpty)
    }

    @Test func blockersFollowTheText() async throws {
        let partition = AlertWorld().ada
        let workspace = ChatWorkspace(hub: offlineHub(InMemoryMirrorPersistence()), connections: ConnectionBoard())
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))
        #expect(composer.sendBlocker(allowsActions: true) == .empty)
        composer.type("  \n")
        #expect(composer.sendBlocker(allowsActions: true) == .empty)
        composer.type(String(repeating: "a", count: DraftText.maximumLength + 1))
        #expect(composer.sendBlocker(allowsActions: true) == .tooLong)
        composer.type("Hi")
        #expect(composer.sendBlocker(allowsActions: true) == nil)
    }

    /// Signing out through the real ``SessionManager`` deletes unsynced drafts with the mirror.
    @Test func signingOutDeletesUnsyncedDrafts() async throws {
        let world = AlertWorld()
        let vault = InMemorySessionVault()
        await vault.store(SessionCredential(token: "sbs_ada"), for: world.ada)
        await vault.store(SessionCredential(token: "sbs_lab"), for: world.labAda)
        let manager = try AlertSessionManagerTests().manager(world, vault: vault)
        let persistence = InMemoryMirrorPersistence()
        let outbox = OutboxStore(persistence: persistence)
        let hub = await MirrorSessions.hub(
            store: MirrorStore(persistence: InMemoryMirrorPersistence()), outbox: outbox, manager: manager,
            policy: .immediate)

        for partition in [world.ada, world.labAda] {
            let lease = await outbox.takeOver(partition)
            try await outbox.update(lease) { outbox in
                outbox.withComposer("thr_1", server: nil) { $0.edit("Unsent words", seen: 0) }
            }
        }
        #expect(persistence.partitions == [world.ada, world.labAda])

        await manager.signOut(server: world.acme.endpoint.id)
        #expect(persistence.partitions == [world.labAda], "the same Account ID on the other Server stays")
        #expect(await hub.outbox.outbox(for: world.ada).isEmpty)

        await manager.signOutEverywhere()
        #expect(persistence.partitions.isEmpty)
    }
}
