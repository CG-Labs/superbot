import BotAPI
import BotStore
@testable import BotSync
import Foundation
import Testing

/// Waits until `condition` holds, for up to five seconds.
func eventually(_ what: String, _ condition: () async -> Bool) async {
    for _ in 0..<500 {
        if await condition() { return }
        try? await Task.sleep(for: .milliseconds(10))
    }
    Issue.record("timed out waiting until \(what)")
}

/// Holds an answer back until the test lets it go.
actor Latch {
    private var open = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        if open { return }
        await withCheckedContinuation { waiting.append($0) }
    }

    func release() {
        open = true
        for continuation in waiting { continuation.resume() }
        waiting.removeAll()
    }
}

/// Whether the Account has a session the connector can use.
actor Session {
    private(set) var signedIn = true

    func set(_ signedIn: Bool) {
        self.signedIn = signedIn
    }
}

@Suite struct MirrorHubTests {
    let alice = try! Fixtures.partition(server: "srv_alpha", account: "acct_alice")
    let bob = try! Fixtures.partition(server: "srv_alpha", account: "acct_bob")

    /// botd for one Account: a snapshot, then a stream that catches up and stays open.
    private func botd(account: String) throws -> ScriptedBotd {
        let snapshot = try Fixtures.json(try Wire.snapshot(server: "srv_alpha", account: account))
        let caughtUp = try Fixtures.sse([Wire.caughtUp(seq: 10)])
        return ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: snapshot) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") { ScriptedBotd.openStream(caughtUp) },
        ], label: account)
    }

    private func hub(_ servers: [Partition: ScriptedBotd], persistence: any MirrorPersistence = InMemoryMirrorPersistence())
        -> MirrorHub
    {
        MirrorHub(store: MirrorStore(persistence: persistence), policy: .immediate) { partition in
            guard let botd = servers[partition] else { throw BotAPIError.unauthorized(message: "no session") }
            return try BotClient.scripted(botd, partition: partition)
        }
    }

    @Test func windowsOnOneAccountShareOneStream() async throws {
        let server = try botd(account: "acct_alice")
        let hub = hub([alice: server])
        let first = await hub.attach(UUID(), to: alice)
        let window = UUID()
        let second = await hub.attach(window, to: alice)
        #expect(first === second)
        await eventually("Alice is live") { await first.allowsActions }
        #expect(server.sent.count == 2, "one snapshot and one stream for both windows")

        await hub.detach(window)
        #expect(await hub.running == [alice], "another window still shows Alice")
    }

    @Test func theLastWindowToLeaveStopsTheStreamAndKeepsTheMirror() async throws {
        let hub = hub([alice: try botd(account: "acct_alice")])
        let window = UUID()
        let sync = await hub.attach(window, to: alice)
        await eventually("Alice is live") { await sync.allowsActions }
        await hub.detach(window)
        #expect(await hub.running.isEmpty)
        await eventually("the stream stopped") { await sync.phase == .disconnected }
        #expect(await hub.store.mirror(for: alice)?.sequence == 10, "kept for the next time a window shows Alice")
    }

    /// A window switching from Alice to Bob moves its stream; each Account's mirror stays apart.
    @Test func switchingAccountsMovesTheWindow() async throws {
        let hub = hub([alice: try botd(account: "acct_alice"), bob: try botd(account: "acct_bob")])
        let window = UUID()
        let onAlice = await hub.attach(window, to: alice)
        await eventually("Alice is live") { await onAlice.allowsActions }
        let onBob = await hub.attach(window, to: bob)
        await eventually("Bob is live") { await onBob.allowsActions }
        #expect(await hub.running == [bob])
        #expect(await hub.store.mirror(for: alice)?.partition == alice)
        #expect(await hub.store.mirror(for: bob)?.partition == bob)
    }

    /// Signing Alice out stops her stream and deletes her mirror; Bob, on the same Server,
    /// carries on.
    @Test func signingOutPurgesOnlyThatAccount() async throws {
        let persistence = InMemoryMirrorPersistence()
        let hub = hub([alice: try botd(account: "acct_alice"), bob: try botd(account: "acct_bob")], persistence: persistence)
        let onAlice = await hub.attach(UUID(), to: alice)
        let onBob = await hub.attach(UUID(), to: bob)
        await eventually("both are live") {
            let aliceLive = await onAlice.allowsActions
            let bobLive = await onBob.allowsActions
            return aliceLive && bobLive
        }

        try await hub.purge(.partition(alice))
        #expect(await hub.running == [bob])
        #expect(await hub.store.mirror(for: alice) == nil)
        #expect(persistence.partitions == [bob])
        #expect(await onBob.allowsActions)
        await eventually("Alice's old stream stopped") { await onAlice.phase == .disconnected }
    }

    /// A snapshot still on its way when the user signs out must not write the Account back.
    @Test func aSnapshotInFlightAtSignOutIsDropped() async throws {
        let persistence = InMemoryMirrorPersistence()
        let latch = Latch()
        let snapshot = try Fixtures.json(try Wire.snapshot(server: "srv_alpha", account: "acct_alice"))
        let server = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) {
                await latch.wait()
                return ScriptedBotd.response(status: 200, json: snapshot)
            },
        ])
        let hub = hub([alice: server], persistence: persistence)
        let sync = await hub.attach(UUID(), to: alice)
        await eventually("the snapshot was requested") { server.sent.count == 1 }

        try await hub.purge(.partition(alice))
        await latch.release()
        await eventually("the old engine gave up") { await sync.phase == .disconnected }
        #expect(await hub.store.mirror(for: alice) == nil)
        #expect(persistence.partitions.isEmpty)
    }

    @Test func signingOutEverywhereStopsEverything() async throws {
        let persistence = InMemoryMirrorPersistence()
        let hub = hub([alice: try botd(account: "acct_alice"), bob: try botd(account: "acct_bob")], persistence: persistence)
        let onAlice = await hub.attach(UUID(), to: alice)
        let onBob = await hub.attach(UUID(), to: bob)
        await eventually("both are live") {
            let aliceLive = await onAlice.allowsActions
            let bobLive = await onBob.allowsActions
            return aliceLive && bobLive
        }
        try await hub.purge(.everything)
        #expect(await hub.running.isEmpty)
        #expect(persistence.partitions.isEmpty)
    }

    /// Locking turns actions off at once and stops the stream; unlocking resumes from the
    /// cursor.
    @Test func lockingTurnsActionsOffAndUnlockingResumes() async throws {
        let snapshot = try Fixtures.json(try Wire.snapshot(server: "srv_alpha", account: "acct_alice"))
        let caughtUp = try Fixtures.sse([Wire.caughtUp(seq: 10)])
        let server = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: snapshot) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") { ScriptedBotd.openStream(caughtUp) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") { ScriptedBotd.openStream(caughtUp) },
        ])
        let hub = hub([alice: server])
        let sync = await hub.attach(UUID(), to: alice)
        await eventually("Alice is live") { await sync.allowsActions }

        await hub.pause()
        #expect(await !sync.allowsActions)
        #expect(await sync.phase == .disconnected)
        #expect(await hub.running.isEmpty)
        try await Task.sleep(for: .milliseconds(50))
        #expect(await sync.phase == .disconnected, "the stopped stream reports nothing more")

        await hub.resume()
        await eventually("Alice is live again") { await sync.allowsActions }
        #expect(server.sent.count == 3, "one snapshot, then the stream resumed from the cursor")
    }

    /// A stream stopped for an update stays stopped, still saying what to update, until the
    /// user asks to reconnect.
    @Test func aRequiredUpdateWaitsForAnExplicitReconnect() async throws {
        let body = #"{"code":"update_required","error":"update","serverVersion":"1.1","clientVersion":"1.0","direction":"client_older","action":"update_client","readOnlyFormats":[]}"#
        let server = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 426, json: body) },
        ])
        let hub = hub([alice: server])
        let sync = await hub.attach(UUID(), to: alice)
        await eventually("the stream stopped") { await hub.running.isEmpty }
        await hub.resume()
        #expect(await hub.running.isEmpty)
        guard case .frozen(.updateRequired) = await sync.phase else {
            Issue.record("an unlock doesn't clear what to update")
            return
        }
        #expect(server.sent.count == 1)

        await hub.reconnect(alice)
        await eventually("the reconnect reached botd") { server.sent.count == 2 }
        await eventually("the guidance cleared") { await sync.phase == .disconnected }
    }

    /// A window still showing an Account that signs out keeps its engine: once the Account
    /// signs in again and the hub resumes, the window sees the stream come back and can act.
    @Test func aWindowLeftOnASignedOutAccountReconnectsAfterSignIn() async throws {
        let snapshot = try Fixtures.json(try Wire.snapshot(server: "srv_alpha", account: "acct_alice"))
        let caughtUp = try Fixtures.sse([Wire.caughtUp(seq: 10)])
        let server = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: snapshot) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") { ScriptedBotd.openStream(caughtUp) },
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: snapshot) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") { ScriptedBotd.openStream(caughtUp) },
        ])
        let session = Session()
        let alice = self.alice
        let hub = MirrorHub(store: MirrorStore(persistence: InMemoryMirrorPersistence()), policy: .immediate) { partition in
            guard partition == alice, await session.signedIn else { throw BotAPIError.unauthorized(message: "no session") }
            return try BotClient.scripted(server, partition: partition)
        }
        let window = await hub.attach(UUID(), to: alice)
        var phases = await window.phases().makeAsyncIterator()
        await eventually("Alice is live") { await window.allowsActions }

        await session.set(false)
        try await hub.purge(.partition(alice))
        #expect(await !window.allowsActions)
        #expect(await hub.sync(for: alice) === window, "the window keeps the engine it holds")
        await hub.resume()
        await eventually("the signed-out resume stopped") { await hub.running.isEmpty }
        #expect(await !window.allowsActions)

        await session.set(true)
        await hub.resume()
        await eventually("the window can act again") { await window.allowsActions }
        // Every phase up to now is buffered only once the window is live again.
        guard await window.allowsActions else { return }
        var lives = 0
        var droppedAfterLive = false
        while lives < 2, let phase = await phases.next() {
            if case .live = phase {
                lives += 1
            } else if lives == 1, phase == .disconnected {
                droppedAfterLive = true
            }
        }
        #expect(droppedAfterLive && lives == 2, "the window's phase stream saw the sign-out and the reconnect")
        #expect(server.sent.count == 4, "a fresh snapshot and stream after signing in again")
        #expect(await hub.store.mirror(for: alice)?.sequence == 10)
    }

    /// A purge whose records can't be deleted hides them and keeps retrying until they're gone.
    @Test func anUndeletedPurgeIsRetried() async throws {
        let persistence = FlakyPersistence()
        let hub = hub([alice: try botd(account: "acct_alice")], persistence: persistence)
        let sync = await hub.attach(UUID(), to: alice)
        await eventually("Alice is live") { await sync.allowsActions }

        persistence.failRemoves = true
        await #expect(throws: MirrorError.self) { try await hub.purge(.partition(alice)) }
        #expect(await hub.store.mirror(for: alice) == nil)
        #expect(persistence.inner.partitions == [alice])
        persistence.failRemoves = false
        await eventually("the retry deleted Alice's record") { persistence.inner.partitions.isEmpty }
        #expect(await !hub.store.hasUnremovedPurges)
    }

    /// A window that leaves and comes back gets a new engine; the old one, still finishing its
    /// snapshot, can't overwrite what the new one wrote.
    @Test func aDetachedEngineCantOverwriteItsReplacement() async throws {
        let persistence = InMemoryMirrorPersistence()
        let latch = Latch()
        let stale = try Fixtures.json(try Wire.snapshot(server: "srv_alpha", account: "acct_alice"))
        let fresh = try Fixtures.json(try Wire.snapshot(server: "srv_alpha", account: "acct_alice", head: "20"))
        let caughtUp = try Fixtures.sse([Wire.caughtUp(seq: 20)])
        let server = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) {
                await latch.wait()
                return ScriptedBotd.response(status: 200, json: stale)
            },
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: fresh) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_20") { ScriptedBotd.openStream(caughtUp) },
        ])
        let hub = hub([alice: server], persistence: persistence)
        let first = UUID()
        let old = await hub.attach(first, to: alice)
        await eventually("the first snapshot was requested") { server.sent.count == 1 }
        await hub.detach(first)
        let replacement = await hub.attach(UUID(), to: alice)
        #expect(old !== replacement)
        await eventually("the replacement is live") { await replacement.allowsActions }

        await latch.release()
        await eventually("the old engine gave up") { await old.phase == .disconnected }
        #expect(await hub.store.mirror(for: alice)?.sequence == 20)
        #expect(await MirrorStore(persistence: persistence).mirror(for: alice)?.sequence == 20)
    }
}
