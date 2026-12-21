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
}
