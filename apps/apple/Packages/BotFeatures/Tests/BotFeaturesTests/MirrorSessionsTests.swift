import BotAPI
import BotAuth
import BotFeatures
import BotStore
import BotSync
import Foundation
import Testing

private actor Connects {
    private(set) var count = 0
    func add() { count += 1 }
}

/// Waits until `condition` holds, for up to five seconds.
private func eventually(_ what: String, _ condition: () async -> Bool) async {
    for _ in 0..<500 {
        if await condition() { return }
        try? await Task.sleep(for: .milliseconds(10))
    }
    Issue.record("timed out waiting until \(what)")
}

/// Sign-out through the real ``SessionManager`` deletes exactly the mirrors it covers.
@Suite struct MirrorSessionsTests {
    private func snapshot(server: String, account: String) throws -> Snapshot {
        let json: [String: Any] = [
            "protocolVersion": "1.0", "scope": ["serverId": server, "accountId": account],
            "epoch": "ep_1", "head": "5", "cursor": "cur_1_5", "generatedAt": 1,
            "capabilities": ["revision": "1", "workflows": []],
            "bots": [], "arrangement": ["rev": "1", "order": [], "pins": []],
            "threads": [], "messages": [], "history": [], "drafts": [], "readMarkers": [],
            "unread": ["total": 0, "threads": [], "bots": []],
            "runs": [], "steps": [], "replies": [], "cards": [],
        ]
        return try JSONDecoder().decode(Snapshot.self, from: JSONSerialization.data(withJSONObject: json))
    }

    @Test func signingOutOfAServerDeletesOnlyItsMirrors() async throws {
        let world = AlertWorld()
        let vault = InMemorySessionVault()
        await vault.store(SessionCredential(token: "sbs_ada"), for: world.ada)
        await vault.store(SessionCredential(token: "sbs_bob"), for: world.bob)
        await vault.store(SessionCredential(token: "sbs_lab"), for: world.labAda)
        let manager = try AlertSessionManagerTests().manager(world, vault: vault)
        let persistence = InMemoryMirrorPersistence()
        let store = MirrorStore(persistence: persistence)
        let hub = await MirrorSessions.hub(store: store, manager: manager, policy: .immediate)

        for (partition, server) in [(world.ada, "srv_acme"), (world.bob, "srv_acme"), (world.labAda, "srv_lab")] {
            try await store.rebuild(
                await store.lease(partition), from: try snapshot(server: server, account: partition.account.rawValue))
        }
        await manager.signOut(server: world.acme.endpoint.id)
        #expect(persistence.partitions == [world.labAda], "the same Account ID on the other Server stays")
        #expect(await hub.store.mirror(for: world.ada) == nil)

        await manager.signOutEverywhere()
        #expect(persistence.partitions.isEmpty)
    }

    /// Locking stops every stream; unlocking starts them again.
    @Test func lockingStopsStreamsAndUnlockingRestartsThem() async throws {
        let world = AlertWorld()
        let vault = InMemorySessionVault()
        let manager = try AlertSessionManagerTests().manager(world, vault: vault)
        let connects = Connects()
        let hub = MirrorHub(store: MirrorStore(persistence: InMemoryMirrorPersistence()), policy: .immediate) { _ in
            await connects.add()
            try await Task.sleep(for: .seconds(3600))
            throw BotAPIError.locked
        }
        await MirrorSessions.followLock(of: manager, hub: hub)
        await hub.attach(UUID(), to: world.ada)
        #expect(await hub.running == [world.ada])
        await eventually("the stream is connecting") { await connects.count == 1 }

        await manager.lock()
        await eventually("the stream stopped") { await hub.running.isEmpty }
        try await manager.unlock(reason: "Unlock")
        await eventually("the stream started again") {
            let running = await hub.running
            let count = await connects.count
            return running == [world.ada] && count == 2
        }
    }

    @Test func purgeScopesMapOneToOne() throws {
        let partition = Partition(server: try ServerEndpoint("https://acme.example").id, account: "acct_1")
        #expect(MirrorScope(PurgeScope.partition(partition)) == .partition(partition))
        #expect(MirrorScope(PurgeScope.server(partition.server)) == .server(partition.server))
        #expect(MirrorScope(PurgeScope.everything) == .everything)
    }
}
