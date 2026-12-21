import BotAPI
@testable import BotFeatures
import BotStore
import BotSync
import Foundation
import Testing

@MainActor
private func eventually(_ what: String, _ condition: @MainActor () async -> Bool) async {
    for _ in 0..<500 {
        if await condition() { return }
        try? await Task.sleep(for: .milliseconds(10))
    }
    Issue.record("timed out waiting until \(what)")
}

/// Records that can't be written, as on a full disk.
private final class UnwritablePersistence: MirrorPersistence, @unchecked Sendable {
    struct Full: Error {}

    func read(_ partition: Partition) throws -> Data? { nil }
    func write(_ record: Data, for partition: Partition) throws { throw Full() }
    func remove(_ scope: MirrorScope) throws {}
}

/// Connections hang until `failing`, then fail with a required update.
private final class Switchboard: @unchecked Sendable {
    private let lock = NSLock()
    private var failing = false

    static let update = UpdateRequired(
        serverVersion: ProtocolVersion(major: 2, minor: 0), clientVersion: .current, direction: .clientOlder,
        route: .updateClient, origin: .discovery)

    func fail() { lock.withLock { failing = true } }

    func connect() async throws -> BotClient {
        if lock.withLock({ failing }) { throw BotAPIError.updateRequired(Self.update) }
        try await Task.sleep(for: .seconds(3600))
        throw BotAPIError.locked
    }
}

private func hub(outbox: any MirrorPersistence = InMemoryMirrorPersistence(), board: Switchboard = Switchboard()) -> MirrorHub {
    MirrorHub(
        store: MirrorStore(persistence: InMemoryMirrorPersistence()), outbox: OutboxStore(persistence: outbox),
        policy: .immediate
    ) { _ in try await board.connect() }
}

private func decode<T: Decodable>(_ type: T.Type, _ json: [String: Any]) throws -> T {
    try JSONDecoder().decode(T.self, from: JSONSerialization.data(withJSONObject: json))
}

/// Edge cases of the composer and thread views (ADR 0388).
@MainActor
@Suite struct ComposerEdgeTests {
    @Test func aWindowSwitchingBackFollowsTheNewConnection() async throws {
        let world = AlertWorld()
        let board = Switchboard()
        let workspace = ChatWorkspace(hub: hub(board: board), connections: ConnectionBoard())
        let window = UUID()
        await workspace.show(world.ada, in: window)
        await workspace.show(world.bob, in: window)
        board.fail()
        await workspace.show(world.ada, in: window)
        await eventually("the window shows the new connection's phase") {
            workspace.connections.phase(for: world.ada) == .frozen(.updateRequired(Switchboard.update))
        }
    }

    @Test func typingThatCantBeStoredStaysOnScreen() async throws {
        let workspace = ChatWorkspace(hub: hub(outbox: UnwritablePersistence()), connections: ConnectionBoard())
        let partition = AlertWorld().ada
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))
        composer.type("Words the disk can't take")
        await composer.flush()
        try await Task.sleep(for: .milliseconds(30))
        #expect(composer.text == "Words the disk can't take")
        #expect(composer.status(allowsActions: true) == .notStored)
        #expect(composer.sendBlocker(allowsActions: true) == .saving)
    }

    /// An edit can complete before the outbox update it caused reaches the model.
    @Test func aCompletedEditNeverRestoresOlderText() async throws {
        let workspace = ChatWorkspace(hub: hub(), connections: ConnectionBoard())
        let partition = AlertWorld().ada
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))
        composer.stop()
        composer.type("Hello")
        await composer.flush()
        #expect(composer.text == "Hello")
    }

    /// An update from before the latest edit arrives after it.
    @Test func aLateUpdateNeverRestoresOlderText() async throws {
        let workspace = ChatWorkspace(hub: hub(), connections: ConnectionBoard())
        let partition = AlertWorld().ada
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))
        composer.type("Hell")
        await composer.flush()
        await eventually("the edit is stored") { composer.state?.text == "Hell" }
        var stale = Outbox(partition: partition)
        stale.withComposer("thr_1", server: nil) { $0.edit("Hell", seen: 0) }

        composer.type("Hello")
        await composer.flush()
        composer.apply(stale)
        #expect(composer.text == "Hello")
    }

    /// The field was cleared elsewhere, and typing here began before that update arrived: the
    /// typing lands after the clear, in the store and on screen.
    @Test func typingOverAnUnseenChangeStaysVisible() async throws {
        let workspace = ChatWorkspace(hub: hub(), connections: ConnectionBoard())
        let partition = AlertWorld().ada
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))
        composer.type("Hello")
        await composer.flush()
        composer.stop()
        await composer.engine.discard("thr_1")
        let cleared = await composer.engine.current()
        #expect(cleared.composers["thr_1"]?.text == "")

        composer.type("Hello there")
        composer.apply(cleared)
        await composer.flush()
        #expect(composer.text == "Hello there")
        #expect(await composer.engine.current().composers["thr_1"]?.text == "Hello there")
    }

    @Test func aChangeAfterTheLastEditReplacesTheField() async throws {
        let workspace = ChatWorkspace(hub: hub(), connections: ConnectionBoard())
        let partition = AlertWorld().ada
        await workspace.show(partition, in: UUID())
        let composer = try #require(await workspace.composer(for: "thr_1", on: partition))
        composer.type("Hello")
        await composer.flush()
        composer.stop()
        await composer.engine.discard("thr_1")

        composer.apply(await composer.engine.current())
        #expect(composer.text == "")
    }

    /// A finished reply's message lands in the commit that closes its preview: the transcript
    /// keeps its length, but the newest message moves, and that's what a window reads through.
    @Test func aFinishedReplyMovesTheNewestMessage() async throws {
        let partition = AlertWorld().ada
        let hub = hub()
        let workspace = ChatWorkspace(hub: hub, connections: ConnectionBoard())
        await workspace.show(partition, in: UUID())
        let user: [String: Any] = [
            "id": "msg_1", "threadId": "th_1", "botId": "bot_1", "seq": "41", "rev": "1", "role": "user",
            "authorId": partition.account.rawValue, "state": "final", "text": "What's on today?", "createdAt": 1,
        ]
        let snapshot = try decode(
            Snapshot.self,
            [
                "protocolVersion": "1.0", "scope": ["serverId": "srv_acme", "accountId": partition.account.rawValue],
                "epoch": "ep_1", "head": "42", "cursor": "cur_1_42", "generatedAt": 1,
                "capabilities": ["revision": "1", "workflows": []],
                "bots": [["id": "bot_1", "name": "Scout", "rev": "1"]],
                "arrangement": ["rev": "1", "order": ["bot_1"], "pins": []],
                "threads": [["id": "th_1", "botId": "bot_1", "title": "Today", "rev": "1", "shared": false, "createdAt": 1]],
                "messages": [user], "history": [], "drafts": [], "readMarkers": [],
                "unread": ["total": 0, "threads": [], "bots": []],
                "runs": [], "steps": [], "replies": [], "cards": [],
            ])
        let lease = await hub.store.takeOver(partition)
        try await hub.store.rebuild(lease, from: snapshot)
        let opened = try decode(
            Envelope.self,
            [
                "epoch": "ep_1", "seq": "43", "prev": "42", "at": 1,
                "changes": [["kind": "reply.opened", "replyId": "rpl_1", "runId": "run_1", "threadId": "th_1", "generation": 1]],
            ])
        _ = try await hub.store.apply(commit: opened, cursor: "cur_1_43", lease)
        await eventually("the preview shows") { workspace.transcript(of: "th_1", on: partition).count == 2 }
        #expect(workspace.newestMessage(in: "th_1", on: partition)?.id == "msg_1")

        let closed = try decode(
            Envelope.self,
            [
                "epoch": "ep_1", "seq": "44", "prev": "43", "at": 1,
                "changes": [
                    [
                        "kind": "message.created",
                        "message": [
                            "id": "msg_2", "threadId": "th_1", "botId": "bot_1", "seq": "44", "rev": "1", "role": "bot",
                            "state": "final", "text": "Two meetings.", "runId": "run_1", "replyId": "rpl_1", "createdAt": 2,
                        ],
                    ],
                    ["kind": "reply.closed", "replyId": "rpl_1", "generation": 1, "outcome": "final", "messageId": "msg_2"],
                ],
            ])
        _ = try await hub.store.apply(commit: closed, cursor: "cur_1_44", lease)
        await eventually("the reply's message lands") {
            workspace.newestMessage(in: "th_1", on: partition)?.id == "msg_2"
        }
        #expect(workspace.transcript(of: "th_1", on: partition).count == 2, "the length alone can't tell")
    }
}
