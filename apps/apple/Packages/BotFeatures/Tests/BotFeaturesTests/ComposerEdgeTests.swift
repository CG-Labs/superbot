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

/// Records whose writes wait for the test once held, as on a slow disk.
private final class HeldWrites: MirrorPersistence, @unchecked Sendable {
    private let inner = InMemoryMirrorPersistence()
    private let lock = NSLock()
    private var holding = false
    private var waiting = false
    private let gate = DispatchSemaphore(value: 0)

    var isWaiting: Bool { lock.withLock { waiting } }

    func hold() { lock.withLock { holding = true } }

    func release() {
        lock.withLock { holding = false }
        gate.signal()
    }

    func read(_ partition: Partition) throws -> Data? { try inner.read(partition) }

    func write(_ record: Data, for partition: Partition) throws {
        if lock.withLock({ holding }) {
            lock.withLock { waiting = true }
            _ = gate.wait(timeout: .now() + 5)
        }
        try inner.write(record, for: partition)
    }

    func remove(_ scope: MirrorScope) throws { try inner.remove(scope) }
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

private actor Gate {
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var opened = false

    var isWaiting: Bool { !waiters.isEmpty }

    func wait() async {
        guard !opened else { return }
        await withCheckedContinuation { waiters.append($0) }
    }

    func open() {
        opened = true
        for waiter in waiters { waiter.resume() }
        waiters = []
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

private func snapshot(for partition: Partition) throws -> Snapshot {
    try decode(
        Snapshot.self,
        [
            "protocolVersion": "1.0", "scope": ["serverId": "srv_acme", "accountId": partition.account.rawValue],
            "epoch": "ep_1", "head": "42", "cursor": "cur_1_42", "generatedAt": 1,
            "capabilities": ["revision": "1", "workflows": []],
            "bots": [["id": "bot_1", "name": "Scout", "rev": "1"]],
            "arrangement": ["rev": "1", "order": ["bot_1"], "pins": []],
            "threads": [["id": "th_1", "botId": "bot_1", "title": "Today", "rev": "1", "shared": false, "createdAt": 1]],
            "messages": [], "history": [], "drafts": [], "readMarkers": [],
            "unread": ["total": 0, "threads": [], "bots": []],
            "runs": [], "steps": [], "replies": [], "cards": [],
        ])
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

    /// Switching to one Account waits for the last one's save; a switch to another meanwhile
    /// wins, however the two finish.
    @Test func anOlderAccountSwitchNeverFinishesLast() async throws {
        let world = AlertWorld()
        let disk = HeldWrites()
        let hub = hub(outbox: disk)
        let workspace = ChatWorkspace(hub: hub, connections: ConnectionBoard())
        let window = UUID()
        await workspace.show(world.ada, in: window)
        let composer = try #require(await workspace.composer(for: "thr_1", on: world.ada))
        disk.hold()
        composer.type("Not stored yet")
        await eventually("the edit is being stored") { disk.isWaiting }

        let toBob = Task { await workspace.show(world.bob, in: window) }
        try await Task.sleep(for: .milliseconds(30))
        let toLab = Task { await workspace.show(world.labAda, in: window) }
        try await Task.sleep(for: .milliseconds(30))
        disk.release()
        await toBob.value
        await toLab.value

        #expect(await hub.sync(for: world.labAda) != nil, "the window shows the Account picked last")
        #expect(await hub.sync(for: world.bob) == nil, "and nothing keeps the one picked before it")
        #expect(await workspace.composer(for: "thr_1", on: world.labAda) != nil)
    }

    /// A thread opened while its Account's switch still waits on the last one's save gets its
    /// composer once the switch attaches, not `nil`.
    @Test func aThreadOpenedMidSwitchGetsItsComposer() async throws {
        let world = AlertWorld()
        let disk = HeldWrites()
        let workspace = ChatWorkspace(hub: hub(outbox: disk), connections: ConnectionBoard())
        let window = UUID()
        await workspace.show(world.ada, in: window)
        let composer = try #require(await workspace.composer(for: "thr_1", on: world.ada))
        disk.hold()
        composer.type("Not stored yet")
        await eventually("the edit is being stored") { disk.isWaiting }

        let toBob = Task { await workspace.show(world.bob, in: window) }
        try await Task.sleep(for: .milliseconds(30))
        let opened = Task { await workspace.composer(for: "thr_1", on: world.bob) }
        try await Task.sleep(for: .milliseconds(30))
        disk.release()
        await toBob.value
        #expect(await opened.value != nil)
    }

    /// A window opening a thread on an Account another window already shows doesn't wait for
    /// a third window's switch to it, which waits on an unrelated slow save.
    @Test func aShownAccountOpensWithoutWaitingOnAnotherSwitch() async throws {
        let botd = try FakeBotd(cards: [])
        let transport = botd.transport(for: "mac")
        let endpoint = try ServerEndpoint("https://srv-home.example")
        let slow = botd.partition
        let shown = Partition(server: endpoint.id, account: "acct_other")
        let hub = MirrorHub(
            store: MirrorStore(persistence: InMemoryMirrorPersistence()),
            policy: RetryPolicy(base: .milliseconds(5), maximum: .milliseconds(20), jitter: 1...1),
            composerPolicy: .init(debounce: .seconds(3600))
        ) { partition in
            guard partition == slow else { try await Task.sleep(for: .seconds(3600)); throw BotAPIError.locked }
            return BotClient(endpoint: endpoint, transport: transport)
        }
        let workspace = ChatWorkspace(hub: hub, connections: ConnectionBoard())
        let (first, second) = (UUID(), UUID())
        await workspace.show(shown, in: first)
        await workspace.show(slow, in: second)
        await eventually("the window is live") { workspace.allowsActions(on: slow) }
        let gate = Gate()
        botd.onNextCommand(from: "mac") { await gate.wait() }
        try #require(await workspace.composer(for: "th_4", on: slow)).type("Saved slowly")

        let switching = Task { await workspace.show(shown, in: second) }
        await eventually("the save is on its way") { await gate.isWaiting }
        var opened: ComposerModel?
        let opening = Task { opened = await workspace.composer(for: "th_1", on: shown) }
        await eventually("the thread opens while the save waits") { opened != nil }
        #expect(opened != nil)
        #expect(await gate.isWaiting)
        await gate.open()
        await switching.value
        await opening.value
    }

    /// A thread opened while its window still switches can get the engine another window is
    /// leaving. Once that window leaves and the switch attaches a new engine, the generation
    /// moves on, so the view asks again and gets a composer on the new engine.
    @Test func aReplacedEngineMovesTheGenerationOn() async throws {
        let botd = try FakeBotd(cards: [])
        let transport = botd.transport(for: "mac")
        let endpoint = try ServerEndpoint("https://srv-home.example")
        let slow = botd.partition
        let shown = Partition(server: endpoint.id, account: "acct_other")
        let hub = MirrorHub(
            store: MirrorStore(persistence: InMemoryMirrorPersistence()),
            policy: RetryPolicy(base: .milliseconds(5), maximum: .milliseconds(20), jitter: 1...1),
            composerPolicy: .init(debounce: .seconds(3600))
        ) { partition in
            guard partition == slow else { try await Task.sleep(for: .seconds(3600)); throw BotAPIError.locked }
            return BotClient(endpoint: endpoint, transport: transport)
        }
        let workspace = ChatWorkspace(hub: hub, connections: ConnectionBoard())
        let (leaving, switching) = (UUID(), UUID())
        await workspace.show(shown, in: leaving)
        await workspace.show(slow, in: switching)
        await eventually("the window is live") { workspace.allowsActions(on: slow) }
        let gate = Gate()
        botd.onNextCommand(from: "mac") { await gate.wait() }
        try #require(await workspace.composer(for: "th_4", on: slow)).type("Saved slowly")

        let switched = Task { await workspace.show(shown, in: switching) }
        await eventually("the save is on its way") { await gate.isWaiting }
        let early = try #require(await workspace.composer(for: "th_1", on: shown))
        let generation = workspace.engineGeneration(on: shown)
        await workspace.close(leaving)
        await gate.open()
        await switched.value

        #expect(workspace.engineGeneration(on: shown) != generation, "the view asks for its composer again")
        let current = try #require(await hub.composer(for: shown))
        #expect(early.engine !== current)
        let again = try #require(await workspace.composer(for: "th_1", on: shown))
        #expect(again.engine === current)
    }

    /// Switching away drops the Account's cached mirror with its follower, so a later sign-out
    /// can't leave its conversations on screen.
    @Test func anAccountSwitchedAwayFromLeavesNothingCached() async throws {
        let world = AlertWorld()
        let hub = hub()
        let workspace = ChatWorkspace(hub: hub, connections: ConnectionBoard())
        let window = UUID()
        await workspace.show(world.ada, in: window)
        let lease = await hub.store.takeOver(world.ada)
        try await hub.store.rebuild(lease, from: try snapshot(for: world.ada))
        await eventually("the threads show") { !workspace.threads(on: world.ada).isEmpty }

        await workspace.show(world.bob, in: window)
        #expect(workspace.threads(on: world.ada).isEmpty)
        #expect(workspace.mirrors[world.ada] == nil)
        try await hub.purge(.partition(world.ada))
        try await Task.sleep(for: .milliseconds(30))
        #expect(workspace.threads(on: world.ada).isEmpty, "nothing of the signed-out Account comes back")

        let other = UUID()
        try await hub.store.rebuild(await hub.store.takeOver(world.ada), from: try snapshot(for: world.ada))
        await workspace.show(world.ada, in: other)
        await eventually("showing it again follows the mirror") { !workspace.threads(on: world.ada).isEmpty }
    }

    /// Backgrounding doesn't make the view disappear, so the scene going inactive saves the
    /// Draft at once instead of after the debounce.
    @Test func leavingTheSceneSavesTheDraftNow() async throws {
        let botd = try FakeBotd(cards: [])
        let transport = botd.transport(for: "mac")
        let endpoint = try ServerEndpoint("https://srv-home.example")
        let hub = MirrorHub(
            store: MirrorStore(persistence: InMemoryMirrorPersistence()),
            policy: RetryPolicy(base: .milliseconds(5), maximum: .milliseconds(20), jitter: 1...1),
            composerPolicy: .init(debounce: .seconds(3600))
        ) { _ in BotClient(endpoint: endpoint, transport: transport) }
        let workspace = ChatWorkspace(hub: hub, connections: ConnectionBoard())
        let partition = botd.partition
        await workspace.show(partition, in: UUID())
        await eventually("the window is live") { workspace.allowsActions(on: partition) }
        let composer = try #require(await workspace.composer(for: "th_4", on: partition))
        composer.type("Back in a minute")
        let saves = { botd.decides(from: "mac").filter { $0.body?.contains("draft.save") == true } }

        await workspace.sceneChanged("th_4", on: partition, isActive: true)
        try await Task.sleep(for: .milliseconds(50))
        #expect(saves().isEmpty, "an active scene waits for the debounce")

        await workspace.sceneChanged("th_4", on: partition, isActive: false)
        #expect(saves().count == 1, "the save goes as the scene goes to the background")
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
