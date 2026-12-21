import BotAPI
@testable import BotStore
import Foundation
import Testing

struct FixtureError: Error, CustomStringConvertible {
    var description: String
    init(_ description: String) { self.description = description }
}

/// The canonical protocol v1 fixtures, read straight from the repository.
enum Fixtures {
    static let directory = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("../../../../../../protocol/v1/fixtures")
        .standardized

    static let names: [String] = {
        let files = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        return files.filter { $0.hasSuffix(".json") && $0 != "fixture.schema.json" }.sorted()
    }()

    static func load(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: directory.appendingPathComponent(name))
        guard let fixture = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw FixtureError("\(name) is not an object")
        }
        return fixture
    }

    static func decode<T: Decodable>(_ type: T.Type, _ value: Any) throws -> T {
        try JSONDecoder().decode(type, from: JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]))
    }

    /// A fixture's Server and Account as a partition: `srv_home` is `https://srv-home.example`.
    static func partition(server: String, account: String) throws -> Partition {
        let host = server.replacingOccurrences(of: "_", with: "-")
        return Partition(server: try ServerEndpoint("https://\(host).example").id, account: AccountID(rawValue: account))
    }
}

/// A persistence that fails writes on demand, to prove a failed commit changes nothing.
final class FlakyPersistence: MirrorPersistence, @unchecked Sendable {
    struct WriteFailed: Error {}

    let inner = InMemoryMirrorPersistence()
    private let lock = NSLock()
    private var failing = false
    private var failingRemoves = false
    private var failingReads = false
    private var count = 0

    var failWrites: Bool {
        get { lock.withLock { failing } }
        set { lock.withLock { failing = newValue } }
    }

    var failRemoves: Bool {
        get { lock.withLock { failingRemoves } }
        set { lock.withLock { failingRemoves = newValue } }
    }

    var failReads: Bool {
        get { lock.withLock { failingReads } }
        set { lock.withLock { failingReads = newValue } }
    }

    var writes: Int { lock.withLock { count } }

    func read(_ partition: Partition) throws -> Data? {
        if failReads { throw WriteFailed() }
        return try inner.read(partition)
    }

    func write(_ record: Data, for partition: Partition) throws {
        try lock.withLock {
            if failing { throw WriteFailed() }
            count += 1
        }
        try inner.write(record, for: partition)
    }

    func remove(_ scope: MirrorScope) throws {
        if failRemoves { throw WriteFailed() }
        try inner.remove(scope)
    }
}

/// A purge journal whose writes fail while `failWrites`.
final class FlakyJournal: PurgeJournal, @unchecked Sendable {
    struct WriteFailed: Error {}

    let inner = InMemoryPurgeJournal()
    private let lock = NSLock()
    private var failing = false

    var failWrites: Bool {
        get { lock.withLock { failing } }
        set { lock.withLock { failing = newValue } }
    }

    func read() throws -> Data? { try inner.read() }

    func write(_ record: Data?) throws {
        if failWrites { throw WriteFailed() }
        try inner.write(record)
    }
}

/// Replays a fixture through ``MirrorStore``: snapshots rebuild, commit and delta records apply
/// as the stream delivers them, refetched replies repair previews, history pages merge, and
/// sign-out purges. Each window is its own device with its own store, unless `shared`.
struct StoreReplay {
    struct Window {
        let partition: Partition
        let serverID: String
        let store: MirrorStore
        let persistence: InMemoryMirrorPersistence
        var lease: MirrorStore.Lease
        /// The open stream stopped applying: a gap, a reset or a required update.
        var streamBroken = false
        var updateRequired = false
        /// The last stream answer was refused (410), so no mirror may be trusted until a
        /// fresh snapshot.
        var refused = false
        var deltas: [DeltaOutcome] = []
        var commits: [CommitOutcome] = []
    }

    let name: String
    let steps: [[String: Any]]
    let expect: [String: [String: Any]]
    var windows: [String: Window] = [:]
    /// Each window's transcript of every thread after each step, for the iPhone and Mac checks.
    var transcripts: [String: [[String: [TranscriptItem]]]] = [:]

    init(name: String, shared: Bool = false) async throws {
        self.name = name
        let fixture = try Fixtures.load(name)
        guard let steps = fixture["steps"] as? [[String: Any]],
            let windows = fixture["windows"] as? [String: [String: Any]],
            let expect = fixture["expect"] as? [String: [String: Any]]
        else { throw FixtureError("\(name) lacks steps, windows or expect") }
        self.steps = steps
        self.expect = expect
        let sharedPersistence = InMemoryMirrorPersistence()
        let sharedStore = MirrorStore(persistence: sharedPersistence)
        for (id, window) in windows {
            let server = try #require(window["server"] as? String)
            let account = try #require(window["account"] as? String)
            let partition = try Fixtures.partition(server: server, account: account)
            let persistence = shared ? sharedPersistence : InMemoryMirrorPersistence()
            let store = shared ? sharedStore : MirrorStore(persistence: persistence)
            self.windows[id] = Window(
                partition: partition, serverID: server, store: store, persistence: persistence,
                lease: await store.lease(partition))
        }
    }

    mutating func run() async throws {
        for (index, step) in steps.enumerated() {
            let id = try #require(step["window"] as? String, "\(name) step \(index)")
            let at = "\(name) step \(index)"
            if let local = step["local"] as? String {
                if local == "sign_out", let window = windows[id] {
                    try await window.store.purge(.partition(window.partition))
                    windows[id]?.lease = await window.store.lease(window.partition)
                }
                if local == "offline" || local == "sign_out" { windows[id]?.streamBroken = false }
            } else if let records = step["sse"] as? [[String: Any]] {
                for record in records { try await receive(record, window: id, at: at) }
            } else if let request = step["request"] as? [String: Any], let response = step["response"] as? [String: Any] {
                try await perform(request, response, window: id, at: at)
            }
            var shown: [String: [TranscriptItem]] = [:]
            if let window = windows[id], let mirror = await window.store.mirror(for: window.partition) {
                for thread in Set(mirror.messages.keys).union(mirror.previews.values.map(\.threadId)) {
                    shown[thread] = mirror.transcript(of: thread)
                }
            }
            transcripts[id, default: []].append(shown)
        }
    }

    private mutating func perform(_ request: [String: Any], _ response: [String: Any], window id: String, at: String)
        async throws
    {
        let window = try #require(windows[id])
        let path = try #require(request["path"] as? String)
        let route = String(path.prefix { $0 != "?" })
        let status = try #require(response["status"] as? Int)
        if status == 426 { windows[id]?.updateRequired = true }
        switch route {
        case "/api/v1/snapshot" where status == 200:
            let snapshot = try Fixtures.decode(Snapshot.self, try #require(response["body"]))
            try await window.store.rebuild(window.lease, from: snapshot, serverID: window.serverID)
            windows[id]?.streamBroken = false
            windows[id]?.refused = false
            windows[id]?.updateRequired = false
        case "/api/v1/events":
            windows[id]?.streamBroken = false
            if status == 410 {
                windows[id]?.refused = true
                if await window.store.mirror(for: window.partition) != nil { try await window.store.invalidate(window.lease) }
            }
        case "/api/v1/history" where status == 200:
            let token = try #require(path.split(separator: "=", maxSplits: 1).last.map(String.init))
            let page = try Fixtures.decode(HistoryPage.self, try #require(response["body"]))
            let merged = try await window.store.merge(page: page, token: token, window.lease)
            #expect(merged, "\(at): the page of the held token merges")
        case _ where route.hasPrefix("/api/v1/replies/") && status == 200:
            let reply = try Fixtures.decode(ReplyState.self, try #require(response["body"]))
            try await window.store.repair(with: reply, window.lease)
        default:
            break
        }
    }

    private mutating func receive(_ record: [String: Any], window id: String, at: String) async throws {
        let window = try #require(windows[id])
        guard !window.streamBroken else { return }
        let event = try #require(record["event"] as? String)
        let data = try #require(record["data"])
        switch event {
        case "commit":
            let envelope = try Fixtures.decode(Envelope.self, data)
            let cursor = try #require(record["id"] as? String, "\(at): a commit has an id")
            let outcome = try await window.store.apply(commit: envelope, cursor: cursor, window.lease)
            windows[id]?.commits.append(outcome)
            if case .resnapshot = outcome {
                try await window.store.invalidate(window.lease)
                windows[id]?.streamBroken = true
            }
        case "delta":
            let delta = try Fixtures.decode(ReplyDelta.self, data)
            windows[id]?.deltas.append(try await window.store.apply(delta: delta, window.lease))
        case "caught_up":
            let caughtUp = try Fixtures.decode(CaughtUp.self, data)
            let mirror = try #require(await window.store.mirror(for: window.partition), "\(at)")
            #expect(caughtUp.seq == String(mirror.sequence), "\(at): caught up where it applied")
        case "reset":
            try await window.store.invalidate(window.lease)
            windows[id]?.streamBroken = true
        case "update_required":
            try await window.store.invalidate(window.lease)
            windows[id]?.streamBroken = true
            windows[id]?.updateRequired = true
        default:
            Issue.record("\(at): unknown record \(event)")
        }
    }

    /// Checks every key of the fixture's `expect` against each window's mirror.
    func checkExpectations() async throws {
        for (id, expected) in expect {
            let window = try #require(windows[id], "\(name): expect names \(id)")
            let at = "\(name) window \(id)"
            let mirror = await window.store.mirror(for: window.partition)
            let stale = await window.store.isStale(window.partition) || window.refused
            if let seq = expected["seq"] as? String {
                #expect(mirror.map { String($0.sequence) } == seq, "\(at): seq")
            } else {
                #expect(mirror == nil, "\(at): no mirror when seq is null")
            }
            if let epoch = expected["epoch"] as? String { #expect(mirror?.epoch == epoch, "\(at): epoch") }
            if let want = expected["stale"] as? Bool { #expect(stale == want, "\(at): stale") }
            if let want = expected["updateRequired"] as? Bool { #expect(window.updateRequired == want, "\(at): updateRequired") }
            if let want = expected["messages"] as? [String: [[String: String]]] {
                var held: [String: [[String: String]]] = [:]
                for (thread, list) in mirror?.messages ?? [:] where !list.isEmpty {
                    held[thread] = list.map { ["id": $0.id, "text": $0.text] }
                }
                #expect(held == want, "\(at): messages")
            }
            if let want = expected["previews"] as? [String: String] {
                #expect((mirror?.previews ?? [:]).mapValues(\.text) == want, "\(at): previews")
            }
            if let want = expected["drafts"] as? [String: [String: String]] {
                #expect((mirror?.drafts ?? [:]).mapValues { ["rev": $0.rev, "text": $0.text] } == want, "\(at): drafts")
            }
            if let want = expected["readMarkers"] as? [String: String] {
                #expect((mirror?.readMarkers ?? [:]).mapValues(\.seq) == want, "\(at): read markers")
            }
            if let want = expected["unreadTotal"] as? Int { #expect(mirror?.unread.total == want, "\(at): unread") }
            if let want = expected["runs"] as? [String: String] {
                #expect((mirror?.runs ?? [:]).mapValues(\.state.rawValue) == want, "\(at): runs")
            }
            if let want = expected["steps"] as? [String: String] {
                #expect((mirror?.steps ?? [:]).mapValues(\.state.rawValue) == want, "\(at): steps")
            }
            if let want = expected["cards"] as? [String: [String: String]] {
                var held: [String: [String: String]] = [:]
                for (id, card) in mirror?.cards ?? [:] {
                    var row = ["state": card.state.rawValue, "rev": card.rev]
                    row["outcome"] = card.resolution?.outcome.rawValue
                    held[id] = row
                }
                for (id, closure) in mirror?.closedCards ?? [:] {
                    held[id] = ["state": "closed", "rev": closure.rev, "outcome": closure.resolution.outcome.rawValue]
                }
                #expect(held == want, "\(at): cards")
            }
            if let want = expected["workflows"] as? [String: Bool] {
                #expect(mirror?.workflows == want, "\(at): workflows")
            }
        }
    }
}

/// Builds small envelopes and snapshots for unit tests from JSON, as botd writes them.
enum Wire {
    static func snapshot(
        server: String = "srv_home", account: String = "acct_ana", epoch: String = "ep_1", head: String = "10",
        messages: [[String: Any]] = [], replies: [[String: Any]] = [], cards: [[String: Any]] = [],
        history: [[String: Any]] = []
    ) throws -> Snapshot {
        try Fixtures.decode(
            Snapshot.self,
            [
                "protocolVersion": "1.0",
                "scope": ["serverId": server, "accountId": account],
                "epoch": epoch, "head": head, "cursor": "cur_\(epoch)_\(head)", "generatedAt": 1,
                "capabilities": ["revision": "1", "workflows": []],
                "bots": [["id": "bot_1", "name": "Scout", "rev": "1"]],
                "arrangement": ["rev": "1", "order": ["bot_1"], "pins": []],
                "threads": [["id": "th_1", "botId": "bot_1", "title": "Today", "rev": "1", "shared": false, "createdAt": 1]],
                "messages": messages, "history": history, "drafts": [], "readMarkers": [],
                "unread": ["total": 0, "threads": [], "bots": []],
                "runs": [], "steps": [], "replies": replies, "cards": cards,
            ] as [String: Any])
    }

    static func message(_ id: String, seq: String, rev: String = "1", text: String, thread: String = "th_1") -> [String: Any] {
        [
            "id": id, "threadId": thread, "botId": "bot_1", "seq": seq, "rev": rev, "role": "bot", "state": "final",
            "text": text, "createdAt": 1,
        ]
    }

    static func reply(_ id: String, text: String, generation: Int = 1, state: String = "streaming") -> [String: Any] {
        [
            "id": id, "runId": "run_1", "threadId": "th_1", "generation": generation, "state": state, "text": text,
            "nextOffset": text.utf8.count,
        ]
    }

    static func envelope(epoch: String = "ep_1", seq: UInt64, _ changes: [[String: Any]]) throws -> (Envelope, String) {
        let envelope = try Fixtures.decode(
            Envelope.self,
            ["epoch": epoch, "seq": String(seq), "prev": String(seq - 1), "at": 1, "changes": changes] as [String: Any])
        return (envelope, "cur_\(epoch)_\(seq)")
    }

    static func delta(_ reply: String = "rpl_1", offset: Int, _ text: String, generation: Int = 1) throws -> ReplyDelta {
        try Fixtures.decode(
            ReplyDelta.self,
            [
                "replyId": reply, "runId": "run_1", "threadId": "th_1", "generation": generation, "offset": offset,
                "text": text,
            ] as [String: Any])
    }

    static func replyState(_ id: String = "rpl_1", text: String, generation: Int = 1, state: String = "streaming") throws
        -> ReplyState
    {
        try Fixtures.decode(ReplyState.self, reply(id, text: text, generation: generation, state: state))
    }

    static func partition(_ server: String = "srv_home", _ account: String = "acct_ana") throws -> Partition {
        try Fixtures.partition(server: server, account: account)
    }
}
