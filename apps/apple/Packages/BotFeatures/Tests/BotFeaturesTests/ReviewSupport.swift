import BotAPI
import BotAuth
@testable import BotFeatures
import BotStore
import BotSync
import Foundation
import HTTPTypes
import OpenAPIRuntime
import Testing

struct ReviewFixtureError: Error, CustomStringConvertible {
    var description: String
    init(_ description: String) { self.description = description }
}

struct LostConnection: Error {}

/// The canonical protocol v1 fixtures, read straight from the repository.
enum ReviewFixtures {
    static let directory = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("../../../../../../protocol/v1/fixtures")
        .standardized

    static func load(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: directory.appendingPathComponent(name))
        guard let fixture = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ReviewFixtureError("\(name) is not an object")
        }
        return fixture
    }

    static var names: [String] {
        get throws {
            try FileManager.default.contentsOfDirectory(atPath: directory.path)
                .filter { $0.hasSuffix(".json") && !$0.hasSuffix(".schema.json") && $0 != "conformance.json" }
                .sorted()
        }
    }

    static func json(_ value: Any) throws -> String {
        String(
            decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .fragmentsAllowed]),
            as: UTF8.self)
    }

    static func decode<T: Decodable>(_ type: T.Type, _ value: Any) throws -> T {
        try JSONDecoder().decode(type, from: JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]))
    }

    static func card(_ value: [String: Any]) throws -> Card {
        try decode(Card.self, value)
    }

    /// Every card object anywhere in `value`, each revision once.
    static func cards(in value: Any) -> [[String: Any]] {
        var found: [[String: Any]] = []
        func walk(_ value: Any) {
            if let object = value as? [String: Any] {
                if object["digest"] is String, object["terms"] is [Any], object["options"] is [Any] {
                    found.append(object)
                }
                for child in object.values { walk(child) }
            } else if let array = value as? [Any] {
                for child in array { walk(child) }
            }
        }
        walk(value)
        return found
    }

    static let m4 = "m4-first-decision-wins.json"

    static func m4Steps() throws -> [[String: Any]] {
        try #require(try load(m4)["steps"] as? [[String: Any]])
    }

    /// The M4 snapshot every window starts from: `card_rpt` open at revision 6.
    static func m4Snapshot() throws -> [String: Any] {
        let response = try #require(try m4Steps()[0]["response"] as? [String: Any])
        return try #require(response["body"] as? [String: Any])
    }

    /// The card a fixture step opens or revises.
    static func m4Card(_ id: String, rev: String) throws -> [String: Any] {
        let all = cards(in: try load(m4))
        return try #require(all.first { $0["id"] as? String == id && $0["rev"] as? String == rev && $0["state"] as? String == "open" })
    }

    /// A fixture step's request body, with sorted keys.
    static func m4Body(_ step: Int) throws -> String {
        let request = try #require(try m4Steps()[step]["request"] as? [String: Any])
        return try json(try #require(request["body"]))
    }

    /// An approval card on `th_4` with a computed digest.
    static func approval(
        id: String = "card_test", rev: String = "1", title: String = "Pay the invoice",
        terms: [(String, String)] = [("Payee", "Acme Ltd"), ("Amount", "€90.00")],
        options: [(String, String, String)] = [("approve", "Approve", "approve"), ("deny", "Deny", "deny")],
        kind: String = "approval", expiresAt: Int64 = 1_797_728_600_000
    ) throws -> [String: Any] {
        var object: [String: Any] = [
            "id": id, "kind": kind, "threadId": "th_4", "botId": "bot_ops", "rev": rev, "state": "open",
            "title": title, "terms": terms.map { ["label": $0.0, "value": $0.1] },
            "options": options.map { ["id": $0.0, "label": $0.1, "effect": $0.2] },
            "digest": "sha256:" + String(repeating: "0", count: 64), "expiresAt": expiresAt,
            "createdAt": 1_797_725_000_000,
        ]
        object["digest"] = CardDigest.of(try card(object))
        return object
    }
}

/// Time for desks and models: fixed until a test moves it.
final class ReviewClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current = Date(timeIntervalSince1970: 1_797_725_000)
    var now: Date { lock.withLock { current } }
    func set(_ date: Date) { lock.withLock { current = date } }
}

/// botd for one Account, arbitrating cards as R10 does (ADR 0378): a challenge binds the device,
/// card, revision and digest and is used once; the first valid `card.decide` commits and closes
/// the card on every open stream; later ones get `already_resolved` with the winning outcome; a
/// decision on an old revision gets `stale_review`; a command ID answers the same way every
/// time and its receipt can be looked up.
final class FakeBotd: @unchecked Sendable {
    struct Request: Equatable, Sendable, CustomStringConvertible {
        let device: String
        let method: String
        let path: String
        let body: String?
        var description: String { "\(device) \(method) \(path)" }
    }

    private struct Stream {
        let device: String
        let continuation: AsyncThrowingStream<HTTPBody.ByteChunk, any Error>.Continuation
    }

    private struct Grant {
        let device: String
        let card: String
        let rev: String
        let digest: String
        var used = false
    }

    private struct Stored {
        let body: String
        let status: Int
        let answer: [String: Any]
        let lookup: [String: Any]
    }

    let partition: Partition
    private let lock = NSRecursiveLock()
    private var base: [String: Any]
    private var seq: UInt64
    private var cards: [String: [String: Any]] = [:]
    private var commits: [(seq: UInt64, record: [String: Any])] = []
    private var streams: [UUID: Stream] = [:]
    private var grants: [String: Grant] = [:]
    private var issued: [String: Int] = [:]
    private var decisions = 0
    private var stored: [String: Stored] = [:]
    private var log: [Request] = []
    private var offline: Set<String> = []
    private var held: [String: [String]] = [:]
    private var challengeHooks: [String: [@Sendable () async -> Void]] = [:]
    private var commandHooks: [String: [@Sendable () async -> Void]] = [:]
    private var losing: Set<String> = []
    private var dropping: Set<String> = []
    private var lookupsFail: Set<String> = []
    private let at: Int64 = 1_797_725_000_000

    init(snapshot: [String: Any], seq: UInt64 = 100) throws {
        partition = Partition(server: try ServerEndpoint("https://srv-home.example").id, account: "acct_ana")
        base = snapshot
        self.seq = seq
        for card in snapshot["cards"] as? [[String: Any]] ?? [] {
            if let id = card["id"] as? String { cards[id] = card }
        }
    }

    convenience init(cards: [[String: Any]]) throws {
        var snapshot = try ReviewFixtures.m4Snapshot()
        snapshot["cards"] = cards
        try self.init(snapshot: snapshot)
    }

    // MARK: Inspection

    var requests: [Request] { lock.withLock { log } }

    func requests(from device: String, _ method: String, _ prefix: String) -> [Request] {
        requests.filter { $0.device == device && $0.method == method && $0.path.hasPrefix(prefix) }
    }

    func decides(from device: String) -> [Request] { requests(from: device, "POST", "/api/v1/commands") }
    func challenges(from device: String) -> [Request] {
        requests.filter { $0.device == device && $0.method == "POST" && $0.path.hasSuffix("/challenges") }
    }

    var head: UInt64 { lock.withLock { seq } }

    /// The card's resolution on the Server, once closed.
    func resolution(_ id: String) -> Resolution? {
        let resolution = lock.withLock { cards[id]?["resolution"] }
        return resolution.flatMap { try? ReviewFixtures.decode(Resolution.self, $0) }
    }
    var openStreams: Int { lock.withLock { streams.count } }

    // MARK: Control

    /// The device's connection drops and stays down: every request fails.
    func setOffline(_ device: String, _ value: Bool) {
        lock.withLock {
            if value {
                offline.insert(device)
                for (id, stream) in streams where stream.device == device {
                    stream.continuation.finish(throwing: LostConnection())
                    streams[id] = nil
                }
            } else {
                offline.remove(device)
            }
        }
    }

    /// The device's streams stop delivering until ``release(_:)``, as a slow network would.
    func hold(_ device: String) { lock.withLock { held[device] = held[device] ?? [] } }

    func release(_ device: String) {
        lock.withLock {
            let pending = held.removeValue(forKey: device) ?? []
            for stream in streams.values where stream.device == device {
                for text in pending { stream.continuation.yield(ArraySlice(text.utf8)) }
            }
        }
    }

    /// Runs `hook` after the device's next challenge is issued and before it's answered.
    func onNextChallenge(from device: String, _ hook: @escaping @Sendable () async -> Void) {
        lock.withLock { challengeHooks[device, default: []].append(hook) }
    }

    /// Runs `hook` after the device's next command is decided and before it's answered.
    func onNextCommand(from device: String, _ hook: @escaping @Sendable () async -> Void) {
        lock.withLock { commandHooks[device, default: []].append(hook) }
    }

    /// The device's next command is handled, then its answer is lost.
    func loseNextAnswer(to device: String) { lock.withLock { _ = losing.insert(device) } }

    /// The device's next command is lost on the way: botd never sees it.
    func dropNextCommand(from device: String) { lock.withLock { _ = dropping.insert(device) } }

    /// The device's command lookups fail while set.
    func setLookupsFail(_ device: String, _ value: Bool) {
        lock.withLock {
            if value { lookupsFail.insert(device) } else { lookupsFail.remove(device) }
        }
    }

    /// A Bot opens a card or revises it.
    func upsert(_ card: [String: Any]) {
        lock.withLock {
            let id = card["id"] as? String ?? ""
            cards[id] = card
            push(changes: [["kind": "card.upserted", "card": card]], commandID: nil)
        }
    }

    /// A Bot revises a card's terms: a new revision with a new digest.
    func revise(_ id: String, terms: [(String, String)]) throws {
        try lock.withLock {
            var card = try #require(cards[id])
            let rev = (UInt64(card["rev"] as? String ?? "") ?? 0) + 1
            card["rev"] = String(rev)
            card["terms"] = terms.map { ["label": $0.0, "value": $0.1] }
            card["digest"] = CardDigest.of(try ReviewFixtures.card(card))
            upsert(card)
        }
    }

    /// botd closes the card itself: it timed out or the Server cancelled it.
    func close(_ id: String, outcome: String, by: String) {
        lock.withLock {
            guard var card = cards[id] else { return }
            decisions += 1
            let resolution: [String: Any] = ["outcome": outcome, "decisionId": "dec_\(decisions)", "decidedAt": at, "by": by]
            let rev = String((UInt64(card["rev"] as? String ?? "") ?? 0) + 1)
            card["state"] = "closed"
            card["rev"] = rev
            card["resolution"] = resolution
            cards[id] = card
            push(changes: [["kind": "card.closed", "cardId": id, "rev": rev, "resolution": resolution]], commandID: nil)
        }
    }

    // MARK: Transport

    func transport(for device: String) -> DeviceTransport { DeviceTransport(botd: self, device: device) }

    struct DeviceTransport: ClientTransport {
        let botd: FakeBotd
        let device: String

        func send(_ request: HTTPRequest, body: HTTPBody?, baseURL: URL, operationID: String) async throws
            -> (HTTPResponse, HTTPBody?)
        {
            try await botd.handle(request, body: body, device: device)
        }
    }

    private func handle(_ request: HTTPRequest, body: HTTPBody?, device: String) async throws -> (HTTPResponse, HTTPBody?) {
        let path = request.path ?? ""
        var object: [String: Any]?
        if let body {
            let data = try await Data(collecting: body, upTo: 1 << 20)
            object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        }
        let sorted = try object.map(ReviewFixtures.json)
        let down = lock.withLock {
            log.append(Request(device: device, method: request.method.rawValue, path: path, body: sorted))
            return offline.contains(device)
        }
        if down { throw LostConnection() }

        if request.method == .get && path == "/api/v1/snapshot" { return snapshot() }
        if request.method == .get && path.hasPrefix("/api/v1/events") {
            return events(device, after: request.headerFields[HTTPField.Name("Last-Event-ID")!])
        }
        if request.method == .post && path.hasPrefix("/api/v1/cards/") && path.hasSuffix("/challenges") {
            let id = String(path.dropFirst("/api/v1/cards/".count).dropLast("/challenges".count))
            return await challenge(id, object ?? [:], device)
        }
        if request.method == .post && path == "/api/v1/commands" {
            if lock.withLock({ dropping.remove(device) != nil }) { throw LostConnection() }
            let answer = try decide(object ?? [:], body: sorted ?? "", device)
            let hook = lock.withLock { commandHooks[device]?.isEmpty == false ? commandHooks[device]?.removeFirst() : nil }
            if let hook { await hook() }
            return answer
        }
        if request.method == .get && path.hasPrefix("/api/v1/commands/") {
            if lock.withLock({ lookupsFail.contains(device) }) { throw LostConnection() }
            return lookup(String(path.dropFirst("/api/v1/commands/".count)))
        }
        Issue.record("unexpected request \(request.method) \(path)")
        return Self.response(404, ["code": "not_found", "error": "No such route."])
    }

    private func snapshot() -> (HTTPResponse, HTTPBody?) {
        lock.withLock {
            var body = base
            body["head"] = String(seq)
            body["cursor"] = "cur_4_\(seq)"
            body["cards"] = cards.keys.sorted().compactMap { cards[$0] }.filter { $0["state"] as? String == "open" }
            return Self.response(200, body)
        }
    }

    private func events(_ device: String, after cursor: String?) -> (HTTPResponse, HTTPBody?) {
        let after = cursor.flatMap { $0.split(separator: "_").last.flatMap { UInt64($0) } } ?? 0
        let (stream, continuation) = AsyncThrowingStream<HTTPBody.ByteChunk, any Error>.makeStream()
        let id = UUID()
        lock.withLock {
            var text = ""
            for commit in commits where commit.seq > after { text += Self.sse(commit.record) }
            text += Self.sse(["event": "caught_up", "data": ["epoch": "ep_1", "seq": String(seq)]])
            continuation.yield(ArraySlice(text.utf8))
            streams[id] = Stream(device: device, continuation: continuation)
        }
        continuation.onTermination = { [weak self] _ in
            self?.lock.withLock { self?.streams[id] = nil }
        }
        var response = HTTPResponse(status: .ok)
        response.headerFields[.contentType] = "text/event-stream"
        return (response, HTTPBody(stream, length: .unknown))
    }

    private func challenge(_ id: String, _ body: [String: Any], _ device: String) async -> (HTTPResponse, HTTPBody?) {
        let rev = body["rev"] as? String ?? ""
        let digest = body["digest"] as? String ?? ""
        let (status, answer, hook): (Int, [String: Any], (@Sendable () async -> Void)?) = lock.withLock {
            let hook = challengeHooks[device]?.isEmpty == false ? challengeHooks[device]?.removeFirst() : nil
            guard let card = cards[id] else { return (404, ["code": "not_found", "error": "No such card."], hook) }
            if let rejection = rejection(card, rev: rev, digest: digest, commandID: nil) { return (409, rejection, hook) }
            let count = (issued[device] ?? 0) + 1
            issued[device] = count
            let token = "chl_\(device)_\(count)"
            grants[token] = Grant(device: device, card: id, rev: rev, digest: digest)
            return (201, ["challenge": token, "cardId": id, "rev": rev, "digest": digest, "expiresAt": at + 300_000], hook)
        }
        if let hook { await hook() }
        return Self.response(status, answer)
    }

    private func decide(_ body: [String: Any], body sorted: String, _ device: String) throws -> (HTTPResponse, HTTPBody?) {
        let commandID = body["commandId"] as? String ?? ""
        let (status, answer, lose): (Int, [String: Any], Bool) = lock.withLock {
            let lose = losing.remove(device) != nil
            if let prior = stored[commandID] {
                if prior.body == sorted { return (prior.status, prior.answer, lose) }
                return (409, ["code": "command_id_reused", "error": "That command ID was used.", "commandId": commandID], lose)
            }
            let (status, answer, lookup) = arbitrate(body, commandID: commandID, device: device)
            stored[commandID] = Stored(body: sorted, status: status, answer: answer, lookup: lookup)
            return (status, answer, lose)
        }
        if lose { throw LostConnection() }
        return Self.response(status, answer)
    }

    private func arbitrate(_ body: [String: Any], commandID: String, device: String) -> (Int, [String: Any], [String: Any]) {
        let id = body["cardId"] as? String ?? ""
        let rev = body["rev"] as? String ?? ""
        let digest = body["digest"] as? String ?? ""
        let optionID = body["optionId"] as? String ?? ""
        let token = body["challenge"] as? String ?? ""
        func rejected(_ rejection: [String: Any]) -> (Int, [String: Any], [String: Any]) {
            (409, rejection, ["commandId": commandID, "kind": "card.decide", "state": "rejected", "rejection": rejection])
        }
        guard var card = cards[id],
            let option = (card["options"] as? [[String: Any]])?.first(where: { $0["id"] as? String == optionID })
        else {
            return (422, ["code": "invalid_target", "error": "No such card or option."], [:])
        }
        if let rejection = rejection(card, rev: rev, digest: digest, commandID: commandID) { return rejected(rejection) }
        guard let grant = grants[token], !grant.used, grant.device == device, grant.card == id, grant.rev == rev,
            grant.digest == digest
        else {
            return rejected(["code": "challenge_invalid", "error": "Review it again.", "commandId": commandID])
        }
        grants[token]?.used = true
        decisions += 1
        let decisionID = "dec_\(decisions)"
        let outcome = option["effect"] as? String == "approve" ? "approved" : "denied"
        let resolution: [String: Any] = [
            "outcome": outcome, "optionId": optionID, "decisionId": decisionID, "decidedAt": at, "by": "account",
        ]
        let next = String((UInt64(rev) ?? 0) + 1)
        card["state"] = "closed"
        card["rev"] = next
        card["resolution"] = resolution
        cards[id] = card
        push(changes: [["kind": "card.closed", "cardId": id, "rev": next, "resolution": resolution]], commandID: commandID)
        let receipt: [String: Any] = [
            "commandId": commandID, "kind": "card.decide", "state": "committed", "epoch": "ep_1", "seq": String(seq),
            "entity": ["kind": "card", "id": id, "rev": next], "decisionId": decisionID,
        ]
        return (200, receipt, receipt)
    }

    private func rejection(_ card: [String: Any], rev: String, digest: String, commandID: String?) -> [String: Any]? {
        var rejection: [String: Any]
        if card["state"] as? String == "closed", let resolution = card["resolution"] as? [String: Any] {
            let outcome = (resolution["outcome"] as? String ?? "").capitalized
            rejection = [
                "code": "already_resolved", "error": "\(outcome) on another device.", "cardId": card["id"] ?? "",
                "rev": card["rev"] ?? "", "resolution": resolution,
            ]
        } else if card["rev"] as? String != rev || card["digest"] as? String != digest {
            rejection = [
                "code": "stale_review", "error": "The card changed. Review it again.", "cardId": card["id"] ?? "",
                "rev": card["rev"] ?? "", "digest": card["digest"] ?? "",
            ]
        } else {
            return nil
        }
        if let commandID { rejection["commandId"] = commandID }
        return rejection
    }

    private func lookup(_ commandID: String) -> (HTTPResponse, HTTPBody?) {
        lock.withLock {
            guard let stored = stored[commandID], !stored.lookup.isEmpty else {
                return Self.response(404, ["code": "not_found", "error": "No such command."])
            }
            return Self.response(200, stored.lookup)
        }
    }

    private func push(changes: [[String: Any]], commandID: String?) {
        seq += 1
        var data: [String: Any] = ["epoch": "ep_1", "seq": String(seq), "prev": String(seq - 1), "at": at, "changes": changes]
        if let commandID { data["commandId"] = commandID }
        let record: [String: Any] = ["event": "commit", "id": "cur_4_\(seq)", "data": data]
        commits.append((seq, record))
        let text = Self.sse(record)
        for stream in streams.values {
            if held[stream.device] != nil {
                held[stream.device]?.append(text)
            } else {
                stream.continuation.yield(ArraySlice(text.utf8))
            }
        }
    }

    private static func sse(_ record: [String: Any]) -> String {
        var text = "event: \(record["event"] as? String ?? "")\n"
        if let id = record["id"] as? String { text += "id: \(id)\n" }
        text += "data: \((try? ReviewFixtures.json(record["data"] ?? [:])) ?? "{}")\n\n"
        return text
    }

    private static func response(_ status: Int, _ body: [String: Any]) -> (HTTPResponse, HTTPBody?) {
        var response = HTTPResponse(status: .init(code: status))
        response.headerFields[.contentType] = "application/json"
        return (response, HTTPBody((try? ReviewFixtures.json(body)) ?? "{}"))
    }
}

/// One device on the fake Server: its own store, hub, lock and desk, as the app wires them.
/// Its windows share them, as on a real iPhone, iPad or Mac.
final class ReviewDevice: Sendable {
    let name: String
    let botd: FakeBotd
    let store: MirrorStore
    let hub: MirrorHub
    let manager: SessionManager
    let desk: ReviewDesk
    let clock: ReviewClock
    let connect: @Sendable () -> BotClient
    private let commands: CommandIDs

    var partition: Partition { botd.partition }

    init(_ name: String, botd: FakeBotd, clock: ReviewClock = ReviewClock()) async throws {
        self.name = name
        self.botd = botd
        self.clock = clock
        let transport = botd.transport(for: name)
        let endpoint = try ServerEndpoint("https://srv-home.example")
        let connect: @Sendable () -> BotClient = { BotClient(endpoint: endpoint, transport: transport) }
        self.connect = connect
        store = MirrorStore(persistence: InMemoryMirrorPersistence())
        hub = MirrorHub(
            store: store, policy: RetryPolicy(base: .milliseconds(5), maximum: .milliseconds(20), jitter: 1...1)
        ) { _ in connect() }
        manager = try AlertSessionManagerTests().manager(AlertWorld(), vault: InMemorySessionVault())
        await MirrorSessions.followLock(of: manager, hub: hub)
        let (hub, partition) = (hub, botd.partition)
        let commands = CommandIDs(device: name)
        self.commands = commands
        desk = ReviewDesk(
            partition: partition, store: store, lock: manager,
            isLive: { [weak hub] in await hub?.sync(for: partition)?.allowsActions ?? false },
            now: { clock.now }, commandID: { commands.next() }, backoff: { _ in .milliseconds(10) },
            connector: { connect() })
    }

    /// Another desk on this device whose liveness check is `isLive`.
    func desk(isLive: @escaping ReviewDesk.Liveness) -> ReviewDesk {
        let (clock, commands, connect) = (clock, commands, connect)
        return ReviewDesk(
            partition: partition, store: store, lock: manager, isLive: isLive, now: { clock.now },
            commandID: { commands.next() }, backoff: { _ in .milliseconds(10) }, connector: { connect() })
    }

    /// Opens a window on the partition and waits until it's live.
    @discardableResult
    func openWindow() async throws -> MirrorSync {
        let sync = await hub.attach(UUID(), to: partition)
        try await until("\(name) is live") { await sync.allowsActions }
        return sync
    }

    func isLive() async -> Bool { await hub.sync(for: partition)?.allowsActions ?? false }

    func card(_ id: String) async -> Card? { await store.mirror(for: partition)?.cards[id] }

    func review(_ id: String) async throws -> ReviewCard {
        ReviewCard(try #require(await card(id), "\(name) has no \(id)"))
    }

    func sequence() async -> UInt64? { await store.mirror(for: partition)?.sequence }

    func lock() async { await manager.lock() }
    /// Unlocks, then waits for the stream the lock stopped to reconnect and catch up.
    func unlock() async throws {
        let streams = botd.requests(from: name, "GET", "/api/v1/events").count
        try await manager.unlock(reason: "test")
        try await until("\(name) reconnects after the unlock") {
            botd.requests(from: name, "GET", "/api/v1/events").count > streams
        }
        try await until("\(name) is live after the unlock") { await isLive() }
    }
}

/// Command IDs in the fixture's style: `cmd_ios_decide_01`, then `_02`.
final class CommandIDs: @unchecked Sendable {
    private let lock = NSLock()
    private let device: String
    private var count = 0

    init(device: String) { self.device = device }

    func next() -> String {
        lock.withLock {
            count += 1
            return "cmd_\(device)_decide_" + (count < 10 ? "0" : "") + String(count)
        }
    }
}

/// Waits until `condition` holds, for up to ten seconds.
func until(_ what: String, _ condition: @Sendable () async -> Bool) async throws {
    for _ in 0..<2000 {
        if await condition() { return }
        try await Task.sleep(for: .milliseconds(5))
    }
    Issue.record("timed out waiting until \(what)")
    throw ReviewFixtureError("timed out waiting until \(what)")
}
