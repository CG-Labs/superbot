import BotAPI
import BotStore
import Foundation
import HTTPTypes
import OpenAPIRuntime
import Testing

/// botd as the contract describes it for Drafts (R8), sends and Read Markers (R9), for one
/// Account: commands are stored by ID and answered the same on every retry, Draft revisions
/// are checked, sends consume the Draft revision, reads only move forward, and unread counts
/// are botd's. Each device reaches it through its own ``Device`` transport, which can go
/// offline or lose answers after botd handled the command.
final class FakeBotd: @unchecked Sendable {
    struct StoredMessage: Sendable {
        let id: String
        let threadID: String
        let seq: UInt64
        let role: String
        let text: String
    }

    struct StoredDraft: Sendable {
        var rev: UInt64
        var text: String
        var sentRev: UInt64?
        var sentMessage: String?
    }

    private enum Record {
        case committed(seq: UInt64, entity: [String: Any]?, noop: Bool)
        case pending([String: Any])
        case rejected([String: Any])
    }

    private typealias Answer = (status: Int, body: [String: Any])

    let epoch = "ep_1"
    let account = "acct_ana"
    let botID = "bot_plan"
    private let lock = NSLock()
    private var head: UInt64
    private var log: [(seq: UInt64, data: [String: Any])] = []
    private let threads: [String]
    private var messages: [StoredMessage] = []
    private var drafts: [String: StoredDraft] = [:]
    private var markers: [String: (seq: UInt64, messageID: String)] = [:]
    private var records: [String: (fingerprint: String, kind: String, record: Record)] = [:]
    private var streams: [UUID: (device: String, continuation: AsyncThrowingStream<HTTPBody.ByteChunk, any Error>.Continuation)] = [:]
    private var offline: Set<String> = []
    private var losing: [String: Int] = [:]
    private var disconnecting: Set<String> = []
    private var dropping: [String: Int] = [:]
    private var refusing: Set<String> = []
    private var refusingLookups: Set<String> = []
    private var holding = false
    private var committedSend: (@Sendable () -> Void)?
    private var committedSave: (@Sendable () -> Void)?
    private var requests: [(device: String, method: String, path: String, body: [String: Any]?)] = []
    private var nextMessage = 1

    init(threads: [String] = ["th_2"], head: UInt64 = 10) {
        self.threads = threads
        self.head = head
    }

    // MARK: Test controls

    /// Cuts the device off, or reconnects it: while off, its streams fail and every request
    /// fails in transit.
    func setOffline(_ device: String, _ isOffline: Bool) {
        let cut: [AsyncThrowingStream<HTTPBody.ByteChunk, any Error>.Continuation] = lock.withLock {
            if isOffline { offline.insert(device) } else { offline.remove(device) }
            guard isOffline else { return [] }
            let mine = streams.filter { $0.value.device == device }
            for id in mine.keys { streams[id] = nil }
            return mine.values.map(\.continuation)
        }
        for continuation in cut { continuation.finish(throwing: TransportFailure()) }
    }

    /// botd handles the device's next `count` commands, then their answers are lost. With
    /// `disconnecting`, the device goes offline as the first answer is lost.
    func loseAnswers(_ device: String, count: Int = 1, disconnecting: Bool = false) {
        lock.withLock {
            losing[device, default: 0] += count
            if disconnecting { self.disconnecting.insert(device) }
        }
    }

    /// The device's next `count` commands fail in transit before botd sees them.
    func dropCommands(_ device: String, count: Int = 1) {
        lock.withLock { dropping[device] = count }
    }

    /// The device's commands are answered `401` while its stream stays up.
    func refuseCommands(_ device: String, _ refuse: Bool) {
        lock.withLock {
            if refuse { refusing.insert(device) } else { refusing.remove(device) }
        }
    }

    /// The device's command lookups are answered `401` while its stream stays up.
    func refuseLookups(_ device: String, _ refuse: Bool) {
        lock.withLock {
            if refuse { refusingLookups.insert(device) } else { refusingLookups.remove(device) }
        }
    }

    /// Runs as botd commits each send, before it answers.
    func onSendCommitted(_ action: (@Sendable () -> Void)?) {
        lock.withLock { committedSend = action }
    }

    /// Runs as botd commits each Draft save that changes the text, before it answers.
    func onSaveCommitted(_ action: (@Sendable () -> Void)?) {
        lock.withLock { committedSave = action }
    }

    /// Sends are recorded and answered `202` until ``commitHeldSends()``.
    func holdSends(_ hold: Bool) {
        lock.withLock { holding = hold }
    }

    func commitHeldSends() {
        lock.withLock {
            for (id, entry) in records.sorted(by: { $0.key < $1.key }) {
                guard case .pending(let body) = entry.record else { continue }
                commitSend(id, body, fingerprint: entry.fingerprint)
            }
        }
    }

    /// A bot message lands: unread for the Account until a read covers it.
    @discardableResult
    func botSays(_ text: String, in threadID: String = "th_2") -> StoredMessage {
        lock.withLock {
            let message = addMessage(threadID: threadID, role: "bot", text: text)
            append(
                [["kind": "message.created", "message": json(message)], ["kind": "unread.updated", "unread": unreadJSON()]],
                commandID: nil)
            return message
        }
    }

    /// Another client (the web, say) saves the Draft.
    func saveElsewhere(_ text: String, in threadID: String = "th_2") {
        lock.withLock {
            let draft = StoredDraft(rev: (drafts[threadID]?.rev ?? 0) + 1, text: text)
            drafts[threadID] = draft
            append([["kind": "draft.updated", "draft": json(draft, threadID)]], commandID: nil)
        }
    }

    // MARK: Inspection

    func draft(_ threadID: String = "th_2") -> StoredDraft? { lock.withLock { drafts[threadID] } }

    func messages(in threadID: String = "th_2") -> [StoredMessage] {
        lock.withLock { messages.filter { $0.threadID == threadID } }
    }

    func marker(_ threadID: String = "th_2") -> UInt64? { lock.withLock { markers[threadID]?.seq } }
    func unread(_ threadID: String = "th_2") -> Int { lock.withLock { unreadCount(threadID) } }
    var sequence: UInt64 { lock.withLock { head } }

    /// The command bodies sent, optionally by device and kind, in order.
    func commands(_ device: String? = nil, kind: String? = nil) -> [[String: Any]] {
        lock.withLock {
            requests.filter { request in
                request.method == "POST" && (device == nil || request.device == device)
                    && (kind == nil || request.body?["kind"] as? String == kind)
            }.compactMap(\.body)
        }
    }

    /// The command IDs looked up, optionally by device.
    func lookups(_ device: String? = nil) -> [String] {
        lock.withLock {
            requests.filter {
                $0.method == "GET" && $0.path.hasPrefix("/api/v1/commands/") && (device == nil || $0.device == device)
            }.map { String($0.path.dropFirst("/api/v1/commands/".count)) }
        }
    }

    func client(for device: String, partition: Partition) throws -> BotClient {
        BotClient(endpoint: try ServerEndpoint(partition.server.origin), transport: Device(botd: self, name: device))
    }

    // MARK: Transport

    struct Device: ClientTransport {
        let botd: FakeBotd
        let name: String

        func send(_ request: HTTPRequest, body: HTTPBody?, baseURL: URL, operationID: String) async throws
            -> (HTTPResponse, HTTPBody?)
        {
            var parsed: [String: Any]?
            if let body {
                let data = try await Data(collecting: body, upTo: 1 << 22)
                parsed = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            }
            return try botd.handle(device: name, request, body: parsed)
        }
    }

    private func handle(device: String, _ request: HTTPRequest, body: [String: Any]?) throws -> (HTTPResponse, HTTPBody?) {
        let path = String((request.path ?? "").prefix { $0 != "?" })
        let method = request.method.rawValue
        var lost = false
        let answer: (HTTPResponse, HTTPBody?) = try lock.withLock {
            requests.append((device, method, path, body))
            if offline.contains(device) { throw TransportFailure() }
            switch (method, path) {
            case ("GET", "/api/v1/snapshot"):
                return Self.response(200, snapshot())
            case ("GET", "/api/v1/events"):
                return openStream(device: device, after: request.headerFields[HTTPField.Name("Last-Event-ID")!])
            case ("POST", "/api/v1/commands"):
                if let count = dropping[device], count > 0 {
                    dropping[device] = count - 1
                    throw TransportFailure()
                }
                if refusing.contains(device) {
                    return Self.response(401, ["code": "unauthorized", "error": "The session ended."])
                }
                let result = command(body ?? [:])
                if let count = losing[device], count > 0 {
                    losing[device] = count - 1
                    lost = true
                }
                return Self.response(result.status, result.body)
            case ("GET", _) where path.hasPrefix("/api/v1/commands/"):
                if refusingLookups.contains(device) {
                    return Self.response(401, ["code": "unauthorized", "error": "The session can't be read."])
                }
                return lookup(String(path.dropFirst("/api/v1/commands/".count)))
            default:
                return Self.response(404, ["code": "not_found", "error": "No such route."])
            }
        }
        if lost {
            if lock.withLock({ disconnecting.remove(device) != nil }) { setOffline(device, true) }
            throw TransportFailure()
        }
        return answer
    }

    // MARK: Commands (lock held)

    private func command(_ body: [String: Any]) -> Answer {
        let id = body["commandId"] as? String ?? ""
        let kind = body["kind"] as? String ?? ""
        let fingerprint = Self.json(body)
        if let stored = records[id] {
            guard stored.fingerprint == fingerprint else {
                return (409, ["code": "command_id_reused", "error": "Another request used this ID.", "commandId": id])
            }
            return answer(id, stored.kind, stored.record)
        }
        let threadID = body["threadId"] as? String ?? ""
        guard threads.contains(threadID) else {
            return (422, ["code": "invalid_target", "error": "No such thread."])
        }
        switch kind {
        case "draft.save":
            let baseRev = UInt64(body["baseRev"] as? String ?? "") ?? 0
            let text = body["text"] as? String ?? ""
            let current = drafts[threadID]
            guard baseRev == current?.rev ?? 0 else { return conflict(id, kind, threadID, fingerprint) }
            if let current, current.text == text {
                return store(id, kind, fingerprint, .committed(seq: head, entity: draftEntity(threadID, current.rev), noop: true))
            }
            let draft = StoredDraft(rev: baseRev + 1, text: text)
            committedSave?()
            drafts[threadID] = draft
            append([["kind": "draft.updated", "draft": json(draft, threadID)]], commandID: id)
            return store(id, kind, fingerprint, .committed(seq: head, entity: draftEntity(threadID, draft.rev), noop: false))
        case "message.send":
            let draftRev = UInt64(body["draftRev"] as? String ?? "") ?? 0
            guard draftRev == drafts[threadID]?.rev ?? 0 else { return conflict(id, kind, threadID, fingerprint) }
            if holding { return store(id, kind, fingerprint, .pending(body)) }
            commitSend(id, body, fingerprint: fingerprint)
            return answer(id, kind, records[id]!.record)
        case "read.advance":
            let seq = UInt64(body["seq"] as? String ?? "") ?? 0
            let messageID = body["messageId"] as? String ?? ""
            guard messages.contains(where: { $0.id == messageID && $0.seq == seq && $0.threadID == threadID }) else {
                return (422, ["code": "invalid_target", "error": "\(messageID) is not at \(seq)."])
            }
            if let marker = markers[threadID], marker.seq >= seq {
                return store(id, kind, fingerprint, .committed(seq: head, entity: nil, noop: true))
            }
            let before = Self.json(unreadJSON())
            markers[threadID] = (seq, messageID)
            var changes: [[String: Any]] = [
                ["kind": "read.advanced", "marker": ["threadId": threadID, "seq": String(seq), "messageId": messageID]]
            ]
            if Self.json(unreadJSON()) != before { changes.append(["kind": "unread.updated", "unread": unreadJSON()]) }
            append(changes, commandID: id)
            return store(id, kind, fingerprint, .committed(seq: head, entity: nil, noop: false))
        default:
            return (400, ["code": "invalid_request", "error": "Unknown kind."])
        }
    }

    /// Commits a send if its revision is still current; otherwise records the conflict.
    private func commitSend(_ id: String, _ body: [String: Any], fingerprint: String) {
        let threadID = body["threadId"] as? String ?? ""
        let draftRev = UInt64(body["draftRev"] as? String ?? "") ?? 0
        guard draftRev == drafts[threadID]?.rev ?? 0 else {
            _ = conflict(id, "message.send", threadID, fingerprint)
            return
        }
        committedSend?()
        let message = addMessage(threadID: threadID, role: "user", text: body["text"] as? String ?? "")
        let draft = StoredDraft(rev: draftRev + 1, text: "", sentRev: draftRev, sentMessage: message.id)
        drafts[threadID] = draft
        append(
            [
                ["kind": "message.created", "message": json(message)],
                ["kind": "draft.updated", "draft": json(draft, threadID)],
            ], commandID: id)
        records[id] = (
            fingerprint, "message.send",
            .committed(seq: head, entity: ["kind": "message", "id": message.id, "rev": "1"], noop: false)
        )
    }

    private func conflict(_ id: String, _ kind: String, _ threadID: String, _ fingerprint: String) -> Answer {
        var rejection: [String: Any] = [
            "code": "revision_conflict", "error": "The Draft changed on another device.", "commandId": id,
            "entity": draftEntity(threadID, drafts[threadID]?.rev ?? 0),
        ]
        if let current = drafts[threadID] { rejection["draft"] = json(current, threadID) }
        return store(id, kind, fingerprint, .rejected(rejection))
    }

    private func store(_ id: String, _ kind: String, _ fingerprint: String, _ record: Record) -> Answer {
        records[id] = (fingerprint, kind, record)
        return answer(id, kind, record)
    }

    private func answer(_ id: String, _ kind: String, _ record: Record) -> Answer {
        switch record {
        case .committed(let seq, let entity, let noop):
            var body: [String: Any] = ["commandId": id, "kind": kind, "state": "committed", "epoch": epoch, "seq": String(seq)]
            if let entity { body["entity"] = entity }
            if noop { body["noop"] = true }
            return (200, body)
        case .pending:
            return (202, ["commandId": id, "kind": kind, "state": "pending"])
        case .rejected(let rejection):
            return (409, rejection)
        }
    }

    private func lookup(_ id: String) -> (HTTPResponse, HTTPBody?) {
        guard let stored = records[id] else { return Self.response(404, ["code": "not_found", "error": "No such command."]) }
        if case .rejected(let rejection) = stored.record {
            return Self.response(200, ["commandId": id, "kind": stored.kind, "state": "rejected", "rejection": rejection])
        }
        return Self.response(200, answer(id, stored.kind, stored.record).body)
    }

    // MARK: State (lock held)

    private func addMessage(threadID: String, role: String, text: String) -> StoredMessage {
        let message = StoredMessage(id: "msg_\(nextMessage)", threadID: threadID, seq: head + 1, role: role, text: text)
        nextMessage += 1
        messages.append(message)
        return message
    }

    /// Commits, and streams the commit to every open stream at once, in order.
    private func append(_ changes: [[String: Any]], commandID: String?) {
        head += 1
        var data: [String: Any] = ["epoch": epoch, "seq": String(head), "prev": String(head - 1), "at": 1, "changes": changes]
        if let commandID { data["commandId"] = commandID }
        log.append((head, data))
        let text = Self.sse(data)
        for stream in streams.values { stream.continuation.yield(Array(text.utf8)[...]) }
    }

    private func unreadCount(_ threadID: String) -> Int {
        let marker = markers[threadID]?.seq ?? 0
        return messages.filter { $0.threadID == threadID && $0.role == "bot" && $0.seq > marker }.count
    }

    private func unreadJSON() -> [String: Any] {
        let counts = threads.map { ($0, unreadCount($0)) }.filter { $0.1 > 0 }
        let total = counts.reduce(0) { $0 + $1.1 }
        return [
            "total": total,
            "threads": counts.map { ["threadId": $0.0, "count": $0.1] as [String: Any] },
            "bots": total > 0 ? [["botId": botID, "count": total] as [String: Any]] : [],
        ]
    }

    private func snapshot() -> [String: Any] {
        [
            "protocolVersion": "1.0",
            "scope": ["serverId": "srv_home", "accountId": account],
            "epoch": epoch, "head": String(head), "cursor": "cur_\(epoch)_\(head)", "generatedAt": 1,
            "capabilities": ["revision": "1", "workflows": []],
            "bots": [["id": botID, "name": "Planner", "rev": "1"]],
            "arrangement": ["rev": "1", "order": [botID], "pins": []],
            "threads": threads.map {
                ["id": $0, "botId": botID, "title": $0, "rev": "1", "shared": false, "createdAt": 1] as [String: Any]
            },
            "messages": messages.map(json),
            "history": [],
            "drafts": drafts.sorted { $0.key < $1.key }.map { json($0.value, $0.key) },
            "readMarkers": markers.sorted { $0.key < $1.key }.map {
                ["threadId": $0.key, "seq": String($0.value.seq), "messageId": $0.value.messageID]
            },
            "unread": unreadJSON(),
            "runs": [], "steps": [], "replies": [], "cards": [],
        ]
    }

    private func json(_ message: StoredMessage) -> [String: Any] {
        var body: [String: Any] = [
            "id": message.id, "threadId": message.threadID, "botId": botID, "seq": String(message.seq), "rev": "1",
            "role": message.role, "state": "final", "text": message.text, "createdAt": 1,
        ]
        if message.role == "user" { body["authorId"] = account }
        return body
    }

    private func json(_ draft: StoredDraft, _ threadID: String) -> [String: Any] {
        var body: [String: Any] = ["threadId": threadID, "rev": String(draft.rev), "text": draft.text, "updatedAt": 1]
        if let rev = draft.sentRev, let message = draft.sentMessage {
            body["sent"] = ["rev": String(rev), "messageId": message]
        }
        return body
    }

    private func draftEntity(_ threadID: String, _ rev: UInt64) -> [String: Any] {
        ["kind": "draft", "id": threadID, "rev": String(rev)]
    }

    // MARK: Streams (lock held)

    private func openStream(device: String, after cursor: String?) -> (HTTPResponse, HTTPBody?) {
        let after = cursor.flatMap { UInt64($0.split(separator: "_").last ?? "") } ?? head
        var text = ""
        for entry in log where entry.seq > after { text += Self.sse(entry.data) }
        text += "event: caught_up\ndata: {\"epoch\":\"\(epoch)\",\"seq\":\"\(head)\"}\n\n"
        let id = UUID()
        let (stream, continuation) = AsyncThrowingStream<HTTPBody.ByteChunk, any Error>.makeStream()
        continuation.yield(Array(text.utf8)[...])
        streams[id] = (device, continuation)
        continuation.onTermination = { [weak self] _ in
            guard let self else { return }
            self.lock.withLock { self.streams[id] = nil }
        }
        var response = HTTPResponse(status: .ok)
        response.headerFields[.contentType] = "text/event-stream"
        return (response, HTTPBody(stream, length: .unknown))
    }

    private static func sse(_ data: [String: Any]) -> String {
        "event: commit\nid: cur_\(data["epoch"] as? String ?? "")_\(data["seq"] as? String ?? "")\ndata: \(json(data))\n\n"
    }

    private static func json(_ value: Any) -> String {
        let data = (try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }

    private static func response(_ status: Int, _ body: [String: Any]) -> (HTTPResponse, HTTPBody?) {
        var response = HTTPResponse(status: .init(code: status))
        response.headerFields[.contentType] = "application/json"
        return (response, HTTPBody(json(body)))
    }
}

extension FakeBotd.StoredDraft {
    init(rev: UInt64, text: String) {
        self.init(rev: rev, text: text, sentRev: nil, sentMessage: nil)
    }
}
