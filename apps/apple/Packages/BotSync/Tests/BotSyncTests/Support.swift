import BotAPI
import BotStore
import Foundation
import HTTPTypes
import OpenAPIRuntime
import Testing

struct FixtureError: Error, CustomStringConvertible {
    var description: String
    init(_ description: String) { self.description = description }
}

struct TransportFailure: Error {}

/// The canonical protocol v1 fixtures, read straight from the repository.
enum Fixtures {
    static let directory = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("../../../../../../protocol/v1/fixtures")
        .standardized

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

    static func json(_ value: Any) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)
    }

    /// A fixture's Server and Account as a partition: `srv_home` is `https://srv-home.example`.
    static func partition(server: String, account: String) throws -> Partition {
        let host = server.replacingOccurrences(of: "_", with: "-")
        return Partition(server: try ServerEndpoint("https://\(host).example").id, account: AccountID(rawValue: account))
    }

    static func sse(_ records: [[String: Any]]) throws -> String {
        var text = ""
        for record in records {
            text += "event: \(try #require(record["event"] as? String))\n"
            if let id = record["id"] as? String { text += "id: \(id)\n" }
            text += "data: \(try json(try #require(record["data"])))\n\n"
        }
        return text
    }
}

/// botd as a script: each request must be the next one expected, answered in turn. Once the
/// script runs out, every request is answered `401`, which stops a mirror's run loop.
final class ScriptedBotd: ClientTransport, @unchecked Sendable {
    struct Exchange: Sendable {
        var method: String
        var route: String
        /// The cursor the request must resume after, for streams.
        var cursor: String?
        var answer: @Sendable () async throws -> (HTTPResponse, HTTPBody?)
    }

    struct Sent: Sendable, Equatable {
        var method: String
        var route: String
        var cursor: String?
    }

    private let lock = NSLock()
    private var script: [Exchange]
    private var log: [Sent] = []
    private let label: String

    init(_ script: [Exchange], label: String = "botd") {
        self.script = script
        self.label = label
    }

    var sent: [Sent] { lock.withLock { log } }
    var remaining: Int { lock.withLock { script.count } }

    func send(_ request: HTTPRequest, body: HTTPBody?, baseURL: URL, operationID: String) async throws
        -> (HTTPResponse, HTTPBody?)
    {
        let path = request.path ?? ""
        let route = String(path.prefix { $0 != "?" })
        let cursor = request.headerFields[HTTPField.Name("Last-Event-ID")!]
        let sent = Sent(method: request.method.rawValue, route: route, cursor: cursor)
        let next: Exchange? = lock.withLock {
            log.append(sent)
            return script.isEmpty ? nil : script.removeFirst()
        }
        guard let next else {
            return Self.response(status: 401, json: #"{"code":"unauthorized","error":"signed out"}"#)
        }
        #expect(
            Sent(method: next.method, route: next.route, cursor: next.cursor) == sent,
            "\(label): expected \(next.method) \(next.route) after \(next.cursor ?? "-")")
        return try await next.answer()
    }

    static func response(status: Int, json: String?) -> (HTTPResponse, HTTPBody?) {
        var response = HTTPResponse(status: .init(code: status))
        guard let json else { return (response, nil) }
        response.headerFields[.contentType] = "application/json"
        return (response, HTTPBody(json))
    }

    static func stream(_ text: String, failing error: (any Error)? = nil) -> (HTTPResponse, HTTPBody?) {
        var response = HTTPResponse(status: .ok)
        response.headerFields[.contentType] = "text/event-stream"
        let bytes = Array(text.utf8)
        let chunks = AsyncThrowingStream<HTTPBody.ByteChunk, any Error> { continuation in
            if !bytes.isEmpty { continuation.yield(bytes[...]) }
            continuation.finish(throwing: error)
        }
        return (response, HTTPBody(chunks, length: .unknown))
    }

    /// A stream that sends `text` and then stays open until the task reading it is cancelled.
    static func openStream(_ text: String) -> (HTTPResponse, HTTPBody?) {
        var response = HTTPResponse(status: .ok)
        response.headerFields[.contentType] = "text/event-stream"
        let bytes = Array(text.utf8)
        let chunks = AsyncThrowingStream<HTTPBody.ByteChunk, any Error> { continuation in
            if !bytes.isEmpty { continuation.yield(bytes[...]) }
        }
        return (response, HTTPBody(chunks, length: .unknown))
    }

    /// The sync requests one fixture window makes, in order, with the answers the fixture gives.
    /// A stream carries the window's records up to its next stream or until it goes offline,
    /// when the connection fails after them. Commands and discovery aren't the mirror's.
    static func script(fixture name: String, window: String) throws -> [Exchange] {
        let steps = try #require(try Fixtures.load(name)["steps"] as? [[String: Any]])
        let mine = steps.filter { $0["window"] as? String == window }
        var script: [Exchange] = []
        for (index, step) in mine.enumerated() {
            guard let request = step["request"] as? [String: Any], let response = step["response"] as? [String: Any]
            else { continue }
            let method = try #require(request["method"] as? String)
            let path = try #require(request["path"] as? String)
            let route = String(path.prefix { $0 != "?" })
            guard route == "/api/v1/snapshot" || route == "/api/v1/events" || route.hasPrefix("/api/v1/replies/") else {
                continue
            }
            let status = try #require(response["status"] as? Int)
            let headers = request["headers"] as? [String: String] ?? [:]
            let queryCursor = path.hasPrefix("/api/v1/events?cursor=") ? String(path.dropFirst("/api/v1/events?cursor=".count)) : nil
            let json = try response["body"].map(Fixtures.json)
            if route == "/api/v1/events" && status == 200 {
                var records: [[String: Any]] = []
                var offline = false
                for later in mine[(index + 1)...] {
                    if let local = later["local"] as? String, local == "offline" || local == "sign_out" {
                        offline = true
                        break
                    }
                    if let next = later["request"] as? [String: Any], (next["path"] as? String)?.hasPrefix("/api/v1/events") == true {
                        break
                    }
                    records += later["sse"] as? [[String: Any]] ?? []
                }
                let text = try Fixtures.sse(records)
                let fails = offline
                script.append(
                    Exchange(method: method, route: route, cursor: headers["Last-Event-ID"] ?? queryCursor) {
                        ScriptedBotd.stream(text, failing: fails ? TransportFailure() : nil)
                    })
            } else {
                script.append(
                    Exchange(method: method, route: route, cursor: headers["Last-Event-ID"] ?? queryCursor) {
                        ScriptedBotd.response(status: status, json: json)
                    })
            }
        }
        return script
    }
}

extension BotClient {
    static func scripted(_ botd: ScriptedBotd, partition: Partition) throws -> BotClient {
        BotClient(endpoint: try ServerEndpoint(partition.server.origin), transport: botd)
    }
}

enum Wire {
    static func snapshot(
        server: String = "srv_home", account: String = "acct_ana", epoch: String = "ep_1", head: String = "10",
        cursor: String? = nil
    ) throws -> [String: Any] {
        [
            "protocolVersion": "1.0",
            "scope": ["serverId": server, "accountId": account],
            "epoch": epoch, "head": head, "cursor": cursor ?? "cur_\(epoch)_\(head)", "generatedAt": 1,
            "capabilities": ["revision": "1", "workflows": []],
            "bots": [], "arrangement": ["rev": "1", "order": [], "pins": []],
            "threads": [], "messages": [], "history": [], "drafts": [], "readMarkers": [],
            "unread": ["total": 0, "threads": [], "bots": []],
            "runs": [], "steps": [], "replies": [], "cards": [],
        ]
    }

    static func commit(epoch: String = "ep_1", seq: UInt64, changes: [[String: Any]] = []) -> [String: Any] {
        [
            "event": "commit", "id": "cur_\(epoch)_\(seq)",
            "data": ["epoch": epoch, "seq": String(seq), "prev": String(seq - 1), "at": 1, "changes": changes] as [String: Any],
        ]
    }

    static func caughtUp(epoch: String = "ep_1", seq: UInt64) -> [String: Any] {
        ["event": "caught_up", "data": ["epoch": epoch, "seq": String(seq)]]
    }
}
