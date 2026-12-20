@testable import BotAPI
import Foundation
import HTTPTypes
import OpenAPIRuntime
import Testing

/// A transport that answers from a script and records every request it was sent.
final class ScriptedTransport: ClientTransport, @unchecked Sendable {
    struct Sent: Sendable {
        var request: HTTPRequest
        var body: Data?
        var operationID: String

        func header(_ name: String) -> String? { request.headerFields[HTTPField.Name(name)!] }
        func headers(_ name: String) -> [String] { request.headerFields[values: HTTPField.Name(name)!] }
    }

    typealias Answer = @Sendable (Sent) throws -> (HTTPResponse, HTTPBody?)

    private let lock = NSLock()
    private var answers: [Answer]
    private var log: [Sent] = []

    init(_ answers: [Answer]) { self.answers = answers }

    convenience init(_ answer: @escaping Answer) { self.init([answer]) }

    /// Every request gets the same status and JSON body.
    convenience init(status: Int, json: String, contentType: String = "application/json") {
        self.init { _ in Self.response(status: status, body: json, contentType: contentType) }
    }

    var sent: [Sent] { lock.withLock { log } }

    func send(
        _ request: HTTPRequest, body: HTTPBody?, baseURL: URL, operationID: String
    ) async throws -> (HTTPResponse, HTTPBody?) {
        var data: Data?
        if let body { data = try await Data(collecting: body, upTo: 1 << 20) }
        let sent = Sent(request: request, body: data, operationID: operationID)
        let answer: Answer = lock.withLock {
            log.append(sent)
            return answers.count > 1 ? answers.removeFirst() : answers[0]
        }
        return try answer(sent)
    }

    static func response(status: Int, body: String? = nil, contentType: String = "application/json")
        -> (HTTPResponse, HTTPBody?)
    {
        var response = HTTPResponse(status: .init(code: status))
        guard let body else { return (response, nil) }
        response.headerFields[.contentType] = contentType
        return (response, HTTPBody(body))
    }

    static func stream(_ chunks: [[UInt8]], failing error: (any Error)? = nil) -> (HTTPResponse, HTTPBody?) {
        var response = HTTPResponse(status: .ok)
        response.headerFields[.contentType] = "text/event-stream"
        return (response, chunked(chunks, failing: error))
    }
}

/// A body delivered in exactly these chunks, optionally failing after the last one.
func chunked(_ chunks: [[UInt8]], failing error: (any Error)? = nil) -> HTTPBody {
    let stream = AsyncThrowingStream<HTTPBody.ByteChunk, any Error> { continuation in
        for chunk in chunks { continuation.yield(chunk[...]) }
        continuation.finish(throwing: error)
    }
    return HTTPBody(stream, length: .unknown)
}

struct TransportFailure: Error {}

/// SplitMix64: a tiny deterministic generator, so every split is reproducible from its seed.
struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// How bytes are cut into chunks.
enum Chunking: Sendable, CustomStringConvertible {
    case whole
    case every(Int)
    case random(seed: UInt64, maxSize: Int)

    func split(_ bytes: [UInt8]) -> [[UInt8]] {
        switch self {
        case .whole:
            return bytes.isEmpty ? [] : [bytes]
        case .every(let size):
            return stride(from: 0, to: bytes.count, by: size).map { Array(bytes[$0..<min($0 + size, bytes.count)]) }
        case .random(let seed, let maxSize):
            var generator = SeededGenerator(seed: seed)
            var chunks: [[UInt8]] = []
            var start = 0
            while start < bytes.count {
                let size = Int.random(in: 1...maxSize, using: &generator)
                chunks.append(Array(bytes[start..<min(start + size, bytes.count)]))
                start += size
            }
            return chunks
        }
    }

    var description: String {
        switch self {
        case .whole: "whole"
        case .every(let size): "every \(size)"
        case .random(let seed, let maxSize): "random \(seed) up to \(maxSize)"
        }
    }
}

/// How SSE records are written on the wire. Every style must decode to the same events.
struct WireStyle: Sendable, CustomStringConvertible {
    var lineEnding = "\n"
    /// Pretty-printed JSON, so one record spans many `data:` lines.
    var multilineData = false
    /// A `:` keep-alive before every record and an unknown field inside it.
    var noise = false
    var chunking = Chunking.whole

    var description: String {
        let ending = lineEnding.unicodeScalars.map { $0 == "\r" ? "CR" : "LF" }.joined()
        return "\(ending)\(multilineData ? " multiline" : "")\(noise ? " noise" : "") \(chunking)"
    }

    static let all: [WireStyle] = [
        WireStyle(),
        WireStyle(chunking: .every(1)),
        WireStyle(lineEnding: "\r\n", chunking: .every(1)),
        WireStyle(lineEnding: "\r", multilineData: true, chunking: .every(2)),
        WireStyle(lineEnding: "\r\n", multilineData: true, noise: true, chunking: .random(seed: 7, maxSize: 9)),
        WireStyle(multilineData: true, noise: true, chunking: .random(seed: 42, maxSize: 64)),
    ]

    /// One record as the Server would write it.
    func record(event: String, id: String?, json: Any) throws -> String {
        var options: JSONSerialization.WritingOptions = [.sortedKeys, .withoutEscapingSlashes]
        if multilineData { options.insert(.prettyPrinted) }
        let data = String(decoding: try JSONSerialization.data(withJSONObject: json, options: options), as: UTF8.self)
        var text = noise ? ": keep-alive\(lineEnding)" : ""
        text += "event: \(event)\(lineEnding)"
        if let id { text += "id: \(id)\(lineEnding)" }
        if noise { text += "x-unknown: ignored\(lineEnding)" }
        for line in data.split(separator: "\n", omittingEmptySubsequences: false) {
            text += "data: \(line)\(lineEnding)"
        }
        return text + lineEnding
    }
}

/// The canonical protocol v1 fixtures, read straight from the repository.
enum Fixtures {
    static let directory = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("../../../../../../protocol/v1/fixtures")
        .standardized

    static let names: [String] = list(directory)

    /// The negative traces, as paths under the fixtures directory (`invalid/<name>`).
    static let invalidNames: [String] = list(directory.appendingPathComponent("invalid")).map { "invalid/\($0)" }

    private static func list(_ directory: URL) -> [String] {
        let files = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        return files.filter { $0.hasSuffix(".json") && $0 != "fixture.schema.json" }.sorted()
    }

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
}

/// protocol/v1/conformance.json (ADR 0368): every fixture, and what this runtime must do with each
/// negative trace: refuse it with a message, or replay it clean because one window can't see it.
enum Conformance {
    enum Verdict: Sendable, Equatable {
        case refuses(String)
        case unseen
    }

    private static func manifest() -> [String: Any]? {
        let url = Fixtures.directory.appendingPathComponent("../conformance.json").standardized
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    static let loaded = manifest() != nil

    static let canonical: [String] = ((manifest()?["canonical"] as? [String: Any]) ?? [:]).keys.sorted()

    /// Each negative trace's verdict for Swift, keyed like ``Fixtures/invalidNames``.
    static let invalid: [String: Verdict] = {
        var verdicts: [String: Verdict] = [:]
        for (name, entry) in (manifest()?["invalid"] as? [String: [String: Any]]) ?? [:] {
            if let refuses = (entry["swift"] as? [String: Any])?["refuses"] as? String {
                verdicts["invalid/\(name)"] = .refuses(refuses)
            } else if entry["swift"] as? String == "unseen" {
                verdicts["invalid/\(name)"] = .unseen
            }
        }
        return verdicts
    }()

    /// Notes that this runtime covered a fixture, for the cross-runtime parity check. Only when
    /// `SUPERBOT_CONFORMANCE_DIR` is set, as `protocol/v1/check.sh` and CI do.
    static func report(_ name: String, _ outcome: String) {
        guard let root = ProcessInfo.processInfo.environment["SUPERBOT_CONFORMANCE_DIR"], !root.isEmpty else { return }
        let kind = name.hasPrefix("invalid/") ? "invalid" : "canonical"
        let file = String(name.split(separator: "/").last ?? "")
        let dir = URL(fileURLWithPath: root).appendingPathComponent("swift/\(kind)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? Data(outcome.utf8).write(to: dir.appendingPathComponent(file))
    }
}

/// Issue texts gathered from inside `withKnownIssue`, which may call its matcher concurrently.
final class IssueLog: @unchecked Sendable {
    private let lock = NSLock()
    private let expected: String
    private var texts: [String] = []

    init(expecting expected: String) { self.expected = expected }

    /// Logs `issue` and says whether it is the expected refusal; any other issue still fails.
    func add(_ issue: Issue) -> Bool {
        let text = ([String(describing: issue)] + issue.comments.map(\.rawValue)).joined(separator: " ")
        lock.withLock { texts.append(text) }
        return text.contains(expected)
    }

    var all: [String] { lock.withLock { texts } }
}

struct FixtureError: Error, CustomStringConvertible {
    var description: String
    init(_ description: String) { self.description = description }
}

extension BotClient {
    static func scripted(
        _ transport: ScriptedTransport, version: ProtocolVersion = .current, clientBuild: String? = nil,
        session: SessionToken? = nil
    ) throws -> BotClient {
        BotClient(
            endpoint: try ServerEndpoint("https://bots.example.com"), transport: transport, version: version,
            clientBuild: clientBuild, session: session)
    }
}

/// Collects a stream's events, and the error that ended it, if any.
func drain(_ stream: EventStream) async -> (events: [StreamEvent], error: BotAPIError?) {
    var events: [StreamEvent] = []
    do {
        for try await event in stream { events.append(event) }
        return (events, nil)
    } catch let error as BotAPIError {
        return (events, error)
    } catch {
        return (events, .transport("unexpected \(error)"))
    }
}

/// Bytes of a string, so tests can cut UTF-8 anywhere.
func bytes(_ text: String) -> [UInt8] { Array(text.utf8) }
