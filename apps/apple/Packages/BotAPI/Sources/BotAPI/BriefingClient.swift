import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import HTTPTypes
import OpenAPIRuntime
import OpenAPIURLSession
import SuperBotProtocol

/// The reader's Microsoft 365 connection, as botd describes it. Never a token.
public struct BriefingSourceAccount: Codable, Sendable, Equatable {
    public let id: String
    public let tenant: String
    public let username: String?
    public let scopes: [String]
    public let connectedAt: Int64
    public let refreshedAt: Int64?

    public init(
        id: String, tenant: String, username: String? = nil, scopes: [String] = ["Mail.Read"], connectedAt: Int64,
        refreshedAt: Int64? = nil
    ) {
        self.id = id
        self.tenant = tenant
        self.username = username
        self.scopes = scopes
        self.connectedAt = connectedAt
        self.refreshedAt = refreshedAt
    }
}

/// One source a Daily Briefing can read (`GET /api/sources`). Phase 1 has one: the reader's
/// own Microsoft 365 inbox.
public struct BriefingSource: Codable, Sendable, Equatable {
    public let provider: String
    public let name: String
    /// Whether this Server has the source set up at all.
    public let available: Bool
    public let workflow: String
    public let requestedScopes: [String]
    public let account: BriefingSourceAccount?

    public init(
        provider: String = BriefingClient.provider, name: String = "Microsoft 365 inbox", available: Bool,
        workflow: String = BriefingClient.workflow, requestedScopes: [String] = ["openid", "profile", "offline_access", "Mail.Read"],
        account: BriefingSourceAccount? = nil
    ) {
        self.provider = provider
        self.name = name
        self.available = available
        self.workflow = workflow
        self.requestedScopes = requestedScopes
        self.account = account
    }
}

/// A one-use consent link (`POST /api/sources/m365/connect`), separate from signing in.
public struct SourceConsent: Codable, Sendable, Equatable {
    public let authorizeUrl: String
    /// Unix milliseconds.
    public let expiresAt: Int64

    public init(authorizeUrl: String, expiresAt: Int64) {
        self.authorizeUrl = authorizeUrl
        self.expiresAt = expiresAt
    }
}

/// `[from, to)` in unix milliseconds.
public struct BriefingWindow: Codable, Sendable, Equatable {
    public let from: Int64
    public let to: Int64

    public init(from: Int64, to: Int64) {
        self.from = from
        self.to = to
    }
}

/// The next occurrence a Routine will make.
public struct BriefingNextOccurrence: Codable, Sendable, Equatable {
    public let localDate: String
    public let dueAt: Int64
    public let window: BriefingWindow

    public init(localDate: String, dueAt: Int64, window: BriefingWindow) {
        self.localDate = localDate
        self.dueAt = dueAt
        self.window = window
    }
}

/// The reader's daily Routine (ADR 0384): a local time in an IANA zone.
public struct BriefingRoutine: Codable, Sendable, Equatable {
    public let id: String
    /// `HH:MM`, 24-hour.
    public let time: String
    public let timezone: String
    public let paused: Bool
    public let pausedAt: Int64?
    public let revision: Int64
    public let createdAt: Int64
    public let updatedAt: Int64
    public let next: BriefingNextOccurrence?

    public init(
        id: String, time: String, timezone: String, paused: Bool = false, pausedAt: Int64? = nil, revision: Int64 = 1,
        createdAt: Int64 = 0, updatedAt: Int64 = 0, next: BriefingNextOccurrence? = nil
    ) {
        self.id = id
        self.time = time
        self.timezone = timezone
        self.paused = paused
        self.pausedAt = pausedAt
        self.revision = revision
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.next = next
    }
}

/// Where one occurrence stands. A state this build doesn't know is ``unknown``.
public enum BriefingOccurrenceState: String, Codable, Sendable, Equatable, CaseIterable {
    case scheduled
    case running
    case succeeded
    case retryScheduled = "retry_scheduled"
    case failed
    case skipped
    case unknown

    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Self(rawValue: raw) ?? .unknown
    }
}

/// One local date's briefing attempt.
public struct BriefingOccurrence: Codable, Sendable, Equatable {
    public let id: String
    public let localDate: String
    public let timezone: String
    public let dueAt: Int64
    public let window: BriefingWindow
    public let state: BriefingOccurrenceState
    public let attempts: Int
    public let nextAttemptAt: Int64?
    /// botd's reason code, such as `paused` or `source_not_connected`.
    public let reason: String?
    public let finishedAt: Int64?

    public init(
        id: String, localDate: String, timezone: String, dueAt: Int64, window: BriefingWindow,
        state: BriefingOccurrenceState, attempts: Int = 1, nextAttemptAt: Int64? = nil, reason: String? = nil,
        finishedAt: Int64? = nil
    ) {
        self.id = id
        self.localDate = localDate
        self.timezone = timezone
        self.dueAt = dueAt
        self.window = window
        self.state = state
        self.attempts = attempts
        self.nextAttemptAt = nextAttemptAt
        self.reason = reason
        self.finishedAt = finishedAt
    }
}

/// `GET /api/briefing/routine`, and the answer to every change: the Routine (or none), and the
/// last 14 occurrences, newest first.
public struct BriefingRoutineStatus: Codable, Sendable, Equatable {
    public let workflow: String
    public let routine: BriefingRoutine?
    public let occurrences: [BriefingOccurrence]
    /// Set on a change: whether it changed anything.
    public let changed: Bool?

    public init(
        workflow: String = BriefingClient.workflow, routine: BriefingRoutine?, occurrences: [BriefingOccurrence] = [],
        changed: Bool? = nil
    ) {
        self.workflow = workflow
        self.routine = routine
        self.occurrences = occurrences
        self.changed = changed
    }
}

/// Whether a citation's original can be opened.
public enum CitationAvailability: String, Codable, Sendable, Equatable {
    case available, unavailable
}

/// `GET /api/sources/m365/messages/{ref}`, reduced to what navigation needs: the exact link, or
/// none when the original is gone. Subject, sender and preview stay on botd.
public struct SourceMessageLink: Codable, Sendable, Equatable {
    public let ref: String
    public let state: CitationAvailability
    public let link: String?

    public init(ref: String, state: CitationAvailability, link: String?) {
        self.ref = ref
        self.state = state
        self.link = link
    }
}

/// botd's Daily Briefing routes for one session. ``BriefingClient`` is the real one; tests
/// substitute fakes.
public protocol BriefingService: Sendable {
    func sources(token: String) async throws(BotAPIError) -> [BriefingSource]
    func connect(token: String) async throws(BotAPIError) -> SourceConsent
    /// Whether an inbox was connected and is now disconnected.
    func disconnect(token: String) async throws(BotAPIError) -> Bool
    func routine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus
    func setRoutine(time: String, timezone: String, token: String) async throws(BotAPIError) -> BriefingRoutineStatus
    func pauseRoutine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus
    func resumeRoutine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus
    /// Whether a Routine was removed.
    func removeRoutine(token: String) async throws(BotAPIError) -> Bool
    func resolve(_ reference: String, token: String) async throws(BotAPIError) -> SourceMessageLink
}

/// The Daily Briefing's source and Routine routes (ADR 0374, ADR 0384): outside `/api/v1/` and
/// the contract, so spoken by hand here, with the session as a bearer token and the client build.
/// They aren't behind the version gate; the app keeps its own Q21 rule on top (ADR 0391).
public struct BriefingClient: BriefingService {
    public static let provider = "m365"
    public static let workflow = "daily_briefing_v1"

    public let endpoint: ServerEndpoint
    private let transport: any ClientTransport
    private let clientBuild: String?

    public init(endpoint: ServerEndpoint, transport: any ClientTransport, clientBuild: String? = nil) {
        self.endpoint = endpoint
        self.transport = transport
        self.clientBuild = clientBuild.flatMap { $0.count <= 128 && ProtocolHeaders.isHeaderSafe($0) ? $0 : nil }
    }

    /// On an ephemeral URLSession: no cookies, no disk cache.
    public static func live(endpoint: ServerEndpoint, clientBuild: String? = nil) -> BriefingClient {
        let transport = URLSessionTransport(configuration: .init(session: URLSession(configuration: .ephemeral)))
        return BriefingClient(endpoint: endpoint, transport: transport, clientBuild: clientBuild)
    }

    /// `HH:MM`, 24-hour, as botd accepts it.
    public static func isRoutineTime(_ time: String) -> Bool {
        let bytes = Array(time.utf8)
        guard bytes.count == 5, bytes[2] == UInt8(ascii: ":") else { return false }
        let digits = [bytes[0], bytes[1], bytes[3], bytes[4]]
        guard digits.allSatisfy({ (0x30...0x39).contains($0) }) else { return false }
        let hour = Int(digits[0] - 0x30) * 10 + Int(digits[1] - 0x30)
        let minute = Int(digits[2] - 0x30) * 10 + Int(digits[3] - 0x30)
        return hour < 24 && minute < 60
    }

    /// The shape of an IANA zone name (`Europe/Zurich`, `UTC`); botd checks it's a real one.
    public static func isZoneName(_ zone: String) -> Bool {
        let bytes = zone.utf8
        guard (1...64).contains(bytes.count), let first = bytes.first, first != UInt8(ascii: "/"),
            bytes.last != UInt8(ascii: "/"), !zone.contains("..")
        else { return false }
        let allowed = Set("/_+-".utf8)
        return bytes.allSatisfy {
            (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || allowed.contains($0)
        }
    }

    public func sources(token: String) async throws(BotAPIError) -> [BriefingSource] {
        struct Wire: Decodable { let sources: [BriefingSource] }
        let wire: Wire = try await exchange(.get, "/api/sources", token: token)
        return wire.sources
    }

    public func connect(token: String) async throws(BotAPIError) -> SourceConsent {
        try await exchange(.post, "/api/sources/m365/connect", token: token)
    }

    public func disconnect(token: String) async throws(BotAPIError) -> Bool {
        struct Wire: Decodable { let disconnected: Bool }
        let wire: Wire = try await exchange(.delete, "/api/sources/m365", token: token)
        return wire.disconnected
    }

    public func routine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus {
        try await exchange(.get, "/api/briefing/routine", token: token)
    }

    public func setRoutine(time: String, timezone: String, token: String) async throws(BotAPIError)
        -> BriefingRoutineStatus
    {
        guard Self.isRoutineTime(time) else { throw .invalidArgument("the time must be HH:MM, 24-hour") }
        guard Self.isZoneName(timezone) else { throw .invalidArgument("the time zone isn't an IANA zone name") }
        let body: Data
        do {
            body = try JSONSerialization.data(withJSONObject: ["time": time, "timezone": timezone], options: [.sortedKeys])
        } catch {
            throw .invalidArgument("the Routine can't be encoded")
        }
        return try await exchange(.put, "/api/briefing/routine", body: body, token: token)
    }

    public func pauseRoutine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus {
        try await exchange(.post, "/api/briefing/routine/pause", token: token)
    }

    public func resumeRoutine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus {
        try await exchange(.post, "/api/briefing/routine/resume", token: token)
    }

    public func removeRoutine(token: String) async throws(BotAPIError) -> Bool {
        struct Wire: Decodable { let removed: Bool }
        let wire: Wire = try await exchange(.delete, "/api/briefing/routine", token: token)
        return wire.removed
    }

    public func resolve(_ reference: String, token: String) async throws(BotAPIError) -> SourceMessageLink {
        guard WireFormat.isOpaqueToken(reference) else { throw .invalidArgument("the source reference isn't a token") }
        let answer: SourceMessageLink = try await exchange(.get, "/api/sources/m365/messages/\(reference)", token: token)
        guard answer.ref == reference else { throw .malformedResponse("SourceMessageLink names another reference") }
        return answer
    }

    // MARK: Plumbing

    private struct ErrorWire: Decodable {
        let code: String?
        let error: String?
        let workflow: String?
        let revision: String?
    }

    private func exchange<Answer: Decodable>(
        _ method: HTTPRequest.Method, _ path: String, body: Data? = nil, token: String
    ) async throws(BotAPIError) -> Answer {
        guard !token.isEmpty, ProtocolHeaders.isHeaderSafe(token) else {
            throw .invalidArgument("the session token can't be sent as a header")
        }
        var request = HTTPRequest(method: method, scheme: nil, authority: nil, path: path)
        request.headerFields[.accept] = "application/json"
        if let clientBuild { request.headerFields[.superBotClientBuild] = clientBuild }
        request.headerFields[.authorization] = "Bearer \(token)"
        if body != nil { request.headerFields[.contentType] = "application/json" }
        let response: HTTPResponse
        var payload = Data()
        do {
            let (answer, responseBody) = try await transport.send(
                request, body: body.map { HTTPBody($0) }, baseURL: endpoint.baseURL,
                operationID: "briefing\(method.rawValue.capitalized)")
            if let responseBody { payload = try await Data(collecting: responseBody, upTo: 1 << 20) }
            response = answer
        } catch {
            throw BotClient.map(error)
        }
        let status = response.status.code
        switch status {
        case 200:
            do {
                return try JSONDecoder().decode(Answer.self, from: payload)
            } catch {
                throw .malformedResponse("\(Answer.self): \(error)")
            }
        case 426:
            do {
                let wire = try JSONDecoder().decode(Components.Schemas.UpdateRequired.self, from: payload)
                throw BotAPIError.updateRequired(try UpdateRequired(wire, origin: .response(path: path)))
            } catch let error as BotAPIError {
                throw error
            } catch {
                throw .malformedResponse("UpdateRequired: \(error)")
            }
        default:
            throw failure(status, response, payload)
        }
    }

    private func failure(_ status: Int, _ response: HTTPResponse, _ data: Data) -> BotAPIError {
        let wire = try? JSONDecoder().decode(ErrorWire.self, from: data)
        let text = wire?.error ?? ""
        let retry = response.headerFields[.retryAfter].flatMap { Int($0) }
        if let code = wire?.code, let problem = SourceProblem(rawValue: code), [404, 409, 502, 503].contains(status) {
            return .source(problem, retryAfterSeconds: retry, message: text)
        }
        switch status {
        case 400: return .invalidRequest(message: text)
        case 401: return .unauthorized(message: text)
        case 403:
            if wire?.code == "workflow_disabled", let workflow = wire?.workflow, let revision = wire?.revision,
                ProtocolCounter.value(revision) != nil
            {
                return .workflowDisabled(workflow: workflow, revision: revision, message: text)
            }
            return .forbidden(message: text)
        case 404: return .notFound(message: text)
        case 409: return .invalidRequest(message: text)
        case 429: return .rateLimited(retryAfterSeconds: retry, message: text)
        default: return .unexpectedStatus(status)
        }
    }
}
