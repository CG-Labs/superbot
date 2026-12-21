import Foundation
import HTTPTypes
import OpenAPIRuntime
import OpenAPIURLSession
import SuperBotProtocol

/// What `GET /api/protocol` said, and whether this build may interact with the Server.
public struct ProtocolDiscovery: Equatable, Sendable {
    public let info: ProtocolInfo
    public let serverVersion: ProtocolVersion
    public let compatibility: Compatibility

    /// The protocol's ID for this Server, which opaque notifications name instead of an origin.
    public var serverID: String { info.server.id }
}

/// The answer to a command: a receipt, or a stored rejection. A receipt acknowledges acceptance,
/// not execution: wait for the stream or a snapshot before showing the change.
public enum CommandOutcome: Equatable, Sendable {
    /// `200`: committed, now or by an earlier request with this ID and body.
    case committed(Receipt)
    /// `202`: accepted and still pending. Look it up later by ID.
    case pending(Receipt)
    /// `409`: rejected with a stable reason and the current state.
    case rejected(CommandRejection)
}

/// The answer to a card challenge request (Q8).
public enum ChallengeOutcome: Equatable, Sendable {
    case issued(Challenge)
    /// `409`: the card closed, or the reviewed revision is stale.
    case rejected(CardRejection)
}

/// A typed protocol v1 client for one Server. It speaks only the pinned contract: every
/// `/api/v1/` request carries this build's exact Protocol Version, every body decodes into the
/// generated types, and every documented status maps to a typed answer or ``BotAPIError``.
public struct BotClient: Sendable {
    public typealias SessionToken = @Sendable () async throws -> String?

    public let endpoint: ServerEndpoint
    public let version: ProtocolVersion
    private let client: Client

    /// - Parameters:
    ///   - transport: Sends the HTTP requests. ``live(endpoint:clientBuild:session:)`` uses URLSession.
    ///   - version: The Protocol Version to speak. Only tests change it.
    ///   - clientBuild: Informational, such as `ios/2026.12.20 (431)`. Dropped when it's over 128
    ///     characters or not plain ASCII.
    ///   - session: Reads this partition's session token when a request is sent.
    public init(
        endpoint: ServerEndpoint,
        transport: any ClientTransport,
        version: ProtocolVersion = .current,
        clientBuild: String? = nil,
        session: SessionToken? = nil
    ) {
        self.endpoint = endpoint
        self.version = version
        let build = clientBuild.flatMap { $0.count <= 128 && ProtocolHeaders.isHeaderSafe($0) ? $0 : nil }
        self.client = Client(
            serverURL: endpoint.baseURL,
            transport: transport,
            middlewares: [ProtocolHeaders(version: version, clientBuild: build, session: session)])
    }

    /// A client on URLSession, which streams the event stream as it arrives on Apple platforms.
    public static func live(
        endpoint: ServerEndpoint,
        clientBuild: String? = nil,
        session: SessionToken? = nil
    ) -> BotClient {
        BotClient(endpoint: endpoint, transport: URLSessionTransport(), clientBuild: clientBuild, session: session)
    }

    // MARK: Discovery

    /// `GET /api/protocol`: the Server's exact Protocol Version and how this build compares.
    /// Public and stable, so it works whatever the versions.
    public func discover() async throws(BotAPIError) -> ProtocolDiscovery {
        try await call { client in
            switch try await client.getProtocol(headers: .init(superBotProtocolVersion: version.rawValue)) {
            case .ok(let ok):
                return try discovery(ok.body.json)
            case .undocumented(let status, _):
                throw BotAPIError.unexpectedStatus(status)
            }
        }
    }

    private func discovery(_ info: ProtocolInfo) throws(BotAPIError) -> ProtocolDiscovery {
        guard let server = ProtocolVersion(info.protocolVersion) else {
            throw .malformedResponse("discovery names an invalid protocol version")
        }
        var local = version.compatibility(withServer: server)
        if case .updateRequired(let update) = local {
            local = .updateRequired(
                UpdateRequired(
                    serverVersion: update.serverVersion,
                    clientVersion: update.clientVersion,
                    direction: update.direction,
                    route: update.route,
                    readOnlyFormats: info.readOnlyFormats,
                    origin: .discovery))
        }
        if let verdict = info.compatibility { try Self.check(verdict) }
        guard let verdict = info.compatibility, verdict.clientVersion == version.rawValue else {
            return ProtocolDiscovery(info: info, serverVersion: server, compatibility: local)
        }
        // The Server's verdict on this exact version wins, but a mismatch is never downgraded.
        let direction: UpdateRequired.Direction
        switch verdict.match {
        case .exact:
            return ProtocolDiscovery(info: info, serverVersion: server, compatibility: local)
        case .clientOlder: direction = .clientOlder
        case .clientNewer: direction = .clientNewer
        }
        let update = UpdateRequired(
            serverVersion: server,
            clientVersion: version,
            direction: direction,
            route: verdict.action.map(UpdateRequired.Route.init)
                ?? (direction == .clientOlder ? .updateClient : .contactServerAdmin),
            readOnlyFormats: info.readOnlyFormats,
            origin: .discovery)
        return ProtocolDiscovery(info: info, serverVersion: server, compatibility: .updateRequired(update))
    }

    /// A verdict's action must be the one its match calls for, or the app would send people the
    /// wrong way: an update for a newer client, or no update at all. A match that contradicts the
    /// versions still fails closed on the local comparison.
    private static func check(_ verdict: Components.Schemas.Compatibility) throws(BotAPIError) {
        let action: Components.Schemas.UpdateAction? =
            switch verdict.match {
            case .exact: nil
            case .clientOlder: .updateClient
            case .clientNewer: .contactServerAdmin
            }
        guard verdict.action == action else {
            throw .malformedResponse("compatibility.action doesn't fit \(verdict.match.rawValue)")
        }
    }

    // MARK: Mirror

    /// `GET /api/v1/capabilities`: workflow flags for this Account's cohort (Q20).
    public func capabilities() async throws(BotAPIError) -> Capabilities {
        try await call { client in
            switch try await client.getCapabilities(headers: .init(superBotProtocolVersion: version.rawValue)) {
            case .ok(let ok): return try ok.body.json
            case .unauthorized(let answer): throw BotAPIError.unauthorized(message: try answer.body.json.error)
            case .upgradeRequired(let answer): throw try updateRequired(answer, "/api/v1/capabilities")
            case .undocumented(let status, _): throw BotAPIError.unexpectedStatus(status)
            }
        }
    }

    /// A body of another Protocol Version was never meant for this build: it's refused like a
    /// `426`, so a mismatched client is never partly served (Q21).
    private func refuseOtherVersion(_ raw: String, _ path: String) throws(BotAPIError) {
        guard let server = ProtocolVersion(raw) else { throw .malformedResponse("\(path) names an invalid protocol version") }
        guard case .updateRequired(let update) = version.compatibility(withServer: server) else { return }
        throw .updateRequired(
            UpdateRequired(
                serverVersion: update.serverVersion,
                clientVersion: update.clientVersion,
                direction: update.direction,
                route: update.route,
                origin: .response(path: path)))
    }

    /// `GET /api/v1/snapshot`: one consistent cut with its cursor.
    public func snapshot() async throws(BotAPIError) -> Snapshot {
        try await call { client in
            switch try await client.getSnapshot(headers: .init(superBotProtocolVersion: version.rawValue)) {
            case .ok(let ok):
                let snapshot = try ok.body.json
                try refuseOtherVersion(snapshot.protocolVersion, "/api/v1/snapshot")
                return snapshot
            case .unauthorized(let answer): throw BotAPIError.unauthorized(message: try answer.body.json.error)
            case .upgradeRequired(let answer): throw try updateRequired(answer, "/api/v1/snapshot")
            case .undocumented(let status, _): throw BotAPIError.unexpectedStatus(status)
            }
        }
    }

    /// `GET /api/v1/history`: an older page of one thread, from the cut that issued `token`.
    public func history(token: String) async throws(BotAPIError) -> HistoryPage {
        guard WireFormat.isOpaqueToken(token) else { throw .invalidArgument("not a history token") }
        return try await call { client in
            switch try await client.getHistory(
                query: .init(token: token), headers: .init(superBotProtocolVersion: version.rawValue))
            {
            case .ok(let ok): return try ok.body.json
            case .unauthorized(let answer): throw BotAPIError.unauthorized(message: try answer.body.json.error)
            case .gone(let answer): throw BotAPIError.historyExpired(message: try answer.body.json.error)
            case .upgradeRequired(let answer): throw try updateRequired(answer, "/api/v1/history")
            case .undocumented(let status, _): throw BotAPIError.unexpectedStatus(status)
            }
        }
    }

    /// `GET /api/v1/replies/{id}`: a streaming reply's whole prefix, after a delta hole.
    public func reply(_ replyID: String) async throws(BotAPIError) -> ReplyState {
        guard WireFormat.isID(replyID) else { throw .invalidArgument("not a reply id") }
        return try await call { client in
            switch try await client.getReply(
                path: .init(replyId: replyID), headers: .init(superBotProtocolVersion: version.rawValue))
            {
            case .ok(let ok): return try ok.body.json
            case .unauthorized(let answer): throw BotAPIError.unauthorized(message: try answer.body.json.error)
            case .notFound(let answer): throw BotAPIError.notFound(message: try answer.body.json.error)
            case .upgradeRequired(let answer): throw try updateRequired(answer, "/api/v1/replies")
            case .undocumented(let status, _): throw BotAPIError.unexpectedStatus(status)
            }
        }
    }

    /// `GET /api/v1/events`, resumed strictly after `cursor` with `Last-Event-ID`. The stream
    /// replays, sends `caught_up`, then tails the log.
    public func events(after cursor: String) async throws(BotAPIError) -> EventStream {
        guard WireFormat.isCursor(cursor) else { throw .invalidArgument("not a cursor") }
        return try await call { client in
            switch try await client.getEvents(
                headers: .init(superBotProtocolVersion: version.rawValue, lastEventID: cursor))
            {
            case .ok(let ok):
                switch ok.body {
                case .textEventStream(let body): return EventStream(body: body, lastEventID: cursor)
                }
            case .unauthorized(let answer): throw BotAPIError.unauthorized(message: try answer.body.json.error)
            case .gone(let answer):
                let gone = try answer.body.json
                throw BotAPIError.resnapshotRequired(ResnapshotReason(gone.reason), message: gone.error)
            case .upgradeRequired(let answer): throw try updateRequired(answer, "/api/v1/events")
            case .undocumented(let status, _): throw BotAPIError.unexpectedStatus(status)
            }
        }
    }

    // MARK: Commands

    /// `POST /api/v1/commands`. Persist the command ID before calling and reuse it for every
    /// retry of the same intent. A command naming another Protocol Version is never sent.
    public func send(_ command: Command) async throws(BotAPIError) -> CommandOutcome {
        let (commandID, commandVersion) = command.identity
        guard commandVersion == version.rawValue else {
            throw .invalidArgument("the command names protocol \(commandVersion), not \(version)")
        }
        guard WireFormat.isCommandID(commandID) else { throw .invalidArgument("not a command id") }
        return try await call { client in
            let outcome: CommandOutcome
            switch try await client.postCommand(
                headers: .init(superBotProtocolVersion: version.rawValue), body: .json(command))
            {
            case .ok(let ok): outcome = .committed(try ok.body.json)
            case .accepted(let accepted): outcome = .pending(try accepted.body.json)
            case .conflict(let conflict): outcome = .rejected(try conflict.body.json)
            case .badRequest(let answer): throw BotAPIError.invalidRequest(message: try answer.body.json.error)
            case .unauthorized(let answer): throw BotAPIError.unauthorized(message: try answer.body.json.error)
            case .forbidden(let answer):
                switch try answer.body.json {
                case .BasicError(let error): throw BotAPIError.forbidden(message: error.error)
                case .WorkflowDisabled(let off):
                    throw BotAPIError.workflowDisabled(workflow: off.workflow, revision: off.revision, message: off.error)
                }
            case .unprocessableContent(let answer): throw BotAPIError.invalidTarget(message: try answer.body.json.error)
            case .upgradeRequired(let answer): throw try updateRequired(answer, "/api/v1/commands")
            case .undocumented(let status, _): throw BotAPIError.unexpectedStatus(status)
            }
            try outcome.check(commandID: commandID)
            return outcome
        }
    }

    /// `GET /api/v1/commands/{id}`: the stored receipt or rejection after a lost response.
    /// ``BotAPIError/notFound(message:)`` means botd has no record, so sending is safe.
    public func command(_ commandID: String) async throws(BotAPIError) -> Receipt {
        guard WireFormat.isCommandID(commandID) else { throw .invalidArgument("not a command id") }
        return try await call { client in
            switch try await client.getCommand(
                path: .init(commandId: commandID), headers: .init(superBotProtocolVersion: version.rawValue))
            {
            case .ok(let ok):
                let receipt = try ok.body.json
                guard receipt.commandId == commandID else {
                    throw BotAPIError.malformedResponse("receipt for \(receipt.commandId), not \(commandID)")
                }
                return receipt
            case .unauthorized(let answer): throw BotAPIError.unauthorized(message: try answer.body.json.error)
            case .notFound(let answer): throw BotAPIError.notFound(message: try answer.body.json.error)
            case .upgradeRequired(let answer): throw try updateRequired(answer, "/api/v1/commands")
            case .undocumented(let status, _): throw BotAPIError.unexpectedStatus(status)
            }
        }
    }

    /// `POST /api/v1/cards/{id}/challenges`: a fresh challenge for one reviewed revision. Ask only
    /// while live and unlocked; drop it on lock.
    public func challenge(card cardID: String, _ request: ChallengeRequest) async throws(BotAPIError)
        -> ChallengeOutcome
    {
        guard WireFormat.isID(cardID) else { throw .invalidArgument("not a card id") }
        guard request.protocolVersion == version.rawValue else {
            throw .invalidArgument("the challenge request names protocol \(request.protocolVersion), not \(version)")
        }
        return try await call { client in
            switch try await client.postCardChallenge(
                path: .init(cardId: cardID), headers: .init(superBotProtocolVersion: version.rawValue),
                body: .json(request))
            {
            case .created(let created): return .issued(try created.body.json)
            case .conflict(let conflict): return .rejected(try conflict.body.json)
            case .unauthorized(let answer): throw BotAPIError.unauthorized(message: try answer.body.json.error)
            case .notFound(let answer): throw BotAPIError.notFound(message: try answer.body.json.error)
            case .upgradeRequired(let answer): throw try updateRequired(answer, "/api/v1/cards")
            case .undocumented(let status, _): throw BotAPIError.unexpectedStatus(status)
            }
        }
    }

    // MARK: Plumbing

    private func updateRequired(_ answer: Components.Responses.UpdateRequired, _ path: String) throws -> BotAPIError {
        .updateRequired(try UpdateRequired(answer.body.json, origin: .response(path: path)))
    }

    /// Runs one generated operation and maps whatever it throws into ``BotAPIError``.
    private func call<T>(_ operation: (Client) async throws -> T) async throws(BotAPIError) -> T {
        do {
            return try await operation(client)
        } catch {
            throw Self.map(error)
        }
    }

    static func map(_ error: any Error) -> BotAPIError {
        switch error {
        case let error as BotAPIError:
            return error
        case is CancellationError:
            return .cancelled
        case let error as ClientError:
            if let inner = error.underlyingError as? BotAPIError { return inner }
            if error.underlyingError is CancellationError { return .cancelled }
            if error.response != nil {
                return .malformedResponse("\(error.causeDescription): \(error.underlyingError)")
            }
            return .transport("\(error.causeDescription): \(error.underlyingError)")
        default:
            return .transport(String(describing: error))
        }
    }
}

extension Command {
    /// The command ID and the Protocol Version its body names.
    var identity: (commandID: String, protocolVersion: String) {
        switch self {
        case .draft_save(let command): (command.commandId, command.protocolVersion)
        case .message_send(let command): (command.commandId, command.protocolVersion)
        case .read_advance(let command): (command.commandId, command.protocolVersion)
        case .card_decide(let command): (command.commandId, command.protocolVersion)
        case .bots_arrange(let command): (command.commandId, command.protocolVersion)
        }
    }
}

extension CommandOutcome {
    /// A receipt must answer this command and match its status. Rejections may omit the ID.
    fileprivate func check(commandID: String) throws(BotAPIError) {
        switch self {
        case .committed(let receipt):
            guard receipt.commandId == commandID, receipt.state == .committed else {
                throw .malformedResponse("200 without a committed receipt for \(commandID)")
            }
        case .pending(let receipt):
            guard receipt.commandId == commandID, receipt.state == .pending else {
                throw .malformedResponse("202 without a pending receipt for \(commandID)")
            }
        case .rejected:
            break
        }
    }
}
