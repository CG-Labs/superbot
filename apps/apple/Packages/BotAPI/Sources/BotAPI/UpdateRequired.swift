import SuperBotProtocol

/// The Server and this build speak different Protocol Versions (Q21). Interaction on that Server
/// stops: only safe reading, sign-out and the update remain. Other Servers are unaffected.
public struct UpdateRequired: Equatable, Sendable {
    public enum Direction: String, Equatable, Sendable {
        case clientOlder = "client_older"
        case clientNewer = "client_newer"
        /// The request carried no version. Missing negotiation fails closed.
        case missing
    }

    /// Who has to act: the Server's `action`. The Server never sends an installer link, so the
    /// app resolves ``updateClient`` through its own trusted channel (App Store, TestFlight or
    /// the signed updater).
    public enum Route: String, Equatable, Sendable {
        case updateClient = "update_client"
        case contactServerAdmin = "contact_server_admin"
    }

    /// Where the mismatch was found.
    public enum Origin: Equatable, Sendable {
        /// `GET /api/protocol` named a different version.
        case discovery
        /// A `426 update_required` answer to this request path.
        case response(path: String)
        /// An `update_required` record ended the event stream.
        case stream
    }

    public let serverVersion: ProtocolVersion
    /// Absent when the request carried no version.
    public let clientVersion: ProtocolVersion?
    public let direction: Direction
    public let route: Route
    /// The Server's human-readable explanation, when it sent one. Never branch on it.
    public let message: String?
    /// Read-only projections the Server still offers a mismatched client. Empty means none.
    public let readOnlyFormats: [String]
    public let origin: Origin

    public init(
        serverVersion: ProtocolVersion,
        clientVersion: ProtocolVersion?,
        direction: Direction,
        route: Route,
        message: String? = nil,
        readOnlyFormats: [String] = [],
        origin: Origin
    ) {
        self.serverVersion = serverVersion
        self.clientVersion = clientVersion
        self.direction = direction
        self.route = route
        self.message = message
        self.readOnlyFormats = readOnlyFormats
        self.origin = origin
    }

    /// From a `426` body or an `update_required` stream record.
    init(_ wire: Components.Schemas.UpdateRequired, origin: Origin) throws(BotAPIError) {
        guard let server = ProtocolVersion(wire.serverVersion) else {
            throw .malformedResponse("update_required names an invalid server version")
        }
        var client: ProtocolVersion?
        if let raw = wire.clientVersion {
            guard let parsed = ProtocolVersion(raw) else {
                throw .malformedResponse("update_required names an invalid client version")
            }
            client = parsed
        }
        self.init(
            serverVersion: server,
            clientVersion: client,
            direction: Direction(wire.direction),
            route: Route(wire.action),
            message: wire.error,
            readOnlyFormats: wire.readOnlyFormats,
            origin: origin)
    }
}

extension UpdateRequired.Direction {
    init(_ wire: Components.Schemas.UpdateRequired.DirectionPayload) {
        switch wire {
        case .clientOlder: self = .clientOlder
        case .clientNewer: self = .clientNewer
        case .missing: self = .missing
        }
    }
}

extension UpdateRequired.Route {
    init(_ wire: Components.Schemas.UpdateAction) {
        switch wire {
        case .updateClient: self = .updateClient
        case .contactServerAdmin: self = .contactServerAdmin
        }
    }
}
