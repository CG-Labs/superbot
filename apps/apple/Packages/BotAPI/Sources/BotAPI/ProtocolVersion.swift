/// The shared client protocol's version. Clients and botd must match exactly; there is no
/// best-effort fallback. The real number and handshake arrive with `protocol/v1/` (R1, R2, A2).
public struct ProtocolVersion: Hashable, Sendable, Codable, Comparable, CustomStringConvertible {
    public let revision: Int

    public init(revision: Int) {
        self.revision = revision
    }

    /// The version this build speaks. Zero means the pre-contract scaffold, which no Server accepts.
    public static let current = ProtocolVersion(revision: 0)

    public static func < (lhs: ProtocolVersion, rhs: ProtocolVersion) -> Bool {
        lhs.revision < rhs.revision
    }

    public var description: String { "v\(revision)" }
}

public enum Compatibility: Equatable, Sendable {
    case compatible
    case updateRequired(UpdateRequired)
}

public struct UpdateRequired: Equatable, Sendable {
    public enum Remedy: Equatable, Sendable {
        /// The Server is newer: update this app.
        case updateApp
        /// The app is newer: ask the Server's administrator to update it.
        case updateServer
    }

    public let required: ProtocolVersion
    public let client: ProtocolVersion
    public let remedy: Remedy

    public init(required: ProtocolVersion, client: ProtocolVersion, remedy: Remedy) {
        self.required = required
        self.client = client
        self.remedy = remedy
    }
}

extension ProtocolVersion {
    /// Whether this client may interact with a Server speaking `server`. Anything but an exact
    /// match blocks interaction and says which side needs updating.
    public func compatibility(withServer server: ProtocolVersion) -> Compatibility {
        if server == self { return .compatible }
        return .updateRequired(
            UpdateRequired(required: server, client: self, remedy: server > self ? .updateApp : .updateServer)
        )
    }
}
