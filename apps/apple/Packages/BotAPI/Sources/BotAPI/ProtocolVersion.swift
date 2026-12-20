import SuperBotProtocol

/// A Protocol Version, such as `1.0`. Client and Server must match it exactly (Q21): equal
/// strings, with no best-effort fallback. Ordering only says which side is behind.
public struct ProtocolVersion: Hashable, Sendable, Codable, Comparable, CustomStringConvertible {
    public let major: Int
    public let minor: Int

    /// Parses `major.minor` as the contract spells it: no leading zeros, at most four digits each.
    public init?(_ string: String) {
        let parts = string.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2, let major = Self.component(parts[0]), let minor = Self.component(parts[1]) else {
            return nil
        }
        self.major = major
        self.minor = minor
    }

    public init(major: Int, minor: Int) {
        precondition((0...9999).contains(major) && (0...9999).contains(minor), "protocol versions have 1 to 4 digits")
        self.major = major
        self.minor = minor
    }

    /// The version this build speaks: the pinned contract's `info.version`.
    public static let current: ProtocolVersion = {
        guard let version = ProtocolVersion(superBotProtocolVersion) else {
            preconditionFailure("SuperBotProtocol's version \(superBotProtocolVersion) is not major.minor")
        }
        return version
    }()

    public var rawValue: String { "\(major).\(minor)" }
    public var description: String { rawValue }

    public static func < (lhs: ProtocolVersion, rhs: ProtocolVersion) -> Bool {
        (lhs.major, lhs.minor) < (rhs.major, rhs.minor)
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        let string = try container.decode(String.self)
        guard let version = ProtocolVersion(string) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Not a protocol version: \(string)")
        }
        self = version
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    private static func component(_ text: Substring) -> Int? {
        guard (1...4).contains(text.count), text.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        guard text == "0" || text.first != "0" else { return nil }
        return Int(text)
    }
}

public enum Compatibility: Equatable, Sendable {
    case compatible
    case updateRequired(UpdateRequired)
}

extension ProtocolVersion {
    /// Whether this client may interact with a Server speaking `server`, when the Server gave no
    /// verdict of its own. Anything but an exact match blocks interaction.
    public func compatibility(withServer server: ProtocolVersion) -> Compatibility {
        if server == self { return .compatible }
        let older = self < server
        return .updateRequired(
            UpdateRequired(
                serverVersion: server,
                clientVersion: self,
                direction: older ? .clientOlder : .clientNewer,
                route: older ? .updateClient : .contactServerAdmin,
                origin: .discovery))
    }
}
