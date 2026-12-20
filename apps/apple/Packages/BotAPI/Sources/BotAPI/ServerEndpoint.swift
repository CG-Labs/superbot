import Foundation

/// A Server is identified by its origin (scheme, host and port), the same boundary browsers use.
/// Servers don't trust each other, so nothing is shared between two origins.
public struct ServerID: Hashable, Sendable, Codable, CustomStringConvertible {
    /// The normalised origin, such as `https://bots.example.com` or `http://localhost:8080`.
    public let origin: String

    public var description: String { origin }
}

public enum ServerEndpointError: Error, Equatable, Sendable {
    case notAURL
    /// Only `https`, or `http` to this device (loopback), so sessions never cross a network in clear text.
    case insecureScheme(String)
    case missingHost
    case credentialsInURL
    /// The app talks to a Server's origin; paths, queries and fragments would blur which Server it is.
    case unexpectedPath
}

public struct ServerEndpoint: Hashable, Sendable, Codable {
    public let id: ServerID
    public let baseURL: URL

    public init(_ string: String) throws(ServerEndpointError) {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parts = URLComponents(string: trimmed), let rawScheme = parts.scheme else {
            throw .notAURL
        }
        let scheme = rawScheme.lowercased()
        guard let rawHost = parts.host, !rawHost.isEmpty else { throw .missingHost }
        let host = rawHost.lowercased()
        guard parts.user == nil, parts.password == nil else { throw .credentialsInURL }
        guard parts.path.isEmpty || parts.path == "/", parts.query == nil, parts.fragment == nil else {
            throw .unexpectedPath
        }
        switch scheme {
        case "https":
            break
        case "http" where Self.isLoopback(host):
            break
        default:
            throw .insecureScheme(scheme)
        }

        let defaultPort = scheme == "https" ? 443 : 80
        let port = parts.port.flatMap { $0 == defaultPort ? nil : $0 }
        let hostPart = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        let origin = "\(scheme)://\(hostPart)" + (port.map { ":\($0)" } ?? "")
        guard let url = URL(string: origin) else { throw .notAURL }
        self.id = ServerID(origin: origin)
        self.baseURL = url
    }

    /// Saved endpoints are checked again when read back, so a tampered file can't add an insecure Server.
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        do {
            try self.init(try container.decode(String.self))
        } catch let error as ServerEndpointError {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid Server URL: \(error)")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(id.origin)
    }

    private static func isLoopback(_ host: String) -> Bool {
        let bare = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if bare == "localhost" || bare == "::1" { return true }
        let octets = bare.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4,
            octets.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isASCII) && UInt8($0) != nil })
        else { return false }
        return octets[0] == "127"
    }
}
