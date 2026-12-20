import Foundation
import HTTPTypes
import OpenAPIRuntime

extension HTTPField.Name {
    static let superBotProtocolVersion = HTTPField.Name("SuperBot-Protocol-Version")!
    static let superBotClientBuild = HTTPField.Name("SuperBot-Client-Build")!
}

/// Stamps every protocol request on its way out, whatever the operation set: exactly one
/// `SuperBot-Protocol-Version` with this build's version on `/api/v1/` and on discovery, the
/// client build when known, and the session as a bearer token on `/api/v1/` only. Discovery is
/// public, so it never carries the session.
struct ProtocolHeaders: ClientMiddleware {
    typealias SessionToken = @Sendable () async throws -> String?

    let version: ProtocolVersion
    let clientBuild: String?
    let session: SessionToken?

    static let versionedPrefix = "/api/v1/"
    static let discoveryPath = "/api/protocol"

    func intercept(
        _ request: HTTPRequest,
        body: HTTPBody?,
        baseURL: URL,
        operationID: String,
        next: @Sendable (HTTPRequest, HTTPBody?, URL) async throws -> (HTTPResponse, HTTPBody?)
    ) async throws -> (HTTPResponse, HTTPBody?) {
        var request = request
        let path = request.path ?? ""
        let versioned = path.hasPrefix(Self.versionedPrefix)
        let discovery = path == Self.discoveryPath || path.hasPrefix(Self.discoveryPath + "?")
        if versioned || discovery {
            request.headerFields[.superBotProtocolVersion] = version.rawValue
        }
        if let clientBuild {
            request.headerFields[.superBotClientBuild] = clientBuild
        } else {
            request.headerFields[.superBotClientBuild] = nil
        }
        request.headerFields[.authorization] = nil
        if versioned, let token = try await session?(), !token.isEmpty {
            guard Self.isHeaderSafe(token) else {
                throw BotAPIError.invalidArgument("the session token can't be sent as a header")
            }
            request.headerFields[.authorization] = "Bearer \(token)"
        }
        return try await next(request, body, baseURL)
    }

    /// Visible ASCII only, so a value can never end a header line or add another.
    static func isHeaderSafe(_ value: String) -> Bool {
        value.utf8.allSatisfy { (0x20...0x7E).contains($0) }
    }
}
