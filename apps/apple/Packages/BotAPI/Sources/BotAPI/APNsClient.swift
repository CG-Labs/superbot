import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import HTTPTypes
import OpenAPIRuntime
import OpenAPIURLSession
import SuperBotProtocol

/// Which Apple app a device token belongs to: botd picks the APNs topic from it (ADR 0370).
public enum APNsPlatform: String, Codable, Sendable, CaseIterable {
    case ios, macos
}

/// An APNs device token as the system hands it over. Never printed: the only way to read it is
/// ``hex``, when it is sent to botd.
public struct APNsDeviceToken: Sendable, Hashable, CustomStringConvertible, CustomDebugStringConvertible,
    CustomReflectable
{
    /// Lowercase hex, 64 to 200 characters, as botd accepts it.
    public let hex: String

    public init?(_ data: Data) {
        self.init(hex: data.map { String(format: "%02x", $0) }.joined())
    }

    public init?(hex: String) {
        let lower = hex.lowercased()
        guard (64...200).contains(lower.utf8.count), lower.utf8.allSatisfy(Self.isHexDigit) else { return nil }
        self.hex = lower
    }

    private static func isHexDigit(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(byte)
    }

    public var description: String { "APNsDeviceToken(redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

/// This session's Apple device, as botd describes it. The token never comes back.
public struct APNsDevice: Codable, Sendable, Equatable {
    public let id: String
    public let platform: APNsPlatform
    public let approvals: Bool
    public let routines: Bool
    public let createdAt: Int64?
    public let updatedAt: Int64?

    public init(
        id: String, platform: APNsPlatform, approvals: Bool = true, routines: Bool = true, createdAt: Int64? = nil,
        updatedAt: Int64? = nil
    ) {
        self.id = id
        self.platform = platform
        self.approvals = approvals
        self.routines = routines
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }
}

/// `GET`, `PUT` and `DELETE /api/v1/push/apns`: whether botd sends through APNs, in which
/// environment, and this session's device.
public struct APNsStatus: Codable, Sendable, Equatable {
    public let available: Bool
    public let environment: String?
    public let device: APNsDevice?

    public init(available: Bool, environment: String? = nil, device: APNsDevice? = nil) {
        self.available = available
        self.environment = environment
        self.device = device
    }
}

/// botd's APNs registration for one session. ``APNsClient`` is the real one; tests substitute fakes.
public protocol APNsRegistrationService: Sendable {
    func status(token: String) async throws(BotAPIError) -> APNsStatus
    /// Registers, or rotates, this session's device token. Alert switches left `nil` keep botd's.
    func register(
        _ device: APNsDeviceToken, platform: APNsPlatform, approvals: Bool?, routines: Bool?, token: String
    ) async throws(BotAPIError) -> APNsStatus
    /// Removes this session's Apple device. Removing one that isn't there succeeds.
    func remove(token: String) async throws(BotAPIError) -> APNsStatus
}

/// `/api/v1/push/apns` (ADR 0370). The route is behind the version gate and sign-in like every
/// v1 route but isn't in the contract yet, so it's spoken by hand here, with the same headers
/// ``BotClient`` sends: this build's exact Protocol Version and the session as a bearer token.
public struct APNsClient: APNsRegistrationService {
    public let endpoint: ServerEndpoint
    public let version: ProtocolVersion
    private let transport: any ClientTransport
    private let clientBuild: String?

    static let path = "/api/v1/push/apns"

    public init(
        endpoint: ServerEndpoint, transport: any ClientTransport, version: ProtocolVersion = .current,
        clientBuild: String? = nil
    ) {
        self.endpoint = endpoint
        self.transport = transport
        self.version = version
        self.clientBuild = clientBuild.flatMap { $0.count <= 128 && ProtocolHeaders.isHeaderSafe($0) ? $0 : nil }
    }

    /// On an ephemeral URLSession: no cookies, no disk cache.
    public static func live(endpoint: ServerEndpoint, clientBuild: String? = nil) -> APNsClient {
        let transport = URLSessionTransport(configuration: .init(session: URLSession(configuration: .ephemeral)))
        return APNsClient(endpoint: endpoint, transport: transport, clientBuild: clientBuild)
    }

    public func status(token: String) async throws(BotAPIError) -> APNsStatus {
        try await exchange(.get, body: nil, token: token)
    }

    public func register(
        _ device: APNsDeviceToken, platform: APNsPlatform, approvals: Bool? = nil, routines: Bool? = nil,
        token: String
    ) async throws(BotAPIError) -> APNsStatus {
        var body: [String: Any] = ["token": device.hex, "platform": platform.rawValue]
        if let approvals { body["approvals"] = approvals }
        if let routines { body["routines"] = routines }
        let data: Data
        do {
            data = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        } catch {
            throw .invalidArgument("the registration body can't be encoded")
        }
        return try await exchange(.put, body: data, token: token)
    }

    public func remove(token: String) async throws(BotAPIError) -> APNsStatus {
        try await exchange(.delete, body: nil, token: token)
    }

    // MARK: Plumbing

    private struct ErrorWire: Decodable {
        let error: String?
    }

    private func exchange(_ method: HTTPRequest.Method, body: Data?, token: String) async throws(BotAPIError)
        -> APNsStatus
    {
        guard !token.isEmpty, ProtocolHeaders.isHeaderSafe(token) else {
            throw .invalidArgument("the session token can't be sent as a header")
        }
        var request = HTTPRequest(method: method, scheme: nil, authority: nil, path: Self.path)
        request.headerFields[.accept] = "application/json"
        request.headerFields[.superBotProtocolVersion] = version.rawValue
        if let clientBuild { request.headerFields[.superBotClientBuild] = clientBuild }
        request.headerFields[.authorization] = "Bearer \(token)"
        if body != nil { request.headerFields[.contentType] = "application/json" }
        let status: Int
        let response: HTTPResponse
        var payload = Data()
        do {
            let (answer, responseBody) = try await transport.send(
                request, body: body.map { HTTPBody($0) }, baseURL: endpoint.baseURL,
                operationID: "apns\(method.rawValue.capitalized)")
            if let responseBody { payload = try await Data(collecting: responseBody, upTo: 1 << 16) }
            status = answer.status.code
            response = answer
        } catch {
            throw BotClient.map(error)
        }
        switch status {
        case 200:
            do {
                return try JSONDecoder().decode(APNsStatus.self, from: payload)
            } catch {
                throw .malformedResponse("APNsStatus: \(error)")
            }
        case 426:
            do {
                let wire = try JSONDecoder().decode(Components.Schemas.UpdateRequired.self, from: payload)
                throw BotAPIError.updateRequired(try UpdateRequired(wire, origin: .response(path: Self.path)))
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
        let text = (try? JSONDecoder().decode(ErrorWire.self, from: data))?.error ?? ""
        switch status {
        case 400, 409: return .invalidRequest(message: text)
        case 401: return .unauthorized(message: text)
        case 403: return .forbidden(message: text)
        case 404: return .notFound(message: text)
        case 429:
            let retry = response.headerFields[.retryAfter].flatMap { Int($0) }
            return .rateLimited(retryAfterSeconds: retry, message: text)
        default: return .unexpectedStatus(status)
        }
    }
}
