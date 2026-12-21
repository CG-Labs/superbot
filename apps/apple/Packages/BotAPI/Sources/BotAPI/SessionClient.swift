import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import HTTPTypes
import OpenAPIRuntime
import OpenAPIURLSession

/// The Window Client kinds botd's session exchange knows (ADR 0367). The Apple apps are `ios`
/// (iPhone and iPad) and `macos`; each may only use a custom scheme or a universal link.
public enum WindowClientKind: String, Codable, Sendable, CaseIterable {
    case ios, macos, windows, web
}

/// The body of `POST /api/auth/session/exchange`: the one-use code and everything it was issued for.
public struct SessionExchangeRequest: Sendable, Equatable, CustomStringConvertible {
    public var code: String
    public var codeVerifier: String
    public var redirectURI: String
    public var state: String
    public var client: WindowClientKind
    public var label: String?

    public init(
        code: String, codeVerifier: String, redirectURI: String, state: String, client: WindowClientKind,
        label: String? = nil
    ) {
        self.code = code
        self.codeVerifier = codeVerifier
        self.redirectURI = redirectURI
        self.state = state
        self.client = client
        self.label = label
    }

    public var description: String { "SessionExchangeRequest(client: \(client.rawValue), redacted)" }
}

/// Who signed in, as botd names them.
public struct SessionUser: Codable, Sendable, Equatable {
    public let id: String
    public let email: String?
    public let name: String?

    public init(id: String, email: String? = nil, name: String? = nil) {
        self.id = id
        self.email = email
        self.name = name
    }
}

/// The session botd issued. Times are Unix milliseconds.
public struct SessionSummary: Codable, Sendable, Equatable {
    public let id: String
    public let kind: String?
    public let endsAt: Int64?

    public init(id: String, kind: String? = nil, endsAt: Int64? = nil) {
        self.id = id
        self.kind = kind
        self.endsAt = endsAt
    }
}

/// A successful exchange: who, which session, and the bearer token. Never printed.
public struct SessionGrant: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible,
    CustomReflectable
{
    public let user: SessionUser
    public let session: SessionSummary
    public let client: WindowClientKind
    private let token: String

    public init(user: SessionUser, session: SessionSummary, client: WindowClientKind, token: String) {
        self.user = user
        self.session = session
        self.client = client
        self.token = token
    }

    public func revealToken() -> String { token }

    public var description: String { "SessionGrant(user: \(user.id), session: \(session.id), redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["user": user.id, "session": session.id]) }
}

/// `GET /api/auth/session`: the session a token names.
public struct SessionInfo: Sendable, Equatable {
    public let user: SessionUser
    public let session: SessionSummary
}

/// How `DELETE /api/auth/session` went.
public enum SessionEnd: Sendable, Equatable {
    /// botd revoked it. `identityProviderLogout` is the IdP's own sign-out page, when it has one.
    case revoked(identityProviderLogout: URL?)
    /// botd no longer knew it (`401` or `404`): already revoked or expired.
    case alreadyEnded
}

/// The session routes a sign-in needs. ``SessionClient`` is the real one; tests substitute fakes.
public protocol SessionService: Sendable {
    /// `GET /api/auth/session/start`, for the system browser sheet. Never fetched by the app itself.
    func startURL(
        provider: String, client: WindowClientKind, redirectURI: String, codeChallenge: String, state: String,
        label: String?, idp: String?
    ) -> URL
    func exchange(_ request: SessionExchangeRequest) async throws(BotAPIError) -> SessionGrant
    func current(token: String) async throws(BotAPIError) -> SessionInfo
    func end(token: String) async throws(BotAPIError) -> SessionEnd
}

/// botd's version-independent session routes (ADR 0367): the start URL, the one-use code
/// exchange, the current session and sign-out. They sit outside `/api/v1/` and the contract, so
/// they never carry `SuperBot-Protocol-Version`; the token goes only to the two routes that need it.
public struct SessionClient: SessionService {
    public let endpoint: ServerEndpoint
    private let transport: any ClientTransport
    private let clientBuild: String?

    static let startPath = "/api/auth/session/start"
    static let exchangePath = "/api/auth/session/exchange"
    static let sessionPath = "/api/auth/session"

    public init(endpoint: ServerEndpoint, transport: any ClientTransport, clientBuild: String? = nil) {
        self.endpoint = endpoint
        self.transport = transport
        self.clientBuild = clientBuild.flatMap { $0.count <= 128 && ProtocolHeaders.isHeaderSafe($0) ? $0 : nil }
    }

    /// On an ephemeral URLSession: no cookies, no disk cache, nothing kept after sign-out.
    public static func live(endpoint: ServerEndpoint, clientBuild: String? = nil) -> SessionClient {
        let transport = URLSessionTransport(configuration: .init(session: URLSession(configuration: .ephemeral)))
        return SessionClient(endpoint: endpoint, transport: transport, clientBuild: clientBuild)
    }

    public func startURL(
        provider: String, client: WindowClientKind, redirectURI: String, codeChallenge: String, state: String,
        label: String? = nil, idp: String? = nil
    ) -> URL {
        var pairs: [(String, String)] = [
            ("provider", provider),
            ("client", client.rawValue),
            ("redirect_uri", redirectURI),
            ("code_challenge", codeChallenge),
            ("code_challenge_method", "S256"),
            ("state", state),
        ]
        if let label { pairs.append(("label", label)) }
        if let idp { pairs.append(("idp", idp)) }
        let query = pairs.map { "\(Self.formEncode($0.0))=\(Self.formEncode($0.1))" }.joined(separator: "&")
        // The origin was validated by ServerEndpoint and every value is percent-encoded above.
        return URL(string: endpoint.id.origin + Self.startPath + "?" + query)!
    }

    public func exchange(_ request: SessionExchangeRequest) async throws(BotAPIError) -> SessionGrant {
        var body: [String: String] = [
            "code": request.code,
            "codeVerifier": request.codeVerifier,
            "redirectUri": request.redirectURI,
            "state": request.state,
            "client": request.client.rawValue,
        ]
        if let label = request.label { body["label"] = label }
        let data: Data
        do {
            data = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        } catch {
            throw .invalidArgument("the exchange body can't be encoded")
        }
        let (status, response, payload) = try await send(.post, Self.exchangePath, body: data)
        switch status {
        case 200:
            let wire = try decode(GrantWire.self, payload)
            guard let token = wire.token, !token.isEmpty, ProtocolHeaders.isHeaderSafe(token) else {
                throw .malformedResponse("the exchange returned no bearer token")
            }
            guard wire.client == request.client else {
                throw .malformedResponse("the exchange answered for \(wire.client.rawValue), not \(request.client.rawValue)")
            }
            guard !wire.user.id.isEmpty, !wire.session.id.isEmpty else {
                throw .malformedResponse("the exchange named no user or session")
            }
            return SessionGrant(user: wire.user, session: wire.session, client: wire.client, token: token)
        default:
            throw failure(status, response, payload)
        }
    }

    public func current(token: String) async throws(BotAPIError) -> SessionInfo {
        let (status, response, payload) = try await send(.get, Self.sessionPath, token: token)
        switch status {
        case 200:
            let wire = try decode(InfoWire.self, payload)
            return SessionInfo(user: wire.user, session: wire.session)
        case 404:
            throw .unauthorized(message: message(payload) ?? "This request has no session.")
        default:
            throw failure(status, response, payload)
        }
    }

    public func end(token: String) async throws(BotAPIError) -> SessionEnd {
        let (status, response, payload) = try await send(.delete, Self.sessionPath, token: token)
        switch status {
        case 200:
            let wire = try? JSONDecoder().decode(EndWire.self, from: payload)
            let logout = wire?.logoutUrl.flatMap(URL.init(string:)).flatMap { $0.scheme == "https" ? $0 : nil }
            return .revoked(identityProviderLogout: logout)
        case 401, 404:
            return .alreadyEnded
        default:
            throw failure(status, response, payload)
        }
    }

    // MARK: Plumbing

    private struct GrantWire: Decodable {
        let user: SessionUser
        let session: SessionSummary
        let token: String?
        let client: WindowClientKind
    }

    private struct InfoWire: Decodable {
        let user: SessionUser
        let session: SessionSummary
    }

    private struct EndWire: Decodable {
        let logoutUrl: String?
    }

    private struct ErrorWire: Decodable {
        let error: String?
    }

    private func send(_ method: HTTPRequest.Method, _ path: String, body: Data? = nil, token: String? = nil)
        async throws(BotAPIError) -> (Int, HTTPResponse, Data)
    {
        var request = HTTPRequest(method: method, scheme: nil, authority: nil, path: path)
        request.headerFields[.accept] = "application/json"
        if let clientBuild { request.headerFields[.superBotClientBuild] = clientBuild }
        if let token {
            guard !token.isEmpty, ProtocolHeaders.isHeaderSafe(token) else {
                throw .invalidArgument("the session token can't be sent as a header")
            }
            request.headerFields[.authorization] = "Bearer \(token)"
        }
        if body != nil { request.headerFields[.contentType] = "application/json" }
        do {
            let (response, responseBody) = try await transport.send(
                request, body: body.map { HTTPBody($0) }, baseURL: endpoint.baseURL,
                operationID: "session\(method.rawValue.capitalized)")
            var payload = Data()
            if let responseBody { payload = try await Data(collecting: responseBody, upTo: 1 << 20) }
            return (response.status.code, response, payload)
        } catch {
            throw BotClient.map(error)
        }
    }

    private func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws(BotAPIError) -> T {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw .malformedResponse("\(T.self): \(error)")
        }
    }

    private func message(_ data: Data) -> String? {
        (try? JSONDecoder().decode(ErrorWire.self, from: data))?.error
    }

    private func failure(_ status: Int, _ response: HTTPResponse, _ data: Data) -> BotAPIError {
        let text = message(data) ?? ""
        switch status {
        case 400: return .invalidRequest(message: text)
        case 401: return .unauthorized(message: text)
        case 403: return .forbidden(message: text)
        case 404: return .notFound(message: text)
        case 429:
            let retry = response.headerFields[.retryAfter].flatMap { Int($0) }
            return .rateLimited(retryAfterSeconds: retry, message: text)
        default: return .unexpectedStatus(status)
        }
    }

    /// `application/x-www-form-urlencoded` as botd decodes it: everything but RFC 3986's
    /// unreserved characters is percent-encoded, so `+` can never turn into a space.
    static func formEncode(_ value: String) -> String {
        var out = ""
        for byte in value.utf8 {
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
                UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "."), UInt8(ascii: "_"),
                UInt8(ascii: "~"):
                out.unicodeScalars.append(UnicodeScalar(byte))
            default:
                out += String(format: "%%%02X", byte)
            }
        }
        return out
    }
}
