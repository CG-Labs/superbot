import BotAPI
@testable import BotAuth
import Foundation
import HTTPTypes
import OpenAPIRuntime

/// A botd that keeps ADR 0367's rules: a start URL must name an allow-listed redirect, `S256`
/// and a 32-byte challenge and a 22 to 128 character state; each `sbh_` code works once, within
/// its binding (verifier, state, redirect, client); `DELETE /api/auth/session` revokes.
/// `GET /api/v1/events` with a live token sends `caught_up` and then stays open until the client
/// closes it. Other `/api/v1/` requests are recorded and answered `401`, so tests can see which
/// token they carried.
final class FakeBotd: ClientTransport, @unchecked Sendable {
    struct Issued {
        var challenge: String
        var state: String
        var redirect: String
        var client: String
        var user: String
    }

    let origin: String
    let redirects: Set<String>
    private let lock = NSLock()
    private var codes: [String: Issued] = [:]
    private var tokens: [String: String] = [:]
    private var counter = 0
    private var exchangeLog: [[String: String]] = []
    private var revokedLog: [String] = []
    private var v1Log: [String?] = []
    private var unreachable = false
    private var openEventStreams = 0
    var nextUser = "u_ada"
    /// Runs inside an exchange, before botd answers.
    var duringExchange: (@Sendable () async -> Void)?

    init(origin: String = "https://bots.example.com", redirects: Set<String> = ["superbot://auth"]) {
        self.origin = origin
        self.redirects = redirects
    }

    var endpoint: ServerEndpoint { try! ServerEndpoint(origin) }
    var exchanges: [[String: String]] { lock.withLock { exchangeLog } }
    var revoked: [String] { lock.withLock { revokedLog } }
    var liveTokens: Set<String> { lock.withLock { Set(tokens.keys) } }
    var v1Authorizations: [String?] { lock.withLock { v1Log } }
    /// Event streams the client hasn't closed.
    var openStreams: Int { lock.withLock { openEventStreams } }

    func setUnreachable(_ value: Bool) { lock.withLock { unreachable = value } }

    func sessions(_ endpoint: ServerEndpoint) -> any SessionService {
        SessionClient(endpoint: endpoint, transport: self)
    }

    /// What the IdP and botd's callback do: check the start URL, then send a code and the state
    /// back to the redirect URI.
    func authorize(_ start: URL, user: String? = nil) throws -> URL {
        let parts = try require(URLComponents(url: start, resolvingAgainstBaseURL: false))
        guard parts.path == "/api/auth/session/start" else { throw FakeError("not the start route") }
        var query: [String: String] = [:]
        for item in parts.queryItems ?? [] { query[item.name] = item.value }
        guard let redirect = query["redirect_uri"], redirects.contains(redirect),
            query["code_challenge_method"] == "S256", let challenge = query["code_challenge"],
            PKCE.isValidChallenge(challenge), let state = query["state"], SignInState.isValid(state),
            let client = query["client"], ["ios", "macos"].contains(client), query["provider"] == "entra"
        else { throw FakeError("botd would refuse \(start)") }
        let code = lock.withLock { () -> String in
            counter += 1
            let code = "sbh_code\(counter)"
            codes[code] = Issued(
                challenge: challenge, state: state, redirect: redirect, client: client, user: user ?? nextUser)
            return code
        }
        return URL(string: "\(redirect)?code=\(code)&state=\(state)")!
    }

    func send(_ request: HTTPRequest, body: HTTPBody?, baseURL: URL, operationID: String) async throws
        -> (HTTPResponse, HTTPBody?)
    {
        if lock.withLock({ unreachable }) { throw FakeError("unreachable") }
        let path = request.path ?? ""
        let bearer = request.headerFields[.authorization].map { String($0.dropFirst("Bearer ".count)) }
        switch (request.method, path) {
        case (.post, "/api/auth/session/exchange"):
            var data = Data()
            if let body { data = try await Data(collecting: body, upTo: 1 << 16) }
            let fields = try JSONSerialization.jsonObject(with: data) as? [String: String] ?? [:]
            lock.withLock { exchangeLog.append(fields) }
            await duringExchange?()
            return lock.withLock { exchange(fields) }
        case (.delete, "/api/auth/session"):
            return lock.withLock {
                guard let bearer, tokens.removeValue(forKey: bearer) != nil else {
                    return Self.json(404, #"{"code":"not_found","error":"This request has no session."}"#)
                }
                revokedLog.append(bearer)
                return Self.json(200, #"{"ok":true}"#)
            }
        case (.get, "/api/v1/events") where lock.withLock({ bearer.map { tokens[$0] != nil } ?? false }):
            let (stream, continuation) = AsyncThrowingStream.makeStream(of: ArraySlice<UInt8>.self)
            continuation.yield(ArraySlice("event: caught_up\ndata: {\"epoch\":\"ep_1\",\"seq\":\"1\"}\n\n".utf8))
            lock.withLock { openEventStreams += 1 }
            continuation.onTermination = { [weak self] _ in self?.lock.withLock { self?.openEventStreams -= 1 } }
            var response = HTTPResponse(status: .ok)
            response.headerFields[.contentType] = "text/event-stream"
            return (response, HTTPBody(stream, length: .unknown, iterationBehavior: .single))
        default:
            lock.withLock { v1Log.append(request.headerFields[.authorization]) }
            return Self.json(401, #"{"code":"unauthorized","error":"Sign in."}"#)
        }
    }

    /// Removes the code first, then checks everything, so a mismatch spends it too.
    private func exchange(_ fields: [String: String]) -> (HTTPResponse, HTTPBody?) {
        guard let code = fields["code"], let verifier = fields["codeVerifier"], PKCE.isValidVerifier(verifier) else {
            return Self.json(400, #"{"code":"invalid_request","error":"bad"}"#)
        }
        guard let issued = codes.removeValue(forKey: code),
            PKCE.challenge(for: verifier) == issued.challenge,
            fields["state"] == issued.state, fields["redirectUri"] == issued.redirect, fields["client"] == issued.client
        else {
            return Self.json(401, #"{"code":"unauthorized","error":"That sign-in expired or was already used."}"#)
        }
        counter += 1
        let token = "sbs_\(origin.filter(\.isLetter))\(counter)"
        tokens[token] = issued.user
        return Self.json(
            200,
            #"{"user":{"id":"\#(issued.user)","name":"Ada"},"session":{"id":"s_\#(counter)","kind":"token"},"token":"\#(token)","client":"\#(issued.client)"}"#
        )
    }

    static func json(_ status: Int, _ text: String) -> (HTTPResponse, HTTPBody?) {
        var response = HTTPResponse(status: .init(code: status))
        response.headerFields[.contentType] = "application/json"
        return (response, HTTPBody(text))
    }
}

struct FakeError: Error, CustomStringConvertible {
    var description: String
    init(_ description: String) { self.description = description }
}

func require<T>(_ value: T?) throws -> T {
    guard let value else { throw FakeError("missing value") }
    return value
}

/// The system sheet, scripted: each attempt runs `answer` with the request it was shown.
final class ScriptedAuthenticator: WebAuthenticator, @unchecked Sendable {
    typealias Answer = @Sendable (WebAuthenticationRequest) async throws(SignInError) -> URL
    private let lock = NSLock()
    private var log: [WebAuthenticationRequest] = []
    private let answer: Answer

    init(_ answer: @escaping Answer) { self.answer = answer }

    /// Sends every attempt straight through `botd`'s callback.
    convenience init(botd: FakeBotd) {
        self.init { request throws(SignInError) in
            do { return try botd.authorize(request.url) } catch { throw .presentationFailed("\(error)") }
        }
    }

    var requests: [WebAuthenticationRequest] { lock.withLock { log } }

    func authenticate(_ request: WebAuthenticationRequest) async throws(SignInError) -> URL {
        lock.withLock { log.append(request) }
        return try await answer(request)
    }
}

/// A sheet that waits until the test lets it go, and closes when its task is cancelled.
final class HeldAuthenticator: WebAuthenticator, @unchecked Sendable {
    private let lock = NSLock()
    private var waiting: CheckedContinuation<URL?, Never>?
    private var shown: [WebAuthenticationRequest] = []
    private var cancelledEarly = false

    var requests: [WebAuthenticationRequest] { lock.withLock { shown } }

    func authenticate(_ request: WebAuthenticationRequest) async throws(SignInError) -> URL {
        let url = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<URL?, Never>) in
                let early = lock.withLock { () -> Bool in
                    shown.append(request)
                    if cancelledEarly { return true }
                    waiting = continuation
                    return false
                }
                if early { continuation.resume(returning: nil) }
            }
        } onCancel: {
            let pending = lock.withLock { () -> CheckedContinuation<URL?, Never>? in
                cancelledEarly = true
                defer { waiting = nil }
                return waiting
            }
            pending?.resume(returning: nil)
        }
        guard let url else { throw .cancelled }
        return url
    }

    /// Waits until the sheet is showing.
    func shownOnce() async {
        while lock.withLock({ waiting == nil }) { await Task.yield() }
    }

    func release(_ url: URL) {
        let pending = lock.withLock { () -> CheckedContinuation<URL?, Never>? in
            defer { waiting = nil }
            return waiting
        }
        pending?.resume(returning: url)
    }
}

/// Counts up from a seed, so every verifier and state is known and distinct.
final class CountingRandom: SecureRandom, @unchecked Sendable {
    private let lock = NSLock()
    private var next: UInt8

    init(seed: UInt8 = 0) { next = seed }

    func bytes(_ count: Int) -> [UInt8] {
        lock.withLock {
            (0..<count).map { _ in
                defer { next &+= 1 }
                return next
            }
        }
    }
}

struct ScriptedUnlocker: DeviceOwnerAuthenticating {
    let verdict: DeviceOwnerVerdict
    func authenticate(reason: String) async -> DeviceOwnerVerdict { verdict }
}

/// A vault that forwards to another and counts reads, to see what the manager keeps in memory.
actor CountingVault: SessionVault {
    let inner: any SessionVault
    private(set) var reads = 0
    var failRemoval = false
    var failListing = false
    /// Runs before the next store reaches the inner vault, once.
    var beforeStore: (@Sendable () async -> Void)?
    /// Runs after the next read, before its result is returned, once.
    var afterRead: (@Sendable () async -> Void)?

    init(_ inner: any SessionVault = InMemorySessionVault()) { self.inner = inner }

    func setFailRemoval(_ value: Bool) { failRemoval = value }
    func setFailListing(_ value: Bool) { failListing = value }
    func setBeforeStore(_ hook: @escaping @Sendable () async -> Void) { beforeStore = hook }
    func setAfterRead(_ hook: @escaping @Sendable () async -> Void) { afterRead = hook }

    func credential(for partition: Partition) async throws -> SessionCredential? {
        reads += 1
        let credential = try await inner.credential(for: partition)
        if let hook = afterRead {
            afterRead = nil
            await hook()
        }
        return credential
    }
    func store(_ credential: SessionCredential, for partition: Partition) async throws {
        if let hook = beforeStore {
            beforeStore = nil
            await hook()
        }
        try await inner.store(credential, for: partition)
    }
    func remove(_ partition: Partition) async throws {
        if failRemoval { throw FakeError("keychain refused") }
        try await inner.remove(partition)
    }
    func removeAll(on server: ServerID) async throws {
        if failRemoval { throw FakeError("keychain refused") }
        try await inner.removeAll(on: server)
    }
    func partitions() async throws -> [Partition] {
        if failListing { throw FakeError("keychain won't list") }
        return try await inner.partitions()
    }
    func removeEverything() async throws {
        if failRemoval { throw FakeError("keychain refused") }
        try await inner.removeEverything()
    }
}

/// Records every purge scope a hook hears.
actor PurgeLog {
    private(set) var scopes: [PurgeScope] = []
    func record(_ scope: PurgeScope) { scopes.append(scope) }
}

extension SignInConfiguration {
    static func test(client: WindowClientKind = .ios, redirect: String = "superbot://auth") throws -> Self {
        try SignInConfiguration(provider: "entra", client: client, redirect: try SignInRedirect(redirect), label: "iPhone")
    }
}
