import BotAPI
import BotAuth
@testable import BotFeatures
import Foundation
import Testing

/// A botd that keeps ADR 0370's registration rules: one Apple device per session; a new token
/// on the same session is a rotation; the same token from another session moves there; ending
/// a session drops its device. Each session token belongs to one Account.
final class FakePushBotd: APNsRegistrationService, SessionService, @unchecked Sendable {
    enum Call: Equatable {
        case put(session: String, device: String)
        case delete(session: String)
        case end(session: String)
    }

    let endpoint: ServerEndpoint
    let serverID: String
    private let lock = NSLock()
    private var sessions: [String: AccountID] = [:]
    private var devices: [String: String] = [:]
    private var log: [Call] = []
    private var unreachable = false
    private var apnsOff = false
    private var hangRemovals = false
    private var holdPuts = false
    private var holdDiscovery = false
    private var waiting = 0

    init(origin: String, serverID: String) {
        endpoint = try! ServerEndpoint(origin)
        self.serverID = serverID
    }

    var calls: [Call] { lock.withLock { log } }
    /// Which Account's session holds each device token.
    var deviceOwners: [String: AccountID] {
        lock.withLock {
            var owners: [String: AccountID] = [:]
            for (session, device) in devices { owners[device] = sessions[session] }
            return owners
        }
    }
    func device(of session: String) -> String? { lock.withLock { devices[session] } }
    func isLive(_ session: String) -> Bool { lock.withLock { sessions[session] != nil } }

    func open(_ session: String, for account: AccountID) { lock.withLock { sessions[session] = account } }
    func setUnreachable(_ value: Bool) { lock.withLock { unreachable = value } }
    func setAPNsOff(_ value: Bool) { lock.withLock { apnsOff = value } }
    func setHangRemovals(_ value: Bool) { lock.withLock { hangRemovals = value } }
    func clearCalls() { lock.withLock { log.removeAll() } }
    /// Registrations and discoveries wait, after taking their session token, until released.
    func setHoldPuts(_ value: Bool) { lock.withLock { holdPuts = value } }
    func setHoldDiscovery(_ value: Bool) { lock.withLock { holdDiscovery = value } }
    /// Requests waiting on a hold right now.
    var waitingRequests: Int { lock.withLock { waiting } }

    /// The protocol's Server ID, as discovery returns it.
    func discover() async -> String {
        await wait { self.holdDiscovery }
        return serverID
    }

    private func wait(while held: @escaping () -> Bool) async {
        guard lock.withLock({ held() }) else { return }
        lock.withLock { waiting += 1 }
        while lock.withLock({ held() }) { await Task.yield() }
        lock.withLock { waiting -= 1 }
    }

    // MARK: APNs registration

    func status(token: String) async throws(BotAPIError) -> APNsStatus {
        try locked { () throws(BotAPIError) -> APNsStatus in
            try check(token)
            return view(token)
        }
    }

    func register(
        _ device: APNsDeviceToken, platform: APNsPlatform, approvals: Bool?, routines: Bool?, token: String
    ) async throws(BotAPIError) -> APNsStatus {
        await wait { self.holdPuts }
        return try locked { () throws(BotAPIError) -> APNsStatus in
            try check(token)
            guard !apnsOff else { throw .invalidRequest(message: "APNs is off on this server.") }
            log.append(.put(session: token, device: device.hex))
            for (session, held) in devices where held == device.hex && session != token { devices[session] = nil }
            devices[token] = device.hex
            return view(token)
        }
    }

    func remove(token: String) async throws(BotAPIError) -> APNsStatus {
        let hang = lock.withLock { hangRemovals }
        if hang {
            while !Task.isCancelled { await Task.yield() }
            throw .cancelled
        }
        return try locked { () throws(BotAPIError) -> APNsStatus in
            try check(token)
            log.append(.delete(session: token))
            devices[token] = nil
            return view(token)
        }
    }

    private func locked<T>(_ body: () throws(BotAPIError) -> T) throws(BotAPIError) -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    private func check(_ token: String) throws(BotAPIError) {
        guard !unreachable else { throw .transport("unreachable") }
        guard sessions[token] != nil else { throw .unauthorized(message: "Sign in.") }
    }

    private func view(_ token: String) -> APNsStatus {
        APNsStatus(
            available: !apnsOff, environment: "sandbox",
            device: devices[token].map { _ in APNsDevice(id: "pd_\(token)", platform: .ios) })
    }

    // MARK: Sessions

    func startURL(
        provider: String, client: WindowClientKind, redirectURI: String, codeChallenge: String, state: String,
        label: String?, idp: String?
    ) -> URL {
        endpoint.baseURL
    }

    func exchange(_ request: SessionExchangeRequest) async throws(BotAPIError) -> SessionGrant {
        throw .forbidden(message: "not in these tests")
    }

    func current(token: String) async throws(BotAPIError) -> SessionInfo {
        throw .forbidden(message: "not in these tests")
    }

    func end(token: String) async throws(BotAPIError) -> SessionEnd {
        try locked { () throws(BotAPIError) -> SessionEnd in
            guard !unreachable else { throw .transport("unreachable") }
            log.append(.end(session: token))
            guard sessions.removeValue(forKey: token) != nil else { return .alreadyEnded }
            devices[token] = nil
            return .revoked(identityProviderLogout: nil)
        }
    }
}

/// Sessions per partition behind a lock, like ``SessionManager``'s `token(for:)`.
actor FakeSessions: AlertSessionSource {
    private var tokens: [Partition: String] = [:]
    private var locked = false

    func set(_ token: String?, for partition: Partition) { tokens[partition] = token }
    func setLocked(_ value: Bool) { locked = value }

    func token(for partition: Partition) async throws(BotAPIError) -> String {
        guard !locked else { throw .locked }
        guard let token = tokens[partition] else { throw .unauthorized(message: "Signed out of this Account.") }
        return token
    }
}

/// Every Server ID cleared from Notification Center.
actor ClearedLog {
    private(set) var servers: [Set<String>] = []
    func record(_ value: Set<String>) { servers.append(value) }
}

/// A mutable clock.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current = Date(timeIntervalSince1970: 1_800_000_000)
    var now: Date { lock.withLock { current } }
    func advance(_ seconds: TimeInterval) { lock.withLock { current += seconds } }
}

/// Two Servers, the first with two Accounts, and an ``AlertCenter`` over them.
struct AlertWorld {
    let acme = FakePushBotd(origin: "https://acme.example", serverID: "srv_acme")
    let lab = FakePushBotd(origin: "http://localhost:8080", serverID: "srv_lab")
    let sessions = FakeSessions()
    let store: InMemoryAlertRegistrationStore
    let clock = TestClock()
    let cleared = ClearedLog()
    let center: AlertCenter

    var ada: Partition { Partition(server: acme.endpoint.id, account: "acct_1") }
    var bob: Partition { Partition(server: acme.endpoint.id, account: "acct_2") }
    var labAda: Partition { Partition(server: lab.endpoint.id, account: "acct_1") }

    static let first = APNsDeviceToken(hex: String(repeating: "a1", count: 32))!
    static let second = APNsDeviceToken(hex: String(repeating: "b2", count: 32))!

    init(store: InMemoryAlertRegistrationStore = InMemoryAlertRegistrationStore(), holdLimit: TimeInterval = 600) {
        self.store = store
        let (acme, lab, clock, cleared) = (self.acme, self.lab, self.clock, self.cleared)
        acme.open("sbs_ada", for: "acct_1")
        acme.open("sbs_bob", for: "acct_2")
        lab.open("sbs_lab", for: "acct_1")
        center = AlertCenter(
            sessions: sessions, store: store, platform: .ios,
            services: { $0.id == acme.endpoint.id ? acme : lab },
            identify: { endpoint throws(BotAPIError) in
                endpoint.id == acme.endpoint.id ? await acme.discover() : await lab.discover()
            },
            holdLimit: holdLimit, removalTimeout: .milliseconds(100), now: { clock.now },
            clearDelivered: { await cleared.record($0) })
    }

    /// Every Account signed in with its own session.
    func signInAll() async {
        await sessions.set("sbs_ada", for: ada)
        await sessions.set("sbs_bob", for: bob)
        await sessions.set("sbs_lab", for: labAda)
    }

    /// Signed in, unlocked, with the first token and `partitions` open.
    func ready(_ partitions: [Partition]) async {
        await signInAll()
        await center.lockChanged(.unlocked)
        await center.deviceTokenChanged(Self.first)
        for partition in partitions { await center.activate(partition) }
    }

    func payload(_ server: String?, kind: AlertKind = .approval, thread: BotID? = "bot_1", action: String? = "apr_1")
        -> AlertPayload
    {
        AlertPayload(id: "n_1", kind: kind, server: server, thread: thread, action: action)
    }
}

/// Waits up to two seconds for `condition`.
func eventually(_ condition: @Sendable () async -> Bool) async throws {
    for _ in 0..<2000 {
        if await condition() { return }
        try await Task.sleep(for: .milliseconds(1))
    }
    Issue.record("timed out")
}
