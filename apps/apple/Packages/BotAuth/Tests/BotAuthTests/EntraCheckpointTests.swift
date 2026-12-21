import BotAPI
@testable import BotAuth
import Foundation
import Testing

#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif
#if canImport(Glibc)
    import Glibc
#elseif canImport(Darwin)
    import Darwin
#endif

// C3, the Entra checkpoint (ADR 0380), on iPhone, iPad and Mac: each person's device signs in
// to both Servers through the fake Entra tenant with the real SignInCoordinator, SessionManager,
// Keychain vault and BotClient, against the botds `protocol/checkpoints/entra.sh` serves. The
// same tests run as `ios` (iPhone and iPad) and `macos`.

struct CheckpointHarness: Decodable, Sendable {
    struct Entra: Decodable, Sendable {
        let authority: String
        let cookie: String
    }
    struct Person: Decodable, Sendable {
        let key: String
        let email: String
    }
    struct Seeded: Decodable, Sendable {
        let thread: String
        let message: String
        let seq: String
    }
    struct Member: Decodable, Sendable {
        let account: String
        let team: [String: Seeded]
        let own: Seeded
        enum CodingKeys: String, CodingKey {
            case account, team
            case own = "private"
        }
    }
    struct Server: Decodable, Sendable {
        let key: String
        let url: String
        let provider: String
        let serverId: String
        let people: [String: Member]
        var endpoint: ServerEndpoint { get throws { try ServerEndpoint(url) } }
    }
    let protocolVersion: String
    let bot: String
    let entra: Entra
    let people: [Person]
    let redirects: [String: String]
    let servers: [Server]

    static let shared: CheckpointHarness? = {
        guard let path = ProcessInfo.processInfo.environment["SUPERBOT_CHECKPOINT_HARNESS"] else { return nil }
        return try? JSONDecoder().decode(CheckpointHarness.self, from: Data(contentsOf: URL(fileURLWithPath: path)))
    }()
}

private let suite = "apps/apple/Packages/BotAuth/Tests/BotAuthTests/EntraCheckpointTests.swift"

/// Records that `kind`'s surface proved `invariants`, for C3's report and C4.
private func proved(_ kind: WindowClientKind, _ invariants: [String], _ test: String) throws {
    guard let dir = ProcessInfo.processInfo.environment["SUPERBOT_CHECKPOINT_DIR"] else { return }
    let surface = URL(fileURLWithPath: dir).appendingPathComponent(kind.rawValue)
    try FileManager.default.createDirectory(at: surface, withIntermediateDirectories: true)
    #if os(macOS)
        let runner = "macos"
    #else
        let runner = "linux"
    #endif
    for invariant in invariants {
        let evidence: [String: String] = [
            "surface": kind.rawValue, "invariant": invariant, "outcome": "proved", "suite": suite, "test": test,
            "runner": runner,
        ]
        let data = try JSONSerialization.data(withJSONObject: evidence, options: [.prettyPrinted, .sortedKeys])
        try data.write(to: surface.appendingPathComponent("\(invariant).json"))
    }
}

/// Lets a test see each redirect instead of following it.
private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

private let browser = URLSession(configuration: .ephemeral, delegate: NoRedirects(), delegateQueue: nil)

/// The system sheet, signed in to the fake Entra tenant as one person: it follows botd's start
/// to Entra and back and hands the app the `superbot://auth` callback, as the sheet does.
final class EntraSheet: WebAuthenticator, @unchecked Sendable {
    let harness: CheckpointHarness
    let person: String
    private let lock = NSLock()
    private var log: [URL] = []

    init(_ harness: CheckpointHarness, person: String) {
        self.harness = harness
        self.person = person
    }

    var hops: [URL] { lock.withLock { log } }

    func authenticate(_ request: WebAuthenticationRequest) async throws(SignInError) -> URL {
        do {
            return try await follow(request.url)
        } catch {
            throw .presentationFailed("\(error)")
        }
    }

    private func follow(_ start: URL) async throws -> URL {
        var next = start
        for _ in 0..<4 {
            lock.withLock { log.append(next) }
            var request = URLRequest(url: next)
            if next.absoluteString.hasPrefix(harness.entra.authority) {
                request.setValue("\(harness.entra.cookie)=\(person)", forHTTPHeaderField: "Cookie")
            }
            let (_, response) = try await browser.data(for: request)
            guard let http = response as? HTTPURLResponse, let location = http.value(forHTTPHeaderField: "Location"),
                let to = URL(string: location, relativeTo: next)?.absoluteURL
            else { throw FakeError("\(next) answered without a redirect") }
            if to.scheme == "superbot" { return to }
            next = to
        }
        throw FakeError("the sign-in never came back to the app")
    }
}

/// One person's iPhone, iPad or Mac: its own Keychain, signed in to both Servers.
struct Device {
    let kind: WindowClientKind
    let keychain = InMemorySecureItemStore()
    let sheet: EntraSheet
    let manager: SessionManager
    let purges = PurgeLog()
    private(set) var partitions: [String: Partition] = [:]

    init(_ harness: CheckpointHarness, _ kind: WindowClientKind, person: String) async throws {
        self.kind = kind
        sheet = EntraSheet(harness, person: person)
        let configuration = try SignInConfiguration(
            provider: harness.servers[0].provider, client: kind, redirect: try SignInRedirect("superbot://auth"),
            label: "C3 \(kind.rawValue)")
        manager = SessionManager(
            vault: KeychainSessionVault(store: keychain),
            coordinator: SignInCoordinator(configuration: configuration, authenticator: sheet),
            unlocker: ScriptedUnlocker(verdict: .authenticated),
            startsLocked: false)
        await manager.addPurgeHook { [purges] scope in await purges.record(scope) }
        for server in harness.servers {
            partitions[server.key] = try await manager.signIn(to: try server.endpoint).partition
        }
    }

    func client(_ server: CheckpointHarness.Server) async throws -> BotClient {
        try await manager.session(for: try #require(partitions[server.key])).client(clientBuild: "\(kind.rawValue)/c3")
    }
}

/// A snapshot as JSON, to read the fields the checkpoint cares about.
private func json(_ snapshot: Snapshot) throws -> [String: Any] {
    try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(snapshot)) as? [String: Any])
}

private func unread(_ snapshot: [String: Any], _ thread: String) -> Int {
    let unread = snapshot["unread"] as? [String: Any]
    let threads = unread?["threads"] as? [[String: Any]] ?? []
    return threads.first { $0["threadId"] as? String == thread }?["count"] as? Int ?? 0
}

private func scope(_ snapshot: [String: Any]) -> [String: String] {
    snapshot["scope"] as? [String: String] ?? [:]
}

private let commands = Counter()
private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func next() -> Int { lock.withLock { value += 1; return value } }
}

private func readAdvance(_ seeded: CheckpointHarness.Seeded, id: String? = nil) throws -> (String, Command) {
    let commandID = id ?? "cmd_c3apple_\(ProcessInfo.processInfo.processIdentifier)_\(commands.next())"
    let body: [String: String] = [
        "protocolVersion": "1.0", "commandId": commandID, "kind": "read.advance", "threadId": seeded.thread,
        "messageId": seeded.message, "seq": seeded.seq,
    ]
    return (commandID, try JSONDecoder().decode(Command.self, from: JSONSerialization.data(withJSONObject: body)))
}

/// A raw request with a token the app used, to show what botd still accepts. It's one HTTP/1.0
/// request on a plain socket: botd's `401` names a Basic realm, and URLSession on Linux stalls
/// on that challenge instead of returning the answer these checks are about.
private func raw(_ server: CheckpointHarness.Server, _ token: String, version: String = "1.0") async throws -> (Int, [String: Any]) {
    let url = try #require(URL(string: server.url))
    let port = try #require(url.port)
    let request = "GET /api/v1/snapshot HTTP/1.0\r\nHost: \(url.host ?? ""):\(port)\r\nAuthorization: Bearer \(token)\r\nSuperBot-Protocol-Version: \(version)\r\n\r\n"
    let answer = try exchangeOnSocket(port: UInt16(port), Array(request.utf8))
    let text = String(decoding: answer, as: UTF8.self)
    let status = Int(text.split(separator: " ").dropFirst().first ?? "") ?? 0
    let body = text.range(of: "\r\n\r\n").map { String(text[$0.upperBound...]) } ?? ""
    let json = (try? JSONSerialization.jsonObject(with: Data(body.utf8))) as? [String: Any] ?? [:]
    return (status, json)
}

private func exchangeOnSocket(port: UInt16, _ request: [UInt8]) throws -> [UInt8] {
    #if canImport(Glibc)
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
    #else
        let fd = socket(AF_INET, SOCK_STREAM, 0)
    #endif
    guard fd >= 0 else { throw FakeError("no socket") }
    defer { close(fd) }
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = port.bigEndian
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    let connected = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard connected == 0 else { throw FakeError("couldn't connect to port \(port)") }
    var sent = 0
    while sent < request.count {
        let n = request[sent...].withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
        guard n > 0 else { throw FakeError("write failed") }
        sent += n
    }
    var answer: [UInt8] = []
    var buffer = [UInt8](repeating: 0, count: 4096)
    while true {
        let n = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
        guard n > 0 else { break }
        answer += buffer[0..<n]
    }
    return answer
}

/// Reads `client`'s event stream to its end, which comes only when botd closes it.
private func readToEnd(_ client: BotClient, after cursor: String) -> Task<[String], any Error> {
    Task {
        var seen: [String] = []
        for try await event in try await client.events(after: cursor) {
            switch event {
            case .caughtUp: seen.append("caught_up")
            case .commit: seen.append("commit")
            default: seen.append("other")
            }
        }
        return seen
    }
}

/// Reads one stream through its window's ``BoundSession``, noting what it saw and how it ended.
private final class Watch: @unchecked Sendable {
    enum End: Equatable {
        case finished
        case failed(BotAPIError)
    }

    private let lock = NSLock()
    private var seen: [String] = []
    private var ending: End?
    private var task: Task<Void, Never>?

    init(_ session: BoundSession, _ client: BotClient, after cursor: String) async throws {
        let stream = try await session.events(from: client, after: cursor)
        task = Task { [self] in
            do {
                for try await event in stream {
                    let name = switch event {
                    case .caughtUp: "caught_up"
                    case .commit: "commit"
                    default: "other"
                    }
                    lock.withLock { seen.append(name) }
                }
                lock.withLock { ending = .finished }
            } catch let error as BotAPIError {
                lock.withLock { ending = .failed(error) }
            } catch {
                lock.withLock { ending = .failed(.transport("\(error)")) }
            }
        }
        #if canImport(FoundationNetworking)
            // URLSession on Linux hands over a response body only once it's complete, so the
            // stream can't be seen catching up here: give it time to reach botd instead.
            try await Task.sleep(nanoseconds: 500_000_000)
        #else
            try await until("the stream caught up") { self.lock.withLock { self.seen.contains("caught_up") || self.ending != nil } }
        #endif
        #expect(end == nil, "the stream is open")
    }

    var end: End? { lock.withLock { ending } }

    func ended() async throws -> End {
        try await until("the stream ended") { self.end != nil }
        return try #require(end)
    }

    func stop() { task?.cancel() }
}

private func until(_ what: String, _ seconds: Double = 20, _ done: @Sendable () async -> Bool) async throws {
    let deadline = Date().addingTimeInterval(seconds)
    while !(await done()) {
        guard Date() < deadline else { throw FakeError("timed out waiting until \(what)") }
        try await Task.sleep(nanoseconds: 20_000_000)
    }
}

/// `task`'s value, or a failure after `seconds`.
private func within<T: Sendable>(_ seconds: Double, _ task: Task<T, any Error>) async throws -> T {
    try await withThrowingTaskGroup(of: T?.self) { group in
        group.addTask { try await task.value }
        group.addTask {
            try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            return nil
        }
        defer { group.cancelAll() }
        guard let first = try await group.next(), let value = first else {
            task.cancel()
            throw FakeError("timed out after \(seconds)s")
        }
        return value
    }
}

private func botAPIError(_ body: () async throws -> Void) async -> BotAPIError? {
    do {
        try await body()
        return nil
    } catch let error as BotAPIError {
        return error
    } catch {
        return .transport("\(error)")
    }
}

@Suite(.enabled(if: CheckpointHarness.shared != nil, "protocol/checkpoints/entra.sh serves the topology"), .serialized)
struct EntraCheckpointTests {
    let harness = CheckpointHarness.shared!
    var one: CheckpointHarness.Server { harness.servers[0] }
    var two: CheckpointHarness.Server { harness.servers[1] }

    func signedIn(_ kind: WindowClientKind, _ person: String) async throws -> Device {
        try await Device(harness, kind, person: person)
    }

    @Test("signs both people in to both Servers through Entra with PKCE, at exactly protocol v1", arguments: [WindowClientKind.ios, .macos])
    func signIn(kind: WindowClientKind) async throws {
        for person in ["a", "b"] {
            let device = try await signedIn(kind, person)
            #expect(Set(try await device.manager.signedIn()) == Set(device.partitions.values))
            for server in harness.servers {
                let partition = try #require(device.partitions[server.key])
                #expect(partition.account.rawValue == server.people[person]?.account)
                #expect(partition.server == (try server.endpoint).id)

                let client = try await device.client(server)
                let discovery = try await client.discover()
                #expect(discovery.compatibility == .compatible)
                #expect(discovery.info.protocolVersion == ProtocolVersion.current.rawValue)
                let snapshot = try json(try await client.snapshot())
                #expect(scope(snapshot) == ["serverId": server.serverId, "accountId": server.people[person]?.account ?? ""])
                let token = try await device.manager.token(for: partition)
                for (version, direction) in [("1.1", "client_newer"), ("0.9", "client_older")] {
                    let (status, body) = try await raw(server, token, version: version)
                    #expect(status == 426)
                    #expect(body["direction"] as? String == direction)
                }
            }
            // Each sign-in went botd → Entra → botd → superbot://auth, with PKCE and state.
            let starts = device.sheet.hops.filter { $0.path == "/api/auth/session/start" }
            #expect(starts.count == 2)
            for start in starts {
                let query = Dictionary(
                    uniqueKeysWithValues: (URLComponents(url: start, resolvingAgainstBaseURL: false)?.queryItems ?? []).map {
                        ($0.name, $0.value ?? "")
                    })
                #expect(query["client"] == kind.rawValue)
                #expect(query["code_challenge_method"] == "S256")
                #expect(PKCE.isValidChallenge(query["code_challenge"] ?? ""))
                #expect(SignInState.isValid(query["state"] ?? ""))
                #expect(query["redirect_uri"] == "superbot://auth")
            }
            #expect(device.sheet.hops.filter { $0.absoluteString.hasPrefix(harness.entra.authority) }.count == 2)
            await device.manager.signOutEverywhere()
        }
        try proved(kind, ["version-gate", "pkce-exchange", "two-users-two-servers"], "signs both people in to both Servers through Entra with PKCE, at exactly protocol v1")
    }

    @Test("shares the Bot's thread but keeps each person's private thread and read state their own", arguments: [WindowClientKind.ios, .macos])
    func sharedBot(kind: WindowClientKind) async throws {
        let a = try await signedIn(kind, "a")
        let b = try await signedIn(kind, "b")
        for server in harness.servers {
            let ca = try await a.client(server)
            let cb = try await b.client(server)
            let team = try #require(server.people["a"]?.team[kind.rawValue])
            let bTeam = try #require(server.people["b"]?.team[kind.rawValue])
            let bOwn = try #require(server.people["b"]?.own)
            #expect(team.thread == bTeam.thread)
            let before = try json(try await cb.snapshot())
            let snapA = try json(try await ca.snapshot())
            let bots = { (s: [String: Any]) in ((s["unread"] as? [String: Any])?["bots"] as? [[String: Any]] ?? []).compactMap { $0["botId"] as? String } }
            #expect(bots(snapA).contains(harness.bot))
            #expect(bots(before).contains(harness.bot))
            let textA = String(decoding: try JSONSerialization.data(withJSONObject: snapA), as: UTF8.self)
            let textB = String(decoding: try JSONSerialization.data(withJSONObject: before), as: UTF8.self)
            #expect(!textA.contains(bOwn.thread))
            #expect(!textB.contains(try #require(server.people["a"]?.own.thread)))

            if case .rejected(let r) = try await ca.send(try readAdvance(team).1) { Issue.record("rejected: \(r)") }
            #expect(unread(try json(try await ca.snapshot()), team.thread) == 0)
            #expect(unread(try json(try await cb.snapshot()), team.thread) == unread(before, team.thread))

            let foreign = await botAPIError { _ = try await ca.send(try readAdvance(bOwn).1) }
            guard case .invalidTarget = foreign else {
                Issue.record("A moved B's private marker: \(String(describing: foreign))")
                return
            }
            let (bID, bCommand) = try readAdvance(bTeam)
            _ = try await cb.send(bCommand)
            let lookup = await botAPIError { _ = try await ca.command(bID) }
            guard case .notFound = lookup else {
                Issue.record("A read B's command: \(String(describing: lookup))")
                return
            }
            #expect(try await cb.command(bID).commandId == bID)
        }
        await a.manager.signOutEverywhere()
        await b.manager.signOutEverywhere()
        try proved(kind, ["shared-bot", "private-isolation"], "shares the Bot's thread but keeps each person's private thread and read state their own")
    }

    @Test("switching Server or person carries no credential or stream across", arguments: [WindowClientKind.ios, .macos])
    func switching(kind: WindowClientKind) async throws {
        let a = try await signedIn(kind, "a")
        let b = try await signedIn(kind, "b")
        let p1 = try #require(a.partitions[one.key])
        let p2 = try #require(a.partitions[two.key])
        let onOne = try await a.manager.token(for: p1)
        let onTwo = try await a.manager.token(for: p2)
        #expect(onOne != onTwo)
        #expect(try await raw(two, onOne).0 == 401)
        #expect(try await raw(one, onTwo).0 == 401)
        #expect(try await raw(one, onOne).0 == 200)
        try proved(kind, ["server-isolation"], "switching Server or person carries no credential or stream across")

        // Two windows on Server 2. The first switches to Server 1: its stream ends with it, the
        // other window's keeps going.
        let first = try await a.manager.session(for: p2)
        let other = try await a.manager.session(for: p2)
        let firstClient = first.client()
        let cursor = try #require(try json(try await firstClient.snapshot())["cursor"] as? String)
        let leaving = try await Watch(first, firstClient, after: cursor)
        let staying = try await Watch(other, other.client(), after: cursor)
        let window = try await a.manager.switchAccount(first, to: p1)
        #expect(try await leaving.ended() == .failed(.cancelled))
        #expect(window.partition == p1)
        #expect(scope(try json(try await window.client().snapshot())) == ["serverId": one.serverId, "accountId": one.people["a"]?.account ?? ""])
        #expect(staying.end == nil)
        #expect(await a.manager.openStreams == 1)
        staying.stop()
        let back = try await a.manager.switchAccount(window, to: p2)
        #expect(scope(try json(try await back.client().snapshot())) == ["serverId": two.serverId, "accountId": two.people["a"]?.account ?? ""])
        // The other person's partition isn't on this device: switching to it fails.
        let theirs = try #require(b.partitions[one.key])
        await #expect(throws: SignInError.notSignedIn) { _ = try await a.manager.switchAccount(from: p1, to: theirs) }
        // Each device's Keychain holds only its own person's sessions.
        for (device, other) in [(a, b), (b, a)] {
            let mine = Set(try await device.manager.signedIn())
            #expect(mine == Set(device.partitions.values))
            #expect(mine.isDisjoint(with: Set(other.partitions.values)))
            for item in device.keychain.items.values {
                let token = String(decoding: item.data, as: UTF8.self)
                for partition in other.partitions.values {
                    #expect(token != (try await other.manager.token(for: partition)))
                }
            }
        }
        await a.manager.signOutEverywhere()
        await b.manager.signOutEverywhere()
        try proved(kind, ["switch-isolation"], "switching Server or person carries no credential or stream across")
    }

    @Test("lock stops every call and stream until unlock, and touches no one else", arguments: [WindowClientKind.ios, .macos])
    func locking(kind: WindowClientKind) async throws {
        let a = try await signedIn(kind, "a")
        let b = try await signedIn(kind, "b")
        let session = try await a.manager.session(for: try #require(a.partitions[one.key]))
        let client = session.client()
        let cursor = try #require(try json(try await client.snapshot())["cursor"] as? String)
        let stream = try await Watch(session, client, after: cursor)
        let bSession = try await b.manager.session(for: try #require(b.partitions[one.key]))
        let bClient = bSession.client()
        let bStream = try await Watch(bSession, bClient, after: try #require(try json(try await bClient.snapshot())["cursor"] as? String))

        await a.manager.lock()
        #expect(try await stream.ended() == .failed(.locked))
        #expect(await a.manager.openStreams == 0)
        let locked = await botAPIError { _ = try await client.snapshot() }
        #expect(locked == .locked)
        let lockedStream = await botAPIError { _ = try await session.events(from: client, after: cursor) }
        #expect(lockedStream == .locked)
        await #expect(throws: SignInError.locked) { _ = try await a.manager.switchAccount(from: nil, to: try #require(a.partitions[two.key])) }
        _ = try await bClient.snapshot()
        #expect(bStream.end == nil)
        try await a.manager.unlock(reason: "C3")
        _ = try await client.snapshot()
        let again = try await Watch(session, client, after: cursor)
        again.stop()
        bStream.stop()
        await a.manager.signOutEverywhere()
        await b.manager.signOutEverywhere()
        try proved(kind, ["lock"], "lock stops every call and stream until unlock, and touches no one else")
    }

    @Test("sign-out ends that session at the Server and its stream, and nothing else", arguments: [WindowClientKind.ios, .macos])
    func signingOut(kind: WindowClientKind) async throws {
        let a = try await signedIn(kind, "a")
        let b = try await signedIn(kind, "b")
        let p2 = try #require(a.partitions[two.key])
        let client = try await a.client(two)
        let token = try await a.manager.token(for: p2)
        let cursor = try #require(try json(try await client.snapshot())["cursor"] as? String)
        let stream = readToEnd(client, after: cursor)
        let window = try await a.manager.session(for: p2)
        let windowStream = try await Watch(window, window.client(), after: cursor)
        let bSession = try await b.manager.session(for: try #require(b.partitions[two.key]))
        let bClient = bSession.client()
        let bCursor = try #require(try json(try await bClient.snapshot())["cursor"] as? String)
        let bStream = try await Watch(bSession, bClient, after: bCursor)
        // Give the plain stream time to open before the session ends.
        try await Task.sleep(nanoseconds: 500_000_000)

        let report = await a.manager.signOut(p2)
        #expect(report.endedOnServer)
        #expect(report.purgedLocally)
        guard case .failed(.unauthorized) = try await windowStream.ended() else {
            Issue.record("the app kept its stream open after signing out: \(String(describing: windowStream.end))")
            return
        }
        let seen = try await within(20, stream)
        #expect(seen.contains("caught_up"), "a stream the app didn't end was open, then botd ended it")
        #expect(try await raw(two, token).0 == 401)
        #expect(await a.purges.scopes == [.partition(p2)])
        let after = await botAPIError { _ = try await client.snapshot() }
        guard case .unauthorized = after else {
            Issue.record("the signed-out partition still answers: \(String(describing: after))")
            return
        }
        _ = try await (try await a.client(one)).snapshot()
        _ = try await bClient.snapshot()
        #expect(bStream.end == nil, "B's stream is still open after A signed out")
        #expect(await b.manager.openStreams == 1)

        await b.manager.signOutEverywhere()
        guard case .failed(.unauthorized) = try await bStream.ended() else {
            Issue.record("B's stream didn't end with B's sign-out: \(String(describing: bStream.end))")
            return
        }
        await a.manager.signOutEverywhere()
        try proved(kind, ["sign-out"], "sign-out ends that session at the Server and its stream, and nothing else")
    }

    @Test("purge signs out everywhere and leaves nothing behind", arguments: [WindowClientKind.ios, .macos])
    func purging(kind: WindowClientKind) async throws {
        let a = try await signedIn(kind, "a")
        let b = try await signedIn(kind, "b")
        var tokens: [(CheckpointHarness.Server, String)] = []
        var streams: [Watch] = []
        for server in harness.servers {
            let partition = try #require(a.partitions[server.key])
            tokens.append((server, try await a.manager.token(for: partition)))
            let session = try await a.manager.session(for: partition)
            let client = session.client()
            streams.append(try await Watch(session, client, after: try #require(try json(try await client.snapshot())["cursor"] as? String)))
        }
        let report = await a.manager.signOutEverywhere()
        for stream in streams {
            guard case .failed(.unauthorized) = try await stream.ended() else {
                Issue.record("a stream outlived the purge: \(String(describing: stream.end))")
                return
            }
        }
        #expect(await a.manager.openStreams == 0)
        #expect(report.endedOnServer)
        #expect(report.purgedLocally)
        #expect(report.revocations.count == 2)
        #expect(try await a.manager.signedIn().isEmpty)
        #expect(a.keychain.items.isEmpty)
        #expect(await a.purges.scopes == [.everything])
        for (server, token) in tokens { #expect(try await raw(server, token).0 == 401) }
        let after = await botAPIError { _ = try await (try await a.client(one)).snapshot() }
        guard case .unauthorized = after else {
            Issue.record("a purged device still answers: \(String(describing: after))")
            return
        }
        _ = try await (try await b.client(one)).snapshot()
        await b.manager.signOutEverywhere()
        try proved(kind, ["purge"], "purge signs out everywhere and leaves nothing behind")
    }
}
