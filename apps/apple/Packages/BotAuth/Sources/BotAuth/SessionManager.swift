import BotAPI
import Foundation

/// Whether the app may use its sessions.
public enum LockState: Sendable, Equatable {
    case locked
    case unlocked
}

/// What a purge covers. Every cache, cursor, draft and queue registers a ``SessionManager/PurgeHook``
/// and drops what the scope covers.
public enum PurgeScope: Sendable, Hashable {
    case partition(Partition)
    case server(ServerID)
    case everything

    public func covers(_ partition: Partition) -> Bool {
        switch self {
        case .partition(let only): only == partition
        case .server(let server): partition.server == server
        case .everything: true
        }
    }
}

/// What botd said when asked to end one session.
public enum Revocation: Sendable, Equatable {
    /// Ended. `identityProviderLogout` is the IdP's own sign-out page, when it has one.
    case revoked(identityProviderLogout: URL?)
    /// botd no longer knew it.
    case alreadyEnded
    /// There was no session on this device to end.
    case noSession
    /// botd couldn't be reached or refused. The local purge still happened; the session ends
    /// on botd when it expires or is revoked from another device.
    case failed(BotAPIError)
    /// The Keychain wouldn't give the token back, so botd wasn't asked.
    case unreadable
}

/// A sign-out: what botd revoked, and anything the Keychain refused to delete.
public struct SignOutReport: Sendable, Equatable {
    public let scope: PurgeScope
    public let revocations: [Partition: Revocation]
    /// Empty when every local session item is gone.
    public let vaultFailures: [String]
    /// Set when the Keychain couldn't list its sessions, so some may not have been revoked on botd.
    public let listingFailure: String?

    /// Whether botd confirmed every session is over.
    public var endedOnServer: Bool {
        listingFailure == nil && revocations.values.allSatisfy { revocation in
            switch revocation {
            case .revoked, .alreadyEnded, .noSession: true
            case .failed, .unreadable: false
            }
        }
    }

    public var purgedLocally: Bool { vaultFailures.isEmpty }
}

/// One partition's session for a ``BotClient``. It only ever reads its own partition's token,
/// and throws ``BotAPIError/locked`` while the app is locked, so a request is never sent then.
public struct BoundSession: Sendable {
    public let endpoint: ServerEndpoint
    public let partition: Partition
    /// The window this binding belongs to: switching it away ends the streams opened through it.
    let window = UUID()
    private let manager: SessionManager

    init(endpoint: ServerEndpoint, partition: Partition, manager: SessionManager) {
        self.endpoint = endpoint
        self.partition = partition
        self.manager = manager
    }

    public var token: BotClient.SessionToken {
        { [manager, partition] in try await manager.token(for: partition) }
    }

    public func client(clientBuild: String? = nil) -> BotClient {
        .live(endpoint: endpoint, clientBuild: clientBuild, session: token)
    }

    /// `client`'s event stream after `cursor`, which the manager ends, closing the connection,
    /// when the app locks (``BotAPIError/locked``), this Account is signed out, forgotten or
    /// purged (``BotAPIError/unauthorized(message:)``), or this window switches away
    /// (``BotAPIError/cancelled``). An open stream never asks for the token again, so without
    /// this it would keep delivering after any of those. Throws ``BotAPIError/locked`` at once
    /// while locked; botd's refusals, such as `410`, end the stream with their error.
    public func events(from client: BotClient, after cursor: String) async throws(BotAPIError) -> SessionEventStream {
        let (stream, continuation) = AsyncThrowingStream.makeStream(of: StreamEvent.self)
        let pump = Pump()
        continuation.onTermination = { _ in pump.cancel() }
        let id = try await manager.openStream(partition, window: window) { error in
            pump.end(error)
            continuation.finish(throwing: error)
        }
        // Opening is inside the task too, so ending the stream also cancels a request still
        // waiting for its answer.
        pump.start { [manager] in
            do {
                for try await event in try await client.events(after: cursor) { continuation.yield(event) }
                continuation.finish()
            } catch {
                continuation.finish(throwing: error)
            }
            await manager.closeStream(id)
        }
        return SessionEventStream(events: stream, pump: pump)
    }
}

/// One window's event stream from ``BoundSession/events(from:after:)``. Once the manager ends
/// it, the next read throws why, even if events were already waiting to be read.
public struct SessionEventStream: AsyncSequence, Sendable {
    public typealias Element = StreamEvent

    let events: AsyncThrowingStream<StreamEvent, any Error>
    let pump: Pump

    public func makeAsyncIterator() -> Iterator {
        Iterator(events: events.makeAsyncIterator(), pump: pump)
    }

    public struct Iterator: AsyncIteratorProtocol {
        var events: AsyncThrowingStream<StreamEvent, any Error>.Iterator
        let pump: Pump

        public mutating func next() async throws -> StreamEvent? {
            if let ending = pump.ending { throw ending }
            let event = try await events.next()
            if let ending = pump.ending { throw ending }
            return event
        }
    }
}

/// The task copying one stream, cancelled once its consumer or the manager ends it, even if
/// that happens before it starts.
final class Pump: @unchecked Sendable {
    private let lock = NSLock()
    private var task: Task<Void, Never>?
    private var cancelled = false
    private var endedWith: BotAPIError?

    /// Why the manager ended the stream, if it did.
    var ending: BotAPIError? { lock.withLock { endedWith } }

    func end(_ error: BotAPIError) {
        lock.withLock { endedWith = endedWith ?? error }
        cancel()
    }

    func start(_ body: @escaping @Sendable () async -> Void) {
        let task = Task { await body() }
        let cancel = lock.withLock {
            self.task = task
            return cancelled
        }
        if cancel { task.cancel() }
    }

    func cancel() {
        let task = lock.withLock {
            cancelled = true
            return self.task
        }
        task?.cancel()
    }
}

/// The app's sessions (ADR 0371): sign-in into the vault, the app lock, per-partition binding
/// for switching, and sign-out that revokes on botd and then purges everything local.
///
/// Locking wipes every token held in memory, ends every open event stream and cancels a sign-in
/// in progress; while locked no token is handed out and no sign-in starts, but signing out still
/// works. Every purge also bumps an epoch, so a Keychain read that was in flight can't put a
/// token back.
public actor SessionManager {
    public typealias Sessions = @Sendable (ServerEndpoint) -> any SessionService
    public typealias PurgeHook = @Sendable (PurgeScope) async -> Void
    /// Runs during a sign-out, before botd is asked to end one session, while it still works, so
    /// what botd keeps per session (such as a push device) can be removed with it. Best effort:
    /// the sign-out goes on whatever the hook manages, so a hook must bound its own waiting.
    public typealias SignOutHook = @Sendable (Partition, SessionCredential) async -> Void

    public private(set) var lockState: LockState
    private let vault: any SessionVault
    private let coordinator: SignInCoordinator
    private let sessions: Sessions
    private let unlocker: any DeviceOwnerAuthenticating
    private var hooks: [PurgeHook]
    private var signOutHooks: [SignOutHook] = []
    private var cache: [Partition: SensitiveBytes] = [:]
    private var signInTask: Task<Result<SignInResult, SignInError>, Never>?
    private var observers: [UUID: AsyncStream<LockState>.Continuation] = [:]
    private var epoch = 0
    /// How many times the app has locked, for ``currentUnlock()``.
    private var locks = 0
    /// Sign-outs in progress. No sign-in is saved while one runs, so none slips past its revocations.
    private var purges = 0
    /// Bumped each time a partition's stored session is replaced, so a read that spans the
    /// replacement can't put the old token back in memory.
    private var generations: [Partition: Int] = [:]
    /// Event streams open through ``BoundSession/events(from:after:)``.
    private var streams: [UUID: OpenStream] = [:]

    private struct OpenStream {
        let partition: Partition
        let window: UUID
        let end: @Sendable (BotAPIError) -> Void
    }

    public init(
        vault: any SessionVault,
        coordinator: SignInCoordinator,
        sessions: @escaping Sessions = { SessionClient.live(endpoint: $0) },
        unlocker: any DeviceOwnerAuthenticating,
        startsLocked: Bool = true,
        purgeHooks: [PurgeHook] = []
    ) {
        self.vault = vault
        self.coordinator = coordinator
        self.sessions = sessions
        self.unlocker = unlocker
        self.lockState = startsLocked ? .locked : .unlocked
        self.hooks = purgeHooks
    }

    // MARK: Lock

    /// Locks now: tokens in memory are wiped, a sign-in in progress is cancelled, observers hear it.
    public func lock() {
        epoch += 1
        locks += 1
        wipeCache { _ in true }
        endStreams(.locked) { _ in true }
        signInTask?.cancel()
        guard lockState != .locked else { return }
        lockState = .locked
        notify()
    }

    /// Asks the device owner, then unlocks. Locking again meanwhile wins.
    public func unlock(reason: String) async throws(SignInError) {
        guard lockState == .locked else { return }
        let started = epoch
        let verdict = await unlocker.authenticate(reason: reason)
        guard started == epoch else { throw .locked }
        switch verdict {
        case .authenticated, .unavailable:
            guard lockState == .locked else { return }
            lockState = .unlocked
            notify()
        case .denied:
            throw .unlockDenied
        }
    }

    /// For sensitive actions such as approving a card: throws while locked.
    public func requireUnlocked() throws(SignInError) {
        guard lockState == .unlocked else { throw .locked }
    }

    /// Which unlock this is, while unlocked. It changes every time the app locks, so a review
    /// that started before a lock can tell, even after the app is unlocked again. Throws while
    /// locked.
    public func currentUnlock() throws(SignInError) -> Int {
        try requireUnlocked()
        return locks
    }

    /// The current state, then every change.
    public func lockStates() -> AsyncStream<LockState> {
        let (stream, continuation) = AsyncStream.makeStream(of: LockState.self, bufferingPolicy: .bufferingNewest(8))
        let id = UUID()
        observers[id] = continuation
        continuation.yield(lockState)
        continuation.onTermination = { [weak self] _ in
            Task { await self?.removeObserver(id) }
        }
        return stream
    }

    // MARK: Sign-in

    /// Signs in to `endpoint` and keeps the session in the vault. Re-signing in to an Account
    /// replaces its session and ends the old one on botd. A lock during sign-in discards the
    /// new session and ends it on botd too.
    @discardableResult
    public func signIn(to endpoint: ServerEndpoint) async throws(SignInError) -> SignInResult {
        try requireUnlocked()
        guard signInTask == nil, purges == 0 else { throw .inProgress }
        let started = epoch
        let task = Task { [coordinator] () -> Result<SignInResult, SignInError> in
            do throws(SignInError) {
                return .success(try await coordinator.signIn(to: endpoint))
            } catch {
                return .failure(error)
            }
        }
        signInTask = task
        defer { signInTask = nil }
        let outcome = await withTaskCancellationHandler { await task.value } onCancel: { task.cancel() }
        let result = try outcome.get()

        let fresh = result.credential
        let partition = result.partition
        guard isCurrent(started) else {
            _ = await end(fresh, on: endpoint)
            throw interruption
        }
        let previous = try? await vault.credential(for: partition)
        guard isCurrent(started) else {
            _ = await end(fresh, on: endpoint)
            throw interruption
        }
        do {
            try await vault.store(fresh, for: partition)
        } catch {
            _ = await end(fresh, on: endpoint)
            throw .vault(String(describing: error))
        }
        generations[partition, default: 0] += 1
        guard isCurrent(started) else {
            // A lock or sign-out ran during the save: take the new session back out and end it,
            // and the one it replaced, which is no longer in the vault either.
            if (try? await vault.credential(for: partition)) == fresh {
                try? await vault.remove(partition)
            }
            _ = await end(fresh, on: endpoint)
            if let previous, previous != fresh { _ = await end(previous, on: endpoint) }
            throw interruption
        }
        cache.removeValue(forKey: partition)?.wipe()
        cache[partition] = SensitiveBytes(fresh.reveal())
        if let previous, previous != fresh {
            _ = await end(previous, on: endpoint)
        }
        return result
    }

    private func isCurrent(_ started: Int) -> Bool {
        started == epoch && lockState == .unlocked && purges == 0
    }

    private var interruption: SignInError {
        lockState == .locked ? .locked : .cancelled
    }

    // MARK: Sessions and switching

    /// Every partition with a session on this device.
    public func signedIn() async throws(SignInError) -> [Partition] {
        do {
            return try await vault.partitions()
        } catch {
            throw .vault(String(describing: error))
        }
    }

    /// The session a window uses for `partition`, bound to it alone.
    public func session(for partition: Partition) throws(SignInError) -> BoundSession {
        guard let endpoint = try? ServerEndpoint(partition.server.origin), endpoint.id == partition.server else {
            throw .configuration("\(partition.server) isn't a valid Server")
        }
        return BoundSession(endpoint: endpoint, partition: partition, manager: self)
    }

    /// Moves a window from one Account to another: the old Account's token leaves memory (other
    /// windows read it again from the Keychain), and the new one must be signed in and unlocked.
    /// Moves `window` to another Account, as ``switchAccount(from:to:)``, after ending every
    /// stream opened through it, even when the switch then fails.
    public func switchAccount(_ window: BoundSession, to new: Partition) async throws(SignInError) -> BoundSession {
        endStreams(.cancelled) { $0.window == window.window }
        return try await switchAccount(from: window.partition, to: new)
    }

    public func switchAccount(from old: Partition?, to new: Partition) async throws(SignInError) -> BoundSession {
        try requireUnlocked()
        if let old, old != new { cache.removeValue(forKey: old)?.wipe() }
        let stored: SessionCredential?
        do {
            stored = try await vault.credential(for: new)
        } catch {
            throw .vault(String(describing: error))
        }
        guard stored != nil else { throw .notSignedIn }
        try requireUnlocked()
        return try session(for: new)
    }

    /// The token for one partition, for signing a request. Never another partition's.
    public func token(for partition: Partition) async throws(BotAPIError) -> String {
        for _ in 0..<3 {
            guard lockState == .unlocked else { throw .locked }
            if let cached = cache[partition]?.reveal() { return cached }
            let started = epoch
            let generation = generations[partition, default: 0]
            let credential: SessionCredential?
            do {
                credential = try await vault.credential(for: partition)
            } catch {
                throw .unauthorized(message: "The session couldn't be read from the Keychain. Sign in again.")
            }
            guard started == epoch, lockState == .unlocked else { throw .locked }
            guard generation == generations[partition, default: 0] else { continue }
            guard let credential else { throw .unauthorized(message: "Signed out of this Account. Sign in again.") }
            cache[partition] = SensitiveBytes(credential.reveal())
            return credential.reveal()
        }
        throw .unauthorized(message: "The session kept changing while it was read. Try again.")
    }

    // MARK: Sign-out and purge

    /// Ends this Account's session on botd, then deletes it from the Keychain, memory and every
    /// registered cache. The local purge happens even when botd can't be reached.
    @discardableResult
    public func signOut(_ partition: Partition) async -> SignOutReport {
        await purge(.partition(partition))
    }

    /// Signs every Account out of one Server.
    @discardableResult
    public func signOut(server: ServerID) async -> SignOutReport {
        await purge(.server(server))
    }

    /// Signs out of everything and leaves no session behind.
    @discardableResult
    public func signOutEverywhere() async -> SignOutReport {
        await purge(.everything)
    }

    /// Drops a partition locally without asking botd, such as after a `401`: the session is
    /// already dead there.
    public func forget(_ partition: Partition) async {
        epoch += 1
        wipeCache { $0 == partition }
        endStreams(signedOut) { $0.partition == partition }
        try? await vault.remove(partition)
        await runHooks(.partition(partition))
    }

    public func addPurgeHook(_ hook: @escaping PurgeHook) {
        hooks.append(hook)
    }

    public func addSignOutHook(_ hook: @escaping SignOutHook) {
        signOutHooks.append(hook)
    }

    // MARK: Plumbing

    private func purge(_ scope: PurgeScope) async -> SignOutReport {
        purges += 1
        defer { purges -= 1 }
        epoch += 1
        var partitions = Set(cache.keys.filter(scope.covers))
        wipeCache(scope.covers)
        endStreams(signedOut) { scope.covers($0.partition) }
        var listingFailure: String?
        if case .partition(let only) = scope {
            partitions.insert(only)
        } else {
            do {
                partitions.formUnion(try await vault.partitions().filter(scope.covers))
            } catch {
                listingFailure = String(describing: error)
            }
        }
        var revocations: [Partition: Revocation] = [:]
        for partition in partitions.sorted(by: { $0.description < $1.description }) {
            revocations[partition] = await revoke(partition)
        }
        var failures: [String] = []
        do {
            switch scope {
            case .partition(let partition): try await vault.remove(partition)
            case .server(let server): try await vault.removeAll(on: server)
            case .everything: try await vault.removeEverything()
            }
        } catch {
            failures.append(String(describing: error))
        }
        epoch += 1
        wipeCache(scope.covers)
        await runHooks(scope)
        return SignOutReport(
            scope: scope, revocations: revocations, vaultFailures: failures, listingFailure: listingFailure)
    }

    private func revoke(_ partition: Partition) async -> Revocation {
        let credential: SessionCredential?
        do {
            credential = try await vault.credential(for: partition)
        } catch {
            return .unreadable
        }
        guard let credential else { return .noSession }
        guard let endpoint = try? ServerEndpoint(partition.server.origin) else {
            return .failed(.invalidArgument("\(partition.server) isn't a valid Server"))
        }
        for hook in signOutHooks { await hook(partition, credential) }
        return await end(credential, on: endpoint)
    }

    private func end(_ credential: SessionCredential, on endpoint: ServerEndpoint) async -> Revocation {
        do throws(BotAPIError) {
            switch try await sessions(endpoint).end(token: credential.reveal()) {
            case .revoked(let logout): return .revoked(identityProviderLogout: logout)
            case .alreadyEnded: return .alreadyEnded
            }
        } catch {
            return .failed(error)
        }
    }

    // MARK: Streams

    func openStream(_ partition: Partition, window: UUID, end: @escaping @Sendable (BotAPIError) -> Void) throws(BotAPIError) -> UUID {
        guard lockState == .unlocked else { throw .locked }
        let id = UUID()
        streams[id] = OpenStream(partition: partition, window: window, end: end)
        return id
    }

    func closeStream(_ id: UUID) {
        streams[id] = nil
    }

    /// How many streams are open, for tests.
    public var openStreams: Int { streams.count }

    private var signedOut: BotAPIError { .unauthorized(message: "Signed out of this Account. Sign in again.") }

    private func endStreams(_ error: BotAPIError, _ which: (OpenStream) -> Bool) {
        for (id, stream) in streams where which(stream) {
            streams[id] = nil
            stream.end(error)
        }
    }

    private func runHooks(_ scope: PurgeScope) async {
        for hook in hooks { await hook(scope) }
    }

    private func wipeCache(_ covers: (Partition) -> Bool) {
        for (partition, bytes) in cache where covers(partition) {
            bytes.wipe()
            cache[partition] = nil
        }
    }

    private func notify() {
        for continuation in observers.values { continuation.yield(lockState) }
    }

    private func removeObserver(_ id: UUID) {
        observers[id] = nil
    }
}
