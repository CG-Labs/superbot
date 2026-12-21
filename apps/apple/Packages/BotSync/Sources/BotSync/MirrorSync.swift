import BotAPI
import BotStore

/// Keeps one partition's Session Mirror in step with botd. It resumes the stream from the
/// stored cursor when it can and rebuilds from a fresh snapshot when it must: no mirror yet, a
/// gap, another epoch, a `reset`, or a `410` for the cursor. Each commit reaches the store with
/// its cursor in one write; deltas update the streaming preview and a hole refetches the reply.
/// Its ``SyncGate`` says when windows may act: only once caught up on the open stream.
public actor MirrorSync {
    /// Opens a client for the partition's current session. Throws `BotAPIError.locked` while
    /// the app is locked; any other non-protocol error stops syncing.
    public typealias Connector = @Sendable () async throws -> BotClient

    /// Why one connection ended.
    public enum Ending: Equatable, Sendable {
        /// The Server closed the stream. Resume from the cursor.
        case streamClosed
        /// The connection or a request failed. Resume from the cursor after a backoff.
        case interrupted(BotAPIError)
        /// The mirror couldn't be written; the stored cursor still matches the stored mirror.
        case storage(String)
        /// Something was missed or the log changed. Reconnect with a fresh snapshot.
        case resnapshot(FreezeReason)
        /// The Protocol Versions differ. Stops until the app or Server is updated.
        case updateRequired(UpdateRequired)
        /// The session is gone. Stops until the user signs in again.
        case unauthorized(String)
        /// The app is locked. Stops until it is unlocked.
        case locked
        /// No client could be made for the partition. Stops.
        case unavailable(String)
        /// The partition was purged (signed out). Stops for good.
        case purged
        case cancelled

        /// Whether ``MirrorSync/run(policy:)`` keeps going after this ending.
        public var retries: Bool {
            switch self {
            case .streamClosed, .interrupted, .storage, .resnapshot: true
            case .updateRequired, .unauthorized, .locked, .unavailable, .purged, .cancelled: false
            }
        }
    }

    private struct Stop: Error {
        let ending: Ending
    }

    public let partition: Partition
    private let store: MirrorStore
    private let connector: Connector
    private let serverID: String?
    private var lease: MirrorStore.Lease?
    private var gate: SyncGate
    private var reachedLive = false
    private var halted = false
    private var retryHint: Duration?
    private var watchers: [Int: AsyncStream<SyncPhase>.Continuation] = [:]
    private var nextWatcher = 0

    /// - Parameter serverID: The Server's protocol ID from discovery, when known. Snapshots for
    ///   another Server are refused.
    public init(partition: Partition, store: MirrorStore, serverID: String? = nil, connector: @escaping Connector) {
        self.partition = partition
        self.store = store
        self.serverID = serverID
        self.connector = connector
        self.gate = SyncGate(partition: partition)
    }

    public var phase: SyncPhase { gate.phase }

    /// Whether windows may act on this partition now.
    public var allowsActions: Bool { gate.allowsActions }

    /// The phase now and after every change.
    public func phases() -> AsyncStream<SyncPhase> {
        let (stream, continuation) = AsyncStream<SyncPhase>.makeStream()
        let id = nextWatcher
        nextWatcher += 1
        continuation.yield(gate.phase)
        watchers[id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { await self?.unwatch(id) }
        }
        return stream
    }

    // MARK: Running

    /// Connects, and reconnects after every ending that can be retried, until one can't be or
    /// the task is cancelled. A rebuild after a gap starts at once; other retries back off, and
    /// the backoff resets each time the stream catches up.
    public func run(policy: RetryPolicy = .standard) async -> Ending {
        var failures = 0
        while true {
            let ending = await connect()
            guard ending.retries, !Task.isCancelled else { return Task.isCancelled ? .cancelled : ending }
            if reachedLive { failures = 0 }
            let delay: Duration =
                if case .resnapshot = ending, failures == 0 { .zero } else { policy.delay(attempt: failures + 1, hint: retryHint) }
            failures += 1
            do {
                try await policy.sleep(delay)
            } catch {
                return .cancelled
            }
        }
    }

    /// One connection: a snapshot if one is needed, then the stream from the mirror's cursor
    /// until it ends. One at a time: ``run(policy:)`` calls it in a loop.
    public func connect() async -> Ending {
        reachedLive = false
        halted = false
        if case .frozen(.updateRequired) = gate.phase { disconnect() }
        do {
            return finish(try await stream())
        } catch let stop as Stop {
            return finish(stop.ending)
        } catch {
            return finish(.unavailable("\(error)"))
        }
    }

    /// Turns actions off at once, such as when the app locks, and ignores whatever the current
    /// connection still reports until the next ``connect()``. The caller cancels the task
    /// running it.
    public func halt() {
        if case .frozen(.updateRequired) = gate.phase {} else { disconnect() }
        halted = true
    }

    /// Forgets the purged Account so this engine can serve the next one to sign in: drops its
    /// lease, so the next ``connect()`` takes over a fresh one, and goes back to disconnected
    /// with actions off. Like ``halt()``, it ignores whatever the current connection still
    /// reports until the next ``connect()``.
    public func reset() {
        lease = nil
        retryHint = nil
        let before = gate.phase
        gate = SyncGate(partition: partition)
        halted = true
        guard gate.phase != before else { return }
        for continuation in watchers.values { continuation.yield(gate.phase) }
    }

    private func stream() async throws -> Ending {
        let lease = await currentLease()
        guard await store.isValid(lease) else { return .purged }
        let client: BotClient
        do {
            client = try await connector()
        } catch let error as BotAPIError {
            throw Stop(ending: await ending(for: error))
        }
        if Task.isCancelled { return .cancelled }

        var mirror = await store.mirror(for: partition)
        let fresh = mirror == nil || gate.needsSnapshot
        if let held = mirror, !fresh, !(await store.isStale(partition)) {
            signal(.resume(StreamCursor(partition: partition, sequence: held.sequence)))
        } else {
            signal(.connect)
            let snapshot: Snapshot
            do { snapshot = try await client.snapshot() } catch { throw Stop(ending: await ending(for: error)) }
            do {
                mirror = try await store.rebuild(lease, from: snapshot, serverID: serverID)
            } catch {
                throw Stop(ending: try await ending(for: error))
            }
        }
        guard let mirror else { return .resnapshot(.cursorExpired) }
        if case .snapshotting = gate.phase {
            signal(.snapshotLoaded(StreamCursor(partition: partition, sequence: mirror.sequence)))
        }

        let events: EventStream
        do { events = try await client.events(after: mirror.cursor) } catch { throw Stop(ending: await ending(for: error)) }
        var iterator = events.makeAsyncIterator()
        while true {
            let event: StreamEvent?
            do {
                event = try await iterator.next()
            } catch let error as BotAPIError {
                throw Stop(ending: await ending(for: error))
            } catch {
                return .cancelled
            }
            if Task.isCancelled { return .cancelled }
            guard let event else { return .streamClosed }
            if let ending = try await handle(event, client: client, lease: lease) { return ending }
        }
    }

    /// Applies one record; returns an ending when the record ends this connection.
    private func handle(_ event: StreamEvent, client: BotClient, lease: MirrorStore.Lease) async throws -> Ending? {
        switch event {
        case .commit(let cursor, let envelope):
            let outcome: CommitOutcome
            do {
                outcome = try await store.apply(commit: envelope, cursor: cursor, lease)
            } catch {
                throw Stop(ending: try await ending(for: error))
            }
            switch outcome {
            case .applied(let sequence):
                signal(.event(sequence: sequence))
            case .skipped:
                break
            case .resnapshot(.gap(let applied, let prev)):
                return try await freeze(.gap(expected: applied + 1, received: prev + 1))
            case .resnapshot(.epochChanged):
                return try await freeze(.epochChanged)
            }
        case .delta(let delta):
            let outcome: DeltaOutcome
            do { outcome = try await store.apply(delta: delta, lease) } catch { throw Stop(ending: try await ending(for: error)) }
            if case .refetch(let replyID) = outcome { try await refetch(replyID, client: client, lease: lease) }
        case .caughtUp(let caughtUp):
            guard let mirror = await store.mirror(for: partition) else { return .purged }
            guard caughtUp.epoch == mirror.epoch else { return try await freeze(.epochChanged) }
            guard let sequence = ProtocolCounter.value(caughtUp.seq) else {
                return try await freeze(.malformed("caught_up seq \(caughtUp.seq) is not a counter"))
            }
            signal(.caughtUp(sequence: sequence))
            if case .frozen(let reason) = gate.phase {
                try? await store.invalidate(lease)
                return .resnapshot(reason)
            }
        case .reset(let reason, _):
            return try await freeze(FreezeReason(reason))
        case .updateRequired(let update):
            signal(.protocolMismatch(update))
            return .updateRequired(update)
        case .retry(let milliseconds):
            retryHint = .milliseconds(milliseconds)
        }
        return nil
    }

    /// Repairs a broken preview from `GET /api/v1/replies/{id}`. A reply that's gone is left to
    /// its closing commit; a failed refetch is tried again on the reply's next delta.
    private func refetch(_ replyID: String, client: BotClient, lease: MirrorStore.Lease) async throws {
        let reply: ReplyState
        do {
            reply = try await client.reply(replyID)
        } catch {
            switch error {
            case .unauthorized, .updateRequired, .locked, .cancelled: throw Stop(ending: await ending(for: error))
            default: return
            }
        }
        do {
            try await store.repair(with: reply, lease)
        } catch {
            throw Stop(ending: try await ending(for: error))
        }
    }

    // MARK: Endings

    private func freeze(_ reason: FreezeReason) async throws -> Ending {
        signal(.freeze(reason))
        do {
            try await store.invalidate(await currentLease())
        } catch {
            throw Stop(ending: .purged)
        }
        return .resnapshot(reason)
    }

    private func ending(for error: BotAPIError) async -> Ending {
        switch error {
        case .updateRequired(let update):
            signal(.protocolMismatch(update))
            return .updateRequired(update)
        case .resnapshotRequired(let reason, _):
            return (try? await freeze(FreezeReason(reason))) ?? .purged
        case .malformedStream(let message), .malformedResponse(let message):
            return (try? await freeze(.malformed(message))) ?? .purged
        case .unauthorized(let message):
            return .unauthorized(message)
        case .locked:
            return .locked
        case .cancelled:
            return .cancelled
        default:
            return .interrupted(error)
        }
    }

    private func ending(for error: MirrorError) async throws -> Ending {
        switch error {
        case .purged:
            return .purged
        case .persistence(let message):
            return .storage(message)
        case .foreignSnapshot:
            signal(.freeze(.foreignSnapshot))
            return .resnapshot(.foreignSnapshot)
        case .malformed(let message):
            return try await freeze(.malformed(message))
        case .notLoaded:
            return try await freeze(.cursorExpired)
        }
    }

    // MARK: Gate

    private func currentLease() async -> MirrorStore.Lease {
        if let lease { return lease }
        let taken = await store.takeOver(partition)
        lease = taken
        return taken
    }

    private func disconnect() {
        signal(.disconnect)
    }

    /// Ends one connection. An update-required phase stays, so windows keep saying what to
    /// update, until the next ``connect()``.
    private func finish(_ ending: Ending) -> Ending {
        if case .updateRequired = ending { return ending }
        disconnect()
        return ending
    }

    private func signal(_ signal: SyncSignal) {
        guard !halted else { return }
        let before = gate.phase
        gate.apply(signal)
        if case .live = gate.phase { reachedLive = true }
        guard gate.phase != before else { return }
        for continuation in watchers.values { continuation.yield(gate.phase) }
    }

    private func unwatch(_ id: Int) {
        watchers[id] = nil
    }
}
