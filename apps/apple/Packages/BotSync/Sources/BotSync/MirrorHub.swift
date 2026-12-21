import BotAPI
import BotStore
import Foundation

/// The app's mirrors: one ``MirrorSync`` per partition, shared by every window showing it, so
/// two windows on one Account never hold two streams or two copies. A window that switches
/// Account detaches from one partition and attaches to another; the last window to leave stops
/// that partition's stream, and its stored mirror stays for next time. Signing out purges; the
/// windows still showing the partition keep their engine, which reconnects once signed in.
///
/// Each new engine takes over its partition's lease, so an engine that was stopped but is still
/// finishing a snapshot or commit can't overwrite what its replacement wrote.
///
/// Each engine also owns the partition's ``ComposerSync``, so every window on a partition edits
/// one composer per thread, and the drafts it holds are purged with the mirror.
public actor MirrorHub {
    /// Opens a client for a partition's current session.
    public typealias Connector = @Sendable (Partition) async throws -> BotClient

    private struct Engine {
        let sync: MirrorSync
        let composer: ComposerSync
        var task: Task<MirrorSync.Ending, Never>?
        /// A cancelled run that may still be finishing. The next run waits for it, so one
        /// engine never runs twice at once.
        var draining: Task<MirrorSync.Ending, Never>?
        var run = 0
        var windows: Set<UUID>
    }

    public let store: MirrorStore
    public let outbox: OutboxStore
    private let connector: Connector
    private let policy: RetryPolicy
    private let composerPolicy: ComposerSync.Policy
    private var engines: [Partition: Engine] = [:]
    private var windows: [UUID: Partition] = [:]
    private var runs = 0
    private var purgeRetry: Task<Void, Never>?

    /// - Parameter outbox: Unsynced drafts, sends and reads. In memory unless given one on disk.
    public init(
        store: MirrorStore, outbox: OutboxStore = OutboxStore(persistence: InMemoryMirrorPersistence()),
        policy: RetryPolicy = .standard, composerPolicy: ComposerSync.Policy = .standard,
        connector: @escaping Connector
    ) {
        self.store = store
        self.outbox = outbox
        self.policy = policy
        self.composerPolicy = composerPolicy
        self.connector = connector
    }

    /// Shows `partition` in `window`, starting its stream if no other window has. A window shows
    /// one partition at a time: attaching moves it off the one it showed.
    @discardableResult
    public func attach(_ window: UUID, to partition: Partition) -> MirrorSync {
        if let current = windows[window] {
            if current == partition, let engine = engines[partition] { return engine.sync }
            detach(window)
        }
        windows[window] = partition
        var engine = engines[partition] ?? makeEngine(for: partition)
        engine.windows.insert(window)
        engines[partition] = engine
        start(partition)
        return engine.sync
    }

    /// Stops showing anything in `window`.
    public func detach(_ window: UUID) {
        guard let partition = windows.removeValue(forKey: window), var engine = engines[partition] else { return }
        engine.windows.remove(window)
        if engine.windows.isEmpty {
            engine.task?.cancel()
            let composer = engine.composer
            Task { await composer.stop() }
            engines[partition] = nil
        } else {
            engines[partition] = engine
        }
    }

    /// Stops every stream and turns actions off at once, such as when the app locks. Windows
    /// stay attached; ``resume()`` restarts the streams.
    public func pause() async {
        for (partition, var engine) in engines {
            guard let task = engine.task else { continue }
            task.cancel()
            engine.task = nil
            engine.draining = task
            engines[partition] = engine
        }
        for engine in engines.values { await engine.sync.halt() }
    }

    /// Restarts every stopped stream that windows still show, such as after an unlock or a
    /// fresh sign-in. A stream that stopped for an update stays stopped until ``reconnect(_:)``.
    public func resume() async {
        for (partition, engine) in engines where engine.task == nil {
            if case .frozen(.updateRequired) = await engine.sync.phase { continue }
            start(partition)
        }
    }

    /// Restarts the partition's stream whatever stopped it, such as when the user asks to try
    /// again after an update.
    public func reconnect(_ partition: Partition) {
        start(partition)
    }

    /// Deletes every mirror and unsynced draft the scope covers and stops their streams. The
    /// stores are purged first, so a write still on its way is refused rather than resurrecting
    /// the Account.
    /// Windows stay attached to the same engine and see no mirror until they move or the
    /// Account signs in again and ``resume()`` reconnects it. If the stored records can't be
    /// deleted, the store hides them and the hub keeps retrying.
    public func purge(_ scope: MirrorScope) async throws(MirrorError) {
        var failure: MirrorError?
        // Composers forget the Account before its drafts go, so an edit paused mid-way can't
        // take a fresh lease after the purge and write them back.
        for (partition, engine) in engines where scope.covers(partition) { await engine.composer.reset() }
        do {
            try await outbox.purge(scope)
        } catch {
            failure = error
            retryPurgesLater()
        }
        do {
            try await store.purge(scope)
        } catch {
            failure = failure ?? error
            retryPurgesLater()
        }
        var resets: [Task<Void, Never>] = []
        for (partition, var engine) in engines where scope.covers(partition) {
            let sync = engine.sync
            let composer = engine.composer
            let previous = engine.task ?? engine.draining
            previous?.cancel()
            // The next run waits for the reset as well as the old run, so it never reuses the
            // purged Account's lease.
            let reset = Task {
                await composer.reset()
                await sync.reset()
            }
            engine.task = nil
            engine.draining = Task {
                await reset.value
                return await previous?.value ?? .cancelled
            }
            engines[partition] = engine
            resets.append(reset)
        }
        for reset in resets { await reset.value }
        if let failure { throw failure }
    }

    /// The partitions with a running stream.
    public var running: Set<Partition> {
        Set(engines.filter { $0.value.task != nil }.keys)
    }

    public func sync(for partition: Partition) -> MirrorSync? {
        engines[partition]?.sync
    }

    /// The partition's composers, while a window shows it.
    public func composer(for partition: Partition) -> ComposerSync? {
        engines[partition]?.composer
    }

    private func makeEngine(for partition: Partition) -> Engine {
        let connector = self.connector
        let sync = MirrorSync(partition: partition, store: store) { try await connector(partition) }
        let composer = ComposerSync(
            partition: partition, mirrors: store, outbox: outbox, sync: sync, policy: composerPolicy
        ) { try await connector(partition) }
        return Engine(sync: sync, composer: composer, windows: [])
    }

    private func start(_ partition: Partition) {
        guard var engine = engines[partition], engine.task == nil else { return }
        let sync = engine.sync
        let composer = engine.composer
        let policy = self.policy
        let previous = engine.draining
        runs += 1
        let run = runs
        engine.task = Task { [weak self] in
            _ = await previous?.value
            await composer.start()
            let ending = Task.isCancelled ? .cancelled : await sync.run(policy: policy)
            await self?.stopped(partition, run: run)
            return ending
        }
        engine.draining = nil
        engine.run = run
        engines[partition] = engine
    }

    private func stopped(_ partition: Partition, run: Int) {
        guard var engine = engines[partition], engine.run == run else { return }
        engine.task = nil
        engines[partition] = engine
    }

    private func retryPurgesLater() {
        guard purgeRetry == nil else { return }
        let store = self.store
        let outbox = self.outbox
        let policy = self.policy
        purgeRetry = Task { [weak self] in
            var attempt = 1
            while await Self.unfinished(store, outbox) {
                do { try await policy.sleep(policy.delay(attempt: attempt)) } catch { break }
                try? await outbox.retryPurges()
                try? await store.retryPurges()
                attempt += 1
            }
            await self?.purgeRetried()
        }
    }

    private func purgeRetried() async {
        purgeRetry = nil
        if await Self.unfinished(store, outbox) { retryPurgesLater() }
    }

    private static func unfinished(_ store: MirrorStore, _ outbox: OutboxStore) async -> Bool {
        if await store.hasUnremovedPurges { return true }
        return await outbox.hasUnremovedPurges
    }
}
