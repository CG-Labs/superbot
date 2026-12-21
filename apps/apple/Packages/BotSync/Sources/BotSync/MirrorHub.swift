import BotAPI
import BotStore
import Foundation

/// The app's mirrors: one ``MirrorSync`` per partition, shared by every window showing it, so
/// two windows on one Account never hold two streams or two copies. A window that switches
/// Account detaches from one partition and attaches to another; the last window to leave stops
/// that partition's stream, and its stored mirror stays for next time. Signing out purges.
public actor MirrorHub {
    /// Opens a client for a partition's current session.
    public typealias Connector = @Sendable (Partition) async throws -> BotClient

    private struct Engine {
        let sync: MirrorSync
        var task: Task<MirrorSync.Ending, Never>?
        var windows: Set<UUID>
    }

    public let store: MirrorStore
    private let connector: Connector
    private let policy: RetryPolicy
    private var engines: [Partition: Engine] = [:]
    private var windows: [UUID: Partition] = [:]

    public init(store: MirrorStore, policy: RetryPolicy = .standard, connector: @escaping Connector) {
        self.store = store
        self.policy = policy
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
        var engine = engines[partition] ?? Engine(sync: makeSync(for: partition), task: nil, windows: [])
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
            engines[partition] = nil
        } else {
            engines[partition] = engine
        }
    }

    /// Restarts every stopped stream that windows still show, such as after an unlock or a
    /// fresh sign-in.
    public func resume() {
        for partition in engines.keys { start(partition) }
    }

    /// Deletes every mirror the scope covers and stops their streams. The store is purged
    /// first, so a write still on its way is refused rather than resurrecting the Account.
    /// Windows stay attached and see no mirror until they move or the Account signs in again.
    public func purge(_ scope: MirrorScope) async throws(MirrorError) {
        defer {
            for (partition, var engine) in engines where scope.covers(partition) {
                engine.task?.cancel()
                engine.task = nil
                engine = Engine(sync: makeSync(for: partition), task: nil, windows: engine.windows)
                engines[partition] = engine
            }
        }
        try await store.purge(scope)
    }

    /// The partitions with a running stream.
    public var running: Set<Partition> {
        Set(engines.filter { $0.value.task != nil }.keys)
    }

    public func sync(for partition: Partition) -> MirrorSync? {
        engines[partition]?.sync
    }

    private func makeSync(for partition: Partition) -> MirrorSync {
        let connector = self.connector
        return MirrorSync(partition: partition, store: store) { try await connector(partition) }
    }

    private func start(_ partition: Partition) {
        guard var engine = engines[partition], engine.task == nil else { return }
        let sync = engine.sync
        let policy = self.policy
        engine.task = Task { [weak self] in
            let ending = await sync.run(policy: policy)
            await self?.stopped(partition, sync)
            return ending
        }
        engines[partition] = engine
    }

    private func stopped(_ partition: Partition, _ sync: MirrorSync) {
        guard var engine = engines[partition], engine.sync === sync else { return }
        engine.task = nil
        engines[partition] = engine
    }
}
