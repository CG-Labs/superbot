import BotAPI
import BotAuth
import BotStore
import BotSync
import Foundation

/// The app's Daily Briefing models, one per partition, shared by every window showing it. Feeds
/// each model its mirror, sync phase and the app lock, and forgets a partition's briefing when
/// it's signed out or purged.
@MainActor
public final class BriefingBoard {
    public typealias Services = @Sendable (ServerEndpoint) -> any BriefingService

    private let sessions: (any BriefingSessionSource)?
    private let services: Services?
    private let opener: SourceLinkOpener
    private var models: [Partition: BriefingModel] = [:]
    private var followers: [Partition: [Task<Void, Never>]] = [:]
    private var lock: LockState
    private var lockFollower: Task<Void, Never>?
    private var attached = false

    public init(
        sessions: any BriefingSessionSource, services: @escaping Services = { BriefingClient.live(endpoint: $0) },
        opener: SourceLinkOpener = .system, lock: LockState = .locked
    ) {
        self.sessions = sessions
        self.services = services
        self.opener = opener
        self.lock = lock
    }

    /// For previews and builds without Servers: models that show their state and never load.
    public init() {
        sessions = nil
        services = nil
        opener = .none
        lock = .locked
    }

    /// `partition`'s model, made on first use.
    public func model(for partition: Partition) -> BriefingModel {
        if let model = models[partition] { return model }
        let service = (try? ServerEndpoint(partition.server.origin)).flatMap { endpoint in services?(endpoint) }
        let model = BriefingModel(
            partition: partition, service: service, sessions: service == nil ? nil : sessions, opener: opener,
            lock: lock)
        models[partition] = model
        return model
    }

    /// Partitions with a model now.
    public var partitions: Set<Partition> { Set(models.keys) }

    /// Wires the board to the app's sessions: purges forget what they cover and lock changes are
    /// followed. Only the first call does anything.
    public func attach(to manager: SessionManager) async {
        guard !attached else { return }
        attached = true
        await manager.addPurgeHook { [weak self] scope in
            await self?.purge(scope)
        }
        let states = await manager.lockStates()
        lockFollower = Task { [weak self] in
            for await state in states {
                guard let self else { return }
                self.lockChanged(state)
            }
        }
    }

    public func lockChanged(_ state: LockState) {
        lock = state
        for model in models.values { model.lockChanged(state) }
    }

    /// Forgets the briefing of every partition `scope` covers.
    public func purge(_ scope: PurgeScope) {
        for partition in models.keys where scope.covers(partition) {
            unfollow(partition)
            models[partition]?.purge()
            models[partition] = nil
        }
    }

    /// Follows `partition`'s mirror and sync phase, in place of anything followed before.
    public func follow(_ partition: Partition, mirrors: AsyncStream<SessionMirror?>, phases: AsyncStream<SyncPhase>?) {
        unfollow(partition)
        let model = model(for: partition)
        var tasks = [
            Task { [weak model] in
                for await mirror in mirrors {
                    guard let model else { return }
                    model.mirrorChanged(mirror)
                }
            }
        ]
        if let phases {
            tasks.append(
                Task { [weak model] in
                    for await phase in phases {
                        guard let model else { return }
                        model.phaseChanged(phase)
                    }
                })
        }
        followers[partition] = tasks
    }

    /// Follows `partition` in the app's store and its sync, when one runs.
    public func follow(_ partition: Partition, store: MirrorStore, sync: MirrorSync?) async {
        let mirrors = await store.updates(for: partition)
        let phases = await sync?.phases()
        follow(partition, mirrors: mirrors, phases: phases)
    }

    public func unfollow(_ partition: Partition) {
        for task in followers.removeValue(forKey: partition) ?? [] { task.cancel() }
    }
}
