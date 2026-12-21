import BotAPI
import BotAuth
import BotStore
import BotSync

/// One ``ReviewDesk`` per partition, shared by every window on it, so a decision from one window
/// locks out the same card's buttons in all of them at once.
public actor ReviewDesks {
    public typealias Factory = @Sendable (Partition) -> ReviewDesk

    private let make: Factory
    private var desks: [Partition: ReviewDesk] = [:]

    public init(make: @escaping Factory) {
        self.make = make
    }

    public func desk(for partition: Partition) -> ReviewDesk {
        if let desk = desks[partition] { return desk }
        let desk = make(partition)
        desks[partition] = desk
        return desk
    }

    /// Forgets every decision the scope covers, such as on sign-out.
    public func purge(_ scope: PurgeScope) async {
        for (partition, desk) in desks where scope.covers(partition) {
            await desk.forget()
            desks[partition] = nil
        }
    }

    /// Desks whose decisions use each partition's session, refuse while the app is locked or
    /// the partition's stream isn't live, and are forgotten with every sign-out (ADR 0389).
    public static func wired(
        store: MirrorStore, hub: MirrorHub, manager: SessionManager, clientBuild: String? = nil
    ) async -> ReviewDesks {
        let desks = ReviewDesks { [weak hub] partition in
            ReviewDesk(
                partition: partition, store: store, lock: manager,
                isLive: { [weak hub] in await hub?.sync(for: partition)?.allowsActions ?? false },
                connector: { try await manager.session(for: partition).client(clientBuild: clientBuild) })
        }
        await manager.addPurgeHook { [weak desks] scope in
            await desks?.purge(scope)
        }
        return desks
    }
}
