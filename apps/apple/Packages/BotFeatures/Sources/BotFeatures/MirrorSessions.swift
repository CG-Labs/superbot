import BotAPI
import BotAuth
import BotStore
import BotSync

extension MirrorScope {
    /// The mirrors a sign-out covers.
    public init(_ scope: PurgeScope) {
        switch scope {
        case .partition(let partition): self = .partition(partition)
        case .server(let server): self = .server(server)
        case .everything: self = .everything
        }
    }
}

/// Wires Session Mirrors to the app's sessions (ADR 0382).
public enum MirrorSessions {
    /// A hub whose streams use each partition's session, whose mirrors are deleted with every
    /// sign-out, and whose streams stop when the app locks and restart on unlock.
    public static func hub(
        store: MirrorStore, manager: SessionManager, clientBuild: String? = nil, policy: RetryPolicy = .standard
    ) async -> MirrorHub {
        let hub = MirrorHub(store: store, policy: policy) { partition in
            try await manager.session(for: partition).client(clientBuild: clientBuild)
        }
        await manager.addPurgeHook { [weak hub] scope in
            do {
                try await hub?.purge(MirrorScope(scope))
            } catch {
                // The sign-out can't wait: the store hides the records and the hub retries.
            }
        }
        await followLock(of: manager, hub: hub)
        return hub
    }

    /// Stops the hub's streams, and turns actions off, whenever the app locks, and restarts
    /// them on unlock.
    public static func followLock(of manager: SessionManager, hub: MirrorHub) async {
        let states = await manager.lockStates()
        Task { [weak hub] in
            for await state in states {
                guard let hub else { return }
                switch state {
                case .locked: await hub.pause()
                case .unlocked: await hub.resume()
                }
            }
        }
    }
}
