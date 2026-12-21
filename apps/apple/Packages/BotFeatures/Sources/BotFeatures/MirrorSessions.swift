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
    /// sign-out, and whose streams the app lock stopped restart on unlock.
    public static func hub(
        store: MirrorStore, manager: SessionManager, clientBuild: String? = nil, policy: RetryPolicy = .standard
    ) async -> MirrorHub {
        let hub = MirrorHub(store: store, policy: policy) { partition in
            try await manager.session(for: partition).client(clientBuild: clientBuild)
        }
        await manager.addPurgeHook { [weak hub] scope in
            try? await hub?.purge(MirrorScope(scope))
        }
        let states = await manager.lockStates()
        Task { [weak hub] in
            for await state in states where state == .unlocked {
                guard let hub else { return }
                await hub.resume()
            }
        }
        return hub
    }
}
