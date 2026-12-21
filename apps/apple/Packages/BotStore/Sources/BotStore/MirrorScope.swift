import BotAPI

/// What a purge of mirrored data covers: one Account on one Server, every Account on a Server,
/// or everything. BotFeatures maps BotAuth's sign-out scopes onto it.
public enum MirrorScope: Sendable, Hashable, Codable {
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
