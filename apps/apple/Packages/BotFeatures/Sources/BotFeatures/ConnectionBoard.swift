import BotAPI
import BotSync
import Observation

/// Each partition's connection to its Server, shared by every window: two windows on the same
/// Account see the same state. Nothing connects yet; transport arrives with A2.
@MainActor @Observable
public final class ConnectionBoard {
    private var gates: [Partition: SyncGate] = [:]

    public init() {}

    public func gate(for partition: Partition) -> SyncGate {
        gates[partition] ?? SyncGate(partition: partition)
    }

    public func apply(_ signal: SyncSignal, to partition: Partition) {
        var gate = gate(for: partition)
        gate.apply(signal)
        gates[partition] = gate
    }

    public func forget(_ partition: Partition) {
        gates[partition] = nil
    }
}

/// What a window tells the reader while it can't act on a partition.
public struct ConnectionNotice: Equatable, Sendable {
    public let title: String
    public let message: String

    /// `nil` while live: nothing to say.
    public static func `for`(_ phase: SyncPhase) -> ConnectionNotice? {
        switch phase {
        case .live:
            return nil
        case .disconnected:
            return ConnectionNotice(
                title: "Not connected",
                message: "This preview build doesn't connect to Servers yet. Nothing shown here is live.")
        case .snapshotting:
            return ConnectionNotice(
                title: "Catching up",
                message: "Loading the latest from the Server before you can act.")
        case .frozen(.updateRequired(let update)):
            let versions = "This Server speaks protocol \(update.required); this app speaks \(update.client)."
            switch update.remedy {
            case .updateApp:
                return ConnectionNotice(title: "Update required", message: "\(versions) Update the app to continue.")
            case .updateServer:
                return ConnectionNotice(
                    title: "Update required",
                    message: "\(versions) Ask the Server's administrator to update it.")
            }
        case .frozen:
            return ConnectionNotice(
                title: "Reconnecting",
                message: "Something changed on the Server. Reloading before you can act.")
        }
    }
}
