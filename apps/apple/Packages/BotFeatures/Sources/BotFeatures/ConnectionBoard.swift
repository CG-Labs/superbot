import BotAPI
import BotSync
import Observation

/// Each partition's connection to its Server, shared by every window: two windows on the same
/// Account see the same state. The preview build doesn't connect yet; ``MirrorSessions`` builds
/// the hub whose streams will drive these gates.
@MainActor @Observable
public final class ConnectionBoard {
    private var gates: [Partition: SyncGate] = [:]
    /// Phases reported by a running ``MirrorSync``, which owns its gate.
    private var phases: [Partition: SyncPhase] = [:]

    public init() {}

    public func gate(for partition: Partition) -> SyncGate {
        gates[partition] ?? SyncGate(partition: partition)
    }

    public func apply(_ signal: SyncSignal, to partition: Partition) {
        var gate = gate(for: partition)
        gate.apply(signal)
        gates[partition] = gate
    }

    /// Shows the phase a running sync reports.
    public func show(_ phase: SyncPhase, for partition: Partition) {
        phases[partition] = phase
    }

    public func phase(for partition: Partition) -> SyncPhase {
        phases[partition] ?? gate(for: partition).phase
    }

    public func forget(_ partition: Partition) {
        gates[partition] = nil
        phases[partition] = nil
    }
}

/// What a window tells the reader while it can't act on a partition.
public struct ConnectionNotice: Equatable, Sendable {
    public let title: String
    public let message: String
    /// Set when the Protocol Versions differ: what to do about it.
    public let update: UpdateGuidance?

    public init(title: String, message: String, update: UpdateGuidance? = nil) {
        self.title = title
        self.message = message
        self.update = update
    }

    /// `nil` while live: nothing to say.
    public static func `for`(_ phase: SyncPhase, channel: UpdateChannel = .manual) -> ConnectionNotice? {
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
        case .replaying:
            return ConnectionNotice(
                title: "Catching up",
                message: "Receiving what changed while you were away before you can act.")
        case .frozen(.updateRequired(let update)):
            let guidance = UpdateGuidance(update, channel: channel)
            return ConnectionNotice(title: guidance.title, message: guidance.message, update: guidance)
        case .frozen:
            return ConnectionNotice(
                title: "Reconnecting",
                message: "Something changed on the Server. Reloading before you can act.")
        }
    }
}
