import BotAPI

/// A position in one partition's ordered stream: the last event this window applied.
public struct StreamCursor: Hashable, Sendable, Codable {
    public let partition: Partition
    public let sequence: UInt64

    public init(partition: Partition, sequence: UInt64) {
        self.partition = partition
        self.sequence = sequence
    }
}

public enum FreezeReason: Equatable, Sendable {
    /// An event skipped ahead of the cursor, so something was missed.
    case gap(expected: UInt64, received: UInt64)
    /// botd no longer holds events after the cursor.
    case cursorExpired
    /// The Account's access changed, so what's shown may no longer be allowed.
    case accessChanged
    /// A snapshot arrived for another Server or Account.
    case foreignSnapshot
    case updateRequired(UpdateRequired)
}

public enum SyncPhase: Equatable, Sendable {
    case disconnected
    case snapshotting
    case live(StreamCursor)
    /// Interaction stops until a fresh snapshot replaces everything shown.
    case frozen(FreezeReason)
}

public enum SyncSignal: Equatable, Sendable {
    case connect
    case snapshotLoaded(StreamCursor)
    case event(sequence: UInt64)
    case cursorExpired
    case accessChanged
    case protocolMismatch(UpdateRequired)
    case disconnect
}

/// Decides when a window may act on one partition. A window acts only while live on a contiguous
/// stream; any gap, expired cursor, access change or protocol mismatch freezes it until a fresh
/// snapshot. Offline caches and queued intents never count as live. Transport and persistence
/// arrive with A2 and A4; this is the rule they must obey.
public struct SyncGate: Equatable, Sendable {
    public let partition: Partition
    public private(set) var phase: SyncPhase = .disconnected

    public init(partition: Partition) {
        self.partition = partition
    }

    public var allowsActions: Bool {
        if case .live = phase { return true }
        return false
    }

    /// Whether the window should ask botd for a fresh snapshot.
    public var needsSnapshot: Bool {
        switch phase {
        case .frozen(.updateRequired), .disconnected, .snapshotting, .live:
            return false
        case .frozen:
            return true
        }
    }

    public mutating func apply(_ signal: SyncSignal) {
        switch (signal, phase) {
        case (.protocolMismatch(let update), _):
            phase = .frozen(.updateRequired(update))
        case (_, .frozen(.updateRequired)):
            if signal == .disconnect { phase = .disconnected }
        case (.connect, _):
            phase = .snapshotting
        case (.snapshotLoaded(let cursor), .snapshotting):
            phase = cursor.partition == partition ? .live(cursor) : .frozen(.foreignSnapshot)
        case (.snapshotLoaded, _):
            break
        case (.event(let sequence), .live(let cursor)):
            if sequence <= cursor.sequence { return }
            let expected = cursor.sequence + 1
            phase = sequence == expected
                ? .live(StreamCursor(partition: partition, sequence: sequence))
                : .frozen(.gap(expected: expected, received: sequence))
        case (.event, _):
            break
        case (.cursorExpired, .disconnected):
            break
        case (.cursorExpired, _):
            phase = .frozen(.cursorExpired)
        case (.accessChanged, .disconnected):
            break
        case (.accessChanged, _):
            phase = .frozen(.accessChanged)
        case (.disconnect, _):
            phase = .disconnected
        }
    }
}
