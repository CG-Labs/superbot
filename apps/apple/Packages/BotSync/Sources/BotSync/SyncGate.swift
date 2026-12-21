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
    /// botd refused the cursor for another reason: invalid, foreign, or too far behind.
    case cursorRefused(ResnapshotReason)
    /// The log started a new epoch, so the cursor names a log that's gone.
    case epochChanged
    /// The Account's access changed, so what's shown may no longer be allowed.
    case accessChanged
    /// A snapshot arrived for another Server or Account.
    case foreignSnapshot
    /// A record or body broke the contract.
    case malformed(String)
    case updateRequired(UpdateRequired)

    /// What a `410 resnapshot_required` or a `reset` record means for the window.
    public init(_ reason: ResnapshotReason) {
        switch reason {
        case .cursorExpired: self = .cursorExpired
        case .epochChanged: self = .epochChanged
        case .accessChanged: self = .accessChanged
        case .cursorInvalid, .foreignCursor, .lagged: self = .cursorRefused(reason)
        }
    }
}

public enum SyncPhase: Equatable, Sendable {
    case disconnected
    case snapshotting
    /// The stream is open from the cursor and replaying; actions wait for `caught_up`.
    case replaying(StreamCursor)
    /// Caught up on an open, gap-free stream.
    case live(StreamCursor)
    /// Interaction stops until a fresh snapshot replaces everything shown.
    case frozen(FreezeReason)
}

public enum SyncSignal: Equatable, Sendable {
    /// The window is fetching a fresh snapshot.
    case connect
    case snapshotLoaded(StreamCursor)
    /// The window reopens the stream from a cursor it already holds, such as its stored mirror's
    /// or the one it had before the network dropped. A frozen window can't resume: it needs a
    /// fresh snapshot.
    case resume(StreamCursor)
    case event(sequence: UInt64)
    /// The stream's `caught_up` record: replay reached the head at `sequence`.
    case caughtUp(sequence: UInt64)
    case cursorExpired
    case accessChanged
    case freeze(FreezeReason)
    case protocolMismatch(UpdateRequired)
    case disconnect
}

/// Decides when a window may act on one partition. A window acts only once caught up on a live,
/// contiguous stream; any gap, expired cursor, access change, malformed record or protocol
/// mismatch freezes it until a fresh snapshot, and a frozen window stays frozen while offline.
/// Offline caches and queued intents never count as live. BotAPI's transport (A2) and the
/// mirror (A4) obey this rule.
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
        case .frozen(.updateRequired), .disconnected, .snapshotting, .replaying, .live:
            return false
        case .frozen:
            return true
        }
    }

    /// The cursor of the open stream, while there is one.
    public var cursor: StreamCursor? {
        switch phase {
        case .replaying(let cursor), .live(let cursor): cursor
        case .disconnected, .snapshotting, .frozen: nil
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
            phase = cursor.partition == partition ? .replaying(cursor) : .frozen(.foreignSnapshot)
        case (.snapshotLoaded, _):
            break
        case (.resume(let cursor), .disconnected):
            phase = cursor.partition == partition ? .replaying(cursor) : .frozen(.foreignSnapshot)
        case (.resume, _):
            break
        case (.event(let sequence), .replaying(let cursor)), (.event(let sequence), .live(let cursor)):
            if sequence <= cursor.sequence { return }
            let expected = cursor.sequence + 1
            guard sequence == expected else {
                phase = .frozen(.gap(expected: expected, received: sequence))
                return
            }
            let next = StreamCursor(partition: partition, sequence: sequence)
            phase = if case .live = phase { .live(next) } else { .replaying(next) }
        case (.event, _):
            break
        case (.caughtUp(let sequence), .replaying(let cursor)), (.caughtUp(let sequence), .live(let cursor)):
            if sequence == cursor.sequence {
                phase = .live(cursor)
            } else if sequence > cursor.sequence {
                phase = .frozen(.gap(expected: cursor.sequence + 1, received: sequence))
            }
        case (.caughtUp, _):
            break
        case (.cursorExpired, .disconnected):
            break
        case (.cursorExpired, _):
            phase = .frozen(.cursorExpired)
        case (.accessChanged, .disconnected):
            break
        case (.accessChanged, _):
            phase = .frozen(.accessChanged)
        case (.freeze(let reason), _):
            phase = .frozen(reason)
        case (.disconnect, .frozen):
            break
        case (.disconnect, _):
            phase = .disconnected
        }
    }
}
