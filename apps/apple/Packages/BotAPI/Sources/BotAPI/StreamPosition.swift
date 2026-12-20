/// Where one window is in its partition's ordered log: the epoch, the last applied sequence and
/// the cursor to resume after (`Last-Event-ID`). It starts at a snapshot's cursor and moves only
/// when a commit applies cleanly, so a reconnect never skips or replays a commit.
public struct StreamPosition: Equatable, Sendable {
    public let epoch: String
    public private(set) var sequence: UInt64
    public private(set) var cursor: String

    /// What to do with a commit record.
    public enum Step: Equatable, Sendable {
        /// Apply the envelope's changes; the position moved to its cursor. Commit both together.
        case apply
        /// Already applied (a duplicate or a replay); ignore it.
        case skip
        /// Something was missed or the log changed: freeze interaction and resnapshot.
        case resnapshot(Break)
    }

    public enum Break: Equatable, Sendable {
        /// The envelope follows `prev`, but this window applied `applied`.
        case gap(applied: UInt64, prev: UInt64)
        /// The envelope belongs to another epoch of the log.
        case epochChanged(String)
    }

    public init(epoch: String, sequence: UInt64, cursor: String) throws(BotAPIError) {
        guard WireFormat.isCursor(cursor) else { throw .invalidArgument("not a cursor") }
        self.epoch = epoch
        self.sequence = sequence
        self.cursor = cursor
    }

    /// The position a snapshot hands over: its epoch, head and cursor.
    public init(snapshot: Snapshot) throws(BotAPIError) {
        guard let head = WireFormat.counter(snapshot.head) else {
            throw .malformedResponse("snapshot head \(snapshot.head) is not a counter")
        }
        guard WireFormat.isCursor(snapshot.cursor) else {
            throw .malformedResponse("snapshot cursor is not a cursor")
        }
        self.epoch = snapshot.epoch
        self.sequence = head
        self.cursor = snapshot.cursor
    }

    /// Classifies a commit and, when it applies, moves to its cursor. Ignore `seq` at or below the
    /// applied one; require `prev` to be the applied one and `seq` to follow it, else resnapshot.
    public mutating func accept(cursor: String, envelope: Envelope) throws(BotAPIError) -> Step {
        guard let seq = WireFormat.counter(envelope.seq), let prev = WireFormat.counter(envelope.prev) else {
            throw .malformedStream("commit counters are not decimal strings")
        }
        guard WireFormat.isCursor(cursor) else { throw .malformedStream("commit cursor is not a cursor") }
        guard prev < seq, seq - prev == 1 else {
            throw .malformedStream("commit \(seq) does not follow \(prev)")
        }
        guard envelope.epoch == epoch else { return .resnapshot(.epochChanged(envelope.epoch)) }
        if seq <= sequence { return .skip }
        guard prev == sequence else { return .resnapshot(.gap(applied: sequence, prev: prev)) }
        sequence = seq
        self.cursor = cursor
        return .apply
    }
}
