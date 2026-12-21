import Foundation
import SuperBotProtocol

public typealias RevisionConflict = Components.Schemas.RevisionConflict
/// A Draft's tombstone of the revision a send consumed.
public typealias DraftSent = Components.Schemas.Draft.SentPayload

/// Client command IDs: generated once per user intent, stored before the first request, and
/// reused for every retry of it, so botd answers a retry with the original receipt.
public enum CommandID {
    /// A fresh ID that fits the contract's pattern: `cmd_` and 32 lowercase hex digits.
    public static func make() -> String {
        "cmd_" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    }

    public static func isValid(_ id: String) -> Bool {
        WireFormat.isCommandID(id)
    }
}

extension Command {
    /// `draft.save`: the composer text over the revision it was based on (`0` for none).
    public static func draftSave(
        id: String, threadID: String, baseRev: UInt64, text: String, version: ProtocolVersion = .current
    ) -> Command {
        .draft_save(
            .init(
                protocolVersion: version.rawValue, commandId: id, kind: .draft_save, threadId: threadID,
                baseRev: String(baseRev), text: text))
    }

    /// `message.send`: creates the message and consumes Draft revision `draftRev` in one commit.
    /// Never queued offline.
    public static func messageSend(
        id: String, threadID: String, draftRev: UInt64, text: String, version: ProtocolVersion = .current
    ) -> Command {
        .message_send(
            .init(
                protocolVersion: version.rawValue, commandId: id, kind: .message_send, threadId: threadID,
                draftRev: String(draftRev), text: text))
    }

    /// `read.advance`: read through one committed message at its exact sequence.
    public static func readAdvance(
        id: String, threadID: String, messageID: String, seq: UInt64, version: ProtocolVersion = .current
    ) -> Command {
        .read_advance(
            .init(
                protocolVersion: version.rawValue, commandId: id, kind: .read_advance, threadId: threadID,
                messageId: messageID, seq: String(seq)))
    }
}

extension CommandRejection {
    /// The stale revision and the current state, when that's why botd refused.
    public var revisionConflict: RevisionConflict? {
        if case .revisionConflict(let conflict) = self { return conflict }
        return nil
    }

    /// The command ID already named another request: a client bug, never retried.
    public var isCommandIDReused: Bool {
        if case .commandIdReused = self { return true }
        return false
    }
}

extension RevisionConflict {
    /// The Draft as botd holds it now: the body's, or an empty revision when botd sent none.
    public var currentDraft: Draft {
        draft ?? Draft(threadId: entity.id, rev: entity.rev, text: "")
    }
}

/// The contract's limit on Draft and message text, in Unicode scalars as botd counts them.
public enum DraftText {
    public static let maximumLength = 100_000

    public static func fits(_ text: String) -> Bool {
        text.unicodeScalars.count <= maximumLength
    }
}
