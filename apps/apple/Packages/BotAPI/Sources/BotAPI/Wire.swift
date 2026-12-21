import SuperBotProtocol

// Protocol v1 bodies, generated from protocol/v1/openapi.yaml by the pinned SuperBotProtocol
// package. BotAPI decodes into these and nothing else, so the client can't drift from the contract.
public typealias ProtocolInfo = Components.Schemas.ProtocolInfo
public typealias Capabilities = Components.Schemas.Capabilities
public typealias Snapshot = Components.Schemas.Snapshot
public typealias HistoryPage = Components.Schemas.HistoryPage
public typealias ReplyState = Components.Schemas.ReplyState
public typealias Command = Components.Schemas.Command
public typealias Receipt = Components.Schemas.Receipt
public typealias CommandRejection = Components.Schemas.CommandRejection
public typealias ChallengeRequest = Components.Schemas.ChallengeRequest
public typealias Challenge = Components.Schemas.Challenge
public typealias CardRejection = Components.Schemas.CardRejection
public typealias Envelope = Components.Schemas.Envelope
public typealias ReplyDelta = Components.Schemas.ReplyDelta
public typealias CaughtUp = Components.Schemas.CaughtUp
public typealias Change = Components.Schemas.Change
public typealias BotSummary = Components.Schemas.BotSummary
public typealias BotArrangement = Components.Schemas.BotArrangement
/// Named so it never shadows Foundation's `Thread`.
public typealias ChatThread = Components.Schemas.Thread
public typealias Message = Components.Schemas.Message
public typealias Draft = Components.Schemas.Draft
public typealias ReadMarker = Components.Schemas.ReadMarker
public typealias UnreadCounts = Components.Schemas.UnreadCounts
public typealias Run = Components.Schemas.Run
public typealias Step = Components.Schemas.Step
public typealias Card = Components.Schemas.Card
public typealias CardTerm = Components.Schemas.CardTerm
public typealias CardOption = Components.Schemas.CardOption
public typealias Resolution = Components.Schemas.Resolution
public typealias CardDecideCommand = Components.Schemas.CardDecideCommand
public typealias AlreadyResolved = Components.Schemas.AlreadyResolved
public typealias StaleReview = Components.Schemas.StaleReview

/// The contract's counters (sequences and revisions) are decimal strings.
public enum ProtocolCounter {
    /// The counter's value, or `nil` when it isn't a non-negative decimal integer of at most 19
    /// digits with no leading zeros.
    public static func value(_ text: String) -> UInt64? {
        WireFormat.counter(text)
    }

    /// Whether `text` is a cursor this client would send back as `Last-Event-ID`.
    public static func isCursor(_ text: String) -> Bool {
        WireFormat.isCursor(text)
    }
}

/// The contract's string patterns for values a client sends back to botd. Checked before
/// sending, so nothing from a Server can smuggle a header or path through this client.
enum WireFormat {
    static func isCursor(_ value: String) -> Bool {
        matches(value, maxLength: 512, extra: "_.~-")
    }

    static func isOpaqueToken(_ value: String) -> Bool {
        matches(value, maxLength: 1024, extra: "_.~-")
    }

    static func isID(_ value: String) -> Bool {
        guard let first = value.utf8.first, isAlphanumeric(first) else { return false }
        return matches(value, maxLength: 128, extra: "_.:-")
    }

    static func isCommandID(_ value: String) -> Bool {
        guard value.utf8.count >= 8, let first = value.utf8.first, isAlphanumeric(first) else { return false }
        return matches(value, maxLength: 128, extra: "_-")
    }

    /// A counter: a non-negative decimal integer with no leading zeros, at most 19 digits.
    static func counter(_ value: String) -> UInt64? {
        let digits = value.utf8
        guard (1...19).contains(digits.count), digits.allSatisfy({ (0x30...0x39).contains($0) }) else { return nil }
        guard digits.count == 1 || digits.first != 0x30 else { return nil }
        return UInt64(value)
    }

    private static func matches(_ value: String, maxLength: Int, extra: String) -> Bool {
        let bytes = value.utf8
        guard (1...maxLength).contains(bytes.count) else { return false }
        let allowed = Set(extra.utf8)
        return bytes.allSatisfy { isAlphanumeric($0) || allowed.contains($0) }
    }

    private static func isAlphanumeric(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte) || (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte)
    }
}
