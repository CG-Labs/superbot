import BotAPI
import Foundation

/// What a notice is about, as botd's opaque APNs payload names it (ADR 0370). Anything else
/// is a plain ``notice``.
public enum AlertKind: String, Sendable, Equatable, CaseIterable {
    case approval
    case routine
    case briefing
    case test
    case roleRequest = "role_request"
    case roleDecision = "role_decision"
    case notice
}

/// The `sb` part of a SuperBot notification: a kind and a few IDs, nothing else. The `aps`
/// part (the lock screen's fixed sentence) is never read, and nothing in a payload is trusted
/// beyond picking where to go: what to show is fetched over the protocol after unlocking.
public struct AlertPayload: Sendable, Equatable {
    /// The notification's ID, botd's `apns-id`.
    public let id: String?
    public let kind: AlertKind
    /// The protocol's Server ID (`GET /api/protocol`'s `server.id`), not an origin.
    public let server: String?
    public let thread: BotID?
    /// The approval, for ``AlertKind/approval``.
    public let action: String?

    public init(id: String? = nil, kind: AlertKind, server: String?, thread: BotID? = nil, action: String? = nil) {
        self.id = id
        self.kind = kind
        self.server = server
        self.thread = thread
        self.action = action
    }

    /// From a notification's `userInfo`. `nil` when it isn't a version 1 SuperBot payload.
    public init?(userInfo: [AnyHashable: Any]) {
        guard let fields = userInfo["sb"] as? [String: Any] else { return nil }
        self.init(fields: fields)
    }

    /// From a whole APNs payload as JSON.
    public init?(json: Data) {
        guard let object = try? JSONSerialization.jsonObject(with: json) as? [String: Any],
            let fields = object["sb"] as? [String: Any]
        else { return nil }
        self.init(fields: fields)
    }

    private init?(fields: [String: Any]) {
        guard (fields["v"] as? Int) == 1 else { return nil }
        let kind = (fields["kind"] as? String).flatMap(AlertKind.init(rawValue:)) ?? .notice
        self.init(
            id: Self.opaque(fields["id"]), kind: kind, server: Self.opaque(fields["server"]),
            thread: Self.opaque(fields["thread"]).map(BotID.init(rawValue:)), action: Self.opaque(fields["action"]))
    }

    /// Where a tap goes, once the app is unlocked on the matching Account.
    public var destination: AlertDestination {
        switch kind {
        case .approval:
            if let action { return .approval(action, thread: thread) }
        case .routine, .briefing:
            return .briefing(thread: thread)
        case .test, .roleRequest, .roleDecision, .notice:
            break
        }
        return thread.map(AlertDestination.thread) ?? .inbox
    }

    /// An ID as botd makes them: 1 to 64 letters, digits, `_` or `-`. Anything else is dropped,
    /// as botd drops it, so text can't ride in one.
    static func opaque(_ value: Any?) -> String? {
        guard let string = value as? String, (1...64).contains(string.utf8.count),
            string.utf8.allSatisfy({ byte in
                (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte) || (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte)
                    || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) || byte == UInt8(ascii: "_")
                    || byte == UInt8(ascii: "-")
            })
        else { return nil }
        return string
    }
}

/// Where a tapped notice takes the person, inside the Account it was for.
public enum AlertDestination: Sendable, Equatable {
    /// An approval card, in its Bot's thread when known.
    case approval(String, thread: BotID?)
    /// What a Routine (such as the Daily Briefing) produced, in its Bot's thread when known.
    case briefing(thread: BotID?)
    case thread(BotID)
    /// The Account's Bot list, when a notice names nothing more specific.
    case inbox
}
