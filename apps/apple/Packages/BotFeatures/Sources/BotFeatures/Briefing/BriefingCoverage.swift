import BotAPI
import BotStore
import Foundation

/// One item's source in the latest briefing. The label is the sender's text, quoted by botd: it
/// is shown verbatim, never as Markdown, and never becomes a link. The reference is opened only
/// through botd (``BriefingModel/open(_:)``).
public struct BriefingCitation: Equatable, Sendable, Identifiable {
    public let id: String
    public let label: String
    public let reference: String
    public let available: Bool

    public init(id: String, label: String, reference: String, available: Bool) {
        self.id = id
        self.label = label
        self.reference = reference
        self.available = available
    }
}

/// What the latest Daily Briefing in the reader's private thread says about itself (ADR 0385
/// §10): its date, what it covers, and whether the read was partial. Read only from botd's own
/// fixed lines, never from quoted message text.
public struct BriefingDigest: Equatable, Sendable {
    /// botd's Bot for the private briefing thread.
    public static let botID = "daily-briefing"
    static let threadPrefix = "brf_"
    static let headerPrefix = "**Daily Briefing · "

    public let threadID: String
    public let messageID: String
    /// Unix milliseconds.
    public let postedAt: Int64
    /// The briefing's local date, such as `Mon 21 Dec 2026`.
    public let date: String?
    /// botd's coverage line: the window in the Routine's zone and how many messages it covers.
    public let coverage: String?
    /// "No new messages."
    public let isEmpty: Bool
    /// More than botd reads at once arrived: names when the briefing stops.
    public let partialNotice: String?
    /// The briefing was too long for one message: how many items aren't shown.
    public let notShownNotice: String?
    public let citations: [BriefingCitation]

    /// The latest briefing in `mirror`'s private Daily Briefing thread, if there is one.
    public init?(mirror: SessionMirror) {
        let thread = mirror.threads.values
            .filter { $0.botId == Self.botID && $0.id.hasPrefix(Self.threadPrefix) && !$0.shared }
            .min { $0.id < $1.id }
        guard let thread,
            let message = mirror.messages[thread.id]?.last(where: {
                $0.role == .bot && $0.state == .final && $0.text.hasPrefix(Self.headerPrefix)
            })
        else { return nil }
        self.init(message: message)
    }

    init(message: Message) {
        threadID = message.threadId
        messageID = message.id
        postedAt = message.createdAt
        var date: String?
        var coverage: String?
        var partial: String?
        var notShown: String?
        var empty = false
        for raw in message.text.split(separator: "\n", omittingEmptySubsequences: true) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if date == nil, line.hasPrefix(Self.headerPrefix), line.hasSuffix("**") {
                date = String(line.dropFirst(Self.headerPrefix.count).dropLast(2))
            } else if coverage == nil, line.hasPrefix("Covers your Microsoft 365 inbox from ") {
                coverage = line
            } else if partial == nil, line.hasPrefix("Only the first "), line.hasSuffix("aren't in this briefing.") {
                partial = line
            } else if notShown == nil, line.hasSuffix(" more not shown here: too long for one message.") {
                notShown = line
            } else if line == "No new messages." {
                empty = true
            }
        }
        self.date = date
        self.coverage = coverage
        self.isEmpty = empty
        self.partialNotice = partial
        self.notShownNotice = notShown
        self.citations = (message.citations ?? []).map {
            BriefingCitation(id: $0.id, label: $0.label, reference: $0.ref, available: $0.state == .available)
        }
    }

    public var isPartial: Bool { partialNotice != nil || notShownNotice != nil }
}

/// How the Routine and its last run read on screen: schedule, next and last run, and what went
/// wrong, in the Routine's own zone. botd's free-text reasons are never shown; known codes are.
public struct BriefingSchedule: Equatable, Sendable {
    public enum Health: Equatable, Sendable {
        case ok
        case warning
        case problem
    }

    /// "Every day at 07:30 (Europe/Zurich)".
    public let summary: String
    public let paused: Bool
    /// "Next: Tue 22 Dec at 07:30", absent while paused.
    public let next: String?
    /// "Last run: Mon 21 Dec, delivered".
    public let lastRun: String?
    public let health: Health

    public init(routine: BriefingRoutine, occurrences: [BriefingOccurrence]) {
        let zone = TimeZone(identifier: routine.timezone)
        summary = "Every day at \(routine.time) (\(routine.timezone))"
        paused = routine.paused
        if routine.paused {
            next = nil
        } else if let due = routine.next?.dueAt {
            next = "Next: \(Self.format(due, zone, "EEE d MMM 'at' HH:mm"))"
        } else {
            next = nil
        }
        let latest = occurrences.max { ($0.localDate, $0.dueAt) < ($1.localDate, $1.dueAt) }
        if let latest {
            let day = Self.day(latest.localDate)
            let (text, health) = Self.describe(latest, zone: zone)
            lastRun = "Last run: \(day), \(text)"
            self.health = health
        } else {
            lastRun = nil
            health = .ok
        }
    }

    static func describe(_ occurrence: BriefingOccurrence, zone: TimeZone?) -> (String, Health) {
        switch occurrence.state {
        case .succeeded: return ("delivered", .ok)
        case .running: return ("running now", .ok)
        case .scheduled: return ("scheduled", .ok)
        case .retryScheduled:
            let at = occurrence.nextAttemptAt.map { " at \(format($0, zone, "HH:mm"))" } ?? ""
            return ("Microsoft 365 didn't answer; trying again\(at)", .warning)
        case .skipped: return ("skipped because \(reason(occurrence.reason))", .warning)
        case .failed: return ("failed because \(reason(occurrence.reason))", .problem)
        case .unknown: return ("status unknown", .warning)
        }
    }

    /// botd's reason codes (ADR 0384 §6–8, ADR 0385 §8) in words. Anything else, such as an
    /// upstream error's text, is not repeated.
    static func reason(_ code: String?) -> String {
        switch code {
        case "paused": "the briefing was paused"
        case "removed": "the briefing was turned off"
        case "not_active": "this account can't use the Daily Briefing"
        case "workflow_disabled": "the Daily Briefing was off for your cohort"
        case "source_not_connected": "your inbox wasn't connected"
        case "rescheduled": "the time was changed"
        case "missed": "the Server was offline at the time"
        case "briefing_unavailable": "the Server couldn't write briefings yet"
        default: "of a problem on the Server"
        }
    }

    /// `2026-12-21` as `Mon 21 Dec`, on its own calendar date whatever the zone.
    static func day(_ localDate: String) -> String {
        let parser = DateFormatter()
        parser.locale = Locale(identifier: "en_US_POSIX")
        parser.timeZone = TimeZone(identifier: "UTC")
        parser.dateFormat = "yyyy-MM-dd"
        guard let date = parser.date(from: localDate) else { return localDate }
        parser.dateFormat = "EEE d MMM"
        return parser.string(from: date)
    }

    static func format(_ millis: Int64, _ zone: TimeZone?, _ pattern: String) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = zone ?? TimeZone(identifier: "UTC")
        formatter.dateFormat = pattern
        return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(millis) / 1000))
    }
}
