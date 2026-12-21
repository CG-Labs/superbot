import Foundation

/// Every control and region of the briefing screen. The screen shows exactly the controls in
/// ``BriefingState/focusOrder``, in that order, so VoiceOver and keyboard focus follow it.
public enum BriefingControl: Hashable, Sendable {
    case title
    case status
    case notices
    case connect
    case time
    case timezone
    case saveSchedule
    case pause
    case resume
    case sources
    case source(String)
    case disconnect
    case confirmDisconnect
    case cancelDisconnect
    case refresh

    /// Stable, for UI tests.
    public var identifier: String {
        switch self {
        case .title: "briefing.title"
        case .status: "briefing.status"
        case .notices: "briefing.notices"
        case .connect: "briefing.connect"
        case .time: "briefing.time"
        case .timezone: "briefing.timezone"
        case .saveSchedule: "briefing.saveSchedule"
        case .pause: "briefing.pause"
        case .resume: "briefing.resume"
        case .sources: "briefing.sources"
        case .source(let id): "briefing.source.\(id)"
        case .disconnect: "briefing.disconnect"
        case .confirmDisconnect: "briefing.confirmDisconnect"
        case .cancelDisconnect: "briefing.cancelDisconnect"
        case .refresh: "briefing.refresh"
        }
    }
}

/// Accessibility traits, independent of SwiftUI so tests check them on every platform.
public struct BriefingTraits: OptionSet, Hashable, Sendable {
    public let rawValue: Int
    public init(rawValue: Int) { self.rawValue = rawValue }

    public static let button = BriefingTraits(rawValue: 1 << 0)
    public static let header = BriefingTraits(rawValue: 1 << 1)
    public static let staticText = BriefingTraits(rawValue: 1 << 2)
    public static let link = BriefingTraits(rawValue: 1 << 3)
    public static let updatesFrequently = BriefingTraits(rawValue: 1 << 4)
    public static let adjustable = BriefingTraits(rawValue: 1 << 5)
}

/// What VoiceOver says for one control, and whether it works now.
public struct AccessibilityMetadata: Equatable, Sendable {
    public let identifier: String
    public let label: String
    /// What activating does, or why it can't now.
    public let hint: String?
    public let value: String?
    public let traits: BriefingTraits
    public let isEnabled: Bool

    public init(
        identifier: String, label: String, hint: String? = nil, value: String? = nil, traits: BriefingTraits,
        isEnabled: Bool = true
    ) {
        self.identifier = identifier
        self.label = label
        self.hint = hint
        self.value = value
        self.traits = traits
        self.isEnabled = isEnabled
    }
}

extension BriefingState {
    /// The controls on screen now, in reading and focus order.
    public var focusOrder: [BriefingControl] {
        guard isVisible else { return [] }
        var order: [BriefingControl] = [.title, .status]
        if !notices.isEmpty { order.append(.notices) }
        switch setupStep {
        case .connectInbox: order.append(.connect)
        case .waitingForConsent: order += [.connect, .refresh]
        case .chooseSchedule, .complete: order += [.time, .timezone, .saveSchedule]
        case .unavailable: break
        }
        if let routine { order.append(routine.paused ? .resume : .pause) }
        if flag == .on, let digest, !digest.citations.isEmpty {
            order.append(.sources)
            order += digest.citations.map { .source($0.id) }
        }
        if hasSomethingToStop { order.append(.disconnect) }
        if !order.contains(.refresh) { order.append(.refresh) }
        return order
    }

    /// Where focus starts: the next thing to do, or the status.
    public var initialFocus: BriefingControl {
        switch setupStep {
        case .connectInbox: .connect
        case .chooseSchedule: .time
        case .unavailable, .waitingForConsent, .complete: .status
        }
    }

    /// One sentence on where the briefing stands.
    public var statusSummary: String {
        if lock == .locked { return "Locked. Unlock SuperBot to see your briefing." }
        var parts: [String] = []
        switch source {
        case .unknown: parts.append("Loading.")
        case .unconfigured: parts.append("This Server can't read Microsoft 365 inboxes.")
        case .disconnected: parts.append("Microsoft 365 inbox not connected.")
        case .awaitingConsent: parts.append("Waiting for you to finish connecting in your browser.")
        case .connected(let account):
            parts.append(account.username.map { "Reading \($0) (read only)." } ?? "Inbox connected (read only).")
        }
        if let schedule {
            parts.append(schedule.paused ? "Paused. \(schedule.summary)." : "\(schedule.summary).")
            if let next = schedule.next { parts.append("\(next).") }
            if let last = schedule.lastRun { parts.append("\(last).") }
        } else if source.isConnected {
            parts.append("No daily time set.")
        }
        if let coverage = digest?.coverage { parts.append(coverage) }
        return parts.joined(separator: " ")
    }

    public func accessibility(_ control: BriefingControl, time: String? = nil, timezone: String? = nil)
        -> AccessibilityMetadata
    {
        let id = control.identifier
        switch control {
        case .title:
            return AccessibilityMetadata(identifier: id, label: "Daily Briefing", traits: .header)
        case .status:
            return AccessibilityMetadata(
                identifier: id, label: "Briefing status", value: statusSummary, traits: [.staticText, .updatesFrequently])
        case .notices:
            return AccessibilityMetadata(
                identifier: id, label: "Coverage notices", value: notices.map(\.text).joined(separator: " "),
                traits: .staticText)
        case .connect:
            let waiting = setupStep == .waitingForConsent
            return action(
                .connect, id: id, label: waiting ? "Open Microsoft sign-in again" : "Connect Microsoft 365 inbox",
                hint: "Opens Microsoft's sign-in page in your browser. SuperBot only asks to read your inbox.")
        case .time:
            return action(
                .saveSchedule, id: id, label: "Briefing time", hint: "Choose when the briefing arrives each day.",
                value: time ?? routine?.time ?? "07:30", traits: .adjustable)
        case .timezone:
            return action(
                .saveSchedule, id: id, label: "Time zone", hint: "Choose the time zone for the daily time.",
                value: timezone ?? routine?.timezone, traits: .button)
        case .saveSchedule:
            return action(
                .saveSchedule, id: id, label: routine == nil ? "Start Daily Briefing" : "Save schedule",
                hint: "Sends a briefing of your inbox every day at this time.")
        case .pause:
            return action(
                .pause, id: id, label: "Pause Daily Briefing",
                hint: "Stops new briefings until you resume. Your inbox isn't read while paused.")
        case .resume:
            return action(
                .resume, id: id, label: "Resume Daily Briefing", hint: "Starts briefings again at the next daily time.")
        case .sources:
            return AccessibilityMetadata(identifier: id, label: "Sources in the latest briefing", traits: .header)
        case .source(let citationID):
            guard let citation = digest?.citations.first(where: { $0.id == citationID }) else {
                return AccessibilityMetadata(
                    identifier: id, label: "Source no longer in the briefing", traits: .staticText, isEnabled: false)
            }
            guard citation.available else {
                return AccessibilityMetadata(
                    identifier: id, label: "Original unavailable: \(citation.label)",
                    hint: "The original message can't be opened.", traits: .staticText, isEnabled: false)
            }
            return action(
                .openSource, id: id, label: "Open original: \(citation.label)",
                hint: "Opens this exact message in Outlook on the web, outside SuperBot.", traits: .link,
                busy: activity == .openingSource(citation.id))
        case .disconnect:
            return action(
                .disconnect, id: id, label: "Disconnect inbox",
                hint: "Removes SuperBot's access to your inbox and stops the daily briefing. Asks first.")
        case .confirmDisconnect:
            return action(
                .disconnect, id: id, label: "Disconnect",
                hint: "Removes SuperBot's access to your inbox and stops the daily briefing.")
        case .cancelDisconnect:
            return AccessibilityMetadata(
                identifier: id, label: "Cancel", hint: "Keeps your inbox connected.", traits: .button)
        case .refresh:
            return action(.refresh, id: id, label: "Refresh", hint: "Checks the Server for the latest status.")
        }
    }

    private func action(
        _ action: BriefingAction, id: String, label: String, hint: String, value: String? = nil,
        traits: BriefingTraits = .button, busy: Bool = false
    ) -> AccessibilityMetadata {
        switch availability(action) {
        case .enabled:
            return AccessibilityMetadata(
                identifier: id, label: label, hint: hint, value: value, traits: traits, isEnabled: true)
        case .disabled(let why):
            return AccessibilityMetadata(
                identifier: id, label: label, hint: busy ? "Opening." : why, value: value, traits: traits,
                isEnabled: false)
        }
    }
}
