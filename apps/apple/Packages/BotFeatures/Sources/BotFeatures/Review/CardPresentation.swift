import BotAPI
import BotAuth
import BotSync
import Foundation

/// How a card was closed.
public enum ReviewOutcome: String, Hashable, Sendable {
    case approved, denied, chosen, claimed, expired, cancelled

    public var title: String {
        switch self {
        case .approved: "Approved"
        case .denied: "Denied"
        case .chosen: "Chosen"
        case .claimed: "Taken over"
        case .expired: "Expired"
        case .cancelled: "Cancelled"
        }
    }

    init(_ resolution: Resolution) {
        self = switch resolution.outcome {
        case .approved: .approved
        case .denied: .denied
        case .chosen: .chosen
        case .claimed: .claimed
        case .expired: .expired
        case .cancelled: .cancelled
        }
    }

    init?(_ effect: ReviewOption.Effect) {
        switch effect {
        case .approve: self = .approved
        case .deny: self = .denied
        case .choose: self = .chosen
        case .claim: self = .claimed
        }
    }
}

/// Who closed a card, as this device can tell.
public enum ReviewDecider: Hashable, Sendable {
    /// A decision from this device, in any window.
    case thisDevice
    /// The same Account on another device or client.
    case elsewhere
    /// Its time ran out.
    case timeout
    /// The Server cancelled it.
    case server
}

/// What one card shows and whether its buttons work, from the mirror's copy, this device's
/// decision, the stream and the lock. Pure, so every window draws the same card the same way.
public struct CardPresentation: Equatable, Sendable {
    public enum Status: Equatable, Sendable {
        /// Decide now.
        case ready
        /// A decision from this device is on its way.
        case deciding
        /// The answer to this device's decision was lost; botd is being asked what happened.
        case unconfirmed
        /// Closed. Nothing more to decide.
        case resolved(ReviewOutcome, by: ReviewDecider)
        /// The card changed after it was reviewed; its new revision is on its way.
        case changed
        /// This build can't decide it.
        case blocked([ReviewBlock])
        /// Its time ran out; botd closes it.
        case expired
        /// The app is locked.
        case locked
        /// The Protocol Versions differ.
        case updateRequired(UpdateRequired)
        /// Not live: connecting, catching up, frozen or offline.
        case notLive(SyncPhase)
        /// The last try failed and nothing was decided.
        case failed(ReviewFailure)
    }

    public let card: ReviewCard
    public let status: Status

    /// Whether Approve and Deny work. Only when nothing stands in the way.
    public var canDecide: Bool {
        switch status {
        case .ready: true
        case .failed(let failure): failure.retryable
        default: false
        }
    }

    /// The options to show as buttons.
    public var options: [ReviewOption] { card.options }

    public static func present(
        _ card: ReviewCard, decision: ReviewDesk.Decision?, phase: SyncPhase, lock: LockState, now: Date
    ) -> CardPresentation {
        CardPresentation(card: card, status: status(card, decision, phase, lock, now))
    }

    private static func status(
        _ card: ReviewCard, _ decision: ReviewDesk.Decision?, _ phase: SyncPhase, _ lock: LockState, _ now: Date
    ) -> Status {
        if !card.isOpen {
            guard let resolution = card.resolution else { return .blocked([.malformed("a closed card without a resolution")]) }
            return .resolved(ReviewOutcome(resolution), by: decider(resolution, decision))
        }

        var failure: ReviewFailure?
        switch decision {
        case .superseded(let resolution, _):
            return .resolved(ReviewOutcome(resolution), by: decider(resolution, decision))
        case .decided(let optionID, _, _):
            let effect = card.options.first { $0.id == optionID }?.effect
            if let outcome = effect.flatMap(ReviewOutcome.init) { return .resolved(outcome, by: .thisDevice) }
            return .deciding
        case .challenging, .deciding:
            return .deciding
        case .unconfirmed:
            return .unconfirmed
        case .stale(let rev, _):
            if counter(card.rev) < counter(rev) { return .changed }
        case .failed(let failed, let rev):
            if rev == card.rev { failure = failed }
        case nil:
            break
        }

        if !card.isReviewable { return .blocked(card.blocks) }
        if card.isExpired(at: now) { return .expired }
        if lock == .locked { return .locked }
        switch phase {
        case .live: break
        case .frozen(.updateRequired(let update)): return .updateRequired(update)
        default: return .notLive(phase)
        }
        if case .updateRequired(let update) = failure { return .updateRequired(update) }
        if let failure { return .failed(failure) }
        return .ready
    }

    private static func decider(_ resolution: Resolution, _ decision: ReviewDesk.Decision?) -> ReviewDecider {
        switch resolution.by {
        case .timeout: return .timeout
        case .server: return .server
        case .account:
            if case .decided(_, _, let decisionID?) = decision, decisionID == resolution.decisionId { return .thisDevice }
            return .elsewhere
        }
    }

    private static func counter(_ text: String) -> UInt64 { ProtocolCounter.value(text) ?? 0 }
}

extension CardPresentation {
    /// What the card says about its state, or `nil` when it's ready.
    public var notice: (title: String, message: String)? {
        switch status {
        case .ready:
            return nil
        case .deciding:
            return ("Sending", "Your decision is on its way.")
        case .unconfirmed:
            return ("Checking", "The answer was lost. Checking with the Server whether your decision landed. It won't be sent twice.")
        case .resolved(let outcome, let by):
            switch by {
            case .thisDevice: return (outcome.title, "\(outcome.title) on this device.")
            case .elsewhere: return (outcome.title, "\(outcome.title) on another device.")
            case .timeout: return ("Expired", "Nobody decided in time.")
            case .server: return (outcome.title, "The Server closed this card.")
            }
        case .changed:
            return ("Changed", "This card changed after you reviewed it. Loading the new version to review.")
        case .blocked(let blocks):
            if blocks.contains(where: \.needsUpdate) {
                return ("Update to review", "This card has content this version of the app can't show safely. Update the app to decide it.")
            }
            return ("Can't review", "This card doesn't match what the Server signed, so it can't be decided here.")
        case .expired:
            return ("Expired", "This card's time ran out.")
        case .locked:
            return ("Locked", "Unlock to decide.")
        case .updateRequired:
            return ("Update required", "This app and the Server speak different versions. Update to decide.")
        case .notLive(let phase):
            return ConnectionNotice.for(phase).map { ($0.title, "Decisions need a live connection. \($0.message)") }
                ?? ("Offline", "Decisions need a live connection.")
        case .failed(let failure):
            return ("Not decided", Self.message(failure))
        }
    }

    private static func message(_ failure: ReviewFailure) -> String {
        switch failure {
        case .locked: "The app locked before your decision was sent. Review it again."
        case .offline: "The connection dropped before anything was decided. Review it again."
        case .challengeRejected: "The review expired before your decision arrived. Review it again."
        case .signedOut: "You're signed out. Sign in again to decide."
        case .updateRequired: "Update the app to decide."
        case .forbidden(let message): message
        case .gone: "This card is no longer available."
        case .refused(let message): message
        }
    }
}
