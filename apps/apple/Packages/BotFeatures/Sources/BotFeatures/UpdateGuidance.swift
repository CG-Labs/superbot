import BotAPI
import Foundation

/// Where this build gets its updates. The link is the app's own, fixed at build time: a Server
/// only says who has to act (Q21) and never sends an installer link.
public enum UpdateChannel: Equatable, Sendable {
    case appStore(URL)
    case testFlight(URL)
    /// Built from source or installed by hand: there's no link to offer.
    case manual
}

/// What to tell the reader about a Protocol Version mismatch on one Server, and what they can do.
public struct UpdateGuidance: Equatable, Sendable {
    public enum Action: Equatable, Sendable {
        /// Open this build's own update channel.
        case open(URL, label: String)
        /// Update by hand; there's no link to open.
        case updateManually
        /// This app is ahead of the Server: only its administrator can fix it.
        case askServerAdmin
    }

    public let title: String
    public let message: String
    public let action: Action

    public init(_ update: UpdateRequired, channel: UpdateChannel) {
        title = "Update required"
        let versions: String
        if let client = update.clientVersion {
            versions = "This Server speaks protocol \(update.serverVersion); this app speaks \(client)."
        } else {
            versions = "This Server speaks protocol \(update.serverVersion); this app didn't say which it speaks."
        }
        let stays = "You can still read what's here and sign out. Your other Servers aren't affected."
        switch update.route {
        case .updateClient:
            message = "\(versions) Update the app to use this Server again. \(stays)"
            switch channel {
            case .appStore(let url): action = .open(url, label: "Update in the App Store")
            case .testFlight(let url): action = .open(url, label: "Update in TestFlight")
            case .manual: action = .updateManually
            }
        case .contactServerAdmin:
            message = "\(versions) Ask the Server's administrator to update it. \(stays)"
            action = .askServerAdmin
        }
    }
}
