#if canImport(SwiftUI)
import BotDesign
import SwiftUI

extension EnvironmentValues {
    /// This build's update channel. Each app sets its own; the default offers no link.
    @Entry public var updateChannel: UpdateChannel = .manual
}

/// Inline guidance for a Server whose Protocol Version differs from this app's.
public struct UpdateGuidanceView: View {
    private let guidance: UpdateGuidance
    @Environment(\.openURL) private var openURL

    public init(_ guidance: UpdateGuidance) {
        self.guidance = guidance
    }

    public var body: some View {
        InlineUpdateBanner(guidance.title, message: guidance.message, action: action)
    }

    private var action: InlineUpdateBanner.Action? {
        switch guidance.action {
        case .open(let url, let label):
            InlineUpdateBanner.Action(label) { openURL(url) }
        case .updateManually, .askServerAdmin:
            nil
        }
    }
}
#endif
