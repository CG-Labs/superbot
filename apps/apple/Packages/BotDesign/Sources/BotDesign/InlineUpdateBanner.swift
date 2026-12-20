#if canImport(SwiftUI)
import SwiftUI

/// An inline "Update required" notice for one Server, with at most one action, such as opening
/// the App Store. It sits in the content, never as a modal: the rest of the app keeps working.
public struct InlineUpdateBanner: View {
    public struct Action {
        let label: String
        let systemImage: String
        let perform: @MainActor () -> Void

        public init(
            _ label: String, systemImage: String = "arrow.down.circle", perform: @escaping @MainActor () -> Void
        ) {
            self.label = label
            self.systemImage = systemImage
            self.perform = perform
        }
    }

    private let title: String
    private let message: String
    private let action: Action?

    public init(_ title: String, message: String, action: Action? = nil) {
        self.title = title
        self.message = message
        self.action = action
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: Tokens.Space.md) {
            HStack(alignment: .top, spacing: Tokens.Space.md) {
                Image(systemName: "arrow.triangle.2.circlepath.circle")
                    .foregroundStyle(Color.botWarning)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: Tokens.Space.xs) {
                    Text(title).font(.headline)
                    Text(message).font(.subheadline).foregroundStyle(Color.botTextMuted)
                }
                Spacer(minLength: 0)
            }
            .accessibilityElement(children: .combine)
            if let action {
                Button(action: action.perform) {
                    Label(action.label, systemImage: action.systemImage)
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.botAccent)
            }
        }
        .padding(Tokens.Space.lg)
        .background(Color.botWarningSoft, in: RoundedRectangle(cornerRadius: Tokens.Radius.md, style: .continuous))
    }
}
#endif
