#if canImport(SwiftUI)
import SwiftUI

#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

extension Color {
    /// A token colour that follows the system's light or dark appearance.
    public init(_ swatch: Tokens.Swatch) {
        #if canImport(UIKit)
        self.init(uiColor: UIColor { traits in
            UIColor(rgb: traits.userInterfaceStyle == .dark ? swatch.dark : swatch.light)
        })
        #elseif canImport(AppKit)
        self.init(nsColor: NSColor(name: nil) { appearance in
            let dark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return NSColor(rgb: dark ? swatch.dark : swatch.light)
        })
        #endif
    }

    public static let botAccent = Color(Tokens.Palette.accent)
    public static let botBackground = Color(Tokens.Palette.background)
    public static let botSurface = Color(Tokens.Palette.surface)
    public static let botTextMuted = Color(Tokens.Palette.textMuted)
    public static let botWarning = Color(Tokens.Palette.warning)
    public static let botWarningSoft = Color(Tokens.Palette.warningSoft)
}

#if canImport(UIKit)
extension UIColor {
    fileprivate convenience init(rgb: UInt32) {
        self.init(
            red: CGFloat((rgb >> 16) & 0xFF) / 255,
            green: CGFloat((rgb >> 8) & 0xFF) / 255,
            blue: CGFloat(rgb & 0xFF) / 255,
            alpha: 1)
    }
}
#elseif canImport(AppKit)
extension NSColor {
    fileprivate convenience init(rgb: UInt32) {
        self.init(
            srgbRed: CGFloat((rgb >> 16) & 0xFF) / 255,
            green: CGFloat((rgb >> 8) & 0xFF) / 255,
            blue: CGFloat(rgb & 0xFF) / 255,
            alpha: 1)
    }
}
#endif

/// A soft notice for states that block interaction, such as "Update required" or "Reconnecting".
public struct NoticeBanner: View {
    private let title: String
    private let message: String
    private let systemImage: String

    public init(_ title: String, message: String, systemImage: String = "exclamationmark.triangle") {
        self.title = title
        self.message = message
        self.systemImage = systemImage
    }

    public var body: some View {
        HStack(alignment: .top, spacing: Tokens.Space.md) {
            Image(systemName: systemImage)
                .foregroundStyle(Color.botWarning)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Tokens.Space.xs) {
                Text(title).font(.headline)
                Text(message).font(.subheadline).foregroundStyle(Color.botTextMuted)
            }
            Spacer(minLength: 0)
        }
        .padding(Tokens.Space.lg)
        .background(Color.botWarningSoft, in: RoundedRectangle(cornerRadius: Tokens.Radius.md, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}
#endif
