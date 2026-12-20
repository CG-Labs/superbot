import Foundation

/// Design tokens shared with the Expo app and the console (ADR 0335). The source of truth is
/// `apps/client/src/tokens.json`; these values must match it.
public enum Tokens {
    public enum Space {
        public static let xxs: CGFloat = 2
        public static let xs: CGFloat = 4
        public static let sm: CGFloat = 8
        public static let md: CGFloat = 12
        public static let lg: CGFloat = 16
        public static let xl: CGFloat = 24
        public static let xxl: CGFloat = 32
        public static let xxxl: CGFloat = 48
    }

    public enum Radius {
        public static let sm: CGFloat = 8
        public static let md: CGFloat = 12
        public static let lg: CGFloat = 16
        public static let xl: CGFloat = 22
    }

    /// A colour as 0xRRGGBB for light and dark appearance.
    public struct Swatch: Equatable, Sendable {
        public let light: UInt32
        public let dark: UInt32
    }

    public enum Palette {
        public static let background = Swatch(light: 0xFAF9F7, dark: 0x1B1A19)
        public static let surface = Swatch(light: 0xF3F1ED, dark: 0x151413)
        public static let raised = Swatch(light: 0xFFFFFF, dark: 0x252422)
        public static let border = Swatch(light: 0xE5E1DB, dark: 0x32302D)
        public static let text = Swatch(light: 0x1F1E1C, dark: 0xECEAE6)
        public static let textMuted = Swatch(light: 0x5F5C57, dark: 0xAAA59D)
        public static let accent = Swatch(light: 0x2563EB, dark: 0x5B93F5)
        public static let accentSoft = Swatch(light: 0xE8EFFD, dark: 0x1D2A40)
        public static let warning = Swatch(light: 0x9A5A0E, dark: 0xE9A23B)
        public static let warningSoft = Swatch(light: 0xFBF1E1, dark: 0x33281A)
    }
}
