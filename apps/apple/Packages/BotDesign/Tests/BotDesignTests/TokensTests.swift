import BotDesign
import Foundation
import Testing

/// The tokens are copied from the Expo app's `tokens.json`; this fails when the two drift apart.
@Suite struct TokensTests {
    let json: [String: Any]

    init() throws {
        let repo = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // BotDesignTests
            .deletingLastPathComponent()  // Tests
            .deletingLastPathComponent()  // BotDesign
            .deletingLastPathComponent()  // Packages
            .deletingLastPathComponent()  // apple
            .deletingLastPathComponent()  // apps
            .deletingLastPathComponent()
        let data = try Data(contentsOf: repo.appendingPathComponent("apps/client/src/tokens.json"))
        json = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    func hex(_ appearance: String, _ key: String) throws -> UInt32 {
        let colors = try #require((json["color"] as? [String: Any])?[appearance] as? [String: String])
        let value = try #require(colors[key])
        return try #require(UInt32(value.dropFirst(), radix: 16), "\(key) is \(value)")
    }

    func number(_ group: String, _ key: String) throws -> Double {
        let values = try #require(json[group] as? [String: Any])
        return try #require((values[key] as? NSNumber)?.doubleValue)
    }

    @Test(arguments: [
        ("bg", Tokens.Palette.background),
        ("surface", Tokens.Palette.surface),
        ("raised", Tokens.Palette.raised),
        ("border", Tokens.Palette.border),
        ("text", Tokens.Palette.text),
        ("textMuted", Tokens.Palette.textMuted),
        ("accent", Tokens.Palette.accent),
        ("accentSoft", Tokens.Palette.accentSoft),
        ("warning", Tokens.Palette.warning),
        ("warningSoft", Tokens.Palette.warningSoft),
    ])
    func coloursMatchTheApp(_ key: String, _ swatch: Tokens.Swatch) throws {
        #expect(try hex("light", key) == swatch.light, "light \(key)")
        #expect(try hex("dark", key) == swatch.dark, "dark \(key)")
    }

    @Test func spacingAndRadiiMatchTheApp() throws {
        let space: [(String, CGFloat)] = [
            ("xxs", Tokens.Space.xxs), ("xs", Tokens.Space.xs), ("sm", Tokens.Space.sm), ("md", Tokens.Space.md),
            ("lg", Tokens.Space.lg), ("xl", Tokens.Space.xl), ("xxl", Tokens.Space.xxl), ("xxxl", Tokens.Space.xxxl),
        ]
        for (key, value) in space {
            #expect(try number("space", key) == Double(value), "space.\(key)")
        }
        let radius: [(String, CGFloat)] = [
            ("sm", Tokens.Radius.sm), ("md", Tokens.Radius.md), ("lg", Tokens.Radius.lg), ("xl", Tokens.Radius.xl),
        ]
        for (key, value) in radius {
            #expect(try number("radius", key) == Double(value), "radius.\(key)")
        }
    }
}
