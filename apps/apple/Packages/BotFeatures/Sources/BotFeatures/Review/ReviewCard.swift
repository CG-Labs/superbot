import BotAPI
import Foundation

/// Why this build can't take a decision on a card. A blocked card is still shown in full, with
/// any character that could hide or disguise text made visible, but its decision buttons stay
/// off: the contract's rule is that a client which can't render a term or option blocks the
/// review and prompts an update, rather than leaving anything out.
public enum ReviewBlock: Hashable, Sendable {
    /// A kind of card this build can't review yet (a choice or a Handoff).
    case unsupportedKind(String)
    /// An option whose effect this kind of card can't have, so this build can't say what
    /// choosing it would do.
    case unsupportedOption(id: String, effect: String)
    /// Text with characters that could hide or disguise what it says: control characters,
    /// direction overrides, invisible, private-use or unassigned characters.
    case unsafeText(field: String)
    /// The digest doesn't cover what the card shows, so a decision couldn't name it.
    case digestMismatch
    /// The card breaks the contract.
    case malformed(String)

    /// Whether a newer app might review it: unknown kinds and options, or characters this
    /// build's Unicode tables don't know.
    public var needsUpdate: Bool {
        switch self {
        case .unsupportedKind, .unsupportedOption, .unsafeText: true
        case .digestMismatch, .malformed: false
        }
    }
}

/// One term exactly as botd fixed it when the card opened.
public struct ReviewTerm: Hashable, Sendable {
    public let label: String
    public let value: String

    /// What to display: the exact text, or, where it holds a character that could hide
    /// something, the text with each such character shown as its code point.
    public var shownLabel: String { ReviewText.visible(label, multiline: false) }
    public var shownValue: String { ReviewText.visible(value, multiline: true) }
}

public struct ReviewOption: Hashable, Sendable, Identifiable {
    public enum Effect: String, Hashable, Sendable {
        case approve, deny, choose, claim
    }

    public let id: String
    /// botd's label, part of the digest. Buttons say what the effect does in the app's own
    /// words, so a label can't make Approve look like Deny.
    public let label: String
    public let effect: Effect

    /// The button's title.
    public var title: String {
        switch effect {
        case .approve: "Approve"
        case .deny: "Deny"
        case .choose: "Choose"
        case .claim: "Take over"
        }
    }

    /// botd's label when it says something the title doesn't.
    public var detail: String? {
        let shown = ReviewText.visible(label, multiline: false)
        return shown.compare(title, options: [.caseInsensitive]) == .orderedSame ? nil : shown
    }
}

/// A card as a reviewer sees it: its title, every term in order and its options, exactly as
/// botd fixed them, with the revision and digest a decision names.
public struct ReviewCard: Hashable, Sendable, Identifiable {
    public enum Kind: String, Hashable, Sendable {
        case approval, choice, handoff
    }

    public let id: String
    public let kind: Kind
    public let threadID: String
    public let botID: String
    public let rev: String
    public let digest: String
    public let title: String
    public let terms: [ReviewTerm]
    public let options: [ReviewOption]
    public let createdAt: Date
    public let expiresAt: Date
    public let isOpen: Bool
    public let resolution: Resolution?
    /// Why this build can't decide it; empty when it can.
    public let blocks: [ReviewBlock]

    public var shownTitle: String { ReviewText.visible(title, multiline: false) }
    public var isReviewable: Bool { blocks.isEmpty }

    /// The longest texts the contract allows, in code points.
    static let maximumTitle = 500
    static let maximumLabel = 200
    static let maximumValue = 10_000

    public init(_ card: Card) {
        id = card.id
        kind = switch card.kind {
        case .approval: .approval
        case .choice: .choice
        case .handoff: .handoff
        }
        threadID = card.threadId
        botID = card.botId
        rev = card.rev
        digest = card.digest
        title = card.title
        terms = card.terms.map { ReviewTerm(label: $0.label, value: $0.value) }
        options = card.options.map { option in
            let effect: ReviewOption.Effect = switch option.effect {
            case .approve: .approve
            case .deny: .deny
            case .choose: .choose
            case .claim: .claim
            }
            return ReviewOption(id: option.id, label: option.label, effect: effect)
        }
        createdAt = Date(timeIntervalSince1970: TimeInterval(card.createdAt) / 1000)
        expiresAt = Date(timeIntervalSince1970: TimeInterval(card.expiresAt) / 1000)
        isOpen = card.state == .open
        resolution = card.resolution
        blocks = Self.blocks(card)
    }

    /// Whether the card's time ran out: botd closes it as expired, so no decision can win.
    public func isExpired(at now: Date) -> Bool { now >= expiresAt }

    private static func blocks(_ card: Card) -> [ReviewBlock] {
        var blocks: [ReviewBlock] = []
        if card.kind != .approval { blocks.append(.unsupportedKind(card.kind.rawValue)) }
        for option in card.options where card.kind == .approval && ![.approve, .deny].contains(option.effect) {
            blocks.append(.unsupportedOption(id: option.id, effect: option.effect.rawValue))
        }

        if ProtocolCounter.value(card.rev) == nil { blocks.append(.malformed("revision \(card.rev) is not a counter")) }
        if card.terms.isEmpty { blocks.append(.malformed("no terms")) }
        if card.options.isEmpty { blocks.append(.malformed("no options")) }
        if Set(card.options.map(\.id)).count != card.options.count { blocks.append(.malformed("two options share an ID")) }
        if card.state == .open && card.resolution != nil { blocks.append(.malformed("an open card with a resolution")) }

        func check(_ text: String, _ field: String, maximum: Int, multiline: Bool, required: Bool) {
            if required && text.allSatisfy(\.isWhitespace) { blocks.append(.malformed("\(field) is empty")) }
            if text.unicodeScalars.count > maximum { blocks.append(.malformed("\(field) is over \(maximum) characters")) }
            if !ReviewText.isSafe(text, multiline: multiline) { blocks.append(.unsafeText(field: field)) }
        }
        check(card.title, "title", maximum: maximumTitle, multiline: false, required: true)
        for (index, term) in card.terms.enumerated() {
            check(term.label, "term \(index + 1) label", maximum: maximumLabel, multiline: false, required: true)
            check(term.value, "term \(index + 1) value", maximum: maximumValue, multiline: true, required: false)
        }
        for (index, option) in card.options.enumerated() {
            check(option.label, "option \(index + 1) label", maximum: maximumLabel, multiline: false, required: true)
        }

        if CardDigest.of(card) != card.digest { blocks.append(.digestMismatch) }
        return blocks
    }
}

/// Which characters a card may show as they are. Anything that could make the text read
/// differently from what botd fixed (an invisible character inside an address, a direction
/// override that reverses an amount, a character this build's Unicode tables don't know) blocks
/// the decision and is shown as its code point instead.
public enum ReviewText {
    public static func isSafe(_ text: String, multiline: Bool) -> Bool {
        text.allSatisfy { isSafe($0, multiline: multiline) }
    }

    /// The text with every unsafe character replaced by its code points, such as `⟨U+202E⟩`.
    public static func visible(_ text: String, multiline: Bool) -> String {
        guard !isSafe(text, multiline: multiline) else { return text }
        var shown = ""
        for character in text {
            if isSafe(character, multiline: multiline) {
                shown.append(character)
                continue
            }
            for scalar in character.unicodeScalars {
                if isSafe(scalar, multiline: multiline) {
                    shown.unicodeScalars.append(scalar)
                } else {
                    let digits = String(scalar.value, radix: 16, uppercase: true)
                    shown += "⟨U+" + String(repeating: "0", count: max(0, 4 - digits.count)) + digits + "⟩"
                }
            }
        }
        return shown
    }

    /// Invisible characters are allowed only where an emoji needs them: a zero-width joiner
    /// between two pictographs, as in a family; a text or emoji variation selector right after an
    /// emoji, as in ❤️; and the tags of a whole subdivision flag, as in 🏴󠁧󠁢󠁳󠁣󠁴󠁿. Anywhere else they
    /// hide between letters.
    private static func isSafe(_ character: Character, multiline: Bool) -> Bool {
        let scalars = Array(character.unicodeScalars)
        let flag = flagTags(scalars)
        for (index, scalar) in scalars.enumerated() where !isSafe(scalar, multiline: multiline) {
            guard index > 0, let first = scalars.first, isSafe(first, multiline: multiline) else { return false }
            switch scalar.value {
            case 0x200D:
                guard index < scalars.count - 1, isPictograph(first), isPictograph(scalars[index + 1]) else { return false }
            case 0xFE0E, 0xFE0F:
                guard scalars[index - 1].properties.isEmoji, !isInvisible(scalars[index - 1]) else { return false }
            case 0xE0020...0xE007F:
                guard flag?.contains(index) == true else { return false }
            default:
                return false
            }
        }
        return true
    }

    private static func isSafe(_ scalar: Unicode.Scalar, multiline: Bool) -> Bool {
        if isInvisible(scalar) { return false }
        switch scalar.properties.generalCategory {
        case .control:
            return multiline && (scalar == "\n" || scalar == "\t")
        case .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate, .unassigned:
            return false
        default:
            return true
        }
    }

    /// Characters that draw nothing whatever their category: every default-ignorable code point
    /// (joiners, variation selectors, tags, the combining grapheme joiner, Hangul fillers, …) and
    /// the blank Braille pattern.
    private static func isInvisible(_ scalar: Unicode.Scalar) -> Bool {
        scalar.properties.isDefaultIgnorableCodePoint || scalar == "\u{2800}"
    }

    /// Where a well-formed subdivision flag's tags sit: right after 🏴, three to six tags for
    /// lowercase letters or digits (a region and subdivision such as `gbsct`), then the cancel tag.
    private static func flagTags(_ scalars: [Unicode.Scalar]) -> ClosedRange<Int>? {
        guard scalars.first == "\u{1F3F4}", let end = scalars.firstIndex(of: "\u{E007F}") else { return nil }
        let spec = scalars[1..<end]
        guard (3...6).contains(spec.count),
            spec.allSatisfy({ (0xE0030...0xE0039).contains($0.value) || (0xE0061...0xE007A).contains($0.value) })
        else { return nil }
        return 1...end
    }

    private static func isPictograph(_ scalar: Unicode.Scalar) -> Bool {
        scalar.value > 0x7F && scalar.properties.isEmoji
    }
}
