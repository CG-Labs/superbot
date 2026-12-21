import BotAPI
import Crypto

/// A card's digest as botd computes it when the card opens (ADR 0360, ADR 0378): `sha256:` and
/// the hex SHA-256 of the RFC 8785 canonical JSON of `{card, kind, options, rev, terms, title}`.
/// It covers exactly what a reviewer sees, so a decision names what was displayed.
public enum CardDigest {
    public static func of(_ card: Card) -> String {
        "sha256:" + hex(SHA256.hash(data: Array(canonical(card).utf8)))
    }

    /// The canonical JSON the digest covers.
    static func canonical(_ card: Card) -> String {
        let shown: JSON = .object([
            "card": .string(card.id),
            "kind": .string(card.kind.rawValue),
            "options": .array(card.options.map { option in
                .object(["effect": .string(option.effect.rawValue), "id": .string(option.id), "label": .string(option.label)])
            }),
            "rev": .string(card.rev),
            "terms": .array(card.terms.map { term in .object(["label": .string(term.label), "value": .string(term.value)]) }),
            "title": .string(card.title),
        ])
        var out = ""
        shown.write(to: &out)
        return out
    }

    /// The JSON a card's digest needs: strings, arrays and objects.
    enum JSON {
        case string(String)
        case array([JSON])
        case object([String: JSON])

        /// RFC 8785: keys sorted by their UTF-16 code units, no whitespace, strings escaped as
        /// ECMAScript's `JSON.stringify` does.
        func write(to out: inout String) {
            switch self {
            case .string(let text):
                Self.write(string: text, to: &out)
            case .array(let items):
                out += "["
                for (index, item) in items.enumerated() {
                    if index > 0 { out += "," }
                    item.write(to: &out)
                }
                out += "]"
            case .object(let members):
                out += "{"
                let keys = members.keys.sorted { $0.utf16.lexicographicallyPrecedes($1.utf16) }
                for (index, key) in keys.enumerated() {
                    if index > 0 { out += "," }
                    Self.write(string: key, to: &out)
                    out += ":"
                    members[key]?.write(to: &out)
                }
                out += "}"
            }
        }

        private static func write(string: String, to out: inout String) {
            out += "\""
            for scalar in string.unicodeScalars {
                switch scalar {
                case "\"": out += "\\\""
                case "\\": out += "\\\\"
                case "\u{08}": out += "\\b"
                case "\u{0C}": out += "\\f"
                case "\n": out += "\\n"
                case "\r": out += "\\r"
                case "\t": out += "\\t"
                case _ where scalar.value < 0x20:
                    let digits = String(scalar.value, radix: 16)
                    out += "\\u" + String(repeating: "0", count: 4 - digits.count) + digits
                default:
                    out.unicodeScalars.append(scalar)
                }
            }
            out += "\""
        }
    }

    private static func hex(_ digest: SHA256.Digest) -> String {
        let digits = Array("0123456789abcdef")
        var text = ""
        for byte in digest {
            text.append(digits[Int(byte >> 4)])
            text.append(digits[Int(byte & 0x0F)])
        }
        return text
    }
}
