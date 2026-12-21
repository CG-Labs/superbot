import BotAPI
@testable import BotFeatures
import Foundation
import Testing

/// A card shows exactly what botd fixed, and anything this build can't show safely blocks the
/// decision instead of being left out.
@Suite struct ReviewCardTests {
    private func review(_ object: [String: Any]) throws -> ReviewCard {
        ReviewCard(try ReviewFixtures.card(object))
    }

    // MARK: Digest

    @Test func everyFixtureCardRevisionMatchesItsDigest() throws {
        var checked = 0
        for name in try ReviewFixtures.names {
            for object in ReviewFixtures.cards(in: try ReviewFixtures.load(name)) {
                let card = try ReviewFixtures.card(object)
                #expect(CardDigest.of(card) == card.digest, "\(name): \(card.id) at revision \(card.rev)")
                checked += 1
            }
        }
        #expect(checked >= 4, "M4 alone carries three revisions")
    }

    @Test func canonicalJSONSortsKeysByUTF16AndEscapesLikeJavaScript() {
        let json: CardDigest.JSON = .object([
            "\u{1F600}": .string("1"), "\u{E000}": .string("2"), "a\nb": .string("\u{0007}é/\"\\\u{08}\u{0C}\r\t"),
        ])
        var out = ""
        json.write(to: &out)
        #expect(out == "{\"a\\nb\":\"\\u0007é/\\\"\\\\\\b\\f\\r\\t\",\"\u{1F600}\":\"1\",\"\u{E000}\":\"2\"}")
    }

    @Test func theDigestCoversTitleTermsOptionsRevisionAndID() throws {
        let card = try ReviewFixtures.card(try ReviewFixtures.m4Card("card_rpt2", rev: "1"))
        #expect(
            CardDigest.canonical(card)
                == #"{"card":"card_rpt2","kind":"approval","options":[{"effect":"approve","id":"approve","label":"Approve"},{"effect":"deny","id":"deny","label":"Deny"}],"rev":"1","terms":[{"label":"Amount","value":"$120.00"}],"title":"Refund a customer"}"#
        )
        var changed = card
        changed.terms[0].value = "$1,200.00"
        #expect(CardDigest.of(changed) != card.digest)
        #expect(ReviewCard(changed).blocks == [.digestMismatch], "terms that differ from what botd signed are refused")
    }

    // MARK: Exact terms

    @Test func showsTheTitleAndEveryTermExactlyInOrder() throws {
        let card = try review(try ReviewFixtures.m4Card("card_rpt", rev: "6"))
        #expect(card.isReviewable)
        #expect(card.shownTitle == card.title)
        #expect(card.terms.map(\.shownLabel) == ["To", "Total"])
        #expect(card.terms.map(\.shownValue) == ["finance@example.com", "€1,240.00"])
        #expect(card.rev == "6")
        #expect(card.digest == "sha256:9a391cb4a6799de620117961e52ef0e7ad8c26ab6dcfeea5e0aabdf50d63b4b9")
        #expect(card.options.map(\.title) == ["Approve", "Deny"])
        #expect(card.options.map(\.detail) == [nil, nil])
        #expect(card.expiresAt == Date(timeIntervalSince1970: 1_797_728_440))
    }

    @Test func keepsLongMultilineValuesAndEmojiWhole() throws {
        let note = String(repeating: "Line of the memo.\n", count: 300)
            + "Signed 👨‍👩‍👧 🇬🇧 café ❤️ ☺︎ 1️⃣ 👁️‍🗨️ ❤️‍🔥 🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}"
        let card = try review(try ReviewFixtures.approval(terms: [("Memo", note), ("Ünïcödé", "日本語 · עברית")]))
        #expect(card.isReviewable)
        #expect(card.terms[0].shownValue == note)
        #expect(card.terms[1].shownLabel == "Ünïcödé")
        #expect(card.terms[1].shownValue == "日本語 · עברית")
    }

    @Test func buttonsSayWhatTheEffectDoesWhateverTheLabel() throws {
        let card = try review(
            try ReviewFixtures.approval(options: [("go", "Send it", "approve"), ("stop", "Approve", "deny")]))
        #expect(card.isReviewable)
        #expect(card.options.map(\.title) == ["Approve", "Deny"])
        #expect(card.options.map(\.detail) == ["Send it", "Approve"], "a Deny labelled Approve still reads Deny")
    }

    // MARK: Blocks

    @Test func unsafeCharactersBlockTheDecisionAndShowAsCodePoints() throws {
        let cases: [(String, String)] = [
            ("finance\u{202E}moc.elpmaxe@", "finance⟨U+202E⟩moc.elpmaxe@"),
            ("acme\u{200B}corp", "acme⟨U+200B⟩corp"),
            ("pay\u{0007}now", "pay⟨U+0007⟩now"),
            ("acct\u{E000}1", "acct⟨U+E000⟩1"),
            ("a\u{2028}b", "a⟨U+2028⟩b"),
            ("x\u{200D}y", "x⟨U+200D⟩y"),
            ("\u{0378}", "⟨U+0378⟩"),
            ("€1\r\n240", "€1⟨U+000D⟩\n240"),
            ("acme\u{034F}corp", "acme⟨U+034F⟩corp"),
            ("acme\u{2060}corp", "acme⟨U+2060⟩corp"),
            ("acme\u{180E}corp", "acme⟨U+180E⟩corp"),
            ("acme\u{17B4}corp", "acme⟨U+17B4⟩corp"),
            ("acme\u{3164}corp", "acme⟨U+3164⟩corp"),
            ("acme\u{115F}corp", "acme⟨U+115F⟩corp"),
            ("acme\u{FFA0}corp", "acme⟨U+FFA0⟩corp"),
            ("acme\u{2800}corp", "acme⟨U+2800⟩corp"),
            ("acme\u{FE0F}corp", "acme⟨U+FE0F⟩corp"),
            ("acme\u{FE00}corp", "acme⟨U+FE00⟩corp"),
            ("acme\u{E0101}corp", "acme⟨U+E0101⟩corp"),
            ("acme\u{E0001}corp", "acme⟨U+E0001⟩corp"),
            ("acme\u{E0063}corp", "acme⟨U+E0063⟩corp"),
            ("\u{1F600}\u{E0063}", "\u{1F600}⟨U+E0063⟩"),
            ("\u{1F600}\u{FE0F}\u{FE0F}", "\u{1F600}⟨U+FE0F⟩⟨U+FE0F⟩"),
            ("\u{1F468}\u{200D}\u{034F}", "\u{1F468}⟨U+200D⟩⟨U+034F⟩"),
        ]
        for (value, shown) in cases {
            let card = try review(try ReviewFixtures.approval(terms: [("To", value)]))
            #expect(card.blocks == [.unsafeText(field: "term 1 value")], "\(shown)")
            #expect(card.terms[0].shownValue == shown)
            #expect(card.blocks.allSatisfy { $0.needsUpdate })
        }
    }

    /// Tags after 🏴 are shown only as a whole subdivision flag; any other tags are drawn as
    /// code points and block the decision.
    @Test func onlyWholeSubdivisionFlagsMayCarryTags() throws {
        func tags(_ text: String) -> [Unicode.Scalar] { text.unicodeScalars.map { Unicode.Scalar($0.value + 0xE0000)! } }
        let cancel: Unicode.Scalar = "\u{E007F}"
        let malformed: [[Unicode.Scalar]] = [
            tags("c"),
            tags("gbsct"),
            [cancel],
            tags("gb") + [cancel],
            tags("gbengxx") + [cancel],
            tags("GBSCT") + [cancel],
            tags("gb-ct") + [cancel],
            tags("gbsct") + [cancel] + tags("c"),
            tags("gbsct") + [cancel, cancel],
        ]
        for sequence in malformed {
            var value = "acme🏴"
            value.unicodeScalars.append(contentsOf: sequence)
            value += "corp"
            let card = try review(try ReviewFixtures.approval(terms: [("To", value)]))
            let codes = sequence.map { "⟨U+" + String($0.value, radix: 16, uppercase: true) + "⟩" }.joined()
            #expect(card.blocks == [.unsafeText(field: "term 1 value")], "\(codes)")
            #expect(card.terms[0].shownValue == "acme🏴" + codes + "corp")
        }
        for region in ["gbeng", "gbsct", "gbwls", "usca", "fr75c"] {
            var value = "Team 🏴"
            value.unicodeScalars.append(contentsOf: tags(region) + [cancel])
            let card = try review(try ReviewFixtures.approval(terms: [("Team", value)]))
            #expect(card.isReviewable, "\(region)")
            #expect(card.terms[0].shownValue == value)
        }
    }

    @Test func titlesAndLabelsMayNotBreakLines() throws {
        let card = try review(try ReviewFixtures.approval(title: "Pay\nnow", terms: [("A\tB", "ok")]))
        #expect(card.blocks == [.unsafeText(field: "title"), .unsafeText(field: "term 1 label")])
        #expect(card.shownTitle == "Pay⟨U+000A⟩now")
        #expect(card.terms[0].shownLabel == "A⟨U+0009⟩B")
    }

    @Test func kindsAndEffectsThisBuildCantDecideAreBlocked() throws {
        let choice = try review(
            try ReviewFixtures.approval(kind: "choice").merging(["options": [["id": "a", "label": "A", "effect": "choose"]]]) { $1 }
                .redigested())
        #expect(choice.blocks == [.unsupportedKind("choice")])
        #expect(choice.blocks[0].needsUpdate)

        let claim = try review(try ReviewFixtures.approval(options: [("approve", "Approve", "approve"), ("take", "Take over", "claim")]))
        #expect(claim.blocks == [.unsupportedOption(id: "take", effect: "claim")])
    }

    @Test func malformedCardsAreBlocked() throws {
        let duplicate = try review(try ReviewFixtures.approval(options: [("a", "Approve", "approve"), ("a", "Deny", "deny")]))
        #expect(duplicate.blocks == [.malformed("two options share an ID")])
        #expect(!duplicate.blocks[0].needsUpdate)

        let blank = try review(try ReviewFixtures.approval(title: "  "))
        #expect(blank.blocks == [.malformed("title is empty")])

        let long = try review(try ReviewFixtures.approval(terms: [("To", String(repeating: "x", count: 10_001))]))
        #expect(long.blocks == [.malformed("term 1 value is over 10000 characters")])

        var open = try ReviewFixtures.approval()
        open["resolution"] = ["outcome": "approved", "decisionId": "dec_1", "decidedAt": 1, "by": "account"]
        #expect(try review(open).blocks == [.malformed("an open card with a resolution")])
    }
}

extension [String: Any] {
    /// The same card with its digest recomputed.
    func redigested() throws -> [String: Any] {
        var card = self
        card["digest"] = CardDigest.of(try ReviewFixtures.card(self))
        return card
    }
}
