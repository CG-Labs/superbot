import BotAPI
import BotSync
import Foundation

/// Cards for previews. Their digests are computed, so they review like real ones.
enum ReviewSamples {
    static let expiresAt: Int64 = 4_102_444_800_000

    /// A caught-up stream on the first demo Account.
    @MainActor static var live: SyncPhase {
        let partition = AccountDirectory.demo().entries[0].partition
        return .live(StreamCursor(partition: partition, sequence: 1))
    }

    static func approval(
        id: String = "card_preview", title: String = "Send the Q3 report to finance?",
        terms: [(String, String)] = [("To", "finance@example.com"), ("Total", "€1,240.00")]
    ) -> ReviewCard {
        var card = Card(
            id: id, kind: .approval, threadId: "thr_preview", botId: "bot_preview", rev: "1", state: .open,
            title: title, terms: terms.map { CardTerm(label: $0.0, value: $0.1) },
            options: [
                CardOption(id: "opt_approve", label: "Approve", effect: .approve),
                CardOption(id: "opt_deny", label: "Deny", effect: .deny),
            ],
            digest: "", expiresAt: expiresAt, createdAt: 1_797_728_000_000)
        card.digest = CardDigest.of(card)
        return ReviewCard(card)
    }

    static func closed(_ outcome: Resolution.OutcomePayload, by: Resolution.ByPayload) -> ReviewCard {
        let open = approval(id: "card_preview_closed")
        var card = Card(
            id: open.id, kind: .approval, threadId: open.threadID, botId: open.botID, rev: "2", state: .closed,
            title: open.title, terms: open.terms.map { CardTerm(label: $0.label, value: $0.value) },
            options: [
                CardOption(id: "opt_approve", label: "Approve", effect: .approve),
                CardOption(id: "opt_deny", label: "Deny", effect: .deny),
            ],
            digest: "", expiresAt: expiresAt, createdAt: 1_797_728_000_000,
            resolution: Resolution(
                outcome: outcome, optionId: outcome == .approved ? "opt_approve" : nil, decisionId: "dec_preview",
                decidedAt: 1_797_728_100_000, by: by))
        card.digest = CardDigest.of(card)
        return ReviewCard(card)
    }
}
