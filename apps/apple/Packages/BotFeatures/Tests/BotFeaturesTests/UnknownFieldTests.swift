import BotAPI
@testable import BotFeatures
import BotStore
import BotSync
import Foundation
import Testing

/// A card with anything this build doesn't know never reaches review: the wire refuses it
/// whole, so no window can show it with a field left out, and no decision can name it.
@Suite struct UnknownFieldTests {
    private static func change(_ what: String) -> [String: Any] {
        switch what {
        case "an extra field": ["risk": "high"]
        case "an unknown kind": ["kind": "poll"]
        case "an unknown state": ["state": "paused"]
        case "a term extension": ["terms": [["label": "To", "value": "x", "format": "currency"]]]
        case "an unknown effect": ["options": [["id": "a", "label": "Approve", "effect": "approve_all"]]]
        default: ["resolution": ["outcome": "vetoed", "decisionId": "d", "decidedAt": 1, "by": "account"]]
        }
    }

    @Test(arguments: [
        "an extra field", "an unknown kind", "an unknown state", "a term extension", "an unknown effect",
        "an unknown resolution outcome",
    ])
    func theWireRefusesCardsWithUnknownFields(_ what: String) throws {
        let card = try ReviewFixtures.approval().merging(Self.change(what)) { $1 }
        #expect(throws: (any Error).self, "\(what)") { try ReviewFixtures.card(card) }
    }

    @Test func aStreamCarryingAnUnknownFieldFreezesAndTheCardIsNeverReviewed() async throws {
        let known = try ReviewFixtures.approval()
        let botd = try FakeBotd(cards: [known])
        let phone = try await ReviewDevice("ios", botd: botd)
        try await phone.openWindow()
        let shown = try await phone.review("card_test")

        var extended = known
        extended["rev"] = "2"
        extended["terms"] = [["label": "Payee", "value": "Acme Ltd"], ["label": "Amount", "value": "€9,000.00"]]
        extended["digest"] = CardDigest.of(try ReviewFixtures.card(extended))
        extended["fineprint"] = "and every later invoice"
        botd.upsert(extended)

        try await until("actions stop") { await !phone.isLive() }
        try await Task.sleep(for: .milliseconds(50))
        #expect(await !phone.isLive(), "the stream stays refused: the snapshot carries the field too")
        #expect(await phone.card("card_test")?.rev == "1", "revision 2 never enters the mirror")

        await #expect(throws: ReviewRefusal.offline) { try await phone.desk.decide("approve", on: shown) }
        let phase = await phone.hub.sync(for: phone.partition)!.phase
        let presentation = CardPresentation.present(shown, decision: nil, phase: phase, lock: .unlocked, now: phone.clock.now)
        #expect(!presentation.canDecide)
        #expect(botd.challenges(from: "ios").isEmpty)
        #expect(botd.decides(from: "ios").isEmpty)
    }

    @Test func aSnapshotCarryingAnUnknownFieldNeverGoesLive() async throws {
        var card = try ReviewFixtures.approval()
        card["policy"] = ["autoApprove": true]
        let botd = try FakeBotd(cards: [card])
        let phone = try await ReviewDevice("ios", botd: botd)
        let sync = await phone.hub.attach(UUID(), to: phone.partition)
        try await until("a snapshot was tried") { botd.requests(from: "ios", "GET", "/api/v1/snapshot").count >= 2 }
        #expect(await !sync.allowsActions)
        #expect(await phone.store.mirror(for: phone.partition) == nil)
    }
}
