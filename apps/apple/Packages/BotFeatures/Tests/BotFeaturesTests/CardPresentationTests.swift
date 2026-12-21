import BotAPI
import BotAuth
@testable import BotFeatures
import BotSync
import Foundation
import Testing

/// What each card shows and whether its buttons work, in order of what matters most.
@Suite struct CardPresentationTests {
    private let card = ReviewSamples.approval()
    private let now = Date(timeIntervalSince1970: 1_797_725_000)

    private var live: SyncPhase {
        get throws { .live(StreamCursor(partition: Partition(server: try ServerEndpoint("https://a.example").id, account: "acct_1"), sequence: 1)) }
    }

    private func present(
        _ decision: ReviewDesk.Decision? = nil, on card: ReviewCard? = nil, phase: SyncPhase? = nil,
        lock: LockState = .unlocked, now: Date? = nil
    ) throws -> CardPresentation {
        .present(card ?? self.card, decision: decision, phase: try phase ?? live, lock: lock, now: now ?? self.now)
    }

    private func resolution(_ outcome: Resolution.OutcomePayload, _ id: String = "dec_9") -> Resolution {
        Resolution(outcome: outcome, decisionId: id, decidedAt: 1, by: .account)
    }

    @Test func readyOnlyWhenUnlockedLiveOpenUnexpiredAndReviewable() throws {
        let ready = try present()
        #expect(ready.status == .ready)
        #expect(ready.canDecide)
        #expect(ready.notice == nil)
        #expect(ready.options.map(\.title) == ["Approve", "Deny"])

        #expect(try present(lock: .locked).status == .locked)
        #expect(try present(phase: .replaying(StreamCursor(partition: Partition(server: ServerEndpoint("https://a.example").id, account: "a"), sequence: 1))).canDecide == false)
        #expect(try present(now: card.expiresAt).status == .expired)
    }

    @Test func anotherDevicesWinLocksOutBeforeAnythingElse() throws {
        let won = try present(.superseded(resolution(.denied), rev: "2"), phase: .disconnected, lock: .locked)
        #expect(won.status == .resolved(.denied, by: .elsewhere))
        #expect(won.notice?.message == "Denied on another device.")
        #expect(!won.canDecide)
    }

    @Test func thisDevicesDecisionShowsAtOnceAndMatchesTheClose() throws {
        let mine = try present(.decided(option: "opt_approve", rev: "2", decisionID: "dec_preview"))
        #expect(mine.status == .resolved(.approved, by: .thisDevice))
        #expect(mine.notice?.message == "Approved on this device.")

        let closed = ReviewSamples.closed(.approved, by: .account)
        #expect(try present(.decided(option: "opt_approve", rev: "2", decisionID: "dec_preview"), on: closed).status == .resolved(.approved, by: .thisDevice))
        #expect(try present(.decided(option: "opt_approve", rev: "2", decisionID: "dec_other"), on: closed).status == .resolved(.approved, by: .elsewhere))
        #expect(try present(on: closed).status == .resolved(.approved, by: .elsewhere))
        #expect(try present(on: ReviewSamples.closed(.expired, by: .timeout)).status == .resolved(.expired, by: .timeout))
        #expect(try present(on: ReviewSamples.closed(.cancelled, by: .server)).status == .resolved(.cancelled, by: .server))
    }

    @Test func inFlightDecisionsDisableTheButtons() throws {
        for decision in [
            ReviewDesk.Decision.challenging(option: "opt_approve", rev: "1"),
            .deciding(option: "opt_approve", rev: "1", commandID: "cmd_1"),
        ] {
            #expect(try present(decision).status == .deciding)
            #expect(try !present(decision).canDecide)
        }
        let lost = try present(.unconfirmed(option: "opt_approve", rev: "1", commandID: "cmd_1"))
        #expect(lost.status == .unconfirmed)
        #expect(!lost.canDecide)
    }

    @Test func aStaleReviewWaitsForTheNewRevisionThenReviewsAfresh() throws {
        let stale = ReviewDesk.Decision.stale(rev: "2", digest: "sha256:" + String(repeating: "1", count: 64))
        #expect(try present(stale).status == .changed)
        #expect(try !present(stale).canDecide)
        let revised = ReviewSamples.approval()
        #expect(try present(stale, on: ReviewCard(revisedCard(revised, rev: "2"))).status == .ready)
    }

    private func revisedCard(_ card: ReviewCard, rev: String) throws -> Card {
        var object = try ReviewFixtures.approval(id: card.id, rev: rev, title: card.title)
        object["options"] = card.options.map { ["id": $0.id, "label": $0.label, "effect": $0.effect.rawValue] }
        return try ReviewFixtures.card(try object.redigested())
    }

    @Test func failuresSayWhetherTryingAgainHelps() throws {
        for failure in [ReviewFailure.locked, .offline, .challengeRejected] {
            let shown = try present(.failed(failure, rev: "1"))
            #expect(shown.status == .failed(failure))
            #expect(shown.canDecide)
        }
        for failure in [ReviewFailure.signedOut, .forbidden("No."), .gone, .refused("No.")] {
            #expect(try !present(.failed(failure, rev: "1")).canDecide)
        }
        #expect(try present(.failed(.offline, rev: "0")).status == .ready, "a failure on another revision is forgotten")
        #expect(try present(.failed(.offline, rev: "1"), lock: .locked).status == .locked, "the lock comes first")
    }

    @Test func anUpdateRequiredShowsGuidance() throws {
        let update = UpdateRequired(
            serverVersion: ProtocolVersion(major: 1, minor: 1), clientVersion: .current, direction: .clientOlder,
            route: .updateClient, origin: .stream)
        let frozen = try present(phase: .frozen(.updateRequired(update)))
        #expect(frozen.status == .updateRequired(update))
        #expect(!frozen.canDecide)
        #expect(try present(.failed(.updateRequired(update), rev: "1")).status == .updateRequired(update))
    }

    @Test func blockedCardsExplainWhy() throws {
        let unsafe = ReviewSamples.approval(terms: [("To", "a\u{200B}b")])
        let shown = try present(on: unsafe)
        #expect(shown.status == .blocked([.unsafeText(field: "term 1 value")]))
        #expect(shown.notice?.title == "Update to review")
        #expect(shown.card.terms[0].shownValue == "a⟨U+200B⟩b")

        var forged = try ReviewFixtures.approval()
        forged["title"] = "Something else"
        let mismatch = try present(on: ReviewCard(try ReviewFixtures.card(forged)))
        #expect(mismatch.status == .blocked([.digestMismatch]))
        #expect(mismatch.notice?.title == "Can't review")
    }

    @Test func previewSamplesAreReviewable() {
        #expect(ReviewSamples.approval().isReviewable)
        #expect(ReviewSamples.closed(.approved, by: .account).isReviewable)
    }

    @Test func purgingForgetsTheDecisionsItCovers() async throws {
        let botd = try FakeBotd(cards: [try ReviewFixtures.approval()])
        let phone = try await ReviewDevice("ios", botd: botd)
        try await phone.openWindow()
        let desks = ReviewDesks { _ in phone.desk }
        let desk = await desks.desk(for: phone.partition)
        #expect(desk === phone.desk)
        try await desk.decide("approve", on: try await phone.review("card_test"))
        #expect(await desk.current.count == 1)

        await desks.purge(.server(try ServerEndpoint("https://other.example").id))
        #expect(await desk.current.count == 1)
        await desks.purge(.partition(phone.partition))
        #expect(await desk.current.isEmpty)
    }
}
