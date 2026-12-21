import BotAPI
import BotAuth
@testable import BotFeatures
import BotStore
import BotSync
import Foundation
import Testing

/// Decisions leave only from an unlocked device on a live stream, for exactly the card shown,
/// and every answer is reconciled without sending a decision twice.
@Suite struct ReviewDeskTests {
    private func world(_ cards: [[String: Any]]? = nil) async throws -> (FakeBotd, ReviewDevice) {
        let botd = try cards.map { try FakeBotd(cards: $0) } ?? FakeBotd(snapshot: try ReviewFixtures.m4Snapshot())
        let phone = try await ReviewDevice("ios", botd: botd)
        try await phone.openWindow()
        return (botd, phone)
    }

    // MARK: Submission

    @Test func approveSendsTheFixtureChallengeAndDecisionExactly() async throws {
        let (botd, phone) = try await world()
        let card = try await phone.review("card_rpt")
        let decision = try await phone.desk.decide("approve", on: card)

        #expect(decision == .decided(option: "approve", rev: "7", decisionID: "dec_1"))
        #expect(botd.challenges(from: "ios").map(\.body) == [try ReviewFixtures.m4Body(9)])
        let sent = try #require(botd.decides(from: "ios").first?.body)
        let expected = try ReviewFixtures.m4Body(18)
            .replacingOccurrences(of: "\"deny\"", with: "\"approve\"")
            .replacingOccurrences(of: "chl_ios_2", with: "chl_ios_1")
        #expect(sent == expected)
        try await until("the card closes in the mirror") { await phone.card("card_rpt")?.state == .closed }
        let closed = try await phone.review("card_rpt")
        #expect(closed.resolution?.decisionId == "dec_1")
        let shown = CardPresentation.present(closed, decision: decision, phase: await phone.hub.sync(for: phone.partition)!.phase, lock: .unlocked, now: phone.clock.now)
        #expect(shown.status == .resolved(.approved, by: .thisDevice))
        #expect(!shown.canDecide)
    }

    @Test func denySendsTheDenyOption() async throws {
        let (botd, phone) = try await world()
        let decision = try await phone.desk.decide("deny", on: try await phone.review("card_rpt"))
        #expect(decision == .decided(option: "deny", rev: "7", decisionID: "dec_1"))
        let body = try #require(botd.decides(from: "ios").first?.body)
        #expect(body.contains(#""optionId":"deny""#))
        #expect(body.contains(#""commandId":"cmd_ios_decide_01""#))
        try await until("denied everywhere") { await phone.card("card_rpt")?.resolution?.outcome == .denied }
    }

    @Test func aDecidedCardRefusesAnotherDecisionWithoutSending() async throws {
        let (botd, phone) = try await world()
        let card = try await phone.review("card_rpt")
        try await phone.desk.decide("approve", on: card)
        await #expect(throws: ReviewRefusal.closed) { try await phone.desk.decide("deny", on: card) }
        try await until("closed") { await phone.card("card_rpt")?.state == .closed }
        await #expect(throws: ReviewRefusal.closed) { try await phone.desk.decide("deny", on: try await phone.review("card_rpt")) }
        #expect(botd.decides(from: "ios").count == 1)
    }

    // MARK: Locked

    @Test func aLockedDeviceRefusesAndSendsNothing() async throws {
        let (botd, phone) = try await world()
        let card = try await phone.review("card_rpt")
        await phone.lock()
        await #expect(throws: ReviewRefusal.locked) { try await phone.desk.decide("approve", on: card) }
        #expect(botd.challenges(from: "ios").isEmpty)
        #expect(botd.decides(from: "ios").isEmpty)
        let shown = CardPresentation.present(card, decision: nil, phase: .disconnected, lock: .locked, now: phone.clock.now)
        #expect(shown.status == .locked)
        #expect(!shown.canDecide)
    }

    @Test func lockingWhileTheChallengeIsOnItsWayDiscardsIt() async throws {
        let (botd, phone) = try await world()
        botd.onNextChallenge(from: "ios") { await phone.lock() }
        let card = try await phone.review("card_rpt")
        let decision = try await phone.desk.decide("deny", on: card)
        #expect(decision == .failed(.locked, rev: "6"))
        #expect(botd.decides(from: "ios").isEmpty, "chl_ios_1 is never used")

        try await phone.unlock()
        try await until("live again after the unlock") { await phone.isLive() }
        let again = try await phone.desk.decide("deny", on: try await phone.review("card_rpt"))
        #expect(again == .decided(option: "deny", rev: "7", decisionID: "dec_1"))
        #expect(botd.challenges(from: "ios").map(\.body) == [try ReviewFixtures.m4Body(9), try ReviewFixtures.m4Body(12)])
        let sent = try #require(botd.decides(from: "ios").first?.body)
        #expect(sent.contains(#""challenge":"chl_ios_2""#), "only the fresh challenge is used")
    }

    @Test func aBriefLockAndUnlockDuringTheChallengeStillDiscardsIt() async throws {
        let (botd, phone) = try await world()
        botd.onNextChallenge(from: "ios") {
            await phone.lock()
            try? await phone.unlock()
        }
        let decision = try await phone.desk.decide("approve", on: try await phone.review("card_rpt"))
        #expect(decision == .failed(.locked, rev: "6"))
        #expect(botd.decides(from: "ios").isEmpty)
    }

    /// The lock is checked after every other wait: a lock and unlock while the desk checks the
    /// stream is still live discards the challenge too.
    @Test func aBriefLockAndUnlockAfterTheChallengeStillDiscardsIt() async throws {
        let (botd, phone) = try await world()
        let checks = Counter()
        let desk = phone.desk { [weak phone] in
            guard let phone else { return false }
            if checks.next() == 2 {
                await phone.lock()
                try? await phone.unlock()
            }
            return await phone.isLive()
        }
        let decision = try await desk.decide("approve", on: try await phone.review("card_rpt"))
        #expect(checks.value == 2, "checked before and after the challenge")
        #expect(decision == .failed(.locked, rev: "6"))
        #expect(botd.challenges(from: "ios").count == 1)
        #expect(botd.decides(from: "ios").isEmpty, "chl_ios_1 is never used")
    }

    // MARK: Offline

    @Test func anOfflineDeviceRefusesAndQueuesNothing() async throws {
        let (botd, phone) = try await world()
        let card = try await phone.review("card_rpt")
        botd.setOffline("ios", true)
        try await until("not live") { await !phone.isLive() }
        await #expect(throws: ReviewRefusal.offline) { try await phone.desk.decide("approve", on: card) }
        let phase = await phone.hub.sync(for: phone.partition)!.phase
        let shown = CardPresentation.present(card, decision: nil, phase: phase, lock: .unlocked, now: phone.clock.now)
        #expect(!shown.canDecide)
        guard case .notLive = shown.status else { Issue.record("shown as \(shown.status)"); return }

        botd.setOffline("ios", false)
        try await until("live again") { await phone.isLive() }
        try await Task.sleep(for: .milliseconds(50))
        #expect(botd.challenges(from: "ios").isEmpty, "nothing was queued while offline")
        #expect(botd.decides(from: "ios").isEmpty)
        #expect(await phone.card("card_rpt")?.state == .open)
    }

    @Test func goingOfflineDuringTheChallengeSendsNothing() async throws {
        let (botd, phone) = try await world()
        botd.onNextChallenge(from: "ios") {
            botd.setOffline("ios", true)
            try? await until("not live") { await !phone.isLive() }
        }
        let decision = try await phone.desk.decide("approve", on: try await phone.review("card_rpt"))
        #expect(decision == .failed(.offline, rev: "6"))
        #expect(botd.decides(from: "ios").isEmpty)
    }

    @Test func aWindowStillCatchingUpCantDecide() async throws {
        let botd = try FakeBotd(snapshot: try ReviewFixtures.m4Snapshot())
        let phone = try await ReviewDevice("ios", botd: botd)
        let card = ReviewCard(try ReviewFixtures.card(try ReviewFixtures.m4Card("card_rpt", rev: "6")))
        await #expect(throws: ReviewRefusal.offline) { try await phone.desk.decide("approve", on: card) }
        for phase in [SyncPhase.disconnected, .snapshotting, .frozen(.epochChanged)] {
            let shown = CardPresentation.present(card, decision: nil, phase: phase, lock: .unlocked, now: phone.clock.now)
            #expect(shown.status == .notLive(phase))
            #expect(!shown.canDecide)
        }
        #expect(botd.requests.isEmpty)
    }

    // MARK: What was shown

    @Test func onlyTheRevisionShownCanBeDecided() async throws {
        let (botd, phone) = try await world([try ReviewFixtures.m4Card("card_rpt2", rev: "1")])
        let shown = try await phone.review("card_rpt2")
        try botd.revise("card_rpt2", terms: [("Amount", "$1,200.00")])
        try await until("revision 2 arrives") { await phone.card("card_rpt2")?.rev == "2" }
        await #expect(throws: ReviewRefusal.changed) { try await phone.desk.decide("approve", on: shown) }
        #expect(botd.challenges(from: "ios").isEmpty)

        let current = try await phone.review("card_rpt2")
        #expect(current.digest == "sha256:c0fbd7f21982ba85d650aa0ed2f9e0bba4c5c92a0274fac34598cea765424599")
        #expect(try await phone.desk.decide("approve", on: current) == .decided(option: "approve", rev: "3", decisionID: "dec_1"))
    }

    @Test func blockedCardsAndUnknownOptionsSendNothing() async throws {
        let unsafe = try ReviewFixtures.approval(id: "card_rlo", terms: [("To", "finance\u{202E}moc.elpmaxe@")])
        let (botd, phone) = try await world([unsafe, try ReviewFixtures.approval()])
        let blocked = try await phone.review("card_rlo")
        await #expect(throws: ReviewRefusal.unsupported([.unsafeText(field: "term 1 value")])) {
            try await phone.desk.decide("approve", on: blocked)
        }
        let shown = CardPresentation.present(blocked, decision: nil, phase: await phone.hub.sync(for: phone.partition)!.phase, lock: .unlocked, now: phone.clock.now)
        #expect(shown.status == .blocked([.unsafeText(field: "term 1 value")]))
        #expect(shown.notice?.title == "Update to review")
        #expect(!shown.canDecide)

        await #expect(throws: ReviewRefusal.unknownOption) {
            try await phone.desk.decide("maybe", on: try await phone.review("card_test"))
        }
        await #expect(throws: ReviewRefusal.notShown) {
            try await phone.desk.decide("approve", on: ReviewSamples.approval(id: "card_elsewhere"))
        }
        #expect(botd.challenges(from: "ios").isEmpty)
        #expect(botd.decides(from: "ios").isEmpty)
    }

    // MARK: Expiry

    @Test func anExpiredCardLocksOut() async throws {
        let (botd, phone) = try await world()
        let card = try await phone.review("card_rpt")
        phone.clock.set(card.expiresAt)
        await #expect(throws: ReviewRefusal.expired) { try await phone.desk.decide("approve", on: card) }
        let shown = CardPresentation.present(card, decision: nil, phase: await phone.hub.sync(for: phone.partition)!.phase, lock: .unlocked, now: phone.clock.now)
        #expect(shown.status == .expired)
        #expect(!shown.canDecide)
        #expect(botd.challenges(from: "ios").isEmpty)

        botd.close("card_rpt", outcome: "expired", by: "timeout")
        try await until("closed by the timeout") { await phone.card("card_rpt")?.state == .closed }
        let closed = CardPresentation.present(try await phone.review("card_rpt"), decision: nil, phase: .disconnected, lock: .locked, now: phone.clock.now)
        #expect(closed.status == .resolved(.expired, by: .timeout))
        #expect(closed.notice?.message == "Nobody decided in time.")
    }

    @Test func aCardCancelledByTheServerLocksOut() async throws {
        let (botd, phone) = try await world()
        let card = try await phone.review("card_rpt")
        botd.close("card_rpt", outcome: "cancelled", by: "server")
        try await until("cancelled") { await phone.card("card_rpt")?.state == .closed }
        await #expect(throws: ReviewRefusal.closed) { try await phone.desk.decide("approve", on: card) }
        let shown = CardPresentation.present(try await phone.review("card_rpt"), decision: nil, phase: .disconnected, lock: .unlocked, now: phone.clock.now)
        #expect(shown.status == .resolved(.cancelled, by: .server))
    }

    // MARK: Lost answers

    @Test func aLostAnswerIsLookedUpAndNeverSentAgain() async throws {
        let (botd, phone) = try await world()
        botd.loseNextAnswer(to: "ios")
        let decision = try await phone.desk.decide("approve", on: try await phone.review("card_rpt"))
        #expect(decision == .decided(option: "approve", rev: "7", decisionID: "dec_1"))
        #expect(botd.decides(from: "ios").count == 1)
        #expect(botd.requests(from: "ios", "GET", "/api/v1/commands/").map(\.path) == ["/api/v1/commands/cmd_ios_decide_01"])
    }

    @Test func anUnansweredDecisionWaitsForTheLookupOnceLive() async throws {
        let (botd, phone) = try await world()
        botd.loseNextAnswer(to: "ios")
        botd.setLookupsFail("ios", true)
        let card = try await phone.review("card_rpt")
        let desk = phone.desk
        let decision = try await desk.decide("approve", on: card)
        #expect(decision == .unconfirmed(option: "approve", rev: "6", commandID: "cmd_ios_decide_01"))
        let shown = CardPresentation.present(card, decision: decision, phase: .disconnected, lock: .unlocked, now: phone.clock.now)
        #expect(shown.status == .unconfirmed)
        #expect(!shown.canDecide)
        await #expect(throws: ReviewRefusal.inProgress) { try await desk.decide("deny", on: card) }

        botd.setLookupsFail("ios", false)
        await desk.confirmPending()
        #expect(await desk.current["card_rpt"] == .decided(option: "approve", rev: "7", decisionID: "dec_1"))
        #expect(botd.decides(from: "ios").count == 1, "never sent twice")
    }

    /// A failed lookup tries again by itself, with backoff, while the stream stays live: the
    /// card never stays on Checking.
    @Test func aFailedLookupTriesAgainUntilBotdAnswers() async throws {
        let (botd, phone) = try await world()
        botd.loseNextAnswer(to: "ios")
        botd.setLookupsFail("ios", true)
        let desk = phone.desk
        let decision = try await desk.decide("approve", on: try await phone.review("card_rpt"))
        #expect(decision == .unconfirmed(option: "approve", rev: "6", commandID: "cmd_ios_decide_01"))
        try await until("looked up again") { botd.requests(from: "ios", "GET", "/api/v1/commands/").count >= 3 }
        #expect(await desk.current["card_rpt"] == decision, "unconfirmed while botd can't answer")

        botd.setLookupsFail("ios", false)
        try await until("botd's answer arrives") {
            await desk.current["card_rpt"] == .decided(option: "approve", rev: "7", decisionID: "dec_1")
        }
        let lookups = botd.requests(from: "ios", "GET", "/api/v1/commands/").count
        try await Task.sleep(for: .milliseconds(60))
        #expect(botd.requests(from: "ios", "GET", "/api/v1/commands/").count == lookups, "no lookups once settled")
        #expect(botd.decides(from: "ios").count == 1, "never sent twice")
    }

    @Test func lookupsBackOffToThirtySeconds() {
        let delays = (0..<8).map(ReviewDesk.lookupBackoff)
        #expect(delays == [1, 2, 4, 8, 16, 30, 30, 30].map { .seconds($0) })
        #expect(ReviewDesk.lookupBackoff(.max) == .seconds(30))
    }

    @Test func aDecisionBotdNeverReceivedCanBeReviewedAgain() async throws {
        let (botd, phone) = try await world()
        botd.dropNextCommand(from: "ios")
        let card = try await phone.review("card_rpt")
        let decision = try await phone.desk.decide("approve", on: card)
        #expect(decision == .failed(.offline, rev: "6"), "the lookup found no record, so nothing was decided")
        #expect(botd.requests(from: "ios", "GET", "/api/v1/commands/").count == 1)
        let shown = CardPresentation.present(card, decision: decision, phase: await phone.hub.sync(for: phone.partition)!.phase, lock: .unlocked, now: phone.clock.now)
        #expect(shown.status == .failed(.offline))
        #expect(shown.canDecide)

        let again = try await phone.desk.decide("approve", on: card)
        #expect(again == .decided(option: "approve", rev: "7", decisionID: "dec_1"))
        let ids = botd.decides(from: "ios").compactMap(\.body).map { $0.contains("cmd_ios_decide_02") }
        #expect(ids == [false, true], "a new review gets a new command ID and a new challenge")
    }

    // MARK: Signing out

    @Test func signingOutDuringTheChallengeSendsNothingAndRemembersNothing() async throws {
        let (botd, phone) = try await world()
        let desk = phone.desk
        botd.onNextChallenge(from: "ios") { await desk.forget() }
        _ = try await desk.decide("approve", on: try await phone.review("card_rpt"))
        #expect(botd.decides(from: "ios").isEmpty)
        #expect(await desk.current.isEmpty)
    }

    @Test func anAnswerArrivingAfterSigningOutIsDropped() async throws {
        let (botd, phone) = try await world()
        let desk = phone.desk
        botd.onNextCommand(from: "ios") { await desk.forget() }
        _ = try await desk.decide("approve", on: try await phone.review("card_rpt"))
        #expect(botd.decides(from: "ios").count == 1)
        #expect(await desk.current.isEmpty, "the late answer doesn't bring the decision back")
    }

    @Test func aLookupArrivingAfterSigningOutIsDropped() async throws {
        let (botd, phone) = try await world()
        let desk = phone.desk
        botd.loseNextAnswer(to: "ios")
        botd.setLookupsFail("ios", true)
        _ = try await desk.decide("approve", on: try await phone.review("card_rpt"))
        await desk.forget()
        botd.setLookupsFail("ios", false)
        let lookups = botd.requests(from: "ios", "GET", "/api/v1/commands/").count
        try await Task.sleep(for: .milliseconds(60))
        #expect(botd.requests(from: "ios", "GET", "/api/v1/commands/").count == lookups, "nothing more is looked up")
        await desk.confirmPending()
        #expect(await desk.current.isEmpty)
    }
}

/// Counts calls across tasks.
final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int { lock.withLock { count } }
    func next() -> Int { lock.withLock { count += 1; return count } }
}
