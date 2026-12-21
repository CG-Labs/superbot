import BotAPI
import BotAuth
@testable import BotFeatures
import BotStore
import BotSync
import Foundation
import Testing

/// M4: the first valid decision wins, every other device and window is told at once and its
/// buttons turn off, and late or stale decisions are reconciled without side effects.
@Suite struct ReviewRaceTests {
    private func live(_ device: ReviewDevice) async -> SyncPhase {
        await device.hub.sync(for: device.partition)?.phase ?? .disconnected
    }

    private func shown(_ device: ReviewDevice, _ id: String) async throws -> CardPresentation {
        CardPresentation.present(
            try await device.review(id), decision: await device.desk.current[id], phase: await live(device),
            lock: await device.manager.lockState, now: device.clock.now)
    }

    /// The M4 fixture, step by step, on three devices: what each sends matches it exactly.
    @Test func replaysTheM4Fixture() async throws {
        let botd = try FakeBotd(snapshot: try ReviewFixtures.m4Snapshot())
        let phone = try await ReviewDevice("ios", botd: botd)
        let mac = try await ReviewDevice("mac", botd: botd)
        let web = try await ReviewDevice("web", botd: botd)
        for device in [phone, mac, web] { try await device.openWindow() }
        let rpt = try await phone.review("card_rpt")

        // The phone gets chl_ios_1, locks and discards it.
        botd.onNextChallenge(from: "ios") { await phone.lock() }
        #expect(try await phone.desk.decide("deny", on: rpt) == .failed(.locked, rev: "6"))
        try await phone.unlock()
        try await until("the phone is live again") { await phone.isLive() }

        // Holding chl_ios_2, the phone is overtaken: the web approves first and the phone's
        // stream hasn't told it yet.
        botd.onNextChallenge(from: "ios") {
            botd.hold("ios")
            let approved = try? await web.desk.decide("approve", on: try await web.review("card_rpt"))
            #expect(approved == .decided(option: "approve", rev: "7", decisionID: "dec_1"))
        }
        let late = try await phone.desk.decide("deny", on: rpt)
        let approval = try #require(botd.resolution("card_rpt"))
        #expect(late == .superseded(approval, rev: "7"))
        #expect(await phone.card("card_rpt")?.state == .open, "the phone's stream is still behind")
        let lockedOut = try await shown(phone, "card_rpt")
        #expect(lockedOut.status == .resolved(.approved, by: .elsewhere), "buttons turn off on the 409 itself")
        #expect(!lockedOut.canDecide)
        #expect(lockedOut.notice?.message == "Approved on another device.")
        await #expect(throws: ReviewRefusal.closed) { try await phone.desk.decide("deny", on: rpt) }
        botd.release("ios")

        // The refund card: the web reviews revision 1, the Bot revises it, the web's decision
        // is stale; the Mac denies revision 2 first; the web's approval arrives late.
        botd.upsert(try ReviewFixtures.m4Card("card_rpt2", rev: "1"))
        for device in [phone, mac, web] {
            try await until("\(device.name) shows the refund card") { await device.card("card_rpt2")?.rev == "1" }
        }
        let first = try await web.review("card_rpt2")
        botd.onNextChallenge(from: "web") {
            botd.hold("web")
            try? botd.revise("card_rpt2", terms: [("Amount", "$1,200.00")])
        }
        let stale = try await web.desk.decide("approve", on: first)
        #expect(stale == .stale(rev: "2", digest: "sha256:c0fbd7f21982ba85d650aa0ed2f9e0bba4c5c92a0274fac34598cea765424599"))
        #expect(try await shown(web, "card_rpt2").status == .changed)
        botd.release("web")
        try await until("the web shows revision 2") { await web.card("card_rpt2")?.rev == "2" }
        #expect(try await shown(web, "card_rpt2").status == .ready, "the new revision is reviewed afresh")

        let second = try await web.review("card_rpt2")
        try await until("the mac shows revision 2") { await mac.card("card_rpt2")?.rev == "2" }
        botd.onNextChallenge(from: "web") {
            botd.hold("web")
            _ = try? await mac.challengeAndDeny()
        }
        let lateApproval = try await web.desk.decide("approve", on: second)
        guard case .superseded(let denial, "3") = lateApproval else {
            Issue.record("the web's late approval got \(lateApproval)")
            return
        }
        #expect(denial.outcome == .denied)
        #expect(try await shown(web, "card_rpt2").notice?.message == "Denied on another device.")
        botd.release("web")

        // Every request a device made for a decision is the fixture's, byte for byte.
        let fixture = try ReviewFixtures.m4Steps()
        func bodies(_ window: String, _ suffix: String) throws -> [String] {
            try fixture.indices.filter { index in
                let step = fixture[index]
                let path = (step["request"] as? [String: Any])?["path"] as? String ?? ""
                return step["window"] as? String == window && path.hasSuffix(suffix) && (step["request"] as? [String: Any])?["method"] as? String == "POST"
            }.map(ReviewFixtures.m4Body)
        }
        #expect(try [bodies("iphone", "/challenges"), bodies("web", "/challenges"), bodies("mac", "/challenges")].map(\.count) == [2, 3, 1])
        #expect(try [bodies("iphone", "/commands"), bodies("web", "/commands"), bodies("mac", "/commands")].map(\.count) == [2, 3, 1])
        #expect(botd.challenges(from: "ios").compactMap(\.body) == (try bodies("iphone", "/challenges")))
        #expect(botd.challenges(from: "web").compactMap(\.body) == (try bodies("web", "/challenges")))
        #expect(botd.challenges(from: "mac").compactMap(\.body) == (try bodies("mac", "/challenges")))
        #expect(botd.decides(from: "ios").compactMap(\.body) == Array(try bodies("iphone", "/commands").prefix(1)))
        #expect(botd.decides(from: "web").compactMap(\.body) == (try bodies("web", "/commands")))
        #expect(botd.decides(from: "mac").compactMap(\.body) == (try bodies("mac", "/commands")))

        // And every device ends where the fixture says.
        for device in [phone, mac, web] {
            try await until("\(device.name) converges") { await device.sequence() == 104 }
            let rpt = try #require(await device.card("card_rpt"))
            let rpt2 = try #require(await device.card("card_rpt2"))
            #expect((rpt.state, rpt.rev, rpt.resolution?.outcome) == (.closed, "7", .approved))
            #expect((rpt2.state, rpt2.rev, rpt2.resolution?.outcome) == (.closed, "3", .denied))
            #expect(try await !shown(device, "card_rpt").canDecide)
            #expect(try await !shown(device, "card_rpt2").canDecide)
        }
        #expect(try await shown(web, "card_rpt").status == .resolved(.approved, by: .thisDevice))
        #expect(try await shown(phone, "card_rpt").status == .resolved(.approved, by: .elsewhere))
        #expect(try await shown(mac, "card_rpt2").status == .resolved(.denied, by: .thisDevice))
        #expect(try await shown(web, "card_rpt2").status == .resolved(.denied, by: .elsewhere))
    }

    /// Many devices decide at once: exactly one commits and the rest are told who won.
    @Test(arguments: [2, 5, 8]) func exactlyOneOfManySimultaneousDecisionsWins(devices count: Int) async throws {
        let botd = try FakeBotd(cards: [try ReviewFixtures.approval()])
        var devices: [ReviewDevice] = []
        for index in 0..<count {
            let device = try await ReviewDevice("d\(index)", botd: botd)
            try await device.openWindow()
            devices.append(device)
        }
        var cards: [ReviewCard] = []
        for device in devices { cards.append(try await device.review("card_test")) }

        let results = await withTaskGroup(of: (Int, ReviewDesk.Decision?).self) { group in
            for (index, device) in devices.enumerated() {
                let card = cards[index]
                group.addTask {
                    (index, try? await device.desk.decide(index.isMultiple(of: 2) ? "approve" : "deny", on: card))
                }
            }
            var results: [Int: ReviewDesk.Decision?] = [:]
            for await (index, result) in group { results[index] = result }
            return results
        }

        let winners = results.filter { if case .decided? = $0.value { true } else { false } }
        #expect(winners.count == 1)
        let winner = try #require(winners.first?.key)
        let resolution = try #require(botd.resolution("card_test"))
        for (index, result) in results where index != winner {
            switch result {
            case .superseded(let seen, "2")?: #expect(seen == resolution)
            case nil: break  // It saw the close in its mirror before asking, and sent nothing.
            default: Issue.record("device \(index) got \(String(describing: result))")
            }
        }
        #expect(botd.head == 101, "one commit")
        for device in devices {
            try await until("\(device.name) shows it closed") { await device.card("card_test")?.state == .closed }
            let presentation = try await shown(device, "card_test")
            #expect(presentation.status == .resolved(ReviewOutcome(resolution), by: device === devices[winner] ? .thisDevice : .elsewhere))
            #expect(!presentation.canDecide)
        }
    }

    /// Two windows on one device tapping at the same moment send one decision.
    @Test func simultaneousTapsOnOneDeviceSendOneDecision() async throws {
        let botd = try FakeBotd(cards: [try ReviewFixtures.approval()])
        let mac = try await ReviewDevice("mac", botd: botd)
        try await mac.openWindow()
        let card = try await mac.review("card_test")
        let desk = mac.desk
        @Sendable func tap(_ option: String) async -> ReviewRefusal? {
            do { _ = try await desk.decide(option, on: card); return nil } catch { return error }
        }
        async let left = tap("approve")
        async let right = tap("deny")
        let refusals = await [left, right].compactMap(\.self)
        #expect(refusals.count == 1)
        #expect(refusals.allSatisfy { [ReviewRefusal.inProgress, .closed].contains($0) })
        #expect(botd.challenges(from: "mac").count == 1)
        #expect(botd.decides(from: "mac").count == 1)
    }

    /// Two windows on one device share its desk: a decision in one turns the other's buttons
    /// off before the stream says anything, and both settle on the stream's close.
    @MainActor @Test func windowsOnOneDeviceConvergeAtOnce() async throws {
        let botd = try FakeBotd(cards: [try ReviewFixtures.approval()])
        let mac = try await ReviewDevice("mac", botd: botd)
        let sync = try await mac.openWindow()
        let left = ReviewModel(partition: mac.partition, desk: mac.desk, now: { mac.clock.now })
        let right = ReviewModel(partition: mac.partition, desk: mac.desk, now: { mac.clock.now })
        for model in [left, right] { await model.follow(store: mac.store, sync: sync, lock: mac.manager) }
        defer { for model in [left, right] { model.stop() } }
        try await until("both windows can decide") { @MainActor in
            left.card("card_test")?.canDecide == true && right.card("card_test")?.canDecide == true
        }

        botd.hold("mac")
        let card = try #require(left.card("card_test")).card
        await left.decide("approve", on: card)
        #expect(left.refusal == nil)
        try await until("the other window is locked out") { @MainActor in
            right.card("card_test")?.status == .resolved(.approved, by: .thisDevice)
        }
        #expect(right.card("card_test")?.canDecide == false)
        #expect(await mac.card("card_test")?.state == .open, "before the stream delivers the close")

        await right.decide("deny", on: card)
        #expect(right.refusal == .closed)
        #expect(botd.decides(from: "mac").count == 1)

        botd.release("mac")
        try await until("both show the close from the stream") { @MainActor in
            left.card("card_test")?.card.isOpen == false && right.card("card_test")?.card.isOpen == false
        }
        #expect(left.card("card_test") == right.card("card_test"))
    }

    /// A card that expires millions of years ahead is reviewable, and waiting for its expiry
    /// doesn't overflow.
    @MainActor @Test func aDistantExpiryIsReviewable() async throws {
        let botd = try FakeBotd(cards: [try ReviewFixtures.approval(expiresAt: .max)])
        let mac = try await ReviewDevice("mac", botd: botd)
        let sync = try await mac.openWindow()
        let window = ReviewModel(partition: mac.partition, desk: mac.desk, now: { mac.clock.now })
        await window.follow(store: mac.store, sync: sync, lock: mac.manager)
        defer { window.stop() }
        try await until("the window can decide") { @MainActor in window.card("card_test")?.canDecide == true }
        #expect(ReviewModel.expiryDelay(from: mac.clock.now, until: .distantFuture) == .seconds(3600) + .milliseconds(1))
        #expect(ReviewModel.expiryDelay(from: mac.clock.now, until: mac.clock.now + 2) == .seconds(2) + .milliseconds(1))
        #expect(ReviewModel.expiryDelay(from: mac.clock.now, until: .distantPast) == .milliseconds(1))
    }

    /// A device whose window shows a card another device just decided can't act on it.
    @MainActor @Test func aWindowElsewhereLocksOutWhenTheStreamDelivers() async throws {
        let botd = try FakeBotd(cards: [try ReviewFixtures.approval()])
        let phone = try await ReviewDevice("ios", botd: botd)
        let mac = try await ReviewDevice("mac", botd: botd)
        let sync = try await phone.openWindow()
        try await mac.openWindow()
        let model = ReviewModel(partition: phone.partition, desk: phone.desk, now: { phone.clock.now })
        await model.follow(store: phone.store, sync: sync, lock: phone.manager)
        defer { model.stop() }
        try await until("ready") { @MainActor in model.card("card_test")?.canDecide == true }
        let card = try #require(model.card("card_test")).card

        try await mac.desk.decide("deny", on: try await mac.review("card_test"))
        try await until("the phone is locked out") { @MainActor in
            model.card("card_test")?.status == .resolved(.denied, by: .elsewhere)
        }
        await model.decide("approve", on: card)
        #expect(model.refusal == .closed)
        #expect(botd.decides(from: "ios").isEmpty)
    }

    /// The model's buttons turn off as the app locks and come back on unlock.
    @MainActor @Test func theModelFollowsTheLock() async throws {
        let botd = try FakeBotd(cards: [try ReviewFixtures.approval()])
        let phone = try await ReviewDevice("ios", botd: botd)
        let sync = try await phone.openWindow()
        let model = ReviewModel(partition: phone.partition, desk: phone.desk, now: { phone.clock.now })
        await model.follow(store: phone.store, sync: sync, lock: phone.manager)
        defer { model.stop() }
        try await until("ready") { @MainActor in model.card("card_test")?.canDecide == true }

        await phone.lock()
        try await until("locked") { @MainActor in model.card("card_test")?.status == .locked }
        try await phone.unlock()
        try await until("ready again") { @MainActor in model.card("card_test")?.canDecide == true }
    }
}

extension ReviewDevice {
    /// Denies the card as it shows it now.
    func challengeAndDeny() async throws -> ReviewDesk.Decision {
        try await desk.decide("deny", on: try await review("card_rpt2"))
    }
}
