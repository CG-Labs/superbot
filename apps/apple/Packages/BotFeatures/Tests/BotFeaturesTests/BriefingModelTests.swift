import BotAPI
import BotAuth
@testable import BotFeatures
import BotStore
import BotSync
import Foundation
import Testing

extension FakeSessions: BriefingSessionSource {}

@MainActor @Suite struct BriefingModelTests {
    let botd = FakeBriefing()
    let sessions = FakeSessions()
    let links = OpenedLinks()

    func model(lock: LockState = .unlocked) async -> BriefingModel {
        await sessions.set("sbs_ada", for: Briefings.ada)
        return BriefingModel(
            partition: Briefings.ada, service: botd, sessions: sessions, opener: links.opener, lock: lock)
    }

    /// A model with the workflow on, after its first load.
    func loaded(account: BriefingSourceAccount? = Briefings.account, routine: BriefingRoutine? = nil) async throws
        -> BriefingModel
    {
        await botd.set(account: account)
        await botd.set(routine: routine)
        let model = await model()
        model.capabilitiesChanged(try Briefings.capabilities(revision: "2", enabled: true))
        await model.settled()
        return model
    }

    // MARK: The flag

    @Test func nothingShowsOrLoadsUntilTheFlagIsKnown() async throws {
        let model = await model()
        #expect(!model.state.isVisible)
        #expect(model.state.focusOrder.isEmpty)
        await model.refresh()
        #expect(await botd.calls.isEmpty)

        model.capabilitiesChanged(try Briefings.capabilities(revision: "1", enabled: true))
        await model.settled()
        #expect(model.state.isVisible)
        #expect(model.state.loaded)
        #expect(await botd.calls == [.sources, .routine])
        #expect(await botd.tokens == ["sbs_ada", "sbs_ada"])
        #expect(model.state.setupStep == .connectInbox)
    }

    @Test func aCohortThatDoesntListTheWorkflowHasItOff() async throws {
        let model = await model()
        model.capabilitiesChanged(try Briefings.capabilities(revision: "1", enabled: nil))
        await model.settled()
        #expect(model.state.flag == .off)
        #expect(!model.state.isVisible, "nothing to stop, so nothing to show")
        #expect(model.state.setupStep == .unavailable)
    }

    @Test func anOlderRevisionCantTurnTheFlagBack() async throws {
        let model = await model()
        model.capabilitiesChanged(try Briefings.capabilities(revision: "5", enabled: true))
        model.capabilitiesChanged(try Briefings.capabilities(revision: "4", enabled: false))
        #expect(model.state.flag == .on)
        #expect(model.state.flagRevision == 5)
        model.capabilitiesChanged(try Briefings.capabilities(revision: "6", enabled: false))
        #expect(model.state.flag == .off)
        model.capabilitiesChanged(try Briefings.capabilities(revision: "not-a-counter", enabled: true))
        #expect(model.state.flag == .off)
        await model.settled()
    }

    @Test func turningOffKeepsOnlyTheWaysToStop() async throws {
        let model = try await loaded(routine: Briefings.routine())
        model.capabilitiesChanged(try Briefings.capabilities(revision: "3", enabled: false))
        await model.settled()
        let state = model.state
        #expect(state.isVisible, "a connected inbox and a schedule can still be stopped")
        #expect(state.availability(.pause) == .enabled)
        #expect(state.availability(.disconnect) == .enabled)
        #expect(!state.availability(.connect).isEnabled)
        #expect(!state.availability(.saveSchedule).isEnabled)
        #expect(!state.availability(.openSource).isEnabled)
        #expect(state.notices.first?.text.hasPrefix("The Daily Briefing is off for your cohort.") == true)
        #expect(state.announcement?.text == "The Daily Briefing was turned off for your cohort.")
        #expect(state.focusOrder == [.title, .status, .notices, .pause, .disconnect, .refresh])
    }

    @Test func turningOffMidConnectDropsTheConsent() async throws {
        let model = try await loaded(account: nil)
        await botd.hold(.connect)
        let started = Task { await model.startConnecting() }
        try await eventually { await botd.waiting == 1 }
        model.capabilitiesChanged(try Briefings.capabilities(revision: "3", enabled: false))
        await botd.release(.connect)
        #expect(await started.value == .failed)
        await model.settled()
        #expect(model.state.source == .disconnected)
        #expect(links.urls.isEmpty)
        #expect(!model.state.isVisible)
    }

    @Test func turningOffWhileWaitingForConsentForgetsTheLink() async throws {
        let model = try await loaded(account: nil)
        _ = await model.startConnecting()
        #expect(model.state.setupStep == .waitingForConsent)
        model.capabilitiesChanged(try Briefings.capabilities(revision: "3", enabled: false))
        #expect(model.state.source == .disconnected)
        await model.settled()
    }

    @Test func botdSayingTheWorkflowIsOffTurnsItOff() async throws {
        let model = try await loaded(account: nil)
        await botd.set(enabled: false, revision: "7")
        #expect(await model.startConnecting() == .failed)
        #expect(model.state.flag == .off)
        #expect(model.state.flagRevision == 7)
        #expect(model.state.notice?.text == "The Daily Briefing is off for your cohort.")
        #expect(links.urls.isEmpty)
        await model.settled()
        model.capabilitiesChanged(try Briefings.capabilities(revision: "6", enabled: true))
        #expect(model.state.flag == .off, "the older snapshot doesn't win")
    }

    @Test func flappingSettlesOnTheLatestRevision() async throws {
        let model = try await loaded(routine: Briefings.routine())
        for revision in 3...40 {
            model.capabilitiesChanged(try Briefings.capabilities(revision: "\(revision)", enabled: revision % 2 == 0))
        }
        await model.settled()
        #expect(model.state.flag == .on)
        #expect(model.state.flagRevision == 40)
        #expect(model.state.activity == nil)
        #expect(model.state.source == .connected(Briefings.account))
        #expect(model.state.routine == Briefings.routine())
    }

    @Test func theMirrorCarriesTheFlagAndTheLatestBriefing() async throws {
        let model = await model()
        model.mirrorChanged(try Briefings.mirror(try Briefings.snapshot(capabilitiesRevision: "4", enabled: true)))
        #expect(model.state.flag == .on)
        #expect(model.state.digest?.date == "Mon 21 Dec 2026")
        model.mirrorChanged(
            try Briefings.mirror(
                try Briefings.snapshot(partition: Briefings.bob, capabilitiesRevision: "9", enabled: false),
                partition: Briefings.bob))
        #expect(model.state.flag == .on, "another Account's mirror is ignored")
        model.mirrorChanged(nil)
        #expect(model.state.digest != nil)
        await model.settled()
    }

    // MARK: Setup

    @Test func connectingOpensOnlyMicrosoftsConsentPage() async throws {
        let model = try await loaded(account: nil)
        #expect(model.state.availability(.connect) == .enabled)
        let outcome = await model.startConnecting()
        let link = await botd.consentLink
        #expect(outcome == .opened(URL(string: link)!))
        #expect(links.urls == [URL(string: link)!])
        #expect(model.state.setupStep == .waitingForConsent)
        #expect(model.state.notice?.text == "Finish connecting in your browser, then come back here.")

        await model.refresh()
        #expect(model.state.setupStep == .waitingForConsent, "still waiting while the consent is open")

        await botd.set(account: Briefings.account)
        await model.refresh()
        #expect(model.state.source == .connected(Briefings.account))
        #expect(model.state.setupStep == .chooseSchedule)
        #expect(model.state.announcement?.text == "Inbox connected.")
        #expect(model.state.notice == nil)
    }

    @Test func aConsentLinkThatIsntMicrosoftsIsNeverOpened() async throws {
        let model = try await loaded(account: nil)
        await botd.set(consentLink: "https://login.microsoftonline.com.evil.example/t/oauth2/v2.0/authorize?x=1")
        #expect(await model.startConnecting() == .untrustedLink)
        #expect(links.urls.isEmpty)
        #expect(model.state.source == .disconnected)
        #expect(model.state.notice?.kind == .problem)
    }

    @Test func aBrowserThatWontOpenIsReported() async throws {
        let model = try await loaded(account: nil)
        links.setSucceeds(false)
        #expect(await model.startConnecting() == .failed)
        #expect(model.state.notice?.text == "Couldn't open your browser. Try again.")
    }

    @Test func aServerWithoutMicrosoft365CantBeSetUp() async throws {
        await botd.set(available: false)
        let model = try await loaded(account: nil)
        #expect(model.state.source == .unconfigured)
        #expect(model.state.setupStep == .unavailable)
        #expect(model.state.availability(.connect) == .disabled("This Server can't read Microsoft 365 inboxes yet."))
        #expect(model.state.notices.map(\.text).contains("This Server can't read Microsoft 365 inboxes yet. Ask its administrator."))
    }

    @Test func savingTheScheduleStartsTheBriefing() async throws {
        let model = try await loaded()
        await model.saveSchedule(time: "06:45", timezone: "America/New_York")
        #expect(model.state.routine?.time == "06:45")
        #expect(model.state.routine?.timezone == "America/New_York")
        #expect(model.state.setupStep == .complete)
        #expect(model.state.announcement?.text == "Daily Briefing set for 06:45, America/New_York.")
        #expect(model.suggestedTime == "06:45")
        #expect(model.suggestedZone == "America/New_York")
    }

    @Test func aBadTimeOrZoneIsNeverSent() async throws {
        let model = try await loaded()
        await botd.clearCalls()
        await model.saveSchedule(time: "6:45", timezone: "UTC")
        #expect(model.state.notice?.text == "Choose a time such as 07:30.")
        await model.saveSchedule(time: "06:45", timezone: "Mars/Olympus_Mons")
        #expect(model.state.notice?.text == "Choose a time zone from the list.")
        #expect(await botd.calls.isEmpty)
    }

    @Test func aRevokedInboxAsksToConnectAgain() async throws {
        let model = try await loaded()
        await botd.fail(.setRoutine, with: .source(.revoked, retryAfterSeconds: nil, message: "revoked"))
        await model.saveSchedule(time: "07:00", timezone: "UTC")
        #expect(model.state.source == .disconnected)
        #expect(model.state.setupStep == .connectInbox)
        #expect(model.state.notice?.text == "Microsoft no longer lets SuperBot read your inbox. Connect it again.")
    }

    @Test(arguments: [
        (BotAPIError.source(.busy, retryAfterSeconds: 30, message: ""), "Microsoft 365 is busy. Try again in 30 seconds."),
        (.source(.unreadable, retryAfterSeconds: nil, message: ""),
         "SuperBot can't open the saved connection. Disconnect and connect your inbox again."),
        (.transport("offline"), "Can't reach the Server. Check your connection and try again."),
        (.unauthorized(message: ""), "You're signed out of this account. Sign in again."),
        (.unexpectedStatus(500), "Something went wrong. Try again."),
    ])
    func failuresBecomePlainNotices(error: BotAPIError, text: String) async throws {
        let model = try await loaded(routine: Briefings.routine())
        await botd.fail(.pause, with: error)
        await model.pause()
        #expect(model.state.notice?.text == text)
        #expect(model.state.routine?.paused == false)
        #expect(model.state.activity == nil)
    }

    // MARK: Pause and resume

    @Test func pausingAndResuming() async throws {
        let model = try await loaded(routine: Briefings.routine())
        #expect(model.state.availability(.resume) == .disabled("Your briefing isn't paused."))
        await model.pause()
        #expect(model.state.routine?.paused == true)
        #expect(model.state.schedule?.next == nil)
        #expect(model.state.announcement?.text == "Daily Briefing paused.")
        #expect(model.state.availability(.pause) == .disabled("Your briefing is already paused."))
        #expect(model.state.focusOrder.contains(.resume))
        await model.resume()
        #expect(model.state.routine?.paused == false)
        #expect(model.state.announcement?.text == "Daily Briefing resumed.")
        #expect(await botd.calls.suffix(2) == [.pause, .resume])
    }

    @Test func pausingWorksWithTheWorkflowOffButResumingDoesnt() async throws {
        let model = try await loaded(routine: Briefings.routine())
        model.capabilitiesChanged(try Briefings.capabilities(revision: "3", enabled: false))
        await model.settled()
        await model.pause()
        #expect(model.state.routine?.paused == true)
        #expect(model.state.availability(.resume) == .disabled("The Daily Briefing is off for your cohort."))
        await botd.clearCalls()
        await model.resume()
        #expect(await botd.calls.isEmpty)
    }

    @Test func anOldAppCanOnlyPauseAndDisconnect() async throws {
        let model = try await loaded(routine: Briefings.routine(paused: true))
        let update = UpdateRequired(
            serverVersion: ProtocolVersion(major: 1, minor: 1), clientVersion: .current, direction: .clientOlder,
            route: .updateClient, origin: .response(path: "/api/v1/snapshot"))
        model.phaseChanged(.frozen(.updateRequired(update)))
        #expect(model.state.readOnly)
        #expect(model.state.availability(.resume) == .disabled("Update the app to change your briefing."))
        #expect(model.state.availability(.saveSchedule) == .disabled("Update the app to change your briefing."))
        #expect(model.state.availability(.disconnect) == .enabled)
        model.phaseChanged(.live(StreamCursor(partition: Briefings.ada, sequence: 3)))
        #expect(!model.state.readOnly)
    }

    static let update = UpdateRequired(
        serverVersion: ProtocolVersion(major: 1, minor: 1), clientVersion: .current, direction: .clientOlder,
        route: .updateClient, origin: .response(path: "/api/v1/snapshot"))

    @Test func anOldAppOpensNoSources() async throws {
        let model = try await withBriefing()
        await botd.set(link: SourceMessageLink(ref: "src_one", state: .available, link: Briefings.outlook))
        model.phaseChanged(.frozen(.updateRequired(Self.update)))
        let citation = try #require(model.state.digest?.citations.first)
        await botd.clearCalls()
        #expect(await model.open(citation) == .refused(.disabled("Update the app to change your briefing.")))
        #expect(await botd.calls.isEmpty)
        #expect(links.urls.isEmpty)
    }

    @Test func turningReadOnlyWhileBotdAnswersDropsTheLink() async throws {
        let model = try await withBriefing()
        await botd.set(link: SourceMessageLink(ref: "src_one", state: .available, link: Briefings.outlook))
        await botd.hold(.resolve)
        let citation = try #require(model.state.digest?.citations.first)
        let opening = Task { await model.open(citation) }
        try await eventually { await botd.waiting == 1 }
        model.phaseChanged(.frozen(.updateRequired(Self.update)))
        await botd.release(.resolve)
        #expect(await opening.value == .refused(.disabled("Update the app to change your briefing.")))
        #expect(links.urls.isEmpty)
    }

    // MARK: Disconnect

    @Test func disconnectingForgetsTheInboxAndTheSchedule() async throws {
        let model = try await loaded(routine: Briefings.routine())
        await model.disconnect()
        #expect(model.state.source == .disconnected)
        #expect(model.state.routine == nil)
        #expect(model.state.occurrences.isEmpty)
        #expect(model.state.announcement?.text == "Inbox disconnected and Daily Briefing turned off.")
        await model.settled()
        #expect(await botd.calls.suffix(4) == [.disconnect, .removeRoutine, .sources, .routine])
        #expect(await botd.account == nil)
        #expect(await botd.routine == nil)
        #expect(model.state.availability(.openSource) == .disabled("Connect your inbox to open originals."))
        #expect(model.state.setupStep == .connectInbox)
    }

    @Test func lockingMidDisconnectSendsNothingMore() async throws {
        let model = try await loaded(routine: Briefings.routine())
        await botd.clearCalls()
        await botd.hold(.disconnect)
        let disconnecting = Task { await model.disconnect() }
        try await eventually { await botd.waiting == 1 }
        model.lockChanged(.locked)
        await botd.release(.disconnect)
        await disconnecting.value
        #expect(await botd.calls == [.disconnect])
        #expect(await botd.routine != nil)
    }

    @Test func lockingMidRefreshSendsNothingMore() async throws {
        let model = try await loaded(routine: Briefings.routine())
        await botd.clearCalls()
        await botd.hold(.sources)
        let refreshing = Task { await model.refresh() }
        try await eventually { await botd.waiting == 1 }
        model.lockChanged(.locked)
        await botd.release(.sources)
        await refreshing.value
        #expect(await botd.calls == [.sources])
    }

    @Test func disconnectingWorksWithTheWorkflowOffAndThenHides() async throws {
        let model = try await loaded(routine: Briefings.routine())
        model.capabilitiesChanged(try Briefings.capabilities(revision: "3", enabled: false))
        await model.settled()
        await model.disconnect()
        await model.settled()
        #expect(model.state.source == .disconnected)
        #expect(!model.state.isVisible)
    }

    @Test func aScheduleThatWontGoStillDisconnectsTheInbox() async throws {
        let model = try await loaded(routine: Briefings.routine())
        await botd.fail(.removeRoutine, with: .transport("offline"))
        await model.disconnect()
        #expect(model.state.source == .disconnected)
        #expect(model.state.announcement?.text == "Inbox disconnected.")
        await model.settled()
    }

    // MARK: Sources

    func withBriefing() async throws -> BriefingModel {
        let model = try await loaded(routine: Briefings.routine())
        model.mirrorChanged(try Briefings.mirror(try Briefings.snapshot(capabilitiesRevision: "2")))
        return model
    }

    @Test func aSourceOpensBotdsExactLink() async throws {
        let model = try await withBriefing()
        await botd.set(link: SourceMessageLink(ref: "src_one", state: .available, link: Briefings.outlook))
        let citation = try #require(model.state.digest?.citations.first)
        #expect(await model.open(citation) == .opened(URL(string: Briefings.outlook)!))
        #expect(links.urls == [URL(string: Briefings.outlook)!])
        #expect(model.state.activity == nil)
    }

    @Test(arguments: [
        "http://outlook.office.com/mail/x",
        "https://evil.example/mail/x",
        "https://outlook.office.com@evil.example/x",
        "https://outlook.office.com:444/x",
        "javascript:alert(1)",
        "ms-outlook://emails/x",
    ])
    func anUnsafeLinkIsNeverOpened(link: String) async throws {
        let model = try await withBriefing()
        await botd.set(link: SourceMessageLink(ref: "src_one", state: .available, link: link))
        let citation = try #require(model.state.digest?.citations.first)
        #expect(await model.open(citation) == .unavailable)
        #expect(links.urls.isEmpty)
        #expect(model.state.notice?.text == "The original of “Budget · Grace” isn't available.")
    }

    @Test func anUnavailableOriginalIsntAskedFor() async throws {
        let model = try await withBriefing()
        await botd.clearCalls()
        let citation = try #require(model.state.digest?.citations.last)
        #expect(await model.open(citation) == .unavailable)
        #expect(await botd.calls.isEmpty)
        let gone = try #require(model.state.digest?.citations.first)
        #expect(await model.open(gone) == .unavailable, "botd says the original is gone")
        #expect(links.urls.isEmpty)
    }

    @Test func nothingOpensWhileLocked() async throws {
        let model = try await withBriefing()
        await botd.set(link: SourceMessageLink(ref: "src_one", state: .available, link: Briefings.outlook))
        model.lockChanged(.locked)
        await botd.clearCalls()
        let citation = try #require(model.state.digest?.citations.first)
        #expect(await model.open(citation) == .refused(.disabled("Unlock SuperBot first.")))
        #expect(await botd.calls.isEmpty)
        #expect(links.urls.isEmpty)
    }

    @Test func lockingWhileBotdAnswersDropsTheLink() async throws {
        let model = try await withBriefing()
        await botd.set(link: SourceMessageLink(ref: "src_one", state: .available, link: Briefings.outlook))
        await botd.hold(.resolve)
        let citation = try #require(model.state.digest?.citations.first)
        let opening = Task { await model.open(citation) }
        try await eventually { await botd.waiting == 1 }
        #expect(model.state.activity == .openingSource("c1"))
        model.lockChanged(.locked)
        #expect(model.state.activity == nil)
        await botd.release(.resolve)
        #expect(await opening.value != .opened(URL(string: Briefings.outlook)!))
        #expect(links.urls.isEmpty)
    }

    @Test func aLockedSessionLocksTheBriefing() async throws {
        let model = try await withBriefing()
        await sessions.setLocked(true)
        await model.refresh()
        #expect(model.state.lock == .locked)
        #expect(model.state.notice?.text == "Unlock SuperBot to continue.")
    }

    @Test func sourcesNeedTheWorkflow() async throws {
        let model = try await withBriefing()
        model.capabilitiesChanged(try Briefings.capabilities(revision: "3", enabled: false))
        let citation = try #require(model.state.digest?.citations.first)
        #expect(await model.open(citation) == .refused(.disabled("The Daily Briefing is off for your cohort.")))
        #expect(!model.state.focusOrder.contains(.sources))
        await model.settled()
    }

    // MARK: Lock and purge

    @Test func lockingDropsTheConsentAndUnlockingLoadsAgain() async throws {
        let model = try await loaded(account: nil)
        _ = await model.startConnecting()
        model.lockChanged(.locked)
        #expect(model.state.source == .disconnected)
        #expect(model.state.notice == nil)
        #expect(model.state.focusOrder.contains(.title), "the screen stays, behind the lock")
        await botd.clearCalls()
        model.lockChanged(.unlocked)
        await model.settled()
        #expect(await botd.calls == [.sources, .routine])
    }

    @Test func purgingForgetsEverything() async throws {
        let model = try await withBriefing()
        _ = await model.open(try #require(model.state.digest?.citations.last))
        model.purge()
        #expect(model.state == BriefingState(lock: .unlocked))
        #expect(!model.state.isVisible)
    }

    @Test func anAnswerAfterAPurgeChangesNothing() async throws {
        let model = try await loaded(routine: Briefings.routine())
        await botd.hold(.routine)
        let refreshing = Task { await model.refresh() }
        try await eventually { await botd.waiting == 1 }
        model.purge()
        await botd.release(.routine)
        await refreshing.value
        #expect(model.state == BriefingState(lock: .unlocked))
    }

    @Test func aModelWithoutAServerSaysSo() async throws {
        let model = BriefingModel(partition: Briefings.ada, lock: .unlocked)
        model.capabilitiesChanged(try Briefings.capabilities(revision: "1", enabled: true))
        await model.settled()
        #expect(!model.state.loaded)
        await model.refresh()
        #expect(model.state.notice?.text == "This build doesn't connect to Servers yet.")
    }
}

/// The board through the real ``SessionManager``: sign-out and the app lock reach every model.
@MainActor @Suite struct BriefingBoardTests {
    @Test func signingOutForgetsOnlyThatAccountsBriefing() async throws {
        let world = AlertWorld()
        let vault = InMemorySessionVault()
        await vault.store(SessionCredential(token: "sbs_ada"), for: world.ada)
        await vault.store(SessionCredential(token: "sbs_bob"), for: world.bob)
        let manager = try AlertSessionManagerTests().manager(world, vault: vault)
        let botd = FakeBriefing()
        await botd.set(account: Briefings.account)
        let links = OpenedLinks()
        let board = BriefingBoard(sessions: manager, services: { _ in botd }, opener: links.opener)
        await board.attach(to: manager)
        await board.attach(to: manager)

        let ada = board.model(for: world.ada)
        let bob = board.model(for: world.bob)
        #expect(board.model(for: world.ada) === ada)
        try await eventually { await ada.state.lock == .unlocked }
        for model in [ada, bob] {
            model.capabilitiesChanged(try Briefings.capabilities(revision: "2", enabled: true))
            await model.settled()
            #expect(model.state.source == .connected(Briefings.account))
        }
        #expect(Set(await botd.tokens) == ["sbs_ada", "sbs_bob"], "each Account uses its own session")

        await manager.signOut(world.ada)
        #expect(board.partitions == [world.bob])
        #expect(ada.state == BriefingState(lock: .unlocked))
        #expect(bob.state.source == .connected(Briefings.account))
        #expect(board.model(for: world.ada) !== ada, "a new sign-in starts clean")

        await manager.signOutEverywhere()
        #expect(board.partitions.isEmpty)
        #expect(bob.state.flag == .unknown)
    }

    @Test func theAppLockReachesEveryModel() async throws {
        let world = AlertWorld()
        let vault = InMemorySessionVault()
        await vault.store(SessionCredential(token: "sbs_ada"), for: world.ada)
        let manager = try AlertSessionManagerTests().manager(world, vault: vault)
        let botd = FakeBriefing()
        let board = BriefingBoard(sessions: manager, services: { _ in botd }, opener: OpenedLinks().opener)
        await board.attach(to: manager)
        let model = board.model(for: world.ada)
        try await eventually { await model.state.lock == .unlocked }
        model.capabilitiesChanged(try Briefings.capabilities(revision: "2", enabled: true))
        await model.settled()
        _ = await model.startConnecting()
        #expect(model.state.setupStep == .waitingForConsent)

        await manager.lock()
        try await eventually { await model.state.lock == .locked }
        #expect(model.state.source == .disconnected, "the consent link doesn't outlive the lock")
        #expect(board.model(for: world.bob).state.lock == .locked, "new models start locked too")
        try await manager.unlock(reason: "test")
        try await eventually { await model.state.lock == .unlocked }
        await model.settled()
    }

    @Test func theBoardFollowsTheMirrorAndTheSyncPhase() async throws {
        let board = BriefingBoard(sessions: FakeSessions(), services: { _ in FakeBriefing() }, opener: .none)
        let (mirrors, mirrorFeed) = AsyncStream.makeStream(of: SessionMirror?.self)
        let (phases, phaseFeed) = AsyncStream.makeStream(of: SyncPhase.self)
        board.follow(Briefings.ada, mirrors: mirrors, phases: phases)
        let model = board.model(for: Briefings.ada)
        mirrorFeed.yield(try Briefings.mirror(try Briefings.snapshot(capabilitiesRevision: "3", enabled: true)))
        try await eventually { await model.state.flag == .on }
        #expect(model.state.digest != nil)
        let update = UpdateRequired(
            serverVersion: ProtocolVersion(major: 2, minor: 0), clientVersion: .current, direction: .clientOlder,
            route: .updateClient, origin: .discovery)
        phaseFeed.yield(.frozen(.updateRequired(update)))
        try await eventually { await model.state.readOnly }

        board.purge(.partition(Briefings.ada))
        mirrorFeed.yield(try Briefings.mirror(try Briefings.snapshot(capabilitiesRevision: "4", enabled: true)))
        try await Task.sleep(for: .milliseconds(20))
        #expect(model.state.flag == .unknown, "a purged partition stops following")
        mirrorFeed.finish()
        phaseFeed.finish()
    }

    @Test func aPreviewBoardNeverLoads() async throws {
        let board = BriefingBoard()
        let model = board.model(for: Briefings.ada)
        board.lockChanged(.unlocked)
        #expect(model.state.lock == .unlocked)
        model.capabilitiesChanged(try Briefings.capabilities(revision: "1", enabled: true))
        await model.settled()
        #expect(!model.state.loaded)
    }
}
