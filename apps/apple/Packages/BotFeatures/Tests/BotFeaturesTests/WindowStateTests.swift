import Foundation
import BotAPI
import BotFeatures
import BotSync
import Testing

@MainActor @Suite struct WindowStateTests {
    let directory = AccountDirectory.demo()
    var acme1: Partition { directory.entries[0].partition }
    var acme2: Partition { directory.entries[1].partition }
    var lab1: Partition { directory.entries[2].partition }

    @Test func theDemoReusesAnAccountIDOnTwoServers() {
        #expect(acme1.account == lab1.account)
        #expect(acme1 != lab1)
        #expect(directory.servers.map(\.name) == ["Acme", "Local lab"])
        #expect(directory.servers.map(\.accounts.count) == [2, 1])
    }

    @Test func aNewWindowLandsOnTheFirstAccount() {
        let window = WindowState()
        window.reconcile(with: directory.entries)
        #expect(window.current == acme1)
        #expect(window.selectedTab == .chats)
    }

    @Test func eachAccountKeepsItsOwnPresentation() {
        let window = WindowState()
        window.reconcile(with: directory.entries)
        window.selectedTab = .settings

        window.select(lab1)
        #expect(window.selectedTab == .chats, "a fresh Account starts on its own default")
        window.selectedTab = .bots

        window.select(acme1)
        #expect(window.selectedTab == .settings)
        window.select(lab1)
        #expect(window.selectedTab == .bots)
    }

    @Test func aHiddenBriefingIsNeverTheTabShown() {
        let window = WindowState()
        window.reconcile(with: directory.entries)
        window.selectedTab = .briefing
        window.presentation.showsBriefing = true
        #expect(window.visibleTab(briefingVisible: true) == .briefing)
        #expect(window.visibleTab(briefingVisible: false) == .chats)
        #expect(window.showsBriefing(briefingVisible: true))
        #expect(!window.showsBriefing(briefingVisible: false))

        window.briefingVisibility(true, for: acme1)
        #expect(window.selectedTab == .briefing)
        window.briefingVisibility(false, for: acme1)
        #expect(window.selectedTab == .chats, "the window moves off the briefing when it goes away")
        #expect(!window.presentation.showsBriefing)
    }

    @Test func anotherAccountsBriefingGoingAwayMovesOnlyItsPresentation() {
        let window = WindowState()
        window.reconcile(with: directory.entries)
        window.selectedTab = .briefing
        window.select(acme2)
        window.selectedTab = .briefing
        window.briefingVisibility(false, for: acme1)
        #expect(window.selectedTab == .briefing)
        window.select(acme1)
        #expect(window.selectedTab == .chats)
    }

    @Test func twoWindowsAreIndependent() {
        let first = WindowState()
        let second = WindowState()
        first.reconcile(with: directory.entries)
        second.reconcile(with: directory.entries)

        second.select(lab1)
        second.selectedTab = .settings

        #expect(first.current == acme1)
        #expect(first.selectedTab == .chats)
    }

    @Test func removingTheCurrentAccountMovesToAListedOne() {
        let window = WindowState(current: acme2)
        directory.remove(acme2)
        window.reconcile(with: directory.entries)
        #expect(window.current == acme1)
    }

    @Test func aRemovedAccountsPresentationIsForgotten() {
        let window = WindowState()
        window.reconcile(with: directory.entries)
        window.select(lab1)
        window.selectedTab = .settings

        let lab = directory.entry(for: lab1)!
        directory.remove(lab1)
        window.reconcile(with: directory.entries)
        directory.add(lab)
        window.select(lab1)

        #expect(window.selectedTab == .chats)
    }

    @Test func withNoAccountsTheWindowStillHasTabs() {
        let window = WindowState()
        window.reconcile(with: [])
        #expect(window.current == nil)
        window.selectedTab = .settings
        #expect(window.selectedTab == .settings)
    }

    @Test func addingAnAccountTwiceRefreshesItInPlace() {
        var renamed = directory.entries[0]
        renamed.accountLabel = "ada@acme.example (renamed)"
        directory.add(renamed)
        #expect(directory.entries.count == 3)
        #expect(directory.entries[0].accountLabel == "ada@acme.example (renamed)")
    }
}

@MainActor @Suite struct ConnectionBoardTests {
    let directory = AccountDirectory.demo()

    @Test func partitionsStartDisconnectedWithActionsOff() {
        let board = ConnectionBoard()
        let gate = board.gate(for: directory.entries[0].partition)
        #expect(gate.phase == .disconnected)
        #expect(!gate.allowsActions)
        #expect(ConnectionNotice.for(gate.phase)?.title == "Not connected")
    }

    @Test func onePartitionGoingLiveLeavesTheOthersAlone() {
        let board = ConnectionBoard()
        let acme = directory.entries[0].partition
        let lab = directory.entries[2].partition
        board.apply(.connect, to: acme)
        board.apply(.snapshotLoaded(StreamCursor(partition: acme, sequence: 1)), to: acme)
        #expect(ConnectionNotice.for(board.gate(for: acme).phase)?.title == "Catching up")
        board.apply(.caughtUp(sequence: 1), to: acme)

        #expect(board.gate(for: acme).allowsActions)
        #expect(!board.gate(for: lab).allowsActions)
        #expect(ConnectionNotice.for(board.gate(for: acme).phase) == nil)
    }

    @Test func updateGuidanceNamesWhoShouldUpdate() {
        let app = UpdateRequired(
            serverVersion: ProtocolVersion(major: 1, minor: 1), clientVersion: .current, direction: .clientOlder,
            route: .updateClient, origin: .response(path: "/api/v1/snapshot"))
        let server = UpdateRequired(
            serverVersion: ProtocolVersion(major: 0, minor: 9), clientVersion: .current, direction: .clientNewer,
            route: .contactServerAdmin, origin: .discovery)

        let appNotice = ConnectionNotice.for(.frozen(.updateRequired(app)))
        let serverNotice = ConnectionNotice.for(.frozen(.updateRequired(server)))

        #expect(appNotice?.title == "Update required")
        #expect(appNotice?.message.contains("Update the app") == true)
        #expect(appNotice?.message.contains("protocol 1.1; this app speaks 1.0") == true)
        #expect(appNotice?.update?.action == .updateManually)
        #expect(serverNotice?.message.contains("administrator") == true)
        #expect(serverNotice?.update?.action == .askServerAdmin)
        #expect(ConnectionNotice.for(.disconnected)?.update == nil)
    }
}

@Suite struct UpdateGuidanceTests {
    private let store = URL(string: "https://apps.apple.com/app/id0000000000")!
    private let beta = URL(string: "https://testflight.apple.com/join/EXAMPLE")!

    private func update(_ route: UpdateRequired.Route, client: ProtocolVersion? = .current) -> UpdateRequired {
        UpdateRequired(
            serverVersion: ProtocolVersion(major: 1, minor: 1), clientVersion: client,
            direction: client == nil ? .missing : .clientOlder, route: route, origin: .stream)
    }

    @Test func theAppsOwnChannelGivesTheLink() {
        #expect(UpdateGuidance(update(.updateClient), channel: .appStore(store)).action == .open(store, label: "Update in the App Store"))
        #expect(UpdateGuidance(update(.updateClient), channel: .testFlight(beta)).action == .open(beta, label: "Update in TestFlight"))
        #expect(UpdateGuidance(update(.updateClient), channel: .manual).action == .updateManually)
    }

    @Test func anAdminProblemOffersNoLinkWhateverTheChannel() {
        let guidance = UpdateGuidance(update(.contactServerAdmin), channel: .appStore(store))
        #expect(guidance.action == .askServerAdmin)
        #expect(guidance.message.contains("administrator"))
    }

    @Test func aMissingClientVersionIsExplained() {
        let guidance = UpdateGuidance(update(.updateClient, client: nil), channel: .manual)
        #expect(guidance.message.contains("didn't say which it speaks"))
    }

    @Test func readingAndSigningOutStillWork() {
        #expect(UpdateGuidance(update(.updateClient), channel: .manual).message.contains("still read"))
    }
}
