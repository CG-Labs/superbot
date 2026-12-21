import BotAPI
import BotAuth
@testable import BotFeatures
import Foundation
import Testing

@Suite struct AlertRegistrationTests {
    @Test func nothingIsSentWhileLockedThenTheOpenAccountRegistersOnUnlock() async throws {
        let world = AlertWorld()
        await world.signInAll()
        await world.center.deviceTokenChanged(AlertWorld.first)
        await world.center.activate(world.ada)
        #expect(world.acme.calls.isEmpty)
        #expect(await world.center.registrations().isEmpty)

        await world.center.lockChanged(.unlocked)
        #expect(world.acme.calls == [.put(session: "sbs_ada", device: AlertWorld.first.hex)])
        #expect(await world.center.registrations() == [AlertRegistration(partition: world.ada, serverID: "srv_acme")])
        #expect(world.acme.deviceOwners == [AlertWorld.first.hex: "acct_1"])
    }

    @Test func aSessionThatIsLockedMidwayWaitsForTheNextUnlock() async throws {
        let world = AlertWorld()
        await world.signInAll()
        await world.center.lockChanged(.unlocked)
        await world.sessions.setLocked(true)
        await world.center.deviceTokenChanged(AlertWorld.first)
        await world.center.activate(world.ada)
        #expect(world.acme.calls.isEmpty)

        await world.sessions.setLocked(false)
        await world.center.lockChanged(.unlocked)
        #expect(world.acme.calls == [.put(session: "sbs_ada", device: AlertWorld.first.hex)])
    }

    @Test func theSameTokenAgainSendsNothing() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.clearCalls()
        await world.center.deviceTokenChanged(AlertWorld.first)
        await world.center.lockChanged(.unlocked)
        #expect(world.acme.calls.isEmpty)
    }

    @Test func reopeningAnAccountRegistersAgainForASessionThatReplacedTheOldOne() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.open("sbs_ada2", for: "acct_1")
        await world.sessions.set("sbs_ada2", for: world.ada)
        world.acme.clearCalls()

        await world.center.activate(world.ada)
        #expect(world.acme.calls == [.put(session: "sbs_ada2", device: AlertWorld.first.hex)])
        #expect(world.acme.device(of: "sbs_ada") == nil)
    }

    @Test func aLateResponseForAReplacedSessionDoesntStopTheNewOneRegistering() async throws {
        let world = AlertWorld()
        await world.signInAll()
        await world.center.lockChanged(.unlocked)
        await world.center.activate(world.ada)
        world.acme.setHoldPuts(true)
        let center = world.center
        let sending = Task { await center.deviceTokenChanged(AlertWorld.first) }
        try await eventually { world.acme.waitingRequests == 1 }

        world.acme.open("sbs_ada2", for: "acct_1")
        await world.sessions.set("sbs_ada2", for: world.ada)
        await center.activate(world.ada)
        world.acme.setHoldPuts(false)
        await sending.value

        #expect(world.acme.calls == [
            .put(session: "sbs_ada", device: AlertWorld.first.hex),
            .put(session: "sbs_ada2", device: AlertWorld.first.hex),
        ])
        #expect(world.acme.device(of: "sbs_ada2") == AlertWorld.first.hex)
        #expect(world.acme.device(of: "sbs_ada") == nil)
        #expect(await center.registrations() == [AlertRegistration(partition: world.ada, serverID: "srv_acme")])
    }

    @Test func lockingDuringDiscoverySendsNothingUntilTheUnlock() async throws {
        let world = AlertWorld()
        await world.signInAll()
        await world.center.lockChanged(.unlocked)
        await world.center.activate(world.ada)
        world.acme.setHoldDiscovery(true)
        let center = world.center
        let sending = Task { await center.deviceTokenChanged(AlertWorld.first) }
        try await eventually { world.acme.waitingRequests == 1 }

        await center.lockChanged(.locked)
        world.acme.setHoldDiscovery(false)
        await sending.value
        #expect(world.acme.calls.isEmpty)
        #expect(await center.registrations().isEmpty)

        await center.lockChanged(.unlocked)
        #expect(world.acme.calls == [.put(session: "sbs_ada", device: AlertWorld.first.hex)])
        #expect(await center.registrations() == [AlertRegistration(partition: world.ada, serverID: "srv_acme")])
    }

    @Test func aServerWithAPNsOffRecordsNothingAndIsTriedAgainLater() async throws {
        let world = AlertWorld()
        world.acme.setAPNsOff(true)
        await world.ready([world.ada])
        #expect(await world.center.registrations().isEmpty)

        world.acme.setAPNsOff(false)
        await world.center.activate(world.ada)
        #expect(await world.center.registrations().map(\.partition) == [world.ada])
    }

    @Test func aDiscoveredServerIDThatIsntOpaqueIsRefused() async throws {
        let acme = FakePushBotd(origin: "https://acme.example", serverID: "srv acme")
        acme.open("sbs_ada", for: "acct_1")
        let sessions = FakeSessions()
        let ada = Partition(server: acme.endpoint.id, account: "acct_1")
        await sessions.set("sbs_ada", for: ada)
        let center = AlertCenter(
            sessions: sessions, store: InMemoryAlertRegistrationStore(), services: { _ in acme },
            identify: { _ throws(BotAPIError) in "srv acme" })
        await center.lockChanged(.unlocked)
        await center.deviceTokenChanged(AlertWorld.first)
        await center.activate(ada)
        #expect(acme.calls.isEmpty)
        #expect(await center.registrations().isEmpty)
    }
}

@Suite struct AlertRotationTests {
    @Test func aNewTokenRotatesEveryOpenAccountAndRetiresTheOldOne() async throws {
        let world = AlertWorld()
        await world.ready([world.ada, world.labAda])
        world.acme.clearCalls()
        world.lab.clearCalls()

        await world.center.deviceTokenChanged(AlertWorld.second)
        #expect(world.acme.calls == [.put(session: "sbs_ada", device: AlertWorld.second.hex)])
        #expect(world.lab.calls == [.put(session: "sbs_lab", device: AlertWorld.second.hex)])
        #expect(world.acme.deviceOwners == [AlertWorld.second.hex: "acct_1"])
        #expect(world.lab.deviceOwners == [AlertWorld.second.hex: "acct_1"])
        #expect(await world.center.registrations().count == 2)
    }

    @Test func aTokenRotatedWhileLockedIsSentAtTheUnlock() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        world.acme.clearCalls()

        await world.center.deviceTokenChanged(AlertWorld.second)
        #expect(world.acme.calls.isEmpty)
        await world.center.lockChanged(.unlocked)
        #expect(world.acme.calls == [.put(session: "sbs_ada", device: AlertWorld.second.hex)])
        #expect(world.acme.deviceOwners == [AlertWorld.second.hex: "acct_1"])
    }

    @Test func aFailedRotationIsRetriedAtTheNextUnlock() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.setUnreachable(true)
        await world.center.deviceTokenChanged(AlertWorld.second)
        #expect(world.acme.deviceOwners == [AlertWorld.first.hex: "acct_1"])

        world.acme.setUnreachable(false)
        await world.center.lockChanged(.unlocked)
        #expect(world.acme.deviceOwners == [AlertWorld.second.hex: "acct_1"])
    }
}

@Suite struct AlertSwitchingTests {
    @Test func switchingAccountsOnAServerRemovesTheOldOneThenRegistersTheNew() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.clearCalls()

        await world.center.switchAccount(from: world.ada, to: world.bob)
        #expect(world.acme.calls == [
            .delete(session: "sbs_ada"), .put(session: "sbs_bob", device: AlertWorld.first.hex),
        ])
        #expect(world.acme.deviceOwners == [AlertWorld.first.hex: "acct_2"])
        #expect(await world.center.registrations() == [AlertRegistration(partition: world.bob, serverID: "srv_acme")])
        #expect(await world.cleared.servers == [["srv_acme"]])
    }

    @Test func activatingAnotherAccountOnTheSameServerReplacesIt() async throws {
        let world = AlertWorld()
        await world.ready([world.ada, world.bob])
        #expect(world.acme.deviceOwners == [AlertWorld.first.hex: "acct_2"])
        #expect(world.acme.device(of: "sbs_ada") == nil)
        #expect(await world.center.registrations().map(\.partition) == [world.bob])
    }

    @Test func switchingServersRemovesTheDeviceFromTheOldServer() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.switchAccount(from: world.ada, to: world.labAda)
        #expect(world.acme.deviceOwners.isEmpty)
        #expect(world.lab.deviceOwners == [AlertWorld.first.hex: "acct_1"])
        #expect(await world.center.tapped(world.payload("srv_acme")) == .discarded(.unknownServer))
    }

    @Test func closingTheLastWindowOfAnAccountStopsItsAlerts() async throws {
        let world = AlertWorld()
        await world.ready([world.ada, world.labAda])
        await world.center.deactivate(world.labAda)
        #expect(world.lab.deviceOwners.isEmpty)
        #expect(world.acme.deviceOwners == [AlertWorld.first.hex: "acct_1"])
    }

    @Test func aRemovalBotdDidntGetIsRetriedButTapsAreDiscardedAtOnce() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.setUnreachable(true)
        await world.center.switchAccount(from: world.ada, to: world.labAda)
        #expect(await world.center.retiring() == [world.ada])
        #expect(await world.center.tapped(world.payload("srv_acme")) == .discarded(.unknownServer))
        #expect(world.acme.deviceOwners == [AlertWorld.first.hex: "acct_1"])

        world.acme.setUnreachable(false)
        await world.center.lockChanged(.unlocked)
        #expect(world.acme.deviceOwners.isEmpty)
        #expect(await world.center.retiring().isEmpty)
    }

    @Test func aRetiringAccountWhoseSessionEndedNeedsNoRemoval() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.setUnreachable(true)
        await world.center.switchAccount(from: world.ada, to: world.labAda)
        await world.sessions.set(nil, for: world.ada)
        world.acme.setUnreachable(false)
        await world.center.lockChanged(.unlocked)
        #expect(await world.center.retiring().isEmpty)
    }
}

@Suite struct AlertSignOutTests {
    @Test func signingOutRemovesTheDeviceWithTheSessionThenForgetsIt() async throws {
        let world = AlertWorld()
        await world.ready([world.ada, world.labAda])
        world.acme.clearCalls()

        await world.center.signingOut(world.ada, credential: SessionCredential(token: "sbs_ada"))
        #expect(world.acme.calls == [.delete(session: "sbs_ada")])
        #expect(world.acme.deviceOwners.isEmpty)
        #expect(await world.center.registrations().map(\.partition) == [world.labAda])
        #expect(await world.cleared.servers == [["srv_acme"]])
    }

    @Test func signingOutWhileLockedStillRemovesTheDevice() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        await world.sessions.setLocked(true)
        await world.center.signingOut(world.ada, credential: SessionCredential(token: "sbs_ada"))
        #expect(world.acme.deviceOwners.isEmpty)
    }

    @Test func aSlowServerCantHoldUpSigningOut() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.setHangRemovals(true)
        let started = ContinuousClock.now
        await world.center.signingOut(world.ada, credential: SessionCredential(token: "sbs_ada"))
        #expect(ContinuousClock.now - started < .seconds(5))
        #expect(await world.center.registrations().isEmpty)
    }

    @Test func anUnknownAccountSendsNothing() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.clearCalls()
        await world.center.signingOut(world.bob, credential: SessionCredential(token: "sbs_bob"))
        #expect(world.acme.calls.isEmpty)
        #expect(await world.center.registrations().map(\.partition) == [world.ada])
    }

    @Test(arguments: [0, 1, 2])
    func aPurgeForgetsOnlyWhatItCovers(index: Int) async throws {
        let world = AlertWorld()
        await world.ready([world.ada, world.labAda])
        let scopes: [PurgeScope] = [.partition(world.ada), .server(world.acme.endpoint.id), .everything]
        let scope = scopes[index]
        await world.center.purge(scope)
        let left = await world.center.registrations().map(\.partition)
        #expect(left == (index == 2 ? [] : [world.labAda]))
        #expect(await world.store.load().registrations.map(\.partition) == left)
        world.acme.clearCalls()
        await world.center.deviceTokenChanged(AlertWorld.second)
        #expect(world.acme.calls.isEmpty, "a purged Account is never registered again by itself")
    }

    @Test func aRegistrationInFlightDuringSignOutIsNotKept() async throws {
        let world = AlertWorld()
        await world.signInAll()
        await world.center.lockChanged(.unlocked)
        await world.center.activate(world.ada)
        let center = world.center
        let ada = world.ada
        async let rotating: Void = center.deviceTokenChanged(AlertWorld.first)
        async let purging: Void = center.purge(.partition(ada))
        _ = await (rotating, purging)
        await world.sessions.set(nil, for: ada)
        await center.lockChanged(.unlocked)
        #expect(await center.registrations().isEmpty)
        #expect(await center.tapped(world.payload("srv_acme")) == .discarded(.unknownServer))
    }
}

/// The real sign-out: ``SessionManager`` runs the center's hooks around ending the session.
@Suite struct AlertSessionManagerTests {
    struct NoSheet: WebAuthenticator {
        func authenticate(_ request: WebAuthenticationRequest) async throws(SignInError) -> URL { throw .cancelled }
    }

    struct AlwaysUnlocks: DeviceOwnerAuthenticating {
        func authenticate(reason: String) async -> DeviceOwnerVerdict { .authenticated }
    }

    func manager(_ world: AlertWorld, vault: InMemorySessionVault) throws -> SessionManager {
        let (acme, lab) = (world.acme, world.lab)
        let sessions: SessionManager.Sessions = { $0.id == acme.endpoint.id ? acme : lab }
        let coordinator = SignInCoordinator(
            configuration: try SignInConfiguration(
                provider: "entra", client: .ios, redirect: try SignInRedirect("superbot://auth")),
            authenticator: NoSheet(), sessions: sessions)
        return SessionManager(
            vault: vault, coordinator: coordinator, sessions: sessions, unlocker: AlwaysUnlocks(), startsLocked: false)
    }

    @Test func signingOutRemovesTheDeviceBeforeTheSessionEnds() async throws {
        let world = AlertWorld()
        let vault = InMemorySessionVault()
        await vault.store(SessionCredential(token: "sbs_ada"), for: world.ada)
        await vault.store(SessionCredential(token: "sbs_lab"), for: world.labAda)
        let manager = try manager(world, vault: vault)
        let center = AlertCenter(
            sessions: manager, store: InMemoryAlertRegistrationStore(), platform: .ios,
            services: { [acme = world.acme, lab = world.lab] in $0.id == acme.endpoint.id ? acme : lab },
            identify: { [acme = world.acme] endpoint throws(BotAPIError) in
                endpoint.id == acme.endpoint.id ? "srv_acme" : "srv_lab"
            })
        await center.attach(to: manager)
        await center.lockChanged(.unlocked)
        await center.deviceTokenChanged(AlertWorld.first)
        await center.activate(world.ada)
        await center.activate(world.labAda)
        #expect(world.acme.deviceOwners == [AlertWorld.first.hex: "acct_1"])
        world.acme.clearCalls()

        await manager.signOut(server: world.acme.endpoint.id)
        #expect(world.acme.calls == [.delete(session: "sbs_ada"), .end(session: "sbs_ada")])
        #expect(await center.registrations().map(\.partition) == [world.labAda])
        #expect(await center.tapped(world.payload("srv_acme")) == .discarded(.unknownServer))
        guard case .routed(let route) = await center.tapped(world.payload("srv_lab")) else {
            Issue.record("the other Server's Account still gets its taps")
            return
        }
        #expect(route.partition == world.labAda)
    }

    @Test func anUnreachableServerStillLeavesNothingLocally() async throws {
        let world = AlertWorld()
        let vault = InMemorySessionVault()
        await vault.store(SessionCredential(token: "sbs_ada"), for: world.ada)
        let manager = try manager(world, vault: vault)
        let center = AlertCenter(
            sessions: manager, store: InMemoryAlertRegistrationStore(), services: { [acme = world.acme] _ in acme },
            identify: { _ throws(BotAPIError) in "srv_acme" })
        await center.attach(to: manager)
        await center.lockChanged(.unlocked)
        await center.deviceTokenChanged(AlertWorld.first)
        await center.activate(world.ada)
        world.acme.setUnreachable(true)

        await manager.signOutEverywhere()
        #expect(await center.registrations().isEmpty)
        #expect(await center.retiring().isEmpty)
        #expect(await center.tapped(world.payload("srv_acme")) == .discarded(.unknownServer))
    }

    @Test func theCenterFollowsTheAppLock() async throws {
        let world = AlertWorld()
        let vault = InMemorySessionVault()
        await vault.store(SessionCredential(token: "sbs_ada"), for: world.ada)
        let manager = try manager(world, vault: vault)
        let center = AlertCenter(
            sessions: manager, store: InMemoryAlertRegistrationStore(), services: { [acme = world.acme] _ in acme },
            identify: { _ throws(BotAPIError) in "srv_acme" })
        await center.attach(to: manager)
        await center.deviceTokenChanged(AlertWorld.first)
        await center.activate(world.ada)
        try await eventually { !world.acme.calls.isEmpty }

        await manager.lock()
        try await eventually { await center.tapped(world.payload("srv_acme")) == .held }
        var routes = await center.routes().makeAsyncIterator()
        try await manager.unlock(reason: "Unlock")
        #expect(await routes.next()?.partition == world.ada)
    }
}

@Suite struct AlertTapTests {
    @Test func aTapWhileLockedIsHeldAndRoutedAfterTheUnlock() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        var routes = await world.center.routes().makeAsyncIterator()

        #expect(await world.center.tapped(world.payload("srv_acme")) == .held)
        let route = await world.center.lockChanged(.unlocked)
        let expected = AlertRoute(partition: world.ada, destination: .approval("apr_1", thread: "bot_1"), notificationID: "n_1")
        #expect(route == expected)
        #expect(await routes.next() == expected)
        #expect(await world.center.lockChanged(.unlocked) == nil, "a tap is routed once")
    }

    @Test func aTapWhileUnlockedRoutesAtOnce() async throws {
        let world = AlertWorld()
        await world.ready([world.ada, world.labAda])
        let outcome = await world.center.tapped(world.payload("srv_lab", kind: .routine, thread: nil, action: nil))
        #expect(outcome == .routed(AlertRoute(partition: world.labAda, destination: .briefing(thread: nil), notificationID: "n_1")))
    }

    @Test func aTapForAnUnknownOrMissingServerGoesNowhere() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        #expect(await world.center.tapped(world.payload("srv_other")) == .discarded(.unknownServer))
        #expect(await world.center.tapped(world.payload(nil)) == .discarded(.unknownServer))
        #expect(await world.center.lockChanged(.unlocked) == nil)
    }

    @Test func aHeldTapIsDroppedWhenItsAccountSignsOutBeforeTheUnlock() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        #expect(await world.center.tapped(world.payload("srv_acme")) == .held)
        await world.center.signingOut(world.ada, credential: SessionCredential(token: "sbs_ada"))
        await world.center.purge(.partition(world.ada))
        #expect(await world.center.lockChanged(.unlocked) == nil)
    }

    @Test func aHeldTapNeverMovesToTheAccountSwitchedTo() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        #expect(await world.center.tapped(world.payload("srv_acme")) == .held)
        await world.center.switchAccount(from: world.ada, to: world.bob)

        var routes = await world.center.routes().makeAsyncIterator()
        #expect(await world.center.lockChanged(.unlocked) == nil)
        #expect(await world.center.registrations().map(\.partition) == [world.bob])
        guard case .routed(let route) = await world.center.tapped(world.payload("srv_acme")) else {
            Issue.record("a new tap goes to the Account now registered")
            return
        }
        #expect(route.partition == world.bob)
        #expect(await routes.next()?.partition == world.bob)
    }

    @Test func switchingAwayAndBackBeforeTheUnlockDropsTheHeldTap() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        #expect(await world.center.tapped(world.payload("srv_acme")) == .held)
        await world.center.switchAccount(from: world.ada, to: world.bob)
        await world.center.switchAccount(from: world.bob, to: world.ada)
        #expect(await world.center.lockChanged(.unlocked) == nil)
    }

    @Test func reopeningTheSameAccountKeepsItsHeldTap() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        #expect(await world.center.tapped(world.payload("srv_acme")) == .held)
        await world.center.activate(world.ada)
        #expect(await world.center.lockChanged(.unlocked)?.partition == world.ada)
    }

    @Test func aTapForAnAccountNoLongerOpenIsDiscarded() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        await world.center.deactivate(world.ada)
        #expect(await world.center.tapped(world.payload("srv_acme")) == .held)
        #expect(await world.center.lockChanged(.unlocked) == nil)
        #expect(world.acme.deviceOwners.isEmpty)
    }

    @Test func aTapForAnAccountWhoseSessionEndedIsDiscarded() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        await world.sessions.set(nil, for: world.ada)
        #expect(await world.center.tapped(world.payload("srv_acme")) == .discarded(.signedOut))
    }

    @Test func aTapHeldTooLongExpires() async throws {
        let world = AlertWorld(holdLimit: 60)
        await world.ready([world.ada])
        await world.center.lockChanged(.locked)
        #expect(await world.center.tapped(world.payload("srv_acme")) == .held)
        world.clock.advance(61)
        #expect(await world.center.lockChanged(.unlocked) == nil)
    }

    @Test func onlyTheLatestTapWaits() async throws {
        let world = AlertWorld()
        await world.ready([world.ada, world.labAda])
        await world.center.lockChanged(.locked)
        _ = await world.center.tapped(world.payload("srv_acme"))
        _ = await world.center.tapped(world.payload("srv_lab", kind: .notice, thread: "bot_9", action: nil))
        let route = await world.center.lockChanged(.unlocked)
        #expect(route == AlertRoute(partition: world.labAda, destination: .thread("bot_9"), notificationID: "n_1"))
    }

    @Test func twoServersReusingAnAccountIDNeverShareATap() async throws {
        let world = AlertWorld()
        await world.ready([world.ada, world.labAda])
        guard case .routed(let acme) = await world.center.tapped(world.payload("srv_acme")),
            case .routed(let lab) = await world.center.tapped(world.payload("srv_lab"))
        else {
            Issue.record("both taps route")
            return
        }
        #expect(acme.partition == world.ada)
        #expect(lab.partition == world.labAda)
        #expect(acme.partition.account == lab.partition.account)
    }
}

@Suite struct AlertPersistenceTests {
    @Test func aTapThatLaunchesTheAppIsRoutedAfterTheUnlock() async throws {
        let store = InMemoryAlertRegistrationStore()
        let first = AlertWorld(store: store)
        await first.ready([first.ada])

        let relaunched = AlertWorld(store: store)
        await relaunched.signInAll()
        #expect(await relaunched.center.tapped(relaunched.payload("srv_acme")) == .held)
        let route = await relaunched.center.lockChanged(.unlocked)
        #expect(route?.partition == relaunched.ada)
    }

    @Test func theFileStoreKeepsRegistrationsButNoTokens() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("alerts-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: url) }
        let world = AlertWorld()
        let store = FileAlertRegistrationStore(url: url)
        #expect(await store.load() == AlertBook())
        let book = AlertBook(registrations: [AlertRegistration(partition: world.ada, serverID: "srv_acme")], retiring: [world.labAda])
        await store.save(book)
        #expect(await FileAlertRegistrationStore(url: url).load() == book)
        let text = try String(contentsOf: url, encoding: .utf8)
        #expect(!text.contains("sbs_"))
        #expect(!text.contains(AlertWorld.first.hex))
    }

    @Test func anUnreadableFileIsEmpty() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("alerts-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: url) }
        try Data("not json".utf8).write(to: url)
        #expect(await FileAlertRegistrationStore(url: url).load() == AlertBook())
    }
}
