import BotAPI
@testable import BotAuth
import Foundation
import Testing

/// Two botds that reuse the same account ID, as two real Servers may.
struct TwoServers {
    let a = FakeBotd(origin: "https://a.example")
    let b = FakeBotd(origin: "http://localhost:8080")
    let vault: CountingVault
    let purges = PurgeLog()
    let manager: SessionManager

    init(
        vault: CountingVault = CountingVault(), sheet: (any WebAuthenticator)? = nil,
        unlocker: DeviceOwnerVerdict = .authenticated, startsLocked: Bool = false
    ) throws {
        let (a, b) = (self.a, self.b)
        let sessions: @Sendable (ServerEndpoint) -> any SessionService = { endpoint in
            (endpoint.id == a.endpoint.id ? a : b).sessions(endpoint)
        }
        let sheet = sheet ?? ScriptedAuthenticator { request throws(SignInError) in
            do {
                return try (request.url.absoluteString.hasPrefix(a.origin) ? a : b).authorize(request.url)
            } catch { throw .presentationFailed("\(error)") }
        }
        let coordinator = SignInCoordinator(
            configuration: try .test(), authenticator: sheet, sessions: sessions, random: CountingRandom())
        let purges = self.purges
        self.vault = vault
        manager = SessionManager(
            vault: vault, coordinator: coordinator, sessions: sessions, unlocker: ScriptedUnlocker(verdict: unlocker),
            startsLocked: startsLocked, purgeHooks: [{ await purges.record($0) }])
    }
}

@Suite struct LockTests {
    @Test func theAppStartsLockedAndHandsOutNothing() async throws {
        let servers = try TwoServers(startsLocked: true)
        #expect(await servers.manager.lockState == .locked)
        await #expect(throws: SignInError.locked) { try await servers.manager.signIn(to: servers.a.endpoint) }
        await #expect(throws: SignInError.locked) { try await servers.manager.requireUnlocked() }
        let partition = Partition(server: servers.a.endpoint.id, account: "u_ada")
        await #expect(throws: BotAPIError.locked) { try await servers.manager.token(for: partition) }
        #expect(servers.a.exchanges.isEmpty)
    }

    @Test(arguments: [DeviceOwnerVerdict.authenticated, .unavailable])
    func theDeviceOwnerUnlocks(verdict: DeviceOwnerVerdict) async throws {
        let servers = try TwoServers(unlocker: verdict, startsLocked: true)
        try await servers.manager.unlock(reason: "Unlock SuperBot")
        #expect(await servers.manager.lockState == .unlocked)
        try await servers.manager.requireUnlocked()
    }

    @Test func everyLockStartsANewUnlock() async throws {
        let servers = try TwoServers()
        let first = try await servers.manager.currentUnlock()
        #expect(try await servers.manager.currentUnlock() == first, "the same unlock until the app locks")

        await servers.manager.lock()
        await #expect(throws: SignInError.locked) { try await servers.manager.currentUnlock() }
        try await servers.manager.unlock(reason: "Unlock")
        let second = try await servers.manager.currentUnlock()
        #expect(second != first, "a review that started before the lock can tell")

        await servers.manager.lock()
        await servers.manager.lock()
        try await servers.manager.unlock(reason: "Unlock")
        #expect(try await servers.manager.currentUnlock() != second)
    }

    @Test func aDeniedUnlockStaysLocked() async throws {
        let servers = try TwoServers(unlocker: .denied, startsLocked: true)
        await #expect(throws: SignInError.unlockDenied) { try await servers.manager.unlock(reason: "Unlock") }
        #expect(await servers.manager.lockState == .locked)
    }

    @Test func lockingWipesTokensFromMemoryAndGatesRequests() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        let readsAfterSignIn = await servers.vault.reads
        #expect(try await servers.manager.token(for: signed.partition) == signed.credential.reveal())
        #expect(await servers.vault.reads == readsAfterSignIn)

        await servers.manager.lock()
        await #expect(throws: BotAPIError.locked) { try await servers.manager.token(for: signed.partition) }

        try await servers.manager.unlock(reason: "Unlock")
        #expect(try await servers.manager.token(for: signed.partition) == signed.credential.reveal())
        #expect(await servers.vault.reads == readsAfterSignIn + 1)
    }

    @Test func aLockedClientSendsNothing() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        let bound = try await servers.manager.session(for: signed.partition)
        let client = BotClient(endpoint: bound.endpoint, transport: servers.a, session: bound.token)

        await #expect(throws: BotAPIError.unauthorized(message: "Sign in.")) { try await client.capabilities() }
        #expect(servers.a.v1Authorizations == ["Bearer \(signed.credential.reveal())"])

        await servers.manager.lock()
        await #expect(throws: BotAPIError.locked) { try await client.capabilities() }
        #expect(servers.a.v1Authorizations.count == 1)
    }

    @Test func observersHearEveryChange() async throws {
        let servers = try TwoServers(startsLocked: true)
        var states = await servers.manager.lockStates().makeAsyncIterator()
        #expect(await states.next() == .locked)
        try await servers.manager.unlock(reason: "Unlock")
        #expect(await states.next() == .unlocked)
        await servers.manager.lock()
        #expect(await states.next() == .locked)
    }

    @Test func lockingCancelsASignInInProgress() async throws {
        let sheet = HeldAuthenticator()
        let servers = try TwoServers(sheet: sheet)
        let attempt = Task { try await servers.manager.signIn(to: servers.a.endpoint) }
        await sheet.shownOnce()
        await servers.manager.lock()
        await #expect(throws: SignInError.cancelled) { try await attempt.value }
        #expect(servers.a.exchanges.isEmpty)
        #expect(try await servers.vault.partitions().isEmpty)
    }

    @Test func aSessionIssuedAfterLockingIsEndedAndNotKept() async throws {
        let servers = try TwoServers()
        let manager = servers.manager
        servers.a.duringExchange = { await manager.lock() }
        await #expect(throws: SignInError.locked) { try await manager.signIn(to: servers.a.endpoint) }
        #expect(servers.a.exchanges.count == 1)
        #expect(servers.a.liveTokens.isEmpty)
        #expect(servers.a.revoked.count == 1)
        #expect(try await servers.vault.partitions().isEmpty)
    }

    @Test func lockingWhileTheSessionIsSavedDiscardsIt() async throws {
        let servers = try TwoServers()
        let manager = servers.manager
        await servers.vault.setBeforeStore { await manager.lock() }
        await #expect(throws: SignInError.locked) { try await manager.signIn(to: servers.a.endpoint) }
        #expect(servers.a.liveTokens.isEmpty)
        #expect(try await servers.vault.partitions().isEmpty)
    }
}

@Suite struct SwitchTests {
    @Test func theSameAccountIDOnTwoServersNeverShares() async throws {
        let servers = try TwoServers()
        let onA = try await servers.manager.signIn(to: servers.a.endpoint)
        let onB = try await servers.manager.signIn(to: servers.b.endpoint)
        #expect(onA.partition.account == onB.partition.account)
        #expect(onA.partition != onB.partition)
        #expect(onA.credential != onB.credential)

        let boundA = try await servers.manager.session(for: onA.partition)
        let boundB = try await servers.manager.session(for: onB.partition)
        #expect(boundA.endpoint == servers.a.endpoint)
        #expect(boundB.endpoint == servers.b.endpoint)
        #expect(try await boundA.token() == onA.credential.reveal())
        #expect(try await boundB.token() == onB.credential.reveal())
    }

    @Test func switchingDropsTheOldTokenFromMemoryButNotFromTheKeychain() async throws {
        let servers = try TwoServers()
        let onA = try await servers.manager.signIn(to: servers.a.endpoint)
        servers.b.nextUser = "u_bob"
        let onB = try await servers.manager.signIn(to: servers.b.endpoint)

        let bound = try await servers.manager.switchAccount(from: onA.partition, to: onB.partition)
        #expect(bound.partition == onB.partition)
        let reads = await servers.vault.reads
        #expect(try await servers.manager.token(for: onA.partition) == onA.credential.reveal())
        #expect(await servers.vault.reads == reads + 1)
    }

    @Test func switchingToAnAccountWithoutASessionFails() async throws {
        let servers = try TwoServers()
        let nobody = Partition(server: servers.b.endpoint.id, account: "u_nobody")
        await #expect(throws: SignInError.notSignedIn) { try await servers.manager.switchAccount(from: nil, to: nobody) }
        await servers.manager.lock()
        await #expect(throws: SignInError.locked) { try await servers.manager.switchAccount(from: nil, to: nobody) }
    }

    @Test func aWindowLeftOnASignedOutAccountGetsNoOtherAccountsToken() async throws {
        let servers = try TwoServers()
        let onA = try await servers.manager.signIn(to: servers.a.endpoint)
        _ = try await servers.manager.signIn(to: servers.b.endpoint)
        let stale = try await servers.manager.session(for: onA.partition)

        await servers.manager.signOut(onA.partition)
        await #expect(throws: BotAPIError.self) { try await stale.token() }
    }

    @Test func aReadSpanningAReSignInNeverRestoresTheOldToken() async throws {
        let servers = try TwoServers()
        let manager = servers.manager
        let first = try await manager.signIn(to: servers.a.endpoint)
        await manager.lock()
        try await manager.unlock(reason: "test")
        let second = LockedBox<SignInResult?>(nil)
        await servers.vault.setAfterRead { second.set(try? await manager.signIn(to: servers.a.endpoint)) }

        let token = try await manager.token(for: first.partition)
        let fresh = try #require(second.get())
        #expect(token == fresh.credential.reveal())
        #expect(servers.a.revoked == [first.credential.reveal()])
        #expect(try await manager.token(for: first.partition) == fresh.credential.reveal())
    }

    @Test func reSigningInReplacesTheSessionAndEndsTheOldOne() async throws {
        let servers = try TwoServers()
        let first = try await servers.manager.signIn(to: servers.a.endpoint)
        let second = try await servers.manager.signIn(to: servers.a.endpoint)
        #expect(first.partition == second.partition)
        #expect(servers.a.revoked == [first.credential.reveal()])
        #expect(servers.a.liveTokens == [second.credential.reveal()])
        #expect(try await servers.manager.token(for: second.partition) == second.credential.reveal())
    }
}

@Suite struct PurgeTests {
    @Test func signingOutRevokesOnBotdAndPurgesOnlyThatAccount() async throws {
        let servers = try TwoServers()
        let onA = try await servers.manager.signIn(to: servers.a.endpoint)
        let onB = try await servers.manager.signIn(to: servers.b.endpoint)

        let report = await servers.manager.signOut(onA.partition)
        #expect(report.endedOnServer)
        #expect(report.purgedLocally)
        #expect(report.revocations == [onA.partition: .revoked(identityProviderLogout: nil)])
        #expect(servers.a.liveTokens.isEmpty)
        #expect(servers.b.liveTokens == [onB.credential.reveal()])
        #expect(try await servers.vault.partitions() == [onB.partition])
        #expect(await servers.purges.scopes == [.partition(onA.partition)])
        await #expect(throws: BotAPIError.unauthorized(message: "Signed out of this Account. Sign in again.")) {
            try await servers.manager.token(for: onA.partition)
        }
        #expect(try await servers.manager.token(for: onB.partition) == onB.credential.reveal())
    }

    @Test func anUnreachableServerStillLeavesNothingLocally() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        servers.a.setUnreachable(true)

        let report = await servers.manager.signOut(signed.partition)
        #expect(!report.endedOnServer)
        #expect(report.purgedLocally)
        guard case .failed(.transport) = report.revocations[signed.partition] else {
            Issue.record("expected a transport failure, got \(String(describing: report.revocations))")
            return
        }
        #expect(try await servers.vault.partitions().isEmpty)
        #expect(await servers.purges.scopes == [.partition(signed.partition)])
    }

    @Test func signingOutWorksWhileLocked() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        await servers.manager.lock()
        let report = await servers.manager.signOut(signed.partition)
        #expect(report.endedOnServer)
        #expect(servers.a.liveTokens.isEmpty)
        #expect(try await servers.vault.partitions().isEmpty)
    }

    @Test func signingOutOfAServerLeavesTheOtherServer() async throws {
        let servers = try TwoServers()
        let ada = try await servers.manager.signIn(to: servers.a.endpoint)
        servers.a.nextUser = "u_bob"
        let bob = try await servers.manager.signIn(to: servers.a.endpoint)
        let onB = try await servers.manager.signIn(to: servers.b.endpoint)

        let report = await servers.manager.signOut(server: servers.a.endpoint.id)
        #expect(Set(report.revocations.keys) == [ada.partition, bob.partition])
        #expect(report.endedOnServer)
        #expect(servers.a.liveTokens.isEmpty)
        #expect(try await servers.vault.partitions() == [onB.partition])
        #expect(await servers.purges.scopes == [.server(servers.a.endpoint.id)])
    }

    @Test func signingOutEverywhereLeavesNoSessionAnywhere() async throws {
        let servers = try TwoServers()
        _ = try await servers.manager.signIn(to: servers.a.endpoint)
        _ = try await servers.manager.signIn(to: servers.b.endpoint)

        let report = await servers.manager.signOutEverywhere()
        #expect(report.revocations.count == 2)
        #expect(report.endedOnServer)
        #expect(servers.a.liveTokens.isEmpty && servers.b.liveTokens.isEmpty)
        #expect(try await servers.vault.partitions().isEmpty)
        #expect(try await servers.manager.signedIn().isEmpty)
        #expect(await servers.purges.scopes == [.everything])
    }

    @Test func signOutHooksRunWithEachLiveSessionBeforeBotdEndsIt() async throws {
        let servers = try TwoServers()
        let ada = try await servers.manager.signIn(to: servers.a.endpoint)
        servers.a.nextUser = "u_bob"
        let bob = try await servers.manager.signIn(to: servers.a.endpoint)
        let onB = try await servers.manager.signIn(to: servers.b.endpoint)
        let a = servers.a
        let heard = LockedBox<[(Partition, String, Bool)]>([])
        await servers.manager.addSignOutHook { partition, credential in
            let token = credential.reveal()
            heard.set(heard.get() + [(partition, token, a.liveTokens.contains(token))])
        }
        await servers.manager.lock()

        await servers.manager.signOut(server: servers.a.endpoint.id)
        let calls = heard.get().sorted { $0.0.description < $1.0.description }
        #expect(calls.map(\.0) == [ada.partition, bob.partition].sorted { $0.description < $1.description })
        #expect(Set(calls.map(\.1)) == [ada.credential.reveal(), bob.credential.reveal()])
        #expect(calls.allSatisfy { $0.2 }, "the session still worked when the hook ran")
        #expect(servers.a.liveTokens.isEmpty)
        #expect(try await servers.vault.partitions() == [onB.partition])
    }

    @Test func signOutHooksDontRunWithoutASession() async throws {
        let servers = try TwoServers()
        let heard = LockedBox(0)
        await servers.manager.addSignOutHook { _, _ in heard.set(heard.get() + 1) }
        await servers.manager.signOut(Partition(server: servers.a.endpoint.id, account: "u_nobody"))
        await servers.manager.forget(Partition(server: servers.a.endpoint.id, account: "u_nobody"))
        #expect(heard.get() == 0)
    }

    @Test func aSessionBotdAlreadyEndedIsStillPurged() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        _ = try await servers.a.sessions(servers.a.endpoint).end(token: signed.credential.reveal())

        let report = await servers.manager.signOut(signed.partition)
        #expect(report.revocations == [signed.partition: .alreadyEnded])
        #expect(report.endedOnServer)
        #expect(try await servers.vault.partitions().isEmpty)
    }

    @Test func aKeychainThatWontDeleteIsReported() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        await servers.vault.setFailRemoval(true)

        let report = await servers.manager.signOut(signed.partition)
        #expect(!report.purgedLocally)
        #expect(report.endedOnServer)
        #expect(await servers.purges.scopes == [.partition(signed.partition)])
    }

    @Test func signingOutWhileASignInIsSavedCannotBeUndone() async throws {
        let servers = try TwoServers()
        let manager = servers.manager
        let first = try await manager.signIn(to: servers.a.endpoint)
        let signedOut = LockedBox<SignOutReport?>(nil)
        await servers.vault.setBeforeStore { signedOut.set(await manager.signOutEverywhere()) }

        await #expect(throws: SignInError.cancelled) { try await manager.signIn(to: servers.a.endpoint) }
        #expect(signedOut.get()?.endedOnServer == true)
        #expect(servers.a.liveTokens.isEmpty)
        #expect(servers.a.revoked.contains(first.credential.reveal()))
        #expect(try await servers.vault.partitions().isEmpty)
        await #expect(throws: BotAPIError.self) { try await manager.token(for: first.partition) }
        let retry = try await manager.signIn(to: servers.a.endpoint)
        #expect(servers.a.liveTokens == [retry.credential.reveal()])
    }

    @Test func noSignInSlipsPastASignOutInProgress() async throws {
        let servers = try TwoServers()
        let manager = servers.manager
        _ = try await manager.signIn(to: servers.a.endpoint)
        servers.a.nextUser = "u_bob"
        let refused = LockedBox<SignInError?>(nil)
        await servers.vault.setAfterRead {
            do throws(SignInError) {
                _ = try await manager.signIn(to: servers.a.endpoint)
            } catch {
                refused.set(error)
            }
        }

        let report = await manager.signOut(server: servers.a.endpoint.id)
        #expect(refused.get() == .inProgress)
        #expect(report.endedOnServer)
        #expect(servers.a.liveTokens.isEmpty)
        #expect(try await servers.vault.partitions().isEmpty)
    }

    @Test func aKeychainThatWontListIsNotReportedAsEndedOnBotd() async throws {
        let servers = try TwoServers()
        _ = try await servers.manager.signIn(to: servers.a.endpoint)
        await servers.manager.lock()
        await servers.vault.setFailListing(true)

        let everywhere = await servers.manager.signOutEverywhere()
        #expect(!everywhere.endedOnServer)
        #expect(everywhere.listingFailure != nil)
        #expect(everywhere.purgedLocally)
        let server = await servers.manager.signOut(server: servers.b.endpoint.id)
        #expect(!server.endedOnServer)
        #expect(await servers.purges.scopes == [.everything, .server(servers.b.endpoint.id)])
    }

    @Test func forgettingDropsLocallyWithoutAskingBotd() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        await servers.manager.forget(signed.partition)
        #expect(servers.a.revoked.isEmpty)
        #expect(try await servers.vault.partitions().isEmpty)
        #expect(await servers.purges.scopes == [.partition(signed.partition)])
    }

    @Test func purgeScopesCoverWhatTheySay() throws {
        let a1 = Partition(server: try ServerEndpoint("https://a.example").id, account: "1")
        let a2 = Partition(server: a1.server, account: "2")
        let b1 = Partition(server: try ServerEndpoint("https://b.example").id, account: "1")
        #expect(PurgeScope.partition(a1).covers(a1) && !PurgeScope.partition(a1).covers(a2))
        #expect(PurgeScope.server(a1.server).covers(a2) && !PurgeScope.server(a1.server).covers(b1))
        #expect([a1, a2, b1].allSatisfy(PurgeScope.everything.covers))
    }
}

/// The first event of a stream that must then end with `expected`.
private func caughtUpThenEnds(
    _ stream: SessionEventStream, with expected: BotAPIError, after action: () async -> Void
) async throws {
    var events = stream.makeAsyncIterator()
    guard case .caughtUp = try await events.next() else { throw FakeError("the stream didn't catch up") }
    await action()
    do {
        let next = try await events.next()
        throw FakeError("the stream went on: \(String(describing: next))")
    } catch let error as BotAPIError {
        #expect(error == expected)
    }
}

private func until(_ done: @Sendable () async -> Bool) async throws {
    for _ in 0..<500 {
        if await done() { return }
        try await Task.sleep(nanoseconds: 10_000_000)
    }
    throw FakeError("timed out")
}

/// Streams opened through a window's binding end with the lock, a switch away or a sign-out,
/// since an open stream never asks for the token again (ADR 0380).
@Suite struct StreamTests {
    @Test func lockingEndsEveryOpenStreamAndOpensNoNewOne() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        let bound = try await servers.manager.session(for: signed.partition)
        let client = BotClient(endpoint: bound.endpoint, transport: servers.a, session: bound.token)
        let stream = try await bound.events(from: client, after: "cur_1")
        #expect(await servers.manager.openStreams == 1)
        try await caughtUpThenEnds(stream, with: .locked) { await servers.manager.lock() }
        #expect(await servers.manager.openStreams == 0)
        try await until { servers.a.openStreams == 0 }
        await #expect(throws: BotAPIError.locked) { _ = try await bound.events(from: client, after: "cur_1") }
        #expect(servers.a.openStreams == 0)
    }

    @Test func eventsWaitingToBeReadAreDroppedWhenTheStreamEnds() async throws {
        let servers = try TwoServers()
        let signed = try await servers.manager.signIn(to: servers.a.endpoint)
        let bound = try await servers.manager.session(for: signed.partition)
        let client = BotClient(endpoint: bound.endpoint, transport: servers.a, session: bound.token)
        let stream = try await bound.events(from: client, after: "cur_1")
        try await until { servers.a.openStreams == 1 }
        // Nothing has been read: `caught_up` is waiting in the buffer when the app locks.
        try await Task.sleep(nanoseconds: 50_000_000)
        await servers.manager.lock()
        var events = stream.makeAsyncIterator()
        await #expect(throws: BotAPIError.locked) { _ = try await events.next() }
    }

    @Test func switchingAWindowEndsOnlyItsOwnStreams() async throws {
        let servers = try TwoServers()
        let onA = try await servers.manager.signIn(to: servers.a.endpoint)
        let onB = try await servers.manager.signIn(to: servers.b.endpoint)
        let leaving = try await servers.manager.session(for: onA.partition)
        let staying = try await servers.manager.session(for: onA.partition)
        let stayingStream = try await staying.events(
            from: BotClient(endpoint: staying.endpoint, transport: servers.a, session: staying.token), after: "cur_1")
        var stayingEvents = stayingStream.makeAsyncIterator()
        guard case .caughtUp = try await stayingEvents.next() else { throw FakeError("no catch-up") }
        let stream = try await leaving.events(
            from: BotClient(endpoint: leaving.endpoint, transport: servers.a, session: leaving.token), after: "cur_1")
        var moved: BoundSession?
        try await caughtUpThenEnds(stream, with: .cancelled) {
            moved = try? await servers.manager.switchAccount(leaving, to: onB.partition)
        }
        #expect(moved?.partition == onB.partition)
        #expect(await servers.manager.openStreams == 1)
        try await until { servers.a.openStreams == 1 }
    }

    @Test func signingOutEndsThatAccountsStreamsOnly() async throws {
        let servers = try TwoServers()
        let onA = try await servers.manager.signIn(to: servers.a.endpoint)
        let onB = try await servers.manager.signIn(to: servers.b.endpoint)
        let other = try await servers.manager.session(for: onB.partition)
        var otherEvents = try await other.events(
            from: BotClient(endpoint: other.endpoint, transport: servers.b, session: other.token), after: "cur_1"
        ).makeAsyncIterator()
        guard case .caughtUp = try await otherEvents.next() else { throw FakeError("no catch-up") }
        let bound = try await servers.manager.session(for: onA.partition)
        let stream = try await bound.events(
            from: BotClient(endpoint: bound.endpoint, transport: servers.a, session: bound.token), after: "cur_1")
        try await caughtUpThenEnds(stream, with: .unauthorized(message: "Signed out of this Account. Sign in again.")) {
            await servers.manager.signOut(onA.partition)
        }
        #expect(await servers.manager.openStreams == 1)
        try await until { servers.a.openStreams == 0 }
        #expect(servers.b.openStreams == 1)
    }
}
