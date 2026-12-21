import BotAPI
@testable import BotAuth
import Foundation
import Testing

@Suite struct SignInCoordinatorTests {
    func coordinator(
        _ botd: FakeBotd, _ authenticator: any WebAuthenticator, client: WindowClientKind = .ios
    ) throws -> SignInCoordinator {
        SignInCoordinator(
            configuration: try .test(client: client), authenticator: authenticator, sessions: botd.sessions,
            random: CountingRandom())
    }

    @Test(arguments: [WindowClientKind.ios, .macos])
    func aSignInExchangesTheOneUseCodeOnce(client: WindowClientKind) async throws {
        let botd = FakeBotd()
        let sheet = ScriptedAuthenticator(botd: botd)
        let result = try await coordinator(botd, sheet, client: client).signIn(to: botd.endpoint)

        #expect(result.partition == Partition(server: botd.endpoint.id, account: "u_ada"))
        #expect(result.user.id == "u_ada")
        #expect(botd.liveTokens == [result.credential.reveal()])

        let shown = try #require(sheet.requests.first)
        #expect(shown.ephemeral)
        #expect(shown.callback == .customScheme("superbot"))
        let query = try #require(URLComponents(url: shown.url, resolvingAgainstBaseURL: false)?.queryItems)
        let params = Dictionary(uniqueKeysWithValues: query.map { ($0.name, $0.value ?? "") })
        #expect(params["client"] == client.rawValue)
        #expect(params["code_challenge_method"] == "S256")
        #expect(params["redirect_uri"] == "superbot://auth")
        #expect(params["label"] == "iPhone")

        let exchange = try #require(botd.exchanges.first)
        #expect(botd.exchanges.count == 1)
        #expect(exchange["code"]?.hasPrefix("sbh_") == true)
        #expect(exchange["state"] == params["state"])
        #expect(exchange["redirectUri"] == "superbot://auth")
        #expect(exchange["client"] == client.rawValue)
        #expect(PKCE.challenge(for: try #require(exchange["codeVerifier"])) == params["code_challenge"])
    }

    @Test func aReplayedCodeIsRefusedByBotd() async throws {
        let botd = FakeBotd()
        let captured = LockedBox<URL?>(nil)
        let first = ScriptedAuthenticator { request throws(SignInError) in
            do {
                let callback = try botd.authorize(request.url)
                captured.set(callback)
                return callback
            } catch { throw .presentationFailed("\(error)") }
        }
        _ = try await coordinator(botd, first).signIn(to: botd.endpoint)

        // The second attempt is sent the first one's code, with its own state so it gets past
        // the callback check: botd has already spent the code.
        let replay = ScriptedAuthenticator { request throws(SignInError) in
            let state = URLComponents(url: request.url, resolvingAgainstBaseURL: false)?
                .queryItems?.first { $0.name == "state" }?.value ?? ""
            let old = captured.get().flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false) }?
                .queryItems?.first { $0.name == "code" }?.value ?? ""
            return URL(string: "superbot://auth?code=\(old)&state=\(state)")!
        }
        await #expect(throws: SignInError.exchange(.unauthorized(message: "That sign-in expired or was already used."))) {
            try await coordinator(botd, replay).signIn(to: botd.endpoint)
        }
        #expect(botd.exchanges.count == 2)
        #expect(botd.liveTokens.count == 1)
    }

    @Test func aCallbackForAnotherSignInNeverReachesBotd() async throws {
        let botd = FakeBotd()
        let forged = ScriptedAuthenticator { request throws(SignInError) in
            guard let callback = try? botd.authorize(request.url) else { throw .presentationFailed("refused") }
            let state = SignInState(random: CountingRandom(seed: 200)).value
            return URL(string: callback.absoluteString.replacingOccurrences(of: #"state=.*$"#, with: "state=\(state)", options: .regularExpression))!
        }
        await #expect(throws: SignInError.callbackRejected(.stateMismatch)) {
            try await coordinator(botd, forged).signIn(to: botd.endpoint)
        }
        #expect(botd.exchanges.isEmpty)
    }

    @Test func aCallbackToAnotherSchemeIsRefused() async throws {
        let botd = FakeBotd()
        let other = ScriptedAuthenticator { request throws(SignInError) in
            guard let callback = try? botd.authorize(request.url) else { throw .presentationFailed("refused") }
            return URL(string: callback.absoluteString.replacingOccurrences(of: "superbot://", with: "evil://"))!
        }
        await #expect(throws: SignInError.callbackRejected(.wrongRedirect)) {
            try await coordinator(botd, other).signIn(to: botd.endpoint)
        }
        #expect(botd.exchanges.isEmpty)
    }

    @Test func closingTheSheetCancels() async throws {
        let botd = FakeBotd()
        let closed = ScriptedAuthenticator { _ throws(SignInError) in throw .cancelled }
        await #expect(throws: SignInError.cancelled) { try await coordinator(botd, closed).signIn(to: botd.endpoint) }
        #expect(botd.exchanges.isEmpty)
    }

    @Test func aProviderErrorIsReported() async throws {
        let botd = FakeBotd()
        let refused = ScriptedAuthenticator { request throws(SignInError) in
            let state = URLComponents(url: request.url, resolvingAgainstBaseURL: false)?
                .queryItems?.first { $0.name == "state" }?.value ?? ""
            return URL(string: "superbot://auth?error=sso_unavailable&state=\(state)")!
        }
        await #expect(throws: SignInError.identityProvider("sso_unavailable")) {
            try await coordinator(botd, refused).signIn(to: botd.endpoint)
        }
        #expect(botd.exchanges.isEmpty)
    }

    @Test func oneSignInAtATime() async throws {
        let botd = FakeBotd()
        let sheet = HeldAuthenticator()
        let coordinator = try coordinator(botd, sheet)
        let first = Task { try await coordinator.signIn(to: botd.endpoint) }
        await sheet.shownOnce()
        await #expect(throws: SignInError.inProgress) { try await coordinator.signIn(to: botd.endpoint) }

        sheet.release(try botd.authorize(try #require(sheet.requests.first).url))
        #expect(try await first.value.user.id == "u_ada")
    }

    @Test func cancellingTheTaskClosesTheSheet() async throws {
        let botd = FakeBotd()
        let sheet = HeldAuthenticator()
        let coordinator = try coordinator(botd, sheet)
        let attempt = Task { try await coordinator.signIn(to: botd.endpoint) }
        await sheet.shownOnce()
        attempt.cancel()
        await #expect(throws: SignInError.cancelled) { try await attempt.value }
        #expect(botd.exchanges.isEmpty)
    }

    @Test func theAppleAppsSignInOnlyAsIosOrMacos() throws {
        let redirect = try SignInRedirect("superbot://auth")
        #expect(throws: SignInError.self) { try SignInConfiguration(provider: "entra", client: .web, redirect: redirect) }
        #expect(throws: SignInError.self) {
            try SignInConfiguration(provider: "entra", client: .windows, redirect: redirect)
        }
        #expect(throws: SignInError.self) { try SignInConfiguration(provider: "", client: .ios, redirect: redirect) }
        #expect(throws: SignInError.self) {
            try SignInConfiguration(provider: "en tra", client: .ios, redirect: redirect)
        }
        #expect(try SignInConfiguration(provider: "entra", client: .macos, redirect: redirect).ephemeral)
    }
}

final class LockedBox<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value
    init(_ value: Value) { self.value = value }
    func get() -> Value { lock.withLock { value } }
    func set(_ new: Value) { lock.withLock { value = new } }
}
