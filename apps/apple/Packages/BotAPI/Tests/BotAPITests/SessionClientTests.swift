@testable import BotAPI
import Foundation
import HTTPTypes
import Testing

@Suite struct SessionClientTests {
    let endpoint = try! ServerEndpoint("https://bots.example.com")

    func client(_ transport: ScriptedTransport) -> SessionClient {
        SessionClient(endpoint: endpoint, transport: transport, clientBuild: "ios/test")
    }

    let request = SessionExchangeRequest(
        code: "sbh_abc", codeVerifier: String(repeating: "v", count: 43), redirectURI: "superbot://auth",
        state: String(repeating: "s", count: 43), client: .ios, label: "iPhone")

    static let grant = """
        {"user":{"id":"u_ada","email":"ada@example.com","name":"Ada","role":"member"},
         "session":{"id":"s_1","kind":"token","endsAt":1767225600000,"mfa":false},
         "token":"sbs_secret","client":"ios"}
        """

    @Test func theStartURLCarriesEveryParameterPercentEncoded() throws {
        let url = client(ScriptedTransport(status: 500, json: "{}")).startURL(
            provider: "entra", client: .macos, redirectURI: "com.example+app:/auth", codeChallenge: "c-_",
            state: "st~", label: "Ada's Mac & co", idp: nil)
        let text = url.absoluteString
        #expect(text.hasPrefix("https://bots.example.com/api/auth/session/start?"))
        #expect(text.contains("provider=entra"))
        #expect(text.contains("client=macos"))
        #expect(text.contains("redirect_uri=com.example%2Bapp%3A%2Fauth"))
        #expect(text.contains("code_challenge=c-_"))
        #expect(text.contains("code_challenge_method=S256"))
        #expect(text.contains("state=st~"))
        #expect(text.contains("label=Ada%27s%20Mac%20%26%20co"))
        #expect(!text.contains("idp="))
        #expect(!text.contains("+"))
    }

    @Test func anExchangePostsTheBoundFieldsAsJSONWithoutAnySession() async throws {
        let transport = ScriptedTransport(status: 200, json: Self.grant)
        let grant = try await client(transport).exchange(request)

        let sent = try #require(transport.sent.first)
        #expect(sent.request.method == .post)
        #expect(sent.request.path == "/api/auth/session/exchange")
        #expect(sent.header("Content-Type") == "application/json")
        #expect(sent.header("Authorization") == nil)
        #expect(sent.header("SuperBot-Protocol-Version") == nil)
        #expect(sent.header("SuperBot-Client-Build") == "ios/test")
        let data = try #require(sent.body)
        let body = try #require(JSONSerialization.jsonObject(with: data) as? [String: String])
        #expect(
            body == [
                "code": "sbh_abc", "codeVerifier": request.codeVerifier, "redirectUri": "superbot://auth",
                "state": request.state, "client": "ios", "label": "iPhone",
            ])

        #expect(grant.user == SessionUser(id: "u_ada", email: "ada@example.com", name: "Ada"))
        #expect(grant.session == SessionSummary(id: "s_1", kind: "token", endsAt: 1_767_225_600_000))
        #expect(grant.revealToken() == "sbs_secret")
        var dumped = ""
        dump(grant, to: &dumped)
        for text in [String(describing: grant), String(reflecting: grant), dumped, String(describing: request)] {
            #expect(!text.contains("sbs_secret"))
            #expect(!text.contains(request.codeVerifier))
        }
    }

    @Test(arguments: [
        (400, #"{"code":"invalid_request","error":"bad"}"#, BotAPIError.invalidRequest(message: "bad")),
        (401, #"{"code":"unauthorized","error":"used"}"#, .unauthorized(message: "used")),
        (403, #"{"code":"forbidden","error":"no"}"#, .forbidden(message: "no")),
        (500, "{}", .unexpectedStatus(500)),
    ])
    func exchangeFailuresAreTyped(status: Int, json: String, expected: BotAPIError) async {
        await #expect(throws: expected) {
            try await client(ScriptedTransport(status: status, json: json)).exchange(request)
        }
    }

    @Test func tooManyFailuresSayWhenToRetry() async {
        let transport = ScriptedTransport { _ in
            var (response, body) = ScriptedTransport.response(status: 429, body: #"{"error":"slow down"}"#)
            response.headerFields[.retryAfter] = "30"
            return (response, body)
        }
        await #expect(throws: BotAPIError.rateLimited(retryAfterSeconds: 30, message: "slow down")) {
            try await client(transport).exchange(request)
        }
    }

    @Test(arguments: [
        #"{"user":{"id":"u_ada"},"session":{"id":"s_1"},"token":null,"client":"ios"}"#,
        #"{"user":{"id":"u_ada"},"session":{"id":"s_1"},"token":"","client":"ios"}"#,
        #"{"user":{"id":"u_ada"},"session":{"id":"s_1"},"token":"bad\ntoken","client":"ios"}"#,
        #"{"user":{"id":"u_ada"},"session":{"id":"s_1"},"token":"sbs_x","client":"web"}"#,
        #"{"user":{"id":""},"session":{"id":"s_1"},"token":"sbs_x","client":"ios"}"#,
        #"{"user":{"id":"u_ada"},"token":"sbs_x","client":"ios"}"#,
    ])
    func aGrantWithoutAUsableTokenForThisClientIsMalformed(json: String) async throws {
        do {
            _ = try await client(ScriptedTransport(status: 200, json: json)).exchange(request)
            Issue.record("accepted \(json)")
        } catch {
            guard case .malformedResponse = error else {
                Issue.record("expected malformedResponse, got \(error)")
                return
            }
        }
    }

    @Test func signingOutSendsTheBearerTokenOnlyThere() async throws {
        let transport = ScriptedTransport(
            status: 200, json: #"{"ok":true,"logoutUrl":"https://login.example.com/logout?x=1"}"#)
        let end = try await client(transport).end(token: "sbs_secret")

        let sent = try #require(transport.sent.first)
        #expect(sent.request.method == .delete)
        #expect(sent.request.path == "/api/auth/session")
        #expect(sent.header("Authorization") == "Bearer sbs_secret")
        #expect(end == .revoked(identityProviderLogout: URL(string: "https://login.example.com/logout?x=1")))
    }

    @Test func anInsecureLogoutLinkIsDropped() async throws {
        let transport = ScriptedTransport(status: 200, json: #"{"ok":true,"logoutUrl":"http://evil.example/"}"#)
        #expect(try await client(transport).end(token: "sbs_x") == .revoked(identityProviderLogout: nil))
    }

    @Test(arguments: [401, 404])
    func aSessionBotdNoLongerKnowsHasAlreadyEnded(status: Int) async throws {
        let transport = ScriptedTransport(status: status, json: #"{"code":"not_found","error":"gone"}"#)
        #expect(try await client(transport).end(token: "sbs_x") == .alreadyEnded)
    }

    @Test func theCurrentSessionIsReadWithTheToken() async throws {
        let transport = ScriptedTransport(
            status: 200, json: #"{"user":{"id":"u_ada"},"session":{"id":"s_1"},"transport":"bearer"}"#)
        let info = try await client(transport).current(token: "sbs_x")
        #expect(info.user.id == "u_ada")
        #expect(info.session.id == "s_1")
        #expect(transport.sent.first?.header("Authorization") == "Bearer sbs_x")

        await #expect(throws: BotAPIError.unauthorized(message: "none")) {
            try await client(ScriptedTransport(status: 404, json: #"{"error":"none"}"#)).current(token: "sbs_x")
        }
    }

    @Test(arguments: ["", "with\nnewline", "tab\there", "ünicode"])
    func aTokenThatCantBeAHeaderIsNeverSent(token: String) async {
        let transport = ScriptedTransport(status: 200, json: "{}")
        await #expect(throws: BotAPIError.self) { try await client(transport).end(token: token) }
        #expect(transport.sent.isEmpty)
    }

    @Test func aTransportFailureIsATransportError() async {
        let transport = ScriptedTransport { _ in throw TransportFailure() }
        do {
            _ = try await client(transport).end(token: "sbs_x")
            Issue.record("succeeded")
        } catch {
            guard case .transport = error else {
                Issue.record("expected transport, got \(error)")
                return
            }
        }
    }
}
