@testable import BotAPI
import Foundation
import HTTPTypes
import Testing

@Suite struct BriefingClientTests {
    let endpoint = try! ServerEndpoint("https://bots.example.com")

    static let routine = """
        {"workflow":"daily_briefing_v1",
         "routine":{"id":"rtn_1","time":"07:30","timezone":"Europe/Zurich","paused":false,"pausedAt":null,
          "revision":3,"createdAt":1,"updatedAt":2,
          "next":{"localDate":"2026-12-22","dueAt":1797921000000,"window":{"from":1797834600000,"to":1797921000000}}},
         "occurrences":[{"id":"occ_1","localDate":"2026-12-21","timezone":"Europe/Zurich","dueAt":1797834600000,
          "window":{"from":1797748200000,"to":1797834600000},"state":"succeeded","attempts":1,
          "nextAttemptAt":null,"reason":null,"finishedAt":1797834660000}],
         "changed":true}
        """

    func client(_ transport: ScriptedTransport) -> BriefingClient {
        BriefingClient(endpoint: endpoint, transport: transport, clientBuild: "ios/test")
    }

    @Test func sourcesAreReadWithTheSessionOutsideTheVersionedRoutes() async throws {
        let transport = ScriptedTransport(
            status: 200,
            json: """
                {"sources":[{"provider":"m365","name":"Microsoft 365 inbox","available":true,
                 "workflow":"daily_briefing_v1","requestedScopes":["openid","Mail.Read"],
                 "account":{"id":"oid","tenant":"tid","username":"ada@contoso.example","scopes":["Mail.Read"],
                  "connectedAt":5,"refreshedAt":null}}]}
                """)
        let sources = try await client(transport).sources(token: "sbs_secret")
        #expect(sources.count == 1)
        #expect(sources[0].account?.username == "ada@contoso.example")
        #expect(sources[0].account?.scopes == ["Mail.Read"])
        let sent = try #require(transport.sent.first)
        #expect(sent.request.method == .get)
        #expect(sent.request.path == "/api/sources")
        #expect(sent.header("Authorization") == "Bearer sbs_secret")
        #expect(sent.header("SuperBot-Client-Build") == "ios/test")
        #expect(sent.header("Accept") == "application/json")
        #expect(sent.headers("SuperBot-Protocol-Version").isEmpty)
        #expect(sent.body == nil)
    }

    @Test func eachActionUsesItsRoute() async throws {
        let transport = ScriptedTransport([
            { _ in ScriptedTransport.response(status: 200, body: #"{"authorizeUrl":"https://login.microsoftonline.com/t/oauth2/v2.0/authorize?x=1","expiresAt":9}"#) },
            { _ in ScriptedTransport.response(status: 200, body: #"{"disconnected":true}"#) },
            { _ in ScriptedTransport.response(status: 200, body: Self.routine) },
            { _ in ScriptedTransport.response(status: 200, body: Self.routine) },
            { _ in ScriptedTransport.response(status: 200, body: Self.routine) },
            { _ in ScriptedTransport.response(status: 200, body: #"{"removed":false}"#) },
        ])
        let api = client(transport)
        #expect(try await api.connect(token: "sbs_a").expiresAt == 9)
        #expect(try await api.disconnect(token: "sbs_a"))
        let status = try await api.routine(token: "sbs_a")
        #expect(status.routine?.time == "07:30")
        #expect(status.routine?.next?.window.to == 1_797_921_000_000)
        #expect(status.occurrences.first?.state == .succeeded)
        _ = try await api.pauseRoutine(token: "sbs_a")
        _ = try await api.resumeRoutine(token: "sbs_a")
        #expect(try await api.removeRoutine(token: "sbs_a") == false)
        #expect(transport.sent.map(\.request.method) == [.post, .delete, .get, .post, .post, .delete])
        #expect(transport.sent.map(\.request.path) == [
            "/api/sources/m365/connect", "/api/sources/m365", "/api/briefing/routine",
            "/api/briefing/routine/pause", "/api/briefing/routine/resume", "/api/briefing/routine",
        ])
        #expect(transport.sent.allSatisfy { $0.body == nil })
    }

    @Test func settingTheRoutineSendsTimeAndZone() async throws {
        let transport = ScriptedTransport(status: 200, json: Self.routine)
        _ = try await client(transport).setRoutine(time: "07:30", timezone: "Europe/Zurich", token: "sbs_a")
        let sent = try #require(transport.sent.first)
        #expect(sent.request.method == .put)
        #expect(sent.request.path == "/api/briefing/routine")
        #expect(sent.header("Content-Type") == "application/json")
        let body = try JSONSerialization.jsonObject(with: try #require(sent.body)) as? [String: String]
        #expect(body == ["time": "07:30", "timezone": "Europe/Zurich"])
    }

    @Test(arguments: ["7:30", "24:00", "07:60", "0730", "07:3a", ""])
    func aTimeBotdWouldRefuseIsNeverSent(time: String) async {
        let transport = ScriptedTransport(status: 200, json: Self.routine)
        await #expect(throws: BotAPIError.self) {
            try await client(transport).setRoutine(time: time, timezone: "UTC", token: "sbs_a")
        }
        #expect(transport.sent.isEmpty)
    }

    @Test func zoneNamesHaveIANAShape() {
        for good in ["UTC", "Europe/Zurich", "America/Argentina/Buenos_Aires", "Etc/GMT+5"] {
            #expect(BriefingClient.isZoneName(good))
        }
        for bad in ["", "/UTC", "UTC/", "../etc", "Europe Zurich", "Europe/Zürich", String(repeating: "a", count: 65)] {
            #expect(!BriefingClient.isZoneName(bad))
        }
    }

    @Test func unknownOccurrenceStatesDecodeAsUnknown() throws {
        let data = Data(#"{"id":"o","localDate":"2026-12-21","timezone":"UTC","dueAt":1,"window":{"from":0,"to":1},"state":"exploded","attempts":0}"#.utf8)
        #expect(try JSONDecoder().decode(BriefingOccurrence.self, from: data).state == .unknown)
    }

    @Test func resolvingASourceChecksTheReference() async throws {
        let transport = ScriptedTransport([
            { _ in ScriptedTransport.response(status: 200, body: #"{"message":"m","ref":"src_1","state":"available","link":"https://outlook.office.com/mail/x"}"#) },
            { _ in ScriptedTransport.response(status: 200, body: #"{"ref":"src_other","state":"unavailable","link":null}"#) },
        ])
        let api = client(transport)
        let link = try await api.resolve("src_1", token: "sbs_a")
        #expect(link == SourceMessageLink(ref: "src_1", state: .available, link: "https://outlook.office.com/mail/x"))
        #expect(transport.sent.first?.request.path == "/api/sources/m365/messages/src_1")
        await #expect(throws: BotAPIError.malformedResponse("SourceMessageLink names another reference")) {
            try await api.resolve("src_1", token: "sbs_a")
        }
    }

    @Test(arguments: ["", "../admin", "a/b", "a?b=1", "a#b", "a b"])
    func aReferenceThatIsntATokenIsNeverSent(reference: String) async {
        let transport = ScriptedTransport(status: 200, json: "{}")
        await #expect(throws: BotAPIError.self) { try await client(transport).resolve(reference, token: "sbs_a") }
        #expect(transport.sent.isEmpty)
    }

    @Test func aTokenThatCantBeAHeaderIsNeverSent() async {
        let transport = ScriptedTransport(status: 200, json: Self.routine)
        for token in ["", "sbs_a\r\nX-Evil: 1"] {
            await #expect(throws: BotAPIError.self) { try await client(transport).routine(token: token) }
        }
        #expect(transport.sent.isEmpty)
    }

    @Test(arguments: [
        (404, "source_not_connected", SourceProblem.notConnected),
        (409, "source_revoked", .revoked),
        (409, "source_unreadable", .unreadable),
        (409, "source_changed", .changed),
        (503, "source_unavailable", .unconfigured),
        (502, "source_error", .upstream),
    ])
    func sourceErrorsAreTyped(status: Int, code: String, problem: SourceProblem) async {
        let transport = ScriptedTransport(status: status, json: #"{"code":"\#(code)","error":"words"}"#)
        await #expect(throws: BotAPIError.source(problem, retryAfterSeconds: nil, message: "words")) {
            try await client(transport).resolve("src_1", token: "sbs_a")
        }
    }

    @Test func aBusySourceSaysWhenToRetry() async {
        let transport = ScriptedTransport { _ in
            var (response, body) = ScriptedTransport.response(status: 503, body: #"{"code":"source_busy","error":"busy"}"#)
            response.headerFields[.retryAfter] = "12"
            return (response, body)
        }
        await #expect(throws: BotAPIError.source(.busy, retryAfterSeconds: 12, message: "busy")) {
            try await client(transport).sources(token: "sbs_a")
        }
    }

    @Test func aDisabledWorkflowCarriesItsRevision() async {
        let transport = ScriptedTransport(
            status: 403, json: #"{"code":"workflow_disabled","error":"off","workflow":"daily_briefing_v1","revision":"8"}"#)
        await #expect(throws: BotAPIError.workflowDisabled(workflow: "daily_briefing_v1", revision: "8", message: "off")) {
            try await client(transport).connect(token: "sbs_a")
        }
        let bad = ScriptedTransport(
            status: 403, json: #"{"code":"workflow_disabled","error":"off","workflow":"daily_briefing_v1","revision":"-1"}"#)
        await #expect(throws: BotAPIError.forbidden(message: "off")) { try await client(bad).connect(token: "sbs_a") }
    }

    @Test(arguments: [
        (400, BotAPIError.invalidRequest(message: "bad")),
        (401, .unauthorized(message: "bad")),
        (403, .forbidden(message: "bad")),
        (404, .notFound(message: "bad")),
        (409, .invalidRequest(message: "bad")),
        (429, .rateLimited(retryAfterSeconds: nil, message: "bad")),
        (500, .unexpectedStatus(500)),
    ])
    func otherErrorsMapToTypedAnswers(status: Int, expected: BotAPIError) async {
        let transport = ScriptedTransport(status: status, json: #"{"code":"routine_not_found","error":"bad"}"#)
        await #expect(throws: expected) { try await client(transport).pauseRoutine(token: "sbs_a") }
    }

    @Test func aVersionMismatchIsUpdateRequired() async throws {
        let body = """
            {"code":"update_required","error":"This Server speaks protocol 1.1.","serverVersion":"1.1",\
            "clientVersion":"1.0","direction":"client_older","action":"update_client","readOnlyFormats":[]}
            """
        do throws(BotAPIError) {
            _ = try await client(ScriptedTransport(status: 426, json: body)).routine(token: "sbs_a")
            Issue.record("expected update_required")
        } catch .updateRequired(let update) {
            #expect(update.serverVersion == ProtocolVersion(major: 1, minor: 1))
        } catch {
            Issue.record("unexpected \(error)")
        }
    }

    @Test func aMalformedAnswerIsReported() async {
        let transport = ScriptedTransport(status: 200, json: #"{"sources":"nope"}"#)
        do {
            _ = try await client(transport).sources(token: "sbs_a")
            Issue.record("expected an error")
        } catch {
            guard case .malformedResponse = error else {
                Issue.record("unexpected \(error)")
                return
            }
        }
    }
}
