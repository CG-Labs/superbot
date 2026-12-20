import BotAPI
import Foundation
import HTTPTypes
import OpenAPIRuntime
import Testing

/// The first fixture step matching `method` and `path` prefix (and `status`, when given).
private func fixtureStep(_ method: String, _ path: String, status: Int? = nil) throws -> (
    request: [String: Any], response: [String: Any]
) {
    for name in Fixtures.names {
        for step in try Fixtures.load(name)["steps"] as? [[String: Any]] ?? [] {
            guard let request = step["request"] as? [String: Any], let response = step["response"] as? [String: Any],
                request["method"] as? String == method, (request["path"] as? String)?.hasPrefix(path) == true,
                status == nil || response["status"] as? Int == status
            else { continue }
            return (request, response)
        }
    }
    throw FixtureError("no fixture step for \(method) \(path)")
}

private func command() throws -> Command {
    try Fixtures.decode(Command.self, try #require(try fixtureStep("POST", "/api/v1/commands", status: 200).request["body"]))
}

private func challengeRequest() throws -> ChallengeRequest {
    try Fixtures.decode(ChallengeRequest.self, try #require(try fixtureStep("POST", "/api/v1/cards/").request["body"]))
}

private func json(_ step: (request: [String: Any], response: [String: Any])) throws -> String {
    try Fixtures.json(try #require(step.response["body"]))
}

private let updateRequiredBody = """
    {"code":"update_required","error":"This Server speaks protocol 1.1. This app speaks 1.0.","serverVersion":"1.1",\
    "clientVersion":"1.0","direction":"client_older","action":"update_client","readOnlyFormats":["markdown"]}
    """

/// Every operation, called with valid arguments.
private let operations: [(String, @Sendable (BotClient) async throws -> Void)] = [
    ("/api/v1/capabilities", { client in _ = try await client.capabilities() }),
    ("/api/v1/snapshot", { client in _ = try await client.snapshot() }),
    ("/api/v1/history", { client in _ = try await client.history(token: "hist_1") }),
    ("/api/v1/replies", { client in _ = try await client.reply("rpl_1") }),
    ("/api/v1/events", { client in _ = try await client.events(after: "cur_1") }),
    ("/api/v1/commands", { client in _ = try await client.send(try command()) }),
    ("/api/v1/commands", { client in _ = try await client.command("cmd_lookup_01") }),
    ("/api/v1/cards", { client in _ = try await client.challenge(card: "card_1", try challengeRequest()) }),
]

/// The ``BotAPIError`` a call fails with, or nil when it succeeds.
private func failure(_ call: () async throws -> Void) async -> BotAPIError? {
    do {
        try await call()
        return nil
    } catch let error as BotAPIError {
        return error
    } catch {
        Issue.record("not a BotAPIError: \(error)")
        return nil
    }
}

@Suite struct BotClientHeaderTests {
    @Test func everyRequestCarriesExactlyOneVersionHeader() async throws {
        let transport = ScriptedTransport(status: 500, json: "{}")
        let client = try BotClient.scripted(transport)
        _ = await failure { _ = try await client.discover() }
        for (_, operation) in operations { _ = await failure { try await operation(client) } }
        #expect(transport.sent.count == operations.count + 1)
        for sent in transport.sent {
            #expect(sent.headers("SuperBot-Protocol-Version") == ["1.0"], "\(sent.request.path ?? "")")
        }
    }

    @Test func theSessionGoesOnlyToVersionedRoutes() async throws {
        let transport = ScriptedTransport(status: 500, json: "{}")
        let client = try BotClient.scripted(transport, session: { "tok_secret" })
        _ = await failure { _ = try await client.discover() }
        _ = await failure { _ = try await client.snapshot() }
        let sent = transport.sent
        #expect(sent[0].headers("Authorization") == [])
        #expect(sent[1].headers("Authorization") == ["Bearer tok_secret"])
    }

    @Test func noSessionSendsNoAuthorization() async throws {
        let transport = ScriptedTransport(status: 500, json: "{}")
        let client = try BotClient.scripted(transport, session: { nil })
        _ = await failure { _ = try await client.snapshot() }
        #expect(transport.sent[0].headers("Authorization") == [])
    }

    @Test func aTokenThatCouldSplitHeadersIsNeverSent() async throws {
        let transport = ScriptedTransport(status: 500, json: "{}")
        let client = try BotClient.scripted(transport, session: { "tok\r\nX-Evil: 1" })
        #expect(await failure { _ = try await client.snapshot() } == .invalidArgument("the session token can't be sent as a header"))
        #expect(transport.sent.isEmpty)
    }

    @Test func aFailingSessionLookupSendsNothing() async throws {
        let transport = ScriptedTransport(status: 500, json: "{}")
        let client = try BotClient.scripted(transport, session: { throw TransportFailure() })
        guard case .transport = await failure({ _ = try await client.snapshot() }) else {
            Issue.record("expected a transport error")
            return
        }
        #expect(transport.sent.isEmpty)
    }

    @Test(arguments: [
        ("ios/2026.12.20 (431)", "ios/2026.12.20 (431)"), (String(repeating: "x", count: 129), nil), ("ios\r\n", nil),
        ("iOS – beta", nil),
    ])
    func theClientBuildIsSentOnlyWhenSafe(build: String, sent: String?) async throws {
        let transport = ScriptedTransport(status: 500, json: "{}")
        let client = try BotClient.scripted(transport, clientBuild: build)
        _ = await failure { _ = try await client.snapshot() }
        #expect(transport.sent[0].headers("SuperBot-Client-Build") == (sent.map { [$0] } ?? []))
    }

    @Test func theStreamResumesWithLastEventID() async throws {
        let transport = ScriptedTransport { _ in ScriptedTransport.stream([bytes(": hi\n")]) }
        let client = try BotClient.scripted(transport)
        let (events, error) = await drain(try await client.events(after: "cur_1_42"))
        #expect(events.isEmpty && error == nil)
        let sent = try #require(transport.sent.first)
        #expect(sent.headers("Last-Event-ID") == ["cur_1_42"])
        #expect(sent.request.path == "/api/v1/events")
        #expect(sent.header("Accept")?.contains("text/event-stream") == true)
    }

    @Test func commandsAreSentAsJSON() async throws {
        let transport = ScriptedTransport(status: 500, json: "{}")
        let client = try BotClient.scripted(transport)
        _ = await failure { _ = try await client.send(try command()) }
        let sent = try #require(transport.sent.first)
        #expect(sent.request.method == .post)
        #expect(sent.header("Content-Type")?.hasPrefix("application/json") == true)
        let body = try JSONSerialization.jsonObject(with: try #require(sent.body)) as? [String: Any]
        #expect(body?["protocolVersion"] as? String == "1.0")
    }
}

@Suite struct BotClientErrorTests {
    @Test(arguments: 0..<operations.count)
    func everyOperationSurfaces426AsUpdateRequired(index: Int) async throws {
        let (path, operation) = operations[index]
        let client = try BotClient.scripted(ScriptedTransport(status: 426, json: updateRequiredBody))
        guard case .updateRequired(let update) = await failure({ try await operation(client) }) else {
            Issue.record("\(path): expected update_required")
            return
        }
        #expect(update.origin == .response(path: path))
        #expect(update.serverVersion == ProtocolVersion("1.1"))
        #expect(update.clientVersion == .current)
        #expect(update.direction == .clientOlder)
        #expect(update.route == .updateClient)
        #expect(update.readOnlyFormats == ["markdown"])
        #expect(update.message == "This Server speaks protocol 1.1. This app speaks 1.0.")
    }

    @Test(arguments: [
        "",
        #","compatibility":{"clientVersion":"9.9","match":"client_newer","action":"contact_server_admin"}"#,
        #","compatibility":{"clientVersion":"1.0","match":"exact"}"#,
    ])
    func discoveryKeepsTheReadOnlyFormatsOfEveryMismatch(verdict: String) async throws {
        let body = #"{"protocolVersion":"77.0","server":{"id":"srv_1"},"readOnlyFormats":["markdown"]"# + verdict + "}"
        let client = try BotClient.scripted(ScriptedTransport(status: 200, json: body), version: ProtocolVersion(major: 1, minor: 0))
        guard case .updateRequired(let update) = try await client.discover().compatibility else {
            Issue.record("expected update_required")
            return
        }
        #expect(update.readOnlyFormats == ["markdown"])
        #expect(update.direction == .clientOlder)
        #expect(update.origin == .discovery)
    }

    /// protocol/v1/fixtures/invalid/mismatch-served.json: never partly served (Q21).
    @Test func aSnapshotOfAnotherVersionIsRefused() async throws {
        let fixture = try Fixtures.load("q21-version-mismatch.json")
        let steps = try #require(fixture["steps"] as? [[String: Any]])
        let snapshots = steps.compactMap { step -> [String: Any]? in
            let request = step["request"] as? [String: Any]
            let response = step["response"] as? [String: Any]
            guard request?["path"] as? String == "/api/v1/snapshot", response?["status"] as? Int == 200 else { return nil }
            return response?["body"] as? [String: Any]
        }
        let snapshot = try #require(snapshots.first)
        var other = snapshot
        other["protocolVersion"] = "1.1"
        let client = try BotClient.scripted(ScriptedTransport(status: 200, json: try Fixtures.json(other)))
        guard case .updateRequired(let update) = await failure({ _ = try await client.snapshot() }) else {
            Issue.record("expected update_required")
            return
        }
        #expect(update.serverVersion == ProtocolVersion("1.1"))
        #expect(update.direction == .clientOlder)
        #expect(update.route == .updateClient)
        #expect(update.origin == .response(path: "/api/v1/snapshot"))
        let same = try BotClient.scripted(ScriptedTransport(status: 200, json: try Fixtures.json(snapshot)))
        #expect(try await same.snapshot().protocolVersion == "1.0")
    }

    @Test func aMissingVersionNamesNoClientVersion() async throws {
        let body = #"{"code":"update_required","error":"x","serverVersion":"1.0","direction":"missing","action":"update_client","readOnlyFormats":[]}"#
        let client = try BotClient.scripted(ScriptedTransport(status: 426, json: body))
        guard case .updateRequired(let update) = await failure({ _ = try await client.snapshot() }) else {
            Issue.record("expected update_required")
            return
        }
        #expect(update.direction == .missing)
        #expect(update.clientVersion == nil)
    }

    @Test(arguments: ResnapshotReason.allCases)
    func everyGoneReasonAsksForASnapshot(reason: ResnapshotReason) async throws {
        let body = #"{"code":"resnapshot_required","error":"Gone.","reason":"\#(reason.rawValue)"}"#
        let client = try BotClient.scripted(ScriptedTransport(status: 410, json: body))
        #expect(await failure { _ = try await client.events(after: "cur_1") } == .resnapshotRequired(reason, message: "Gone."))
    }

    @Test func anExpiredHistoryPageSaysSo() async throws {
        let client = try BotClient.scripted(ScriptedTransport(status: 410, json: #"{"code":"page_expired","error":"Expired."}"#))
        #expect(await failure { _ = try await client.history(token: "hist_1") } == .historyExpired(message: "Expired."))
    }

    @Test func aDisabledWorkflowIsTyped() async throws {
        let body = #"{"code":"workflow_disabled","error":"Off for your cohort.","workflow":"daily_briefing_v1","revision":"3"}"#
        let client = try BotClient.scripted(ScriptedTransport(status: 403, json: body))
        #expect(
            await failure { _ = try await client.send(try command()) }
                == .workflowDisabled(workflow: "daily_briefing_v1", revision: "3", message: "Off for your cohort."))
    }

    @Test(arguments: [
        (400, "invalid_request", BotAPIError.invalidRequest(message: "Nope.")),
        (401, "unauthorized", .unauthorized(message: "Nope.")), (403, "forbidden", .forbidden(message: "Nope.")),
        (422, "invalid_target", .invalidTarget(message: "Nope.")),
    ])
    func commandErrorsAreTyped(status: Int, code: String, expected: BotAPIError) async throws {
        let client = try BotClient.scripted(ScriptedTransport(status: status, json: #"{"code":"\#(code)","error":"Nope."}"#))
        #expect(await failure { _ = try await client.send(try command()) } == expected)
    }

    @Test(arguments: [500, 502, 418, 409, 302, 204])
    func undocumentedStatusesAreUnexpected(status: Int) async throws {
        let client = try BotClient.scripted(ScriptedTransport(status: status, json: "{}"))
        #expect(await failure { _ = try await client.snapshot() } == .unexpectedStatus(status))
        #expect(await failure { _ = try await client.events(after: "cur_1") } == .unexpectedStatus(status))
    }

    @Test(arguments: [
        ("{not json", "application/json"), (#"{"protocolVersion":"1.0"}"#, "application/json"),
        ("<html></html>", "text/html"),
    ])
    func malformedBodiesAreRefused(body: String, contentType: String) async throws {
        let client = try BotClient.scripted(ScriptedTransport(status: 200, json: body, contentType: contentType))
        guard case .malformedResponse = await failure({ _ = try await client.snapshot() }) else {
            Issue.record("expected malformedResponse")
            return
        }
    }

    @Test func aMalformed426IsNotMistakenForAnUpdate() async throws {
        let body = #"{"code":"update_required","error":"x","serverVersion":"one","direction":"client_older","action":"update_client","readOnlyFormats":[]}"#
        let client = try BotClient.scripted(ScriptedTransport(status: 426, json: body))
        guard case .malformedResponse = await failure({ _ = try await client.snapshot() }) else {
            Issue.record("expected malformedResponse")
            return
        }
    }

    @Test func aReceiptForAnotherCommandIsRefused() async throws {
        let step = try fixtureStep("POST", "/api/v1/commands", status: 200)
        var receipt = try #require(step.response["body"] as? [String: Any])
        receipt["commandId"] = "cmd_someone_else"
        let client = try BotClient.scripted(ScriptedTransport(status: 200, json: try Fixtures.json(receipt)))
        guard case .malformedResponse = await failure({ _ = try await client.send(try command()) }) else {
            Issue.record("expected malformedResponse")
            return
        }
    }

    @Test func a200MustCarryACommittedReceipt() async throws {
        let step = try fixtureStep("POST", "/api/v1/commands", status: 200)
        var receipt = try #require(step.response["body"] as? [String: Any])
        receipt["state"] = "pending"
        let client = try BotClient.scripted(ScriptedTransport(status: 200, json: try Fixtures.json(receipt)))
        guard case .malformedResponse = await failure({ _ = try await client.send(try command()) }) else {
            Issue.record("expected malformedResponse")
            return
        }
    }

    @Test func aCommandForAnotherVersionIsNeverSent() async throws {
        let transport = ScriptedTransport(status: 200, json: "{}")
        let client = try BotClient.scripted(transport, version: try #require(ProtocolVersion("1.1")))
        guard case .invalidArgument = await failure({ _ = try await client.send(try command()) }) else {
            Issue.record("expected invalidArgument")
            return
        }
        guard case .invalidArgument = await failure({ _ = try await client.challenge(card: "card_1", try challengeRequest()) })
        else {
            Issue.record("expected invalidArgument")
            return
        }
        #expect(transport.sent.isEmpty)
    }

    @Test(arguments: ["", "cur 1", "cur\r\n1", "cur/../1", String(repeating: "c", count: 1025), "çur"])
    func valuesOutsideTheContractAreNeverSent(value: String) async throws {
        let transport = ScriptedTransport(status: 200, json: "{}")
        let client = try BotClient.scripted(transport)
        #expect(await failure { _ = try await client.events(after: value) } == .invalidArgument("not a cursor"))
        #expect(await failure { _ = try await client.history(token: value) } == .invalidArgument("not a history token"))
        #expect(await failure { _ = try await client.reply(value) } == .invalidArgument("not a reply id"))
        #expect(await failure { _ = try await client.command(value) } == .invalidArgument("not a command id"))
        #expect(transport.sent.isEmpty)
    }

    @Test func transportFailuresAreTyped() async throws {
        let client = try BotClient.scripted(ScriptedTransport { _ in throw TransportFailure() })
        guard case .transport = await failure({ _ = try await client.snapshot() }) else {
            Issue.record("expected transport")
            return
        }
    }

    @Test func cancellationIsTyped() async throws {
        let client = try BotClient.scripted(ScriptedTransport { _ in throw CancellationError() })
        #expect(await failure { _ = try await client.snapshot() } == .cancelled)
    }
}

@Suite struct DiscoveryTests {
    private func discover(_ body: String, as version: String = "1.0") async throws -> ProtocolDiscovery {
        let client = try BotClient.scripted(
            ScriptedTransport(status: 200, json: body), version: try #require(ProtocolVersion(version)))
        return try await client.discover()
    }

    @Test func anExactMatchIsCompatible() async throws {
        let found = try await discover(
            #"{"protocolVersion":"1.0","server":{"id":"srv_1"},"readOnlyFormats":[],"compatibility":{"clientVersion":"1.0","match":"exact"}}"#)
        #expect(found.compatibility == .compatible)
    }

    @Test func theServersVerdictWins() async throws {
        let found = try await discover(
            #"{"protocolVersion":"1.0","server":{"id":"srv_1"},"readOnlyFormats":["markdown"],"compatibility":{"clientVersion":"0.9","match":"client_older","action":"update_client"}}"#,
            as: "0.9")
        guard case .updateRequired(let update) = found.compatibility else {
            Issue.record("expected update")
            return
        }
        #expect(update.direction == .clientOlder)
        #expect(update.route == .updateClient)
        #expect(update.readOnlyFormats == ["markdown"])
        #expect(update.origin == .discovery)
    }

    /// protocol/v1/fixtures/invalid/wrong-update-action.json: the action follows from the match.
    @Test(arguments: [
        ("0.9", #"{"clientVersion":"0.9","match":"client_older","action":"contact_server_admin"}"#, "client_older"),
        ("1.1", #"{"clientVersion":"1.1","match":"client_newer","action":"update_client"}"#, "client_newer"),
        ("1.1", #"{"clientVersion":"1.1","match":"client_newer"}"#, "client_newer"),
        ("1.0", #"{"clientVersion":"1.0","match":"exact","action":"update_client"}"#, "exact"),
    ])
    func anActionThatDoesntFitItsMatchIsRefused(version: String, verdict: String, match: String) async throws {
        let body = #"{"protocolVersion":"1.0","server":{"id":"srv_1"},"readOnlyFormats":[],"compatibility":"# + verdict + "}"
        let client = try BotClient.scripted(
            ScriptedTransport(status: 200, json: body), version: #require(ProtocolVersion(version)))
        #expect(await failure { _ = try await client.discover() } == .malformedResponse("compatibility.action doesn't fit \(match)"))
    }

    @Test func withoutAVerdictTheVersionsAreCompared() async throws {
        let found = try await discover(#"{"protocolVersion":"1.1","server":{"id":"srv_1"},"readOnlyFormats":[]}"#)
        guard case .updateRequired(let update) = found.compatibility else {
            Issue.record("expected update")
            return
        }
        #expect(update.direction == .clientOlder)
        #expect(update.route == .updateClient)
    }

    @Test func aVerdictAboutAnotherVersionIsIgnored() async throws {
        let found = try await discover(
            #"{"protocolVersion":"1.1","server":{"id":"srv_1"},"readOnlyFormats":[],"compatibility":{"clientVersion":"1.1","match":"exact"}}"#)
        #expect(found.compatibility != .compatible)
    }

    @Test func anExactVerdictNeverHidesAMismatch() async throws {
        let found = try await discover(
            #"{"protocolVersion":"1.1","server":{"id":"srv_1"},"readOnlyFormats":[],"compatibility":{"clientVersion":"1.0","match":"exact"}}"#)
        #expect(found.compatibility != .compatible)
    }

    @Test func anInvalidServerVersionIsRefused() async throws {
        let client = try BotClient.scripted(
            ScriptedTransport(status: 200, json: #"{"protocolVersion":"v1","server":{"id":"srv_1"},"readOnlyFormats":[]}"#))
        guard case .malformedResponse = await failure({ _ = try await client.discover() }) else {
            Issue.record("expected malformedResponse")
            return
        }
    }
}
