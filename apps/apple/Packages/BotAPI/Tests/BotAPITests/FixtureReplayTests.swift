import BotAPI
import Foundation
import SuperBotProtocol
import Testing

/// Replays every canonical fixture through ``BotClient``: each request must leave this client
/// exactly as the fixture shows it, each answer must decode to the typed result or error its
/// status means, and each window's stream position, staleness and update state must end where
/// the fixture's `expect` says. Event streams are re-encoded in several wire styles and cut into
/// chunks, and must always decode to the records the generated `SseRecord` type reads.
///
/// protocol/v1/conformance.json (ADR 0368) lists every fixture. Each negative trace this window
/// can see must be refused with the manifest's message; the rest must replay clean, so the
/// manifest changes when this client starts catching one.
@Suite struct FixtureReplayTests {
    @Test func theManifestListsEveryFixture() {
        #expect(Conformance.loaded, "protocol/v1/conformance.json is missing or not JSON")
        #expect(Conformance.canonical == Fixtures.names, "canonical fixtures on disk and in conformance.json")
        #expect(Conformance.invalid.keys.sorted() == Fixtures.invalidNames, "negative fixtures on disk and in conformance.json")
    }

    @Test(arguments: Fixtures.names, WireStyle.all)
    func replay(fixture name: String, style: WireStyle) async throws {
        var replay = try Replay(name: name, style: style)
        try await replay.run()
        try replay.checkExpectations()
        Conformance.report(name, "replayed")
    }

    @Test(arguments: Fixtures.invalidNames)
    func negative(fixture name: String) async throws {
        let verdict = try #require(Conformance.invalid[name], "\(name) has no swift verdict in conformance.json")
        let style = WireStyle.all[0]
        switch verdict {
        case .unseen:
            var replay = try Replay(name: name, style: style)
            try await replay.run()
            try replay.checkExpectations()
            Conformance.report(name, "unseen")
        case .refuses(let why):
            let log = IssueLog()
            try await withKnownIssue("\(name) is refused") {
                var replay = try Replay(name: name, style: style)
                try await replay.run()
                try replay.checkExpectations()
            } matching: { issue in
                log.add(issue)
                return true
            }
            #expect(log.all.contains { $0.contains(why) }, "\(name) must be refused with \"\(why)\", got \(log.all)")
            if log.all.contains(where: { $0.contains(why) }) { Conformance.report(name, "refused") }
        }
    }
}

private struct Window {
    var version: ProtocolVersion?
    var position: StreamPosition?
    var stale = false
    var updateRequired = false
    /// The open event stream and the events its remaining records mean.
    var stream: EventStream.AsyncIterator?
    var expected: [StreamEvent] = []
    /// Why the generated `SseRecord` type refused the record after `expected`, if it did.
    var refused: String?
}

private struct Replay {
    let name: String
    let style: WireStyle
    let steps: [[String: Any]]
    let expect: [String: [String: Any]]
    var windows: [String: Window] = [:]

    init(name: String, style: WireStyle) throws {
        self.name = name
        self.style = style
        let fixture = try Fixtures.load(name)
        guard let steps = fixture["steps"] as? [[String: Any]],
            let windows = fixture["windows"] as? [String: [String: Any]],
            let expect = fixture["expect"] as? [String: [String: Any]]
        else { throw FixtureError("\(name) lacks steps, windows or expect") }
        self.steps = steps
        self.expect = expect
        for (id, window) in windows {
            let version = (window["protocolVersion"] as? String).flatMap(ProtocolVersion.init)
            self.windows[id] = Window(version: version)
        }
    }

    mutating func run() async throws {
        for (index, step) in steps.enumerated() {
            guard let id = step["window"] as? String, windows[id] != nil else {
                throw FixtureError("\(name) step \(index) names no known window")
            }
            let at = "\(name) step \(index)"
            if let local = step["local"] as? String {
                if Self.closesStream(local) { try await close(window: id, at: at) }
                if local == "sign_out" { windows[id]?.position = nil }
                continue
            }
            if let sse = step["sse"] as? [[String: Any]] {
                try await receive(sse.count, window: id, at: at)
                continue
            }
            guard let request = step["request"] as? [String: Any], let response = step["response"] as? [String: Any]
            else { continue }
            if Self.opensStream(request) { try await close(window: id, at: at) }
            try await perform(request, response, window: id, at: at, records: records(after: index, for: id))
        }
        for id in windows.keys { try await close(window: id, at: "\(name) end") }
    }

    private static func closesStream(_ local: String) -> Bool { local == "offline" || local == "sign_out" }

    private static func opensStream(_ request: [String: Any]) -> Bool {
        (request["path"] as? String)?.hasPrefix("/api/v1/events") == true
    }

    /// The SSE records the window's stream carries after step `index`, until the window opens
    /// another stream or goes offline. Its other requests run while the stream stays open.
    private func records(after index: Int, for window: String) -> [[String: Any]] {
        var records: [[String: Any]] = []
        for step in steps[(index + 1)...] where step["window"] as? String == window {
            if let local = step["local"] as? String, Self.closesStream(local) { break }
            if let request = step["request"] as? [String: Any], Self.opensStream(request) { break }
            records += step["sse"] as? [[String: Any]] ?? []
        }
        return records
    }

    /// Pulls the next `count` events off the window's stream, as the fixture delivers them.
    private mutating func receive(_ count: Int, window id: String, at: String) async throws {
        for _ in 0..<count {
            if var stream = windows[id]?.stream, windows[id]?.expected.isEmpty == true, let refused = windows[id]?.refused {
                // BotAPI itself must refuse what the generated types refuse.
                windows[id]?.stream = nil
                do {
                    let event = try await stream.next()
                    Issue.record("\(at) [\(style)]: BotAPI read \(String(describing: event)), but \(refused)")
                } catch {
                    Issue.record("\(at) [\(style)]: \(error)")
                }
                return
            }
            guard var stream = windows[id]?.stream, let expected = windows[id]?.expected.first else {
                Issue.record("\(at): records arrive on no open stream")
                return
            }
            let event: StreamEvent?
            do {
                event = try await stream.next()
            } catch {
                Issue.record("\(at) [\(style)]: \(error)")
                windows[id]?.stream = nil
                return
            }
            windows[id]?.stream = stream
            windows[id]?.expected.removeFirst()
            #expect(event == expected, "\(at) [\(style)]")
            if let event { try apply(event, window: id, at: at) }
            if expected.endsStream { return }
        }
    }

    /// Ends the window's stream: every record it carried has been received.
    private mutating func close(window id: String, at: String) async throws {
        guard var stream = windows[id]?.stream else { return }
        windows[id]?.stream = nil
        #expect(windows[id]?.expected == [], "\(at): undelivered events")
        do {
            let next = try await stream.next()
            #expect(next == nil, "\(at): the stream carried more than the fixture")
        } catch {
            Issue.record("\(at) [\(style)]: \(error)")
        }
    }

    private mutating func perform(
        _ request: [String: Any], _ response: [String: Any], window id: String, at: String, records: [[String: Any]]
    ) async throws {
        let method = try #require(request["method"] as? String, "\(at)")
        let path = try #require(request["path"] as? String, "\(at)")
        let headers = request["headers"] as? [String: String] ?? [:]
        let status = try #require(response["status"] as? Int, "\(at)")
        let body = response["body"]
        let wire = try streamBody(records)
        let json = try body.map(Fixtures.json)

        let transport = ScriptedTransport { _ in
            if path.hasPrefix("/api/v1/events") && status == 200 {
                return ScriptedTransport.stream(wire)
            }
            return ScriptedTransport.response(status: status, body: json)
        }
        let window = try #require(windows[id])
        let client = try BotClient.scripted(transport, version: window.version ?? .current)
        let route = String(path.prefix { $0 != "?" })
        // Browsers resume with `?cursor=` because EventSource can't set headers. This client
        // always sends the same cursor as `Last-Event-ID`.
        let queryCursor = path.hasPrefix("/api/v1/events?cursor=") ? String(path.dropFirst("/api/v1/events?cursor=".count)) : nil
        let lastEventID = headers["Last-Event-ID"] ?? queryCursor

        switch (method, route) {
        case ("GET", "/api/protocol"):
            try await discovery(client, status, body, window: id, at: at)
        case ("GET", "/api/v1/snapshot"):
            if let snapshot = try await expectAnswer(status, body, route, window: id, at: at, { try await client.snapshot() }) {
                windows[id]?.position = try StreamPosition(snapshot: snapshot)
                windows[id]?.stale = false
                windows[id]?.updateRequired = false
            }
        case ("GET", "/api/v1/capabilities"):
            try await expectAnswer(status, body, route, window: id, at: at) { try await client.capabilities() }
        case ("GET", "/api/v1/history"):
            let token = try #require(path.split(separator: "=", maxSplits: 1).last.map(String.init), "\(at)")
            try await expectAnswer(status, body, route, window: id, at: at) { try await client.history(token: token) }
        case ("GET", _) where route.hasPrefix("/api/v1/replies/"):
            let reply = String(route.dropFirst("/api/v1/replies/".count))
            try await expectAnswer(status, body, route, window: id, at: at) { try await client.reply(reply) }
        case ("GET", "/api/v1/events"):
            let cursor = try #require(lastEventID, "\(at): streams resume after a cursor")
            try await events(client, cursor: cursor, status, body, records, window: id, at: at)
        case ("POST", "/api/v1/commands"):
            let command = try Fixtures.decode(Command.self, try #require(request["body"]))
            try await expectAnswer(status, body, route, window: id, at: at) {
                try await client.send(command)
            } check: { outcome in
                switch (status, outcome) {
                case (200, .committed(let receipt)), (202, .pending(let receipt)):
                    let expected = try Fixtures.decode(Receipt.self, body as Any)
                    #expect(receipt == expected, "\(at)")
                case (409, .rejected(let rejection)):
                    let expected = try Fixtures.decode(CommandRejection.self, body as Any)
                    #expect(rejection == expected, "\(at)")
                default:
                    Issue.record("\(at): \(status) answered \(outcome)")
                }
            }
        case ("GET", _) where route.hasPrefix("/api/v1/commands/"):
            let command = String(route.dropFirst("/api/v1/commands/".count))
            try await expectAnswer(status, body, route, window: id, at: at) { try await client.command(command) }
        case ("POST", _) where route.hasPrefix("/api/v1/cards/") && route.hasSuffix("/challenges"):
            let card = String(route.dropFirst("/api/v1/cards/".count).dropLast("/challenges".count))
            let challenge = try Fixtures.decode(ChallengeRequest.self, try #require(request["body"]))
            try await expectAnswer(status, body, route, window: id, at: at) {
                try await client.challenge(card: card, challenge)
            } check: { outcome in
                switch (status, outcome) {
                case (201, .issued(let issued)):
                    let expected = try Fixtures.decode(Challenge.self, body as Any)
                    #expect(issued == expected, "\(at)")
                case (409, .rejected(let rejection)):
                    let expected = try Fixtures.decode(CardRejection.self, body as Any)
                    #expect(rejection == expected, "\(at)")
                default:
                    Issue.record("\(at): \(status) answered \(outcome)")
                }
            }
        default:
            Issue.record("\(at): no client call for \(method) \(path)")
            return
        }

        let sent = transport.sent
        try #require(sent.count == 1, "\(at): sent \(sent.count) requests")
        let request0 = sent[0]
        #expect(request0.request.method.rawValue == method, "\(at)")
        #expect(request0.request.path == (queryCursor == nil ? path : route), "\(at)")
        let versions = request0.headers("SuperBot-Protocol-Version")
        if let expected = headers["SuperBot-Protocol-Version"] {
            #expect(versions == [expected], "\(at): exactly one version header")
        } else {
            // The fixture's legacy window sends no version; this client always sends its own.
            #expect(versions == [ProtocolVersion.current.rawValue], "\(at)")
        }
        #expect(request0.headers("Last-Event-ID") == lastEventID.map { [$0] } ?? [], "\(at)")
        if let fixtureBody = request["body"] {
            let sentBody = try #require(request0.body, "\(at)")
            let canonical = try Fixtures.json(JSONSerialization.jsonObject(with: sentBody))
            #expect(canonical == (try Fixtures.json(fixtureBody)), "\(at): the body goes out as the fixture shows")
        }
    }

    private mutating func discovery(_ client: BotClient, _ status: Int, _ body: Any?, window id: String, at: String)
        async throws
    {
        try #require(status == 200, "\(at): discovery always answers")
        let info = try Fixtures.decode(ProtocolInfo.self, try #require(body))
        let discovery = try await client.discover()
        #expect(discovery.info == info, "\(at)")
        #expect(discovery.serverVersion.rawValue == info.protocolVersion, "\(at)")
        switch discovery.compatibility {
        case .compatible:
            #expect(info.protocolVersion == client.version.rawValue, "\(at)")
            if let verdict = info.compatibility { #expect(verdict.match == .exact, "\(at)") }
        case .updateRequired(let update):
            #expect(info.protocolVersion != client.version.rawValue, "\(at)")
            #expect(update.origin == .discovery, "\(at)")
            if let verdict = info.compatibility {
                #expect(update.direction.rawValue == verdict.match.rawValue, "\(at)")
                if let action = verdict.action { #expect(update.route.rawValue == action.rawValue, "\(at)") }
            }
            windows[id]?.updateRequired = true
        }
    }

    private mutating func events(
        _ client: BotClient, cursor: String, _ status: Int, _ body: Any?, _ records: [[String: Any]],
        window id: String, at: String
    ) async throws {
        let answer: Result<EventStream, BotAPIError>
        do { answer = .success(try await client.events(after: cursor)) } catch { answer = .failure(error) }
        guard status == 200 else {
            try expectError(answer.map { _ in () }, status, body, "/api/v1/events", window: id, at: at)
            return
        }
        let stream = try answer.get()
        if let position = windows[id]?.position, windows[id]?.stale == false {
            #expect(cursor == position.cursor, "\(at): a live window resumes exactly where it applied")
        }
        windows[id]?.stream = stream.makeAsyncIterator()
        let (expected, refused) = try Self.oracle(records)
        windows[id]?.expected = expected
        windows[id]?.refused = refused
    }

    private mutating func apply(_ event: StreamEvent, window id: String, at: String) throws {
        switch event {
        case .commit(let cursor, let envelope):
            guard windows[id]?.stale == false, var position = windows[id]?.position else { return }
            switch try position.accept(cursor: cursor, envelope: envelope) {
            case .apply, .skip: windows[id]?.position = position
            case .resnapshot: windows[id]?.stale = true
            }
        case .reset:
            windows[id]?.stale = true
        case .updateRequired:
            windows[id]?.stale = true
            windows[id]?.updateRequired = true
        case .delta, .caughtUp, .retry:
            break
        }
    }

    /// Runs one call and checks its typed answer, or the error its status means.
    @discardableResult
    private mutating func expectAnswer<T: Decodable & Equatable>(
        _ status: Int, _ body: Any?, _ route: String, window id: String, at: String,
        _ call: () async throws -> T
    ) async throws -> T? {
        let answer: Result<T, BotAPIError>
        do { answer = .success(try await call()) } catch let error as BotAPIError { answer = .failure(error) }
        guard (200..<300).contains(status) else {
            try expectError(answer.map { _ in () }, status, body, route, window: id, at: at)
            return nil
        }
        let value = try answer.get()
        let expected = try Fixtures.decode(T.self, try #require(body))
        #expect(value == expected, "\(at)")
        return value
    }

    private mutating func expectAnswer<T>(
        _ status: Int, _ body: Any?, _ route: String, window id: String, at: String,
        _ call: () async throws -> T,
        check: (T) throws -> Void
    ) async throws {
        let answer: Result<T, BotAPIError>
        do { answer = .success(try await call()) } catch let error as BotAPIError { answer = .failure(error) }
        if case .success(let value) = answer {
            try check(value)
        } else {
            try expectError(answer.map { _ in () }, status, body, route, window: id, at: at)
        }
    }

    private mutating func expectError(
        _ answer: Result<Void, BotAPIError>, _ status: Int, _ body: Any?, _ route: String, window id: String,
        at: String
    ) throws {
        guard case .failure(let error) = answer else {
            Issue.record("\(at): \(status) should fail")
            return
        }
        let basic = try? Fixtures.decode(Components.Schemas.BasicError.self, body as Any)
        switch (status, error) {
        case (426, .updateRequired(let update)):
            let wire = try Fixtures.decode(Components.Schemas.UpdateRequired.self, try #require(body))
            #expect(update.serverVersion.rawValue == wire.serverVersion, "\(at)")
            #expect(update.clientVersion?.rawValue == wire.clientVersion, "\(at)")
            #expect(update.direction.rawValue == wire.direction.rawValue, "\(at)")
            #expect(update.route.rawValue == wire.action.rawValue, "\(at)")
            #expect(update.message == wire.error, "\(at)")
            #expect(update.readOnlyFormats == wire.readOnlyFormats, "\(at)")
            #expect(update.origin == .response(path: route.hasPrefix("/api/v1/commands") ? "/api/v1/commands" : route), "\(at)")
            windows[id]?.updateRequired = true
        case (410, .resnapshotRequired(let reason, let message)):
            let wire = try Fixtures.decode(Components.Schemas.ResnapshotRequired.self, try #require(body))
            #expect(reason.rawValue == wire.reason.rawValue, "\(at)")
            #expect(message == wire.error, "\(at)")
            windows[id]?.stale = true
        case (410, .historyExpired(let message)):
            #expect(message == basic?.error, "\(at)")
        case (401, .unauthorized(let message)), (404, .notFound(let message)), (422, .invalidTarget(let message)):
            #expect(message == basic?.error, "\(at)")
        default:
            Issue.record("\(at): \(status) became \(error)")
        }
    }

    /// The records' wire bytes in this replay's style and chunking.
    private func streamBody(_ records: [[String: Any]]) throws -> [[UInt8]] {
        var text = ""
        for record in records {
            let event = try #require(record["event"] as? String)
            text += try style.record(event: event, id: record["id"] as? String, json: try #require(record["data"]))
        }
        return style.chunking.split(bytes(text))
    }

    /// What the records mean, read by the generated `SseRecord` union rather than BotAPI, up to
    /// the first record that ends the stream, or the first one it refuses, and why.
    private static func oracle(_ records: [[String: Any]]) throws -> ([StreamEvent], refused: String?) {
        var events: [StreamEvent] = []
        for var record in records {
            record.removeValue(forKey: "delivery")
            let decoded: Components.Schemas.SseRecord
            do {
                decoded = try Fixtures.decode(Components.Schemas.SseRecord.self, record)
            } catch {
                return (events, "the generated SseRecord refuses it: \(error)")
            }
            let event: StreamEvent
            switch decoded {
            case .commit(let commit):
                event = .commit(cursor: commit.id, envelope: commit.data)
            case .delta(let delta):
                event = .delta(delta.data)
            case .caughtUp(let caughtUp):
                event = .caughtUp(caughtUp.data)
            case .reset(let reset):
                event = .reset(try #require(ResnapshotReason(rawValue: reset.data.reason.rawValue)), message: reset.data.error)
            case .updateRequired(let record):
                let wire = record.data
                event = .updateRequired(
                    UpdateRequired(
                        serverVersion: try #require(ProtocolVersion(wire.serverVersion)),
                        clientVersion: wire.clientVersion.flatMap(ProtocolVersion.init),
                        direction: try #require(UpdateRequired.Direction(rawValue: wire.direction.rawValue)),
                        route: try #require(UpdateRequired.Route(rawValue: wire.action.rawValue)),
                        message: wire.error,
                        readOnlyFormats: wire.readOnlyFormats,
                        origin: .stream))
            }
            events.append(event)
            if event.endsStream { break }
        }
        return (events, nil)
    }

    func checkExpectations() throws {
        for (id, expected) in expect {
            let window = try #require(windows[id], "\(name): expect names \(id)")
            let at = "\(name) window \(id) [\(style)]"
            if let seq = expected["seq"] as? String {
                #expect(window.position?.sequence == UInt64(seq), "\(at)")
            } else {
                #expect(window.position == nil, "\(at): no position when seq is null")
            }
            if let epoch = expected["epoch"] as? String {
                #expect(window.position?.epoch == epoch, "\(at)")
            }
            if let stale = expected["stale"] as? Bool {
                #expect(window.stale == stale, "\(at)")
            }
            #expect(window.updateRequired == (expected["updateRequired"] as? Bool ?? false), "\(at)")
        }
    }
}
