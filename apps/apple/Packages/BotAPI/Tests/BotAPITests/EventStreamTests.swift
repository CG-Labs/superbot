import BotAPI
import Foundation
import OpenAPIRuntime
import Testing

private let commit41 = """
    event: commit\nid: cur_41\ndata: {"epoch":"ep_1","prev":"40","seq":"41","at":1,"changes":[]}\n\n
    """
private let delta = """
    event: delta\ndata: {"replyId":"rpl_1","runId":"run_1","threadId":"th_1","generation":1,"offset":0,"text":"Hi 👋"}\n\n
    """
private let caughtUp = "event: caught_up\ndata: {\"epoch\":\"ep_1\",\"seq\":\"41\"}\n\n"
private let reset = """
    event: reset\ndata: {"code":"resnapshot_required","error":"Too far behind.","reason":"lagged"}\n\n
    """
private let updateRequired = """
    event: update_required\ndata: {"code":"update_required","error":"This Server speaks protocol 1.1.",\
    "serverVersion":"1.1","clientVersion":"1.0","direction":"client_older","action":"update_client",\
    "readOnlyFormats":[]}\n\n
    """

private func stream(_ text: String, _ chunking: Chunking = .whole, failing error: (any Error)? = nil, limit: Int? = nil)
    -> EventStream
{
    let body = chunked(chunking.split(bytes(text)), failing: error)
    if let limit { return EventStream(body: body, lastEventID: "cur_40", maximumRecordBytes: limit) }
    return EventStream(body: body, lastEventID: "cur_40")
}

private func kinds(_ events: [StreamEvent]) -> [String] {
    events.map { event in
        switch event {
        case .commit(let cursor, _): "commit \(cursor)"
        case .delta(let delta): "delta \(delta.text)"
        case .caughtUp: "caught_up"
        case .reset(let reason, _): "reset \(reason.rawValue)"
        case .updateRequired(let update): "update_required \(update.serverVersion)"
        case .retry(let milliseconds): "retry \(milliseconds)"
        }
    }
}

@Suite struct EventStreamTests {
    @Test(arguments: [Chunking.whole, .every(1), .every(3), .random(seed: 9, maxSize: 11)])
    func decodesEveryRecordKind(chunking: Chunking) async {
        let (events, error) = await drain(stream(": hi\nretry: 3000\n\n" + commit41 + delta + caughtUp + reset, chunking))
        #expect(error == nil)
        #expect(kinds(events) == ["retry 3000", "commit cur_41", "delta Hi 👋", "caught_up", "reset lagged"])
    }

    @Test func aResetEndsTheStream() async {
        let (events, error) = await drain(stream(reset + commit41))
        #expect(error == nil)
        #expect(kinds(events) == ["reset lagged"])
    }

    @Test func updateRequiredEndsTheStreamWithTheServersRoute() async throws {
        let (events, error) = await drain(stream(commit41 + updateRequired + commit41))
        #expect(error == nil)
        #expect(kinds(events) == ["commit cur_41", "update_required 1.1"])
        guard case .updateRequired(let update) = try #require(events.last) else { return }
        #expect(update.direction == .clientOlder)
        #expect(update.route == .updateClient)
        #expect(update.origin == .stream)
        #expect(update.clientVersion == .current)
        #expect(update.message == "This Server speaks protocol 1.1.")
    }

    @Test(arguments: [
        ("event: commit\ndata: {\"epoch\":\"ep_1\",\"prev\":\"40\",\"seq\":\"41\",\"at\":1,\"changes\":[]}\n\n", "commit without id"),
        ("event: commit\nid: cur 41\ndata: {}\n\n", "commit with a bad cursor"),
        ("event: delta\nid: cur_41\ndata: {\"replyId\":\"r\",\"runId\":\"r\",\"threadId\":\"t\",\"generation\":1,\"offset\":0,\"text\":\"x\"}\n\n", "delta with id"),
        ("event: caught_up\nid: cur_41\ndata: {\"epoch\":\"ep_1\",\"seq\":\"41\"}\n\n", "caught_up with id"),
        ("event: mystery\ndata: {}\n\n", "unknown event"),
        ("data: {}\n\n", "unnamed event"),
        ("event: commit\nid: cur_41\ndata: {not json\n\n", "broken JSON"),
        ("event: commit\nid: cur_41\ndata: {\"epoch\":\"ep_1\"}\n\n", "missing fields"),
        ("event: caught_up\ndata: {\"epoch\":\"ep_1\",\"seq\":\"41\",\"extra\":1}\n\n", "extra fields"),
        ("event: reset\ndata: {\"code\":\"resnapshot_required\",\"error\":\"x\",\"reason\":\"bored\"}\n\n", "unknown reason"),
        ("event: update_required\ndata: {\"code\":\"update_required\",\"error\":\"x\",\"serverVersion\":\"v2\",\"direction\":\"client_older\",\"action\":\"update_client\",\"readOnlyFormats\":[]}\n\n", "bad version"),
    ])
    func refusesMalformedRecordsAfterTheValidOnesBeforeThem(record: String, why: String) async {
        let (events, error) = await drain(stream(caughtUp + record + commit41))
        #expect(kinds(events) == ["caught_up"], "\(why)")
        guard case .malformedStream = error else {
            Issue.record("\(why): \(String(describing: error))")
            return
        }
    }

    @Test(arguments: [Chunking.whole, .every(1), .every(5), .random(seed: 3, maxSize: 40)])
    func aRecordPastTheLimitEndsTheStreamAfterTheRecordsBeforeIt(chunking: Chunking) async {
        let (events, error) = await drain(stream("retry: 100\n\n" + caughtUp + commit41, chunking, limit: 64))
        #expect(kinds(events) == ["retry 100", "caught_up"])
        #expect(error == .malformedStream("record over 64 bytes"))
    }

    @Test func aDroppedConnectionIsATransportErrorAfterTheDeliveredEvents() async {
        let (events, error) = await drain(stream(commit41 + "event: commit\nid: cur_42\ndata: {", .every(7), failing: TransportFailure()))
        #expect(kinds(events) == ["commit cur_41"])
        guard case .transport = error else {
            Issue.record("expected a transport error, got \(String(describing: error))")
            return
        }
    }

    @Test func aCleanCloseDropsTheHalfRecord() async {
        let (events, error) = await drain(stream(commit41 + "event: commit\nid: cur_42\ndata: {\"epoch\""))
        #expect(error == nil)
        #expect(kinds(events) == ["commit cur_41"])
    }

    @Test(arguments: [Chunking.whole, .every(1), .every(4), .random(seed: 5, maxSize: 30)])
    func retryChangesKeepTheirPlaceInTheStream(chunking: Chunking) async {
        let text = "retry: 100\n\n" + commit41 + "retry: 100\n\nretry: 250\n\n" + caughtUp + "retry: 100\n\n"
        let (events, error) = await drain(stream(text, chunking))
        #expect(error == nil)
        #expect(kinds(events) == ["retry 100", "commit cur_41", "retry 250", "caught_up", "retry 100"])
    }

    @Test func heartbeatsAloneYieldNothing() async {
        let (events, error) = await drain(stream(String(repeating: ": keep-alive\n", count: 500), .every(4)))
        #expect(error == nil)
        #expect(events.isEmpty)
    }

    @Test func cancellationPassesThrough() async {
        let body = HTTPBody(
            AsyncThrowingStream<HTTPBody.ByteChunk, any Error> { $0.finish(throwing: CancellationError()) },
            length: .unknown)
        var iterator = EventStream(body: body, lastEventID: "cur_1").makeAsyncIterator()
        do {
            _ = try await iterator.next()
            Issue.record("expected cancellation")
        } catch {
            #expect(error is CancellationError)
        }
    }

    @Test func aRealWorldCaptureDecodes() async throws {
        // CRLF line endings, a BOM, comments between fields, a split multi-line JSON body.
        let capture = "\u{FEFF}: stream open\r\nretry: 5000\r\n\r\nevent: commit\r\n: mid-record comment\r\n"
            + "id: cur_41\r\ndata: {\"epoch\":\"ep_1\",\r\ndata: \"prev\":\"40\",\"seq\":\"41\",\r\n"
            + "data: \"at\":1,\"changes\":[]}\r\n\r\n"
        let (events, error) = await drain(stream(capture, .every(1)))
        #expect(error == nil)
        #expect(kinds(events) == ["retry 5000", "commit cur_41"])
        guard case .commit(_, let envelope) = try #require(events.last) else { return }
        #expect(envelope.seq == "41")
    }
}
