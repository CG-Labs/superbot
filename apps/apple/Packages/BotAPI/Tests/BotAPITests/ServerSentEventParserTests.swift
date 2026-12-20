import BotAPI
import Testing

/// Feeds `chunks` and then ends the stream.
private func parse(_ chunks: [[UInt8]], lastEventID: String = "", limit: Int = 1 << 20) throws -> (
    events: [ServerSentEvent], parser: ServerSentEventParser
) {
    var parser = ServerSentEventParser(lastEventID: lastEventID, maximumRecordBytes: limit)
    var events: [ServerSentEvent] = []
    for chunk in chunks { events += try parser.push(chunk) }
    parser.finish()
    return (events, parser)
}

private func parse(_ text: String, _ chunking: Chunking = .whole) throws -> [ServerSentEvent] {
    try parse(chunking.split(bytes(text))).events
}

@Suite struct ServerSentEventParserTests {
    static let sample = """
        : hello\n\
        retry: 2500\n\
        event: commit\nid: cur_1\ndata: {"a":1}\n\n\
        event: delta\ndata: {"text":"Grüße 👋🏽 ok"}\n\n\
        data: first\ndata:second\ndata:  third\n\n\
        :heartbeat\n\n\
        event: caught_up\ndata: {}\n\n
        """

    static let sampleEvents = [
        ServerSentEvent(event: "commit", data: #"{"a":1}"#, id: "cur_1", lastEventID: "cur_1"),
        ServerSentEvent(event: "delta", data: #"{"text":"Grüße 👋🏽 ok"}"#, lastEventID: "cur_1"),
        ServerSentEvent(data: "first\nsecond\n third", lastEventID: "cur_1"),
        ServerSentEvent(event: "caught_up", data: "{}", lastEventID: "cur_1"),
    ]

    @Test func parsesFieldsCommentsAndMultilineData() throws {
        let (events, parser) = try parse([bytes(Self.sample)])
        #expect(events == Self.sampleEvents)
        #expect(parser.retry == 2500)
        #expect(parser.comments == 2)
        #expect(parser.lastEventID == "cur_1")
    }

    @Test(arguments: 1...16)
    func everyFixedSplitGivesTheSameEvents(size: Int) throws {
        #expect(try parse(Self.sample, .every(size)) == Self.sampleEvents)
    }

    @Test(arguments: UInt64(1)...UInt64(200))
    func randomSplitsGiveTheSameEvents(seed: UInt64) throws {
        #expect(try parse(Self.sample, .random(seed: seed, maxSize: 7)) == Self.sampleEvents)
    }

    @Test func everyTwoWaySplitGivesTheSameEvents() throws {
        let all = bytes(Self.sample)
        for cut in 0...all.count {
            #expect(try parse([Array(all[..<cut]), Array(all[cut...])]).events == Self.sampleEvents, "cut at \(cut)")
        }
    }

    @Test(arguments: ["é", "€", "👋🏽", "𝄞", "日本語"])
    func multibyteCharactersSurviveEverySplit(text: String) throws {
        let wire = bytes("data: <\(text)>\n\n")
        for cut in 0...wire.count {
            let events = try parse([Array(wire[..<cut]), Array(wire[cut...])]).events
            #expect(events == [ServerSentEvent(data: "<\(text)>")], "cut at \(cut)")
        }
    }

    @Test(arguments: ["\n", "\r\n", "\r"])
    func everyLineEndingWorks(ending: String) throws {
        let text = Self.sample.replacingOccurrences(of: "\n", with: ending)
        #expect(try parse(text, .whole) == Self.sampleEvents)
        #expect(try parse(text, .every(1)) == Self.sampleEvents)
    }

    @Test func mixedLineEndingsWork() throws {
        let text = "event: a\r\ndata: 1\r\rdata: 2\n\r\ndata: 3\r\n\n"
        let expected = [ServerSentEvent(event: "a", data: "1"), ServerSentEvent(data: "2"), ServerSentEvent(data: "3")]
        #expect(try parse(text, .whole) == expected)
        #expect(try parse(text, .every(1)) == expected)
    }

    @Test func aCRAtTheEndOfAChunkAndAnLFAtTheStartOfTheNextAreOneBreak() throws {
        let events = try parse([bytes("data: a\r"), bytes("\ndata: b\r"), bytes("\n\r"), bytes("\n")]).events
        #expect(events == [ServerSentEvent(data: "a\nb")])
    }

    @Test func aLeadingByteOrderMarkIsDroppedEvenWhenSplit() throws {
        let wire = [0xEF, 0xBB, 0xBF] + bytes("data: x\n\n")
        #expect(try parse(Chunking.every(1).split(wire)).events == [ServerSentEvent(data: "x")])
        // Only one mark is dropped: a second one makes the first field `\u{FEFF}data`, which is unknown.
        let twice = [0xEF, 0xBB, 0xBF] + wire
        #expect(try parse([twice]).events.isEmpty)
        #expect(try parse([bytes("data: x\n\n")] + [[0xEF, 0xBB, 0xBF]] + [bytes("data: y\n\n")]).events.map(\.data) == ["x"])
    }

    @Test func anIncompleteRecordAtTheEndIsNeverDispatched() throws {
        let (events, parser) = try parse([bytes("event: commit\nid: cur_9\ndata: {}\n\nevent: commit\nid: cur_10\ndata: {}\n")])
        #expect(events.map(\.id) == ["cur_9"])
        #expect(parser.lastEventID == "cur_9")
    }

    @Test func theLastEventIDPersistsAndAnEmptyIDClearsIt() throws {
        let (events, parser) = try parse([bytes("id: a\ndata: 1\n\ndata: 2\n\nid\ndata: 3\n\n")], lastEventID: "start")
        #expect(events.map(\.lastEventID) == ["a", "a", ""])
        #expect(events.map(\.id) == ["a", nil, ""])
        #expect(parser.lastEventID == "")
    }

    @Test func anIDWithNULIsIgnored() throws {
        let (events, _) = try parse([bytes("id: a\u{0}b\ndata: 1\n\n")], lastEventID: "keep")
        #expect(events == [ServerSentEvent(data: "1", lastEventID: "keep")])
    }

    @Test func anIDWithoutDataStillMovesTheLastEventID() throws {
        let (events, parser) = try parse([bytes("id: only\n\n")])
        #expect(events.isEmpty)
        #expect(parser.lastEventID == "only")
    }

    @Test(arguments: [("retry: 10", 10), ("retry: 1x", nil), ("retry:", nil), ("retry: -5", nil), ("retry:7", 7)])
    func retryTakesOnlyDigits(line: String, expected: Int?) throws {
        #expect(try parse([bytes("\(line)\n\n")]).parser.retry == expected)
    }

    @Test func recordsWithoutDataAndUnknownFieldsDispatchNothing() throws {
        let (events, _) = try parse([bytes("event: commit\n\nfoo: bar\n\nevent\n\n")])
        #expect(events.isEmpty)
    }

    @Test func aFieldWithoutAColonHasAnEmptyValue() throws {
        #expect(try parse("data\ndata\n\n") == [ServerSentEvent(data: "\n")])
    }

    @Test func onlyOneLeadingSpaceIsStripped() throws {
        #expect(try parse("data:   x \n\n") == [ServerSentEvent(data: "  x ")])
    }

    @Test func eventTypeResetsAfterEachRecord() throws {
        #expect(try parse("event: a\ndata: 1\n\ndata: 2\n\n").map(\.event) == ["a", "message"])
    }

    @Test func aRecordPastTheLimitIsRefused() {
        var parser = ServerSentEventParser(maximumRecordBytes: 16)
        #expect(throws: ServerSentEventError.recordTooLarge(limit: 16)) {
            _ = try parser.push(bytes("data: 0123456789abcdef\n\n"))
        }
    }

    @Test func heartbeatsNeverCountTowardsTheLimit() throws {
        var parser = ServerSentEventParser(maximumRecordBytes: 16)
        var events: [ServerSentEvent] = []
        for _ in 0..<1000 { events += try parser.push(bytes(": keep-alive heartbeat\n")) }
        events += try parser.push(bytes("data: fits\n\n"))
        #expect(events == [ServerSentEvent(data: "fits")])
        #expect(parser.comments == 1000)
    }

    @Test func theLimitResetsAfterEachRecord() throws {
        var parser = ServerSentEventParser(maximumRecordBytes: 16)
        var events: [ServerSentEvent] = []
        for _ in 0..<100 { events += try parser.push(bytes("data: 0123456\n\n")) }
        #expect(events.count == 100)
    }

    @Test func finishKeepsTheCursorForTheNextConnection() throws {
        var parser = ServerSentEventParser()
        _ = try parser.push(bytes("id: cur_1\ndata: x\n\nid: cur_2\ndata: half"))
        parser.finish()
        #expect(parser.lastEventID == "cur_1")
        #expect(try parser.push(bytes("\n\ndata: next\n\n")) == [ServerSentEvent(data: "next", lastEventID: "cur_1")])
    }

    @Test func readKeepsWhatCompletedBeforeAnOversizedRecord() {
        var parser = ServerSentEventParser(maximumRecordBytes: 16)
        let (items, failure) = parser.read(bytes("retry: 10\n\ndata: a\n\nretry: 20\ndata: 0123456789abcdef\n\ndata: b\n\n"))
        #expect(items == [.retry(milliseconds: 10), .event(ServerSentEvent(data: "a")), .retry(milliseconds: 20)])
        #expect(failure == .recordTooLarge(limit: 16))
    }
}
