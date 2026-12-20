/// One dispatched Server-Sent Events record.
public struct ServerSentEvent: Equatable, Sendable {
    /// The record's `event` field, or `message` when it named none.
    public var event: String
    /// Every `data` line of the record, joined with line feeds.
    public var data: String
    /// The record's own `id` field, when it carried one. In protocol v1 only `commit` records do.
    public var id: String?
    /// The stream's last event ID once this record is dispatched. It persists across records
    /// without an `id`, as browsers' `EventSource.lastEventId` does.
    public var lastEventID: String

    public init(event: String = "message", data: String, id: String? = nil, lastEventID: String = "") {
        self.event = event
        self.data = data
        self.id = id
        self.lastEventID = lastEventID
    }
}

public enum ServerSentEventError: Error, Equatable, Sendable {
    /// One record's lines grew past the parser's limit before it ended.
    case recordTooLarge(limit: Int)
}

/// What a chunk of the stream completed, in stream order.
public enum ServerSentEventItem: Equatable, Sendable {
    case event(ServerSentEvent)
    /// A valid `retry` field: the new reconnection time in milliseconds.
    case retry(milliseconds: Int)
}

/// An incremental `text/event-stream` parser following the WHATWG HTML event stream rules. Feed
/// it bytes as they arrive, split anywhere: lines end at CRLF, LF or CR (a CR at the end of one
/// chunk and an LF at the start of the next are one line break), a leading byte order mark is
/// dropped, comment lines (`:` keep-alives) are counted and skipped, and UTF-8 is decoded only
/// once a whole line is in, so a character split across chunks survives. A record that hasn't
/// ended when the stream does is never dispatched.
public struct ServerSentEventParser: Sendable {
    public static let defaultMaximumRecordBytes = 8 * 1024 * 1024

    public let maximumRecordBytes: Int
    /// The last event ID: the value to send as `Last-Event-ID` when reconnecting.
    public private(set) var lastEventID: String
    /// The reconnection time from the latest valid `retry` field, in milliseconds.
    public private(set) var retry: Int?
    /// Comment lines seen so far, such as keep-alive heartbeats.
    public private(set) var comments = 0

    private var line: [UInt8] = []
    private var commentLine = false
    private var afterCR = false
    private var bom: [UInt8]? = []
    private var eventType = ""
    private var data = ""
    private var hasData = false
    private var recordID: String?
    private var lastEventIDBuffer: String
    private var recordBytes = 0

    public init(lastEventID: String = "", maximumRecordBytes: Int = defaultMaximumRecordBytes) {
        self.lastEventID = lastEventID
        self.lastEventIDBuffer = lastEventID
        self.maximumRecordBytes = maximumRecordBytes
    }

    /// Consumes the next bytes of the stream and returns every record they complete.
    public mutating func push(_ bytes: some Sequence<UInt8>) throws(ServerSentEventError) -> [ServerSentEvent] {
        let (items, failure) = read(bytes)
        if let failure { throw failure }
        return items.compactMap { item in
            if case .event(let event) = item { event } else { nil }
        }
    }

    /// Consumes the next bytes of the stream and returns what they complete, records and
    /// reconnection times in stream order, however the bytes were split. On a failure it stops
    /// there and still returns everything completed before it.
    public mutating func read(
        _ bytes: some Sequence<UInt8>
    ) -> (items: [ServerSentEventItem], failure: ServerSentEventError?) {
        var items: [ServerSentEventItem] = []
        do {
            try consume(bytes, into: &items)
            return (items, nil)
        } catch {
            return (items, error)
        }
    }

    private mutating func consume(
        _ bytes: some Sequence<UInt8>,
        into events: inout [ServerSentEventItem]
    ) throws(ServerSentEventError) {
        for byte in bytes {
            if var pending = bom {
                pending.append(byte)
                if pending == Self.byteOrderMark {
                    bom = nil
                } else if Self.byteOrderMark.starts(with: pending) {
                    bom = pending
                } else {
                    bom = nil
                    for held in pending {
                        try consume(held, into: &events)
                    }
                }
                continue
            }
            try consume(byte, into: &events)
        }
    }

    /// Ends the stream: any record or line still open is discarded, as the rules require. The
    /// last event ID and reconnection time are kept for the next connection.
    public mutating func finish() {
        line.removeAll(keepingCapacity: false)
        commentLine = false
        afterCR = false
        bom = []
        lastEventIDBuffer = lastEventID
        resetRecord()
    }

    private static let byteOrderMark: [UInt8] = [0xEF, 0xBB, 0xBF]
    private static let lineFeed: UInt8 = 0x0A
    private static let carriageReturn: UInt8 = 0x0D
    private static let colon: UInt8 = 0x3A
    private static let space: UInt8 = 0x20

    private mutating func consume(_ byte: UInt8, into events: inout [ServerSentEventItem]) throws(ServerSentEventError) {
        if afterCR {
            afterCR = false
            if byte == Self.lineFeed { return }
        }
        switch byte {
        case Self.carriageReturn:
            afterCR = true
            endLine(into: &events)
        case Self.lineFeed:
            endLine(into: &events)
        case Self.colon where line.isEmpty && !commentLine:
            commentLine = true
        default:
            // Comment bytes are dropped as they arrive, so heartbeats never grow a record.
            if commentLine { return }
            line.append(byte)
            recordBytes += 1
            if recordBytes > maximumRecordBytes {
                throw .recordTooLarge(limit: maximumRecordBytes)
            }
        }
    }

    private mutating func endLine(into events: inout [ServerSentEventItem]) {
        defer { line.removeAll(keepingCapacity: true) }
        if commentLine {
            commentLine = false
            comments += 1
            return
        }
        if line.isEmpty {
            if let event = dispatch() { events.append(.event(event)) }
            return
        }
        let field: ArraySlice<UInt8>
        var value: ArraySlice<UInt8>
        if let colon = line.firstIndex(of: Self.colon) {
            field = line[..<colon]
            value = line[(colon + 1)...]
            if value.first == Self.space { value = value.dropFirst() }
        } else {
            field = line[...]
            value = []
        }
        switch String(decoding: field, as: UTF8.self) {
        case "event":
            eventType = String(decoding: value, as: UTF8.self)
        case "data":
            data += String(decoding: value, as: UTF8.self)
            data += "\n"
            hasData = true
        case "id":
            if !value.contains(0) {
                let id = String(decoding: value, as: UTF8.self)
                lastEventIDBuffer = id
                recordID = id
            }
        case "retry":
            if !value.isEmpty, value.allSatisfy({ (0x30...0x39).contains($0) }),
                let milliseconds = Int(String(decoding: value, as: UTF8.self))
            {
                retry = milliseconds
                events.append(.retry(milliseconds: milliseconds))
            }
        default:
            break
        }
    }

    private mutating func dispatch() -> ServerSentEvent? {
        defer { resetRecord() }
        lastEventID = lastEventIDBuffer
        guard hasData else { return nil }
        if data.hasSuffix("\n") { data.removeLast() }
        return ServerSentEvent(
            event: eventType.isEmpty ? "message" : eventType,
            data: data,
            id: recordID,
            lastEventID: lastEventID)
    }

    private mutating func resetRecord() {
        eventType = ""
        data = ""
        hasData = false
        recordID = nil
        recordBytes = 0
    }
}
