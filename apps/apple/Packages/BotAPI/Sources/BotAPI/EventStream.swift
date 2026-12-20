import Foundation
import OpenAPIRuntime
import SuperBotProtocol

/// One decoded record of `GET /api/v1/events`.
public enum StreamEvent: Equatable, Sendable {
    /// A durable commit. `cursor` is its SSE `id`: resume after it once the envelope is applied.
    case commit(cursor: String, envelope: Envelope)
    /// Provisional reply text. It carries no cursor and never moves one.
    case delta(ReplyDelta)
    /// Replay reached the head; live actions may start.
    case caughtUp(CaughtUp)
    /// The Server ended the stream. Freeze interaction and fetch a fresh snapshot.
    case reset(ResnapshotReason, message: String)
    /// The Server's Protocol Version changed. The stream ends; interaction stays off (Q21).
    case updateRequired(UpdateRequired)
    /// The Server asked for this reconnection delay, in milliseconds (`retry:`).
    case retry(milliseconds: Int)

    /// After `reset` and `update_required` the Server closes the stream.
    public var endsStream: Bool {
        switch self {
        case .reset, .updateRequired: true
        case .commit, .delta, .caughtUp, .retry: false
        }
    }

    /// Decodes one SSE record against the contract. Only `commit` records may carry an `id`, and
    /// it must be a valid cursor. Unknown event names are refused: the client and Server speak
    /// exactly the same Protocol Version, so an unknown record means something is wrong.
    public static func decode(_ record: ServerSentEvent) throws(BotAPIError) -> StreamEvent {
        let data = Data(record.data.utf8)
        func body<T: Decodable>(_ type: T.Type) throws(BotAPIError) -> T {
            do {
                return try JSONDecoder().decode(type, from: data)
            } catch {
                throw .malformedStream("\(record.event) record: \(error)")
            }
        }
        func noID() throws(BotAPIError) {
            if record.id != nil {
                throw .malformedStream("\(record.event) records carry no id; only commits move the cursor")
            }
        }
        switch record.event {
        case "commit":
            guard let cursor = record.id, WireFormat.isCursor(cursor) else {
                throw .malformedStream("commit record without a valid cursor id")
            }
            return .commit(cursor: cursor, envelope: try body(Envelope.self))
        case "delta":
            try noID()
            return .delta(try body(ReplyDelta.self))
        case "caught_up":
            try noID()
            return .caughtUp(try body(CaughtUp.self))
        case "reset":
            try noID()
            let reset = try body(Components.Schemas.ResnapshotRequired.self)
            return .reset(ResnapshotReason(reset.reason), message: reset.error)
        case "update_required":
            try noID()
            let wire = try body(Components.Schemas.UpdateRequired.self)
            do {
                return .updateRequired(try UpdateRequired(wire, origin: .stream))
            } catch {
                throw .malformedStream("update_required record: \(error)")
            }
        default:
            throw .malformedStream("unknown event \(record.event)")
        }
    }
}

/// The decoded event stream of one `GET /api/v1/events` response. Iterating throws
/// ``BotAPIError`` (`malformedStream` or `transport`); it ends after `reset` or
/// `update_required`, or when the Server closes the connection.
public struct EventStream: AsyncSequence, Sendable {
    public typealias Element = StreamEvent

    private let chunks: HTTPBody
    private let lastEventID: String
    private let maximumRecordBytes: Int

    /// Decodes `body`, the bytes of a `text/event-stream` response resumed after `lastEventID`.
    public init(
        body: HTTPBody,
        lastEventID: String,
        maximumRecordBytes: Int = ServerSentEventParser.defaultMaximumRecordBytes
    ) {
        self.chunks = body
        self.lastEventID = lastEventID
        self.maximumRecordBytes = maximumRecordBytes
    }

    public func makeAsyncIterator() -> Iterator {
        Iterator(
            chunks: chunks.makeAsyncIterator(),
            parser: ServerSentEventParser(lastEventID: lastEventID, maximumRecordBytes: maximumRecordBytes))
    }

    public struct Iterator: AsyncIteratorProtocol {
        private var chunks: HTTPBody.Iterator
        private var parser: ServerSentEventParser
        private var pending: [StreamEvent] = []
        private var reportedRetry: Int?
        private var failure: BotAPIError?
        private var ended = false

        init(chunks: HTTPBody.Iterator, parser: ServerSentEventParser) {
            self.chunks = chunks
            self.parser = parser
        }

        public mutating func next() async throws -> StreamEvent? {
            while pending.isEmpty {
                if let failure {
                    self.failure = nil
                    throw failure
                }
                if ended { return nil }
                let chunk: HTTPBody.ByteChunk?
                do {
                    chunk = try await chunks.next()
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    ended = true
                    throw BotAPIError.transport(String(describing: error))
                }
                guard let chunk else {
                    parser.finish()
                    ended = true
                    return nil
                }
                decode(chunk)
            }
            let event = pending.removeFirst()
            if event.endsStream {
                pending.removeAll()
                ended = true
            }
            return event
        }

        /// Queues the chunk's events. A malformed record ends the stream, after the valid records
        /// before it.
        private mutating func decode(_ chunk: HTTPBody.ByteChunk) {
            let (items, overflow) = parser.read(chunk)
            for item in items {
                switch item {
                case .retry(let milliseconds):
                    if milliseconds != reportedRetry {
                        reportedRetry = milliseconds
                        pending.append(.retry(milliseconds: milliseconds))
                    }
                case .event(let record):
                    do {
                        let event = try StreamEvent.decode(record)
                        pending.append(event)
                        if event.endsStream { return }
                    } catch {
                        ended = true
                        failure = error
                        return
                    }
                }
            }
            if overflow != nil {
                ended = true
                failure = .malformedStream("record over \(parser.maximumRecordBytes) bytes")
            }
        }
    }
}
