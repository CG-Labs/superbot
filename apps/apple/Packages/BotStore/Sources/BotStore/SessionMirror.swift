import BotAPI

/// A streaming reply as one window holds it: provisional text, shown apart from messages and
/// never sent or kept as one. Offsets are UTF-8 bytes.
public struct ReplyPreview: Hashable, Sendable, Codable {
    public let id: String
    public let runId: String
    public let threadId: String
    public let generation: Int
    /// The sequence that opened it (a snapshot's head for one that was already streaming), to
    /// order previews of one thread.
    public let openedAt: UInt64
    /// When it opened among this mirror's previews: a snapshot's in the order botd lists them
    /// (the order they opened), later ones after. Orders previews that share `openedAt`.
    public let opening: UInt64
    public fileprivate(set) var text: String
    /// A hole or a disagreeing overlap was seen. Nothing appends until a refetch repairs it.
    public fileprivate(set) var needsRefetch: Bool

    /// The next delta's offset.
    public var nextOffset: Int { text.utf8.count }
}

/// A card closure for a card this mirror never held, so an older upsert can't reopen it.
public struct CardClosure: Hashable, Sendable, Codable {
    public let rev: String
    public let resolution: Resolution
}

/// One row of a thread as both the iPhone and the Mac show it: committed messages in sequence
/// order, then the replies still streaming.
public enum TranscriptItem: Hashable, Sendable, Identifiable {
    case message(Message)
    case preview(ReplyPreview)

    public var id: String {
        switch self {
        case .message(let message): "message:\(message.id)"
        case .preview(let preview): "preview:\(preview.id)"
        }
    }

    public var text: String {
        switch self {
        case .message(let message): message.text
        case .preview(let preview): preview.text
        }
    }
}

public enum MirrorError: Error, Equatable, Sendable {
    /// A snapshot for another Server or Account. Nothing was kept.
    case foreignSnapshot(String)
    /// A snapshot, envelope or page broke the contract. Nothing was applied.
    case malformed(String)
    /// The partition was purged (signed out) while this write was on its way. Nothing was kept.
    case purged
    /// No mirror is held for the partition yet: load a snapshot first.
    case notLoaded
    /// The mirror couldn't be written. The previous projection and cursor are still in place.
    case persistence(String)
}

/// What a commit did.
public enum CommitOutcome: Equatable, Sendable {
    /// Its changes and cursor were committed together.
    case applied(sequence: UInt64)
    /// Already applied: a duplicate or a replay.
    case skipped
    /// Something was missed or the log changed. Nothing was applied; take a fresh snapshot.
    case resnapshot(StreamPosition.Break)
}

/// What a provisional delta did.
public enum DeltaOutcome: Equatable, Sendable {
    case appended
    case ignored(DeltaIgnored)
    /// A hole or a disagreeing overlap: refetch the reply (`GET /api/v1/replies/{id}`).
    case refetch(replyID: String)
}

public enum DeltaIgnored: Equatable, Sendable {
    /// Bytes the preview already holds.
    case exactRepeat
    /// No streaming preview of this reply: it closed, was never opened here, or is another
    /// Account's.
    case noPreview
    /// A delta of another generation of the reply.
    case otherGeneration
}

/// One partition's Session Mirror: what botd committed for one Account on one Server, up to and
/// including its cursor, plus the provisional text of replies still streaming. It applies the
/// contract's rules and nothing else; botd stays the authority, and a fresh snapshot rebuilds it.
///
/// Every mutation is all or nothing: a change that breaks the contract leaves the mirror as it
/// was, so a projection never runs ahead of or behind its cursor.
public struct SessionMirror: Sendable, Equatable, Codable {
    public let partition: Partition
    /// The protocol's ID for the Server (`scope.serverId`).
    public let serverID: String
    public private(set) var epoch: String
    /// The last sequence applied.
    public private(set) var sequence: UInt64
    /// Where the stream resumes: `Last-Event-ID`.
    public private(set) var cursor: String
    public private(set) var capabilities: Capabilities
    public private(set) var bots: [BotSummary]
    public private(set) var arrangement: BotArrangement
    public private(set) var threads: [String: ChatThread]
    /// Each thread's messages, oldest first by `seq`.
    public private(set) var messages: [String: [Message]]
    /// The newest deleted revision of each deleted message, so an older copy can't come back.
    private var deletions: [String: String]
    /// Each thread's token for its next older page, absent once the oldest page is held.
    public private(set) var historyTokens: [String: String]
    public private(set) var drafts: [String: Draft]
    public private(set) var readMarkers: [String: ReadMarker]
    public private(set) var unread: UnreadCounts
    public private(set) var runs: [String: Run]
    public private(set) var steps: [String: Step]
    public private(set) var previews: [String: ReplyPreview]
    /// Recently closed replies, as `id#generation`, oldest first.
    private var closedReplies: [String]
    /// Previews opened so far, for ``ReplyPreview/opening``.
    private var openings: UInt64
    public private(set) var cards: [String: Card]
    public private(set) var closedCards: [String: CardClosure]

    /// Closed replies remembered, so a late `reply.opened` of one can't bring its preview back.
    static let closedReplyMemory = 256

    /// Builds the mirror from one snapshot, replacing anything held before.
    /// - Parameter serverID: The Server's protocol ID from discovery, when known. A snapshot for
    ///   another Server or Account is refused.
    public init(snapshot: Snapshot, partition: Partition, serverID expected: String? = nil) throws(MirrorError) {
        guard snapshot.scope.accountId == partition.account.rawValue else {
            throw .foreignSnapshot("the snapshot is for another Account")
        }
        if let expected, snapshot.scope.serverId != expected {
            throw .foreignSnapshot("the snapshot is for another Server")
        }
        let head = try Self.counter(snapshot.head, "snapshot head")
        guard ProtocolCounter.isCursor(snapshot.cursor) else { throw .malformed("the snapshot cursor is not a cursor") }
        self.partition = partition
        self.serverID = snapshot.scope.serverId
        self.epoch = snapshot.epoch
        self.sequence = head
        self.cursor = snapshot.cursor
        self.capabilities = snapshot.capabilities
        self.bots = snapshot.bots
        self.arrangement = snapshot.arrangement
        self.threads = [:]
        self.messages = [:]
        self.deletions = [:]
        self.historyTokens = [:]
        self.drafts = [:]
        self.readMarkers = [:]
        self.unread = snapshot.unread
        self.runs = [:]
        self.steps = [:]
        self.previews = [:]
        self.closedReplies = []
        self.openings = 0
        self.cards = [:]
        self.closedCards = [:]

        _ = try Self.counter(snapshot.capabilities.revision, "capabilities revision")
        _ = try Self.counter(snapshot.arrangement.rev, "arrangement rev")
        for thread in snapshot.threads { try upsert(thread) }
        for message in snapshot.messages { try upsert(message) }
        for token in snapshot.history { historyTokens[token.threadId] = token.token }
        for draft in snapshot.drafts { try upsert(draft) }
        for marker in snapshot.readMarkers { try advance(marker) }
        for run in snapshot.runs { try upsert(run) }
        for step in snapshot.steps { try upsert(step) }
        for reply in snapshot.replies where reply.state == .streaming {
            guard reply.nextOffset == reply.text.utf8.count else {
                throw .malformed("reply \(reply.id) says \(reply.nextOffset) bytes but holds \(reply.text.utf8.count)")
            }
            previews[reply.id] = ReplyPreview(
                id: reply.id, runId: reply.runId, threadId: reply.threadId, generation: reply.generation,
                openedAt: head, opening: nextOpening(), text: reply.text, needsRefetch: false)
        }
        for card in snapshot.cards { try upsert(card) }
    }

    // MARK: Commits

    /// Applies one `commit` record: its changes and its cursor together, or nothing. Ignores a
    /// sequence at or below the applied one; a gap or another epoch applies nothing and asks for
    /// a fresh snapshot.
    public mutating func apply(commit envelope: Envelope, cursor: String) throws(MirrorError) -> CommitOutcome {
        var position: StreamPosition
        let step: StreamPosition.Step
        do {
            position = try StreamPosition(epoch: epoch, sequence: sequence, cursor: self.cursor)
            step = try position.accept(cursor: cursor, envelope: envelope)
        } catch {
            throw .malformed("\(error)")
        }
        switch step {
        case .skip:
            return .skipped
        case .resnapshot(let broken):
            return .resnapshot(broken)
        case .apply:
            var next = self
            for change in envelope.changes {
                try next.apply(change, at: position.sequence)
            }
            next.sequence = position.sequence
            next.cursor = position.cursor
            self = next
            return .applied(sequence: position.sequence)
        }
    }

    private mutating func apply(_ change: Change, at sequence: UInt64) throws(MirrorError) {
        switch change {
        case .bots_arranged(let change):
            if try Self.isNewer(change.arrangement.rev, than: arrangement.rev, "arrangement rev") {
                arrangement = change.arrangement
            }
        case .thread_upserted(let change):
            try upsert(change.thread)
        case .message_created(let change):
            try upsert(change.message)
        case .message_updated(let change):
            try upsert(change.message)
        case .message_deleted(let change):
            let rev = try Self.counter(change.rev, "deleted message rev")
            if var list = messages[change.threadId] {
                list.removeAll { $0.id == change.id && Self.value($0.rev) < rev }
                messages[change.threadId] = list
            }
            if deletions[change.id].map({ Self.value($0) < rev }) ?? true {
                deletions[change.id] = change.rev
            }
        case .run_updated(let change):
            try upsert(change.run)
        case .step_updated(let change):
            try upsert(change.step)
        case .reply_opened(let change):
            guard !closedReplies.contains(Self.closedKey(change.replyId, change.generation)) else { return }
            if let held = previews[change.replyId], held.generation >= change.generation { return }
            previews[change.replyId] = ReplyPreview(
                id: change.replyId, runId: change.runId, threadId: change.threadId, generation: change.generation,
                openedAt: sequence, opening: nextOpening(), text: "", needsRefetch: false)
        case .reply_closed(let change):
            if let held = previews[change.replyId], held.generation <= change.generation {
                previews[change.replyId] = nil
            }
            close(change.replyId, generation: change.generation)
        case .draft_updated(let change):
            try upsert(change.draft)
        case .read_advanced(let change):
            try advance(change.marker)
        case .unread_updated(let change):
            unread = change.unread
        case .card_upserted(let change):
            try upsert(change.card)
        case .card_closed(let change):
            let rev = try Self.counter(change.rev, "closed card rev")
            if var card = cards[change.cardId] {
                guard rev > Self.value(card.rev) else { return }
                card.state = .closed
                card.rev = change.rev
                card.resolution = change.resolution
                cards[change.cardId] = card
            } else if closedCards[change.cardId].map({ Self.value($0.rev) < rev }) ?? true {
                closedCards[change.cardId] = CardClosure(rev: change.rev, resolution: change.resolution)
            }
        case .capabilities_changed(let change):
            if try Self.isNewer(change.capabilities.revision, than: capabilities.revision, "capabilities revision") {
                capabilities = change.capabilities
            }
        }
    }

    // MARK: Provisional replies

    /// Applies one `delta` record. Appends only at the preview's byte length, ignores exact
    /// repeats, deltas of another generation and of replies with no streaming preview, and asks
    /// for a refetch on a hole or a disagreeing overlap. Never moves the cursor.
    public mutating func apply(delta: ReplyDelta) -> DeltaOutcome {
        guard var preview = previews[delta.replyId] else { return .ignored(.noPreview) }
        guard delta.generation == preview.generation else { return .ignored(.otherGeneration) }
        if preview.needsRefetch { return .refetch(replyID: preview.id) }
        let held = preview.text.utf8
        let incoming = delta.text.utf8
        if delta.offset == held.count {
            preview.text += delta.text
            previews[delta.replyId] = preview
            return .appended
        }
        if delta.offset >= 0, delta.offset <= held.count, incoming.count <= held.count - delta.offset,
            held.dropFirst(delta.offset).prefix(incoming.count).elementsEqual(incoming)
        {
            return .ignored(.exactRepeat)
        }
        preview.needsRefetch = true
        previews[delta.replyId] = preview
        return .refetch(replyID: preview.id)
    }

    /// Repairs a streaming preview from a refetched `ReplyState`. A refetch only repairs a
    /// preview this mirror still holds for the same generation, so a late answer can't bring back
    /// a reply that closed meanwhile. Returns whether anything changed.
    @discardableResult
    public mutating func repair(with reply: ReplyState) -> Bool {
        guard var preview = previews[reply.id], preview.generation == reply.generation,
            preview.threadId == reply.threadId, preview.runId == reply.runId
        else { return false }
        switch reply.state {
        case .closed:
            previews[reply.id] = nil
            close(reply.id, generation: reply.generation)
        case .streaming:
            guard reply.nextOffset == reply.text.utf8.count else { return false }
            preview.text = reply.text
            preview.needsRefetch = false
            previews[reply.id] = preview
        }
        return true
    }

    // MARK: History

    /// Merges an older page by ID and revision, so later edits and deletions win. Only a page of
    /// the token this mirror holds for the thread is taken; one from an older cut is ignored.
    /// Returns whether the page was merged.
    @discardableResult
    public mutating func merge(page: HistoryPage, token: String) throws(MirrorError) -> Bool {
        guard historyTokens[page.threadId] == token else { return false }
        var next = self
        for message in page.messages {
            guard message.threadId == page.threadId else {
                throw .malformed("page of \(page.threadId) holds a message of \(message.threadId)")
            }
            try next.upsert(message)
        }
        next.historyTokens[page.threadId] = page.next
        self = next
        return true
    }

    private mutating func nextOpening() -> UInt64 {
        openings += 1
        return openings
    }

    // MARK: Reading

    /// One thread as every window shows it: committed messages oldest first, then its streaming
    /// previews in the order they opened.
    public func transcript(of threadID: String) -> [TranscriptItem] {
        let committed = (messages[threadID] ?? []).map(TranscriptItem.message)
        let streaming = previews.values
            .filter { $0.threadId == threadID }
            .sorted { ($0.openedAt, $0.opening) < ($1.openedAt, $1.opening) }
            .map(TranscriptItem.preview)
        return committed + streaming
    }

    /// Workflow flags by ID.
    public var workflows: [String: Bool] {
        Dictionary(capabilities.workflows.map { ($0.id, $0.enabled) }, uniquingKeysWith: { _, last in last })
    }

    // MARK: Upserts

    private mutating func upsert(_ thread: ChatThread) throws(MirrorError) {
        if try Self.isNewer(thread.rev, than: threads[thread.id]?.rev, "thread rev") { threads[thread.id] = thread }
    }

    private mutating func upsert(_ message: Message) throws(MirrorError) {
        let rev = try Self.counter(message.rev, "message rev")
        let seq = try Self.counter(message.seq, "message seq")
        if let gone = deletions[message.id], Self.value(gone) >= rev { return }
        var list = messages[message.threadId] ?? []
        if let at = list.firstIndex(where: { $0.id == message.id }) {
            guard rev > Self.value(list[at].rev) else { return }
            list.remove(at: at)
        }
        let at = list.firstIndex { Self.value($0.seq) > seq } ?? list.endIndex
        list.insert(message, at: at)
        messages[message.threadId] = list
    }

    private mutating func upsert(_ draft: Draft) throws(MirrorError) {
        if try Self.isNewer(draft.rev, than: drafts[draft.threadId]?.rev, "draft rev") { drafts[draft.threadId] = draft }
    }

    private mutating func advance(_ marker: ReadMarker) throws(MirrorError) {
        if try Self.isNewer(marker.seq, than: readMarkers[marker.threadId]?.seq, "read marker seq") {
            readMarkers[marker.threadId] = marker
        }
    }

    private mutating func upsert(_ run: Run) throws(MirrorError) {
        if try Self.isNewer(run.rev, than: runs[run.id]?.rev, "run rev") { runs[run.id] = run }
    }

    private mutating func upsert(_ step: Step) throws(MirrorError) {
        if try Self.isNewer(step.rev, than: steps[step.id]?.rev, "step rev") { steps[step.id] = step }
    }

    private mutating func upsert(_ card: Card) throws(MirrorError) {
        let rev = try Self.counter(card.rev, "card rev")
        if let closure = closedCards[card.id], Self.value(closure.rev) >= rev { return }
        if try Self.isNewer(card.rev, than: cards[card.id]?.rev, "card rev") {
            cards[card.id] = card
            closedCards[card.id] = nil
        }
    }

    private mutating func close(_ replyID: String, generation: Int) {
        let key = Self.closedKey(replyID, generation)
        guard !closedReplies.contains(key) else { return }
        closedReplies.append(key)
        if closedReplies.count > Self.closedReplyMemory {
            closedReplies.removeFirst(closedReplies.count - Self.closedReplyMemory)
        }
    }

    // MARK: Counters

    private static func closedKey(_ replyID: String, _ generation: Int) -> String { "\(replyID)#\(generation)" }

    private static func counter(_ text: String, _ what: String) throws(MirrorError) -> UInt64 {
        guard let value = ProtocolCounter.value(text) else { throw .malformed("\(what) \(text) is not a counter") }
        return value
    }

    /// Whether `incoming` is newer than `held`; anything is newer than nothing.
    private static func isNewer(_ incoming: String, than held: String?, _ what: String) throws(MirrorError) -> Bool {
        let value = try counter(incoming, what)
        guard let held else { return true }
        return value > Self.value(held)
    }

    /// A counter this mirror already checked when it took it in.
    private static func value(_ held: String) -> UInt64 {
        ProtocolCounter.value(held) ?? 0
    }
}
