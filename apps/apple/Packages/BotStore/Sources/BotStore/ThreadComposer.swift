import BotAPI

/// A `draft.save` stored before its first request and reused, ID and body, for every retry.
public struct SaveIntent: Hashable, Sendable, Codable {
    public let commandID: String
    public let threadID: String
    public let baseRev: UInt64
    public let text: String

    public var command: Command {
        .draftSave(id: commandID, threadID: threadID, baseRev: baseRev, text: text)
    }
}

/// A `message.send` from the moment Send was pressed until its message is in the mirror.
public struct SendIntent: Hashable, Sendable, Codable {
    public enum Phase: Hashable, Sendable, Codable {
        /// Stored; botd's answer isn't in yet.
        case sending
        /// botd answered `202`: recorded, not committed yet.
        case pending
        /// The answer was lost. A lookup of the command ID settles it.
        case unknown
        /// Committed. Shown until the mirror holds the message (`nil` until its ID is known).
        case accepted(messageID: String?)
    }

    public let commandID: String
    public let threadID: String
    /// The Draft revision the send consumes. botd commits at most one send per revision, so a
    /// retry or a second press can never post the text twice.
    public let draftRev: UInt64
    public let text: String
    public internal(set) var phase: Phase

    public var command: Command {
        .messageSend(id: commandID, threadID: threadID, draftRev: draftRev, text: text)
    }

    public var isAccepted: Bool {
        if case .accepted = phase { return true }
        return false
    }

    public var messageID: String? {
        if case .accepted(let id) = phase { return id }
        return nil
    }
}

/// A `read.advance` waiting for a live connection, then for the mirror's marker to reach it.
/// One per thread: a newer read replaces it.
public struct PendingRead: Hashable, Sendable, Codable {
    public let commandID: String
    public let threadID: String
    public let messageID: String
    public let seq: UInt64
    /// botd committed it. Kept until the marker shows it, so no window asks for less meanwhile.
    public internal(set) var committed = false

    public var command: Command {
        .readAdvance(id: commandID, threadID: threadID, messageID: messageID, seq: seq)
    }
}

/// Why the composer kept text instead of sending or saving it.
public enum ComposerNotice: Hashable, Sendable, Codable {
    /// botd has no record of a send whose answer was lost: its text is back for a fresh Send.
    case notSent
    /// botd refused the text. It stays here, unsynced, until it's edited.
    case refused(String)
}

/// Why Send can't go now.
public enum SendBlocker: Hashable, Sendable {
    /// Not connected live: offline, catching up, locked or frozen. Sends are never queued.
    case offline
    /// Another device changed the Draft first. Pick a version before sending.
    case conflict
    /// A save is on its way. Waited for before sending.
    case saving
    /// An earlier send hasn't settled.
    case sending
    case empty
    case tooLong
}

/// One thread's composer on this device: the text being written, the Draft revision it is
/// based on, and the saves, sends and conflicts in between. Pure state: ``ComposerSync``
/// performs the commands and reports back.
///
/// The rules: botd's Draft wins only when nothing local would be lost. Text this device hasn't
/// saved is never replaced silently; when another device moved the Draft first, both versions
/// are kept until the person picks one.
public struct ThreadComposer: Hashable, Sendable, Codable {
    public let threadID: String
    public private(set) var text: String
    /// The Draft revision `text` was last synced over (`0` for none).
    public private(set) var base: UInt64
    /// What botd holds at `base`.
    public private(set) var savedText: String
    /// Bumped whenever `text` changes for a reason other than an edit here, so an edit typed
    /// over text the person hadn't seen yet is caught.
    public private(set) var textEpoch: UInt64
    public private(set) var saving: SaveIntent?
    /// botd's newer Draft, kept beside `text` until the person picks one.
    public private(set) var conflict: Draft?
    /// Sends not yet in the mirror, oldest first. At most one is unsettled.
    public private(set) var sends: [SendIntent]
    public private(set) var notice: ComposerNotice?
    /// The newest Draft botd committed, as far as this device knows.
    public private(set) var server: Draft?
    /// The last change to `text` from outside came from botd's Draft.
    private var adoptedRemotely: Bool

    public init(threadID: String, server: Draft? = nil) {
        self.threadID = threadID
        text = server?.text ?? ""
        base = server.map(Self.rev) ?? 0
        savedText = text
        textEpoch = 0
        sends = []
        self.server = server
        adoptedRemotely = false
    }

    // MARK: State

    /// Nothing here that botd doesn't already hold: safe to drop and rebuild from the mirror.
    public var isClean: Bool {
        text == savedText && saving == nil && conflict == nil && sends.isEmpty && notice == nil
    }

    /// Text on this device that botd hasn't committed.
    public var hasUnsyncedEdits: Bool {
        text != savedText || saving != nil || conflict != nil
    }

    public var unsettledSend: SendIntent? {
        sends.first { !$0.isAccepted }
    }

    /// Why Send can't go now, apart from the connection.
    public var sendBlocker: SendBlocker? {
        if conflict != nil { return .conflict }
        if unsettledSend != nil { return .sending }
        if saving != nil { return .saving }
        if text.allSatisfy(\.isWhitespace) { return .empty }
        if !DraftText.fits(text) { return .tooLong }
        return nil
    }

    // MARK: Editing

    /// The person typed `newText`, having last seen the composer at `seen` (a ``textEpoch``).
    /// Typing over a Draft that arrived from another device unseen keeps both versions.
    public mutating func edit(_ newText: String, seen: UInt64) {
        guard newText != text else { return }
        if seen != textEpoch, adoptedRemotely, conflict == nil, let server, newText != server.text {
            conflict = server
        }
        text = newText
        adoptedRemotely = false
        if case .refused = notice { notice = nil }
        if notice == .notSent { notice = nil }
        settleConflictIfConverged()
    }

    /// botd's Draft as the mirror shows it now.
    public mutating func observe(_ draft: Draft?) {
        guard let draft, draft.threadId == threadID else { return }
        if let server, Self.rev(server) > Self.rev(draft) { return }
        server = draft
        if let sent = draft.sent,
            let index = sends.firstIndex(where: {
                $0.phase == .accepted(messageID: nil) && ProtocolCounter.value(sent.rev) == $0.draftRev
            })
        {
            sends[index].phase = .accepted(messageID: sent.messageId)
        }
        reconcile()
    }

    /// Drops accepted sends whose message the mirror now holds.
    public mutating func prune(landed messageIDs: Set<String>) {
        sends.removeAll { send in send.messageID.map(messageIDs.contains) ?? false }
    }

    // MARK: Saving

    /// The save to perform: the stored one if it's unanswered, else a new one when there is
    /// something to save and nothing holds it back.
    public mutating func nextSave(id: String) -> SaveIntent? {
        if let saving { return saving }
        if case .refused = notice { return nil }
        guard conflict == nil, unsettledSend == nil, text != savedText, DraftText.fits(text) else { return nil }
        saving = SaveIntent(commandID: id, threadID: threadID, baseRev: base, text: text)
        return saving
    }

    /// botd committed the save (or found it already held) at revision `rev`.
    public mutating func saveCommitted(_ commandID: String, rev: UInt64) {
        guard let saving, saving.commandID == commandID else { return }
        self.saving = nil
        if rev >= base {
            base = rev
            savedText = saving.text
        }
        settleConflictIfConverged()
        reconcile()
    }

    /// botd refused the save: the Draft moved to `current` first.
    public mutating func saveRejected(_ commandID: String, current: Draft) {
        guard saving?.commandID == commandID else { return }
        saving = nil
        meet(current)
    }

    /// botd refused the save for a reason a retry can't fix. The text stays, unsynced.
    public mutating func saveAbandoned(_ commandID: String, reason: String) {
        guard saving?.commandID == commandID else { return }
        saving = nil
        notice = .refused(reason)
    }

    // MARK: Conflicts

    /// Keep this device's text: it is saved over botd's newer revision.
    public mutating func keepMine() {
        guard let conflict else { return }
        base = Self.rev(conflict)
        savedText = conflict.text
        self.conflict = nil
        reconcile()
    }

    /// Take botd's newer Draft and drop this device's text.
    public mutating func useTheirs() {
        guard let conflict else { return }
        replaceText(conflict.text, remotely: true)
        adopt(conflict)
        reconcile()
    }

    /// Clear the composer. In a conflict that means taking botd's version.
    public mutating func discard() {
        if conflict != nil { return useTheirs() }
        notice = nil
        replaceText("", remotely: false)
    }

    // MARK: Sending

    /// Starts a send of the composer's text, which clears. `nil` when ``sendBlocker`` says no.
    public mutating func beginSend(id: String) -> SendIntent? {
        guard sendBlocker == nil else { return nil }
        let intent = SendIntent(commandID: id, threadID: threadID, draftRev: base, text: text, phase: .sending)
        sends.append(intent)
        notice = nil
        replaceText("", remotely: false)
        return intent
    }

    /// botd committed the send. The Draft's revision `draftRev` is consumed: the next is empty.
    public mutating func sendAccepted(_ commandID: String, messageID: String?) {
        guard let index = sends.firstIndex(where: { $0.commandID == commandID && !$0.isAccepted }) else { return }
        let draftRev = sends[index].draftRev
        let known = server?.sent.flatMap { "\(draftRev)" == $0.rev ? $0.messageId : nil }
        sends[index].phase = .accepted(messageID: messageID ?? known)
        if base <= draftRev {
            base = draftRev + 1
            savedText = ""
        }
        reconcile()
    }

    public mutating func sendPending(_ commandID: String) {
        setPhase(.pending, of: commandID)
    }

    /// The answer was lost: botd may or may not hold the send.
    public mutating func sendLost(_ commandID: String) {
        setPhase(.unknown, of: commandID)
    }

    /// botd refused the send: the Draft moved first. The text comes back, beside botd's Draft.
    public mutating func sendRejected(_ commandID: String, current: Draft) {
        guard let intent = withdraw(commandID) else { return }
        restore(intent)
        meet(current)
    }

    /// botd has no record of the send. Its text comes back for a fresh Send; botd's revision
    /// check stops a late original and the fresh one from both posting.
    public mutating func sendNotFound(_ commandID: String) {
        guard let intent = withdraw(commandID) else { return }
        restore(intent)
        notice = .notSent
    }

    /// botd refused the send outright (or it never left). Its text comes back.
    public mutating func sendWithdrawn(_ commandID: String, reason: String?) {
        guard let intent = withdraw(commandID) else { return }
        restore(intent)
        notice = reason.map(ComposerNotice.refused)
    }

    // MARK: Internals

    static func rev(_ draft: Draft) -> UInt64 {
        ProtocolCounter.value(draft.rev) ?? 0
    }

    /// Follows botd's Draft when that loses nothing; otherwise keeps both versions.
    private mutating func reconcile() {
        guard let server, Self.rev(server) > base else { return }
        guard saving == nil, unsettledSend == nil else { return }
        if text == server.text {
            adopt(server)
        } else if text == savedText, conflict == nil, notice == nil {
            replaceText(server.text, remotely: true)
            adopt(server)
        } else if conflict.map({ Self.rev($0) < Self.rev(server) }) ?? true {
            conflict = server
        }
    }

    private mutating func adopt(_ draft: Draft) {
        base = Self.rev(draft)
        savedText = draft.text
        conflict = nil
    }

    private mutating func settleConflictIfConverged() {
        if let conflict, text == conflict.text { adopt(conflict) }
    }

    /// botd said the Draft is at `current`, past what this device's text is based on.
    /// Never follows it silently: the refused text is what the person meant to keep.
    private mutating func meet(_ current: Draft) {
        if server.map({ Self.rev($0) <= Self.rev(current) }) ?? true { server = current }
        let newest = server ?? current
        if text == newest.text {
            adopt(newest)
        } else {
            conflict = newest
        }
    }

    private mutating func replaceText(_ newText: String, remotely: Bool) {
        adoptedRemotely = remotely
        guard newText != text else { return }
        text = newText
        textEpoch += 1
    }

    private mutating func setPhase(_ phase: SendIntent.Phase, of commandID: String) {
        guard let index = sends.firstIndex(where: { $0.commandID == commandID && !$0.isAccepted }) else { return }
        sends[index].phase = phase
    }

    private mutating func withdraw(_ commandID: String) -> SendIntent? {
        guard let index = sends.firstIndex(where: { $0.commandID == commandID && !$0.isAccepted }) else { return nil }
        return sends.remove(at: index)
    }

    /// Puts an unsent message's text back, ahead of anything typed since.
    private mutating func restore(_ intent: SendIntent) {
        let restored = text.isEmpty ? intent.text : intent.text + "\n" + text
        replaceText(restored, remotely: false)
    }
}

/// One partition's composers and pending reads: what this device holds that botd doesn't yet.
/// Stored apart from the mirror, since a fresh snapshot rebuilds the mirror but can't bring
/// these back.
public struct Outbox: Hashable, Sendable, Codable {
    public let partition: Partition
    public internal(set) var composers: [String: ThreadComposer]
    public internal(set) var reads: [String: PendingRead]

    public init(partition: Partition) {
        self.partition = partition
        composers = [:]
        reads = [:]
    }

    /// What's worth keeping: composers with something botd doesn't hold, and pending reads.
    public var stored: Outbox {
        var copy = self
        copy.composers = composers.filter { !$0.value.isClean }
        return copy
    }

    public var isEmpty: Bool { composers.isEmpty && reads.isEmpty }

    /// Runs `body` on the thread's composer, starting one from `server` if there is none.
    public mutating func withComposer<T>(
        _ threadID: String, server: Draft?, _ body: (inout ThreadComposer) throws -> T
    ) rethrows -> T {
        var composer = composers[threadID] ?? ThreadComposer(threadID: threadID, server: server)
        defer { composers[threadID] = composer }
        return try body(&composer)
    }

    /// Runs `body` on the thread's composer if there is one.
    @discardableResult
    public mutating func withExisting<T>(_ threadID: String, _ body: (inout ThreadComposer) throws -> T) rethrows -> T? {
        guard var composer = composers[threadID] else { return nil }
        defer { composers[threadID] = composer }
        return try body(&composer)
    }

    /// Queues a read through `seq` unless the marker (or a queued read) already covers it.
    /// Returns the read to perform.
    @discardableResult
    public mutating func queueRead(
        threadID: String, messageID: String, seq: UInt64, marker: UInt64?, id: String
    ) -> PendingRead? {
        if let marker, marker >= seq { return nil }
        if let queued = reads[threadID], queued.seq >= seq { return nil }
        let read = PendingRead(commandID: id, threadID: threadID, messageID: messageID, seq: seq)
        reads[threadID] = read
        return read
    }

    /// botd committed the read (or found it covered already). Kept until the marker shows it.
    public mutating func readCommitted(_ commandID: String) {
        for (threadID, read) in reads where read.commandID == commandID {
            reads[threadID]?.committed = true
        }
    }

    /// botd refused the read: forget it unless a newer one replaced it.
    public mutating func dropRead(_ commandID: String) {
        reads = reads.filter { $0.value.commandID != commandID }
    }

    /// The reads still to send.
    public var unsentReads: [PendingRead] {
        reads.values.filter { !$0.committed }
    }

    /// Brings every composer up to date with the mirror: newer Drafts, landed messages, and
    /// reads the marker already covers.
    public mutating func reconcile(with mirror: SessionMirror) {
        for threadID in Array(composers.keys) {
            composers[threadID]?.observe(mirror.drafts[threadID])
            let landed = Set((mirror.messages[threadID] ?? []).map(\.id))
            composers[threadID]?.prune(landed: landed)
        }
        reads = reads.filter { threadID, read in
            guard let marker = mirror.readMarkers[threadID], let seq = ProtocolCounter.value(marker.seq) else {
                return true
            }
            return seq < read.seq
        }
    }
}
