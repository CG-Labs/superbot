import BotAPI
import Foundation

/// Every partition's ``Outbox``: Draft edits, sends and reads this device holds that botd
/// doesn't yet. Each change is written before windows see it, so an edit survives going
/// offline, a lock, a crash or a relaunch. Purging a partition (sign-out, Account switch)
/// deletes its outbox and revokes its leases, so unsynced text never outlives the session that
/// wrote it.
public actor OutboxStore {
    /// A writer's claim on one partition, revoked when the partition is purged.
    public struct Lease: Hashable, Sendable {
        public let partition: Partition
        fileprivate let generation: UInt64
    }

    private struct Record: Codable {
        static let format = 1
        let format: Int
        let outbox: Outbox
    }

    private let persistence: any MirrorPersistence
    private let journal: any PurgeJournal
    private var outboxes: [Partition: Outbox] = [:]
    private var loaded: Set<Partition> = []
    private var generations: [Partition: UInt64] = [:]
    /// Purges whose records are still on disk, kept in the journal across launches. Nothing
    /// they cover is read back until each is deleted, so a signed-out Account's unsent text
    /// can't return.
    private var unremoved: [MirrorScope] = []
    private var journalRead = false
    private var watchers: [Partition: [UUID: AsyncStream<Outbox>.Continuation]] = [:]

    public init(persistence: any MirrorPersistence, journal: any PurgeJournal = InMemoryPurgeJournal()) {
        self.persistence = persistence
        self.journal = journal
    }

    // MARK: Leases

    /// A lease that revokes every earlier one on the partition, for the one writer that owns it.
    public func takeOver(_ partition: Partition) -> Lease {
        let generation = (generations[partition] ?? 0) + 1
        generations[partition] = generation
        return Lease(partition: partition, generation: generation)
    }

    public func isValid(_ lease: Lease) -> Bool {
        generations[lease.partition] == lease.generation
    }

    // MARK: Reading

    /// The partition's outbox, read from disk the first time; empty when there is none, or
    /// while it can't be read.
    public func outbox(for partition: Partition) -> Outbox {
        try? load(partition)
        return outboxes[partition] ?? Outbox(partition: partition)
    }

    /// The outbox now and after each change. Only the newest value is buffered.
    public func updates(for partition: Partition) -> AsyncStream<Outbox> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<Outbox>.makeStream(bufferingPolicy: .bufferingNewest(1))
        continuation.yield(outbox(for: partition))
        watchers[partition, default: [:]][id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { await self?.unwatch(partition, id) }
        }
        return stream
    }

    // MARK: Writing

    /// Changes the outbox. What's worth keeping reaches disk before memory and windows change;
    /// if the write fails, nothing changes. While the stored outbox can't be read, or an
    /// earlier purge of it isn't finished, nothing is written: a record this device couldn't
    /// read is never replaced, and a new session's record is never one an old purge deletes.
    @discardableResult
    public func update<T: Sendable>(
        _ lease: Lease, _ body: @Sendable (inout Outbox) -> T
    ) throws(MirrorError) -> T {
        guard isValid(lease) else { throw .purged }
        try load(lease.partition)
        guard !isBlocked(lease.partition) else {
            throw .persistence("an earlier sign-out's drafts aren't deleted yet")
        }
        let current = outboxes[lease.partition] ?? Outbox(partition: lease.partition)
        var next = current
        let result = body(&next)
        guard next != current else { return result }
        if next.stored != current.stored { try persist(next.stored) }
        loaded.insert(lease.partition)
        outboxes[lease.partition] = next
        for continuation in watchers[lease.partition, default: [:]].values {
            continuation.yield(next)
        }
        return result
    }

    /// Deletes every outbox the scope covers, in memory and on disk, and revokes their leases.
    /// Windows watching them see an empty outbox. The purge is journaled before anything is
    /// deleted, so one that can't finish still hides the records after a relaunch.
    public func purge(_ scope: MirrorScope) throws(MirrorError) {
        for partition in generations.keys where scope.covers(partition) {
            generations[partition, default: 0] += 1
        }
        let dropped = Set(outboxes.keys.filter(scope.covers)).union(watchers.keys.filter(scope.covers))
        outboxes = outboxes.filter { !scope.covers($0.key) }
        loaded = loaded.filter { !scope.covers($0) }
        if !unremoved.contains(scope) { unremoved.append(scope) }
        for partition in dropped {
            for continuation in watchers[partition, default: [:]].values {
                continuation.yield(Outbox(partition: partition))
            }
        }
        var failure: MirrorError?
        do { try writeJournal() } catch { failure = error }
        do { try retryPurges() } catch { failure = failure ?? error }
        if let failure { throw failure }
    }

    /// Whether a purge's records are still on disk.
    public var hasUnremovedPurges: Bool { !unremoved.isEmpty }

    /// Deletes the records of every purge that couldn't delete them.
    public func retryPurges() throws(MirrorError) {
        var failure: MirrorError?
        do { try readJournal() } catch { failure = error }
        var remaining = unremoved
        for scope in unremoved {
            do {
                try persistence.remove(scope)
            } catch {
                failure = failure ?? .persistence("couldn't finish purging stored drafts: \(error)")
                continue
            }
            remaining.removeAll { $0 == scope }
        }
        // A purge stays in force until the journal without it is stored: a stale journal would
        // delete the next session's drafts after a relaunch. Without the journal read, which
        // purges it holds is unknown, so it isn't rewritten.
        if remaining != unremoved, journalRead {
            do {
                try writeJournal(remaining)
                unremoved = remaining
            } catch {
                failure = failure ?? error
            }
        }
        if let failure { throw failure }
    }

    // MARK: Internals

    /// Reads the partition's record the first time. Throws, and reads again next time, when
    /// the record or the journal can't be read.
    private func load(_ partition: Partition) throws(MirrorError) {
        guard !loaded.contains(partition), outboxes[partition] == nil else { return }
        try readJournal()
        if isBlocked(partition) { try? retryPurges() }
        guard !isBlocked(partition) else { return }
        let data: Data?
        do {
            data = try persistence.read(partition)
        } catch {
            throw .persistence("couldn't read the stored drafts: \(error)")
        }
        guard let data else {
            loaded.insert(partition)
            return
        }
        // Unlike the mirror, unsynced drafts and their command IDs can't be fetched again, so a
        // record this build can't decode (damaged, or written by a newer one) is kept, and
        // nothing replaces it. Signing out of the Account deletes it.
        guard let record = try? JSONDecoder().decode(Record.self, from: data),
            record.format == Record.format, record.outbox.partition == partition
        else {
            throw .persistence("couldn't decode the stored drafts")
        }
        loaded.insert(partition)
        outboxes[partition] = record.outbox
    }

    private func isBlocked(_ partition: Partition) -> Bool {
        unremoved.contains { $0.covers(partition) }
    }

    /// Adds the purges an earlier launch couldn't finish. Until the journal is read, nothing
    /// is read or written.
    private func readJournal() throws(MirrorError) {
        guard !journalRead else { return }
        let data: Data?
        do {
            data = try journal.read()
        } catch {
            throw .persistence("couldn't read the unfinished purges: \(error)")
        }
        if let data {
            // Unreadable: some purge didn't finish and which one is lost, so all of them.
            let scopes = (try? JSONDecoder().decode([MirrorScope].self, from: data)) ?? [.everything]
            for scope in scopes where !unremoved.contains(scope) { unremoved.append(scope) }
        }
        journalRead = true
    }

    private func writeJournal(_ scopes: [MirrorScope]? = nil) throws(MirrorError) {
        try readJournal()
        let scopes = scopes ?? unremoved
        do {
            try journal.write(scopes.isEmpty ? nil : JSONEncoder().encode(scopes))
        } catch {
            throw .persistence("couldn't remember the unfinished purge: \(error)")
        }
    }

    private func persist(_ outbox: Outbox) throws(MirrorError) {
        do {
            if outbox.isEmpty {
                try persistence.remove(.partition(outbox.partition))
            } else {
                try persistence.write(
                    try JSONEncoder().encode(Record(format: Record.format, outbox: outbox)), for: outbox.partition)
            }
        } catch {
            throw .persistence("couldn't store the drafts: \(error)")
        }
    }

    private func unwatch(_ partition: Partition, _ id: UUID) {
        watchers[partition]?[id] = nil
        if watchers[partition]?.isEmpty == true { watchers[partition] = nil }
    }
}
