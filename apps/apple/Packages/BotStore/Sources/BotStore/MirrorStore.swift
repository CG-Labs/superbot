import BotAPI
import Foundation

/// Every partition's Session Mirror, in memory and on disk. Each commit writes the projection
/// and its cursor as one record before memory and windows see it, so what a window shows was
/// always committed together. Deltas only touch memory: after a relaunch a preview is as of the
/// last commit, and the stream's catch-up resend (or a refetch) tops it up.
///
/// Writers hold a ``Lease``. Purging a partition (sign-out, Account switch) revokes its leases,
/// so a snapshot or commit still on its way when the user signed out can never write the old
/// Account's data back.
public actor MirrorStore {
    /// A writer's claim on one partition, revoked when the partition is purged.
    public struct Lease: Hashable, Sendable {
        public let partition: Partition
        fileprivate let generation: UInt64
    }

    private struct Record: Codable {
        static let format = 1
        let format: Int
        let mirror: SessionMirror
    }

    private let persistence: any MirrorPersistence
    private var mirrors: [Partition: SessionMirror] = [:]
    /// Partitions whose record was read (or found missing) since launch or the last purge.
    private var loaded: Set<Partition> = []
    private var stale: Set<Partition> = []
    private var generations: [Partition: UInt64] = [:]
    /// Purges whose records are still on disk. Until each is deleted, nothing it covers is read
    /// back, so a signed-out Account's conversations can't return.
    private var unremoved: [MirrorScope] = []
    /// Partitions rebuilt from a fresh snapshot since an unremoved purge covered them: their
    /// record is the new Account's, not the purged one.
    private var replaced: Set<Partition> = []
    /// Rebuilt partitions whose record a purge retry deleted and couldn't write back. Until each
    /// is written, its mirror lives only in memory, so the retries go on.
    private var unwritten: Set<Partition> = []
    private var watchers: [Partition: [UUID: AsyncStream<SessionMirror?>.Continuation]] = [:]

    public init(persistence: any MirrorPersistence) {
        self.persistence = persistence
    }

    // MARK: Leases

    public func lease(_ partition: Partition) -> Lease {
        let generation = generations[partition] ?? 0
        generations[partition] = generation
        return Lease(partition: partition, generation: generation)
    }

    /// A lease that revokes every earlier one on the partition, for the one writer that owns it,
    /// so a stopped writer finishing late can't overwrite what its replacement wrote.
    public func takeOver(_ partition: Partition) -> Lease {
        let generation = (generations[partition] ?? 0) + 1
        generations[partition] = generation
        return Lease(partition: partition, generation: generation)
    }

    /// Whether the lease survived every purge and takeover since it was taken.
    public func isValid(_ lease: Lease) -> Bool {
        generations[lease.partition] == lease.generation
    }

    // MARK: Reading

    /// The partition's mirror, read from disk the first time. A record that can't be read or
    /// belongs to another partition is deleted and treated as missing, so the next connect
    /// rebuilds from a snapshot.
    public func mirror(for partition: Partition) -> SessionMirror? {
        load(partition)
        return mirrors[partition]
    }

    /// Whether the mirror is known to have missed something and must be rebuilt before it
    /// resumes.
    public func isStale(_ partition: Partition) -> Bool {
        stale.contains(partition)
    }

    /// The mirror now and after each change, `nil` while none is held. Only the newest value is
    /// buffered: a window renders the latest state, not every step to it.
    public func updates(for partition: Partition) -> AsyncStream<SessionMirror?> {
        load(partition)
        let id = UUID()
        let (stream, continuation) = AsyncStream<SessionMirror?>.makeStream(bufferingPolicy: .bufferingNewest(1))
        continuation.yield(mirrors[partition])
        watchers[partition, default: [:]][id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { await self?.unwatch(partition, id) }
        }
        return stream
    }

    // MARK: Writing

    /// Replaces the partition's mirror with one built from a fresh snapshot.
    @discardableResult
    public func rebuild(_ lease: Lease, from snapshot: Snapshot, serverID: String? = nil) throws(MirrorError) -> SessionMirror {
        try check(lease)
        let mirror = try SessionMirror(snapshot: snapshot, partition: lease.partition, serverID: serverID)
        try persist(mirror)
        loaded.insert(lease.partition)
        stale.remove(lease.partition)
        if isBlocked(lease.partition) { replaced.insert(lease.partition) }
        publish(mirror, for: lease.partition)
        return mirror
    }

    /// Applies one commit. The new projection and cursor reach disk as one record before memory
    /// changes; if the write fails, both stay as they were.
    public func apply(commit envelope: Envelope, cursor: String, _ lease: Lease) throws(MirrorError) -> CommitOutcome {
        var next = try held(lease)
        let outcome = try next.apply(commit: envelope, cursor: cursor)
        guard case .applied = outcome else { return outcome }
        try persist(next)
        publish(next, for: lease.partition)
        return outcome
    }

    /// Applies one provisional delta, in memory only.
    public func apply(delta: ReplyDelta, _ lease: Lease) throws(MirrorError) -> DeltaOutcome {
        var next = try held(lease)
        let outcome = next.apply(delta: delta)
        if next != mirrors[lease.partition] { publish(next, for: lease.partition) }
        return outcome
    }

    /// Repairs a streaming preview from a refetch, in memory only.
    @discardableResult
    public func repair(with reply: ReplyState, _ lease: Lease) throws(MirrorError) -> Bool {
        var next = try held(lease)
        guard next.repair(with: reply) else { return false }
        publish(next, for: lease.partition)
        return true
    }

    /// Merges an older history page and keeps it.
    @discardableResult
    public func merge(page: HistoryPage, token: String, _ lease: Lease) throws(MirrorError) -> Bool {
        var next = try held(lease)
        guard try next.merge(page: page, token: token) else { return false }
        try persist(next)
        publish(next, for: lease.partition)
        return true
    }

    /// Marks the mirror as having missed something: the next connect takes a fresh snapshot
    /// instead of resuming. Kept in memory only, since the stored cursor still matches the
    /// stored projection and botd refuses a cursor it can't serve.
    public func invalidate(_ lease: Lease) throws(MirrorError) {
        try check(lease)
        stale.insert(lease.partition)
    }

    /// Deletes every mirror the scope covers, in memory and on disk, and revokes their leases.
    /// Windows watching them see `nil`. If the records can't be deleted, nothing the scope
    /// covers is read back until ``retryPurges()`` deletes them or a fresh snapshot replaces
    /// one.
    public func purge(_ scope: MirrorScope) throws(MirrorError) {
        for partition in generations.keys where scope.covers(partition) {
            generations[partition, default: 0] += 1
        }
        let dropped = Set(mirrors.keys.filter(scope.covers)).union(watchers.keys.filter(scope.covers))
        mirrors = mirrors.filter { !scope.covers($0.key) }
        loaded = loaded.filter { !scope.covers($0) }
        stale = stale.filter { !scope.covers($0) }
        replaced = replaced.filter { !scope.covers($0) }
        unwritten = unwritten.filter { !scope.covers($0) }
        unremoved.append(scope)
        for partition in dropped { notify(partition, nil) }
        try retryPurges()
    }

    /// Whether a purge isn't finished: its records are still on disk, or a partition rebuilt
    /// since lost its record to the purge and hasn't been written back.
    public var hasUnremovedPurges: Bool { !unremoved.isEmpty || !unwritten.isEmpty }

    /// Deletes the records of every purge that couldn't delete them. A partition rebuilt since
    /// keeps its new record: it is written back, and kept for the next retry if that fails.
    public func retryPurges() throws(MirrorError) {
        var failure: (any Error)?
        for scope in unremoved {
            do {
                try persistence.remove(scope)
            } catch {
                failure = failure ?? error
                continue
            }
            unremoved.removeAll { $0 == scope }
            for partition in replaced where scope.covers(partition) {
                unwritten.insert(partition)
                if !unremoved.contains(where: { $0.covers(partition) }) { replaced.remove(partition) }
            }
        }
        for partition in unwritten {
            guard let mirror = mirrors[partition] else {
                unwritten.remove(partition)
                continue
            }
            do { try persist(mirror) } catch { failure = failure ?? error }
        }
        if let failure { throw .persistence("couldn't finish purging stored mirrors: \(failure)") }
    }

    // MARK: Internals

    private func check(_ lease: Lease) throws(MirrorError) {
        guard isValid(lease) else { throw .purged }
    }

    private func held(_ lease: Lease) throws(MirrorError) -> SessionMirror {
        try check(lease)
        load(lease.partition)
        guard let mirror = mirrors[lease.partition] else { throw .notLoaded }
        return mirror
    }

    private func isBlocked(_ partition: Partition) -> Bool {
        !replaced.contains(partition) && unremoved.contains { $0.covers(partition) }
    }

    private func load(_ partition: Partition) {
        guard !loaded.contains(partition), !isBlocked(partition) else { return }
        loaded.insert(partition)
        let data: Data?
        do {
            data = try persistence.read(partition)
        } catch {
            return
        }
        guard let data else { return }
        guard let record = try? JSONDecoder().decode(Record.self, from: data),
            record.format == Record.format, record.mirror.partition == partition
        else {
            try? persistence.remove(.partition(partition))
            return
        }
        mirrors[partition] = record.mirror
    }

    private func persist(_ mirror: SessionMirror) throws(MirrorError) {
        do {
            let data = try JSONEncoder().encode(Record(format: Record.format, mirror: mirror))
            try persistence.write(data, for: mirror.partition)
        } catch {
            throw .persistence("couldn't store the mirror: \(error)")
        }
        unwritten.remove(mirror.partition)
    }

    private func publish(_ mirror: SessionMirror, for partition: Partition) {
        mirrors[partition] = mirror
        notify(partition, mirror)
    }

    private func notify(_ partition: Partition, _ mirror: SessionMirror?) {
        for continuation in watchers[partition, default: [:]].values {
            continuation.yield(mirror)
        }
    }

    private func unwatch(_ partition: Partition, _ id: UUID) {
        watchers[partition]?[id] = nil
        if watchers[partition]?.isEmpty == true { watchers[partition] = nil }
    }
}
