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
    private var outboxes: [Partition: Outbox] = [:]
    private var loaded: Set<Partition> = []
    private var generations: [Partition: UInt64] = [:]
    /// Purges whose records are still on disk. Nothing they cover is read back until each is
    /// deleted, so a signed-out Account's unsent text can't return.
    private var unremoved: [MirrorScope] = []
    private var watchers: [Partition: [UUID: AsyncStream<Outbox>.Continuation]] = [:]

    public init(persistence: any MirrorPersistence) {
        self.persistence = persistence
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

    /// The partition's outbox, read from disk the first time; empty when there is none.
    public func outbox(for partition: Partition) -> Outbox {
        load(partition)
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
    /// if the write fails, nothing changes.
    @discardableResult
    public func update<T: Sendable>(
        _ lease: Lease, _ body: @Sendable (inout Outbox) -> T
    ) throws(MirrorError) -> T {
        guard isValid(lease) else { throw .purged }
        let current = outbox(for: lease.partition)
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
    /// Windows watching them see an empty outbox.
    public func purge(_ scope: MirrorScope) throws(MirrorError) {
        for partition in generations.keys where scope.covers(partition) {
            generations[partition, default: 0] += 1
        }
        let dropped = Set(outboxes.keys.filter(scope.covers)).union(watchers.keys.filter(scope.covers))
        outboxes = outboxes.filter { !scope.covers($0.key) }
        loaded = loaded.filter { !scope.covers($0) }
        unremoved.append(scope)
        for partition in dropped {
            for continuation in watchers[partition, default: [:]].values {
                continuation.yield(Outbox(partition: partition))
            }
        }
        try retryPurges()
    }

    public var hasUnremovedPurges: Bool { !unremoved.isEmpty }

    /// Deletes the records of every purge that couldn't delete them.
    public func retryPurges() throws(MirrorError) {
        var failure: (any Error)?
        for scope in unremoved {
            do {
                try persistence.remove(scope)
                unremoved.removeAll { $0 == scope }
            } catch {
                failure = failure ?? error
                continue
            }
            // Written since the purge, by the next session on the partition: put it back.
            for outbox in outboxes.values where scope.covers(outbox.partition) {
                do { try persist(outbox.stored) } catch { failure = failure ?? error }
            }
        }
        if let failure { throw .persistence("couldn't finish purging stored drafts: \(failure)") }
    }

    // MARK: Internals

    private func load(_ partition: Partition) {
        guard !loaded.contains(partition), outboxes[partition] == nil,
            !unremoved.contains(where: { $0.covers(partition) })
        else { return }
        loaded.insert(partition)
        guard let data = try? persistence.read(partition) else { return }
        guard let record = try? JSONDecoder().decode(Record.self, from: data),
            record.format == Record.format, record.outbox.partition == partition
        else {
            try? persistence.remove(.partition(partition))
            return
        }
        outboxes[partition] = record.outbox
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
