import BotAPI
import BotStore
import BotSync
import Foundation
import Observation

/// One thread as a list shows it.
public struct ThreadSummary: Identifiable, Equatable, Sendable {
    public let id: String
    public let title: String
    public let botName: String?
    /// botd's count, never the client's.
    public let unread: Int
    public let lastMessage: String?
}

/// The app's chats as every window sees them: each window attaches to the partition it shows,
/// mirrors and connection phases are published for SwiftUI, and composers are shared, so two
/// Mac or iPad windows on one thread edit one Draft.
@MainActor @Observable
public final class ChatWorkspace {
    public let hub: MirrorHub
    public let connections: ConnectionBoard
    public private(set) var mirrors: [Partition: SessionMirror] = [:]

    private struct ComposerKey: Hashable {
        let partition: Partition
        let threadID: String
    }

    @ObservationIgnored private var followers: [Partition: [Task<Void, Never>]] = [:]
    @ObservationIgnored private var windows: [UUID: Partition] = [:]
    @ObservationIgnored private var composers: [ComposerKey: ComposerModel] = [:]

    public init(hub: MirrorHub, connections: ConnectionBoard) {
        self.hub = hub
        self.connections = connections
    }

    // MARK: Windows

    /// Shows `partition` in `window`, or nothing.
    public func show(_ partition: Partition?, in window: UUID) async {
        guard windows[window] != partition else { return }
        guard let partition else { return await close(window) }
        windows[window] = partition
        let sync = await hub.attach(window, to: partition)
        await follow(partition, sync: sync)
    }

    /// The window closed: it stops showing anything, and its partition stops syncing once no
    /// window shows it. What's unsynced stays stored.
    public func close(_ window: UUID) async {
        guard let partition = windows.removeValue(forKey: window) else { return }
        for model in composers.values where model.partition == partition { await model.flush() }
        await hub.detach(window)
        guard !windows.values.contains(partition) else { return }
        for task in followers.removeValue(forKey: partition) ?? [] { task.cancel() }
        for (key, model) in composers where key.partition == partition {
            model.stop()
            composers[key] = nil
        }
    }

    // MARK: Reading

    public func allowsActions(on partition: Partition) -> Bool {
        if case .live = connections.phase(for: partition) { return true }
        return false
    }

    /// The partition's threads, newest first.
    public func threads(on partition: Partition) -> [ThreadSummary] {
        guard let mirror = mirrors[partition] else { return [] }
        let names = Dictionary(mirror.bots.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        let counts = Dictionary(mirror.unread.threads.map { ($0.threadId, $0.count) }, uniquingKeysWith: max)
        return mirror.threads.values.sorted { lhs, rhs in
            let left = mirror.messages[lhs.id]?.last.flatMap { ProtocolCounter.value($0.seq) } ?? 0
            let right = mirror.messages[rhs.id]?.last.flatMap { ProtocolCounter.value($0.seq) } ?? 0
            return left == right ? lhs.id < rhs.id : left > right
        }.map { thread in
            ThreadSummary(
                id: thread.id, title: thread.title, botName: names[thread.botId], unread: counts[thread.id] ?? 0,
                lastMessage: mirror.messages[thread.id]?.last?.text)
        }
    }

    public func transcript(of threadID: String, on partition: Partition) -> [TranscriptItem] {
        mirrors[partition]?.transcript(of: threadID) ?? []
    }

    // MARK: Composing

    /// The thread's composer, shared by every window showing it. `nil` while no window shows
    /// the partition.
    public func composer(for threadID: String, on partition: Partition) async -> ComposerModel? {
        guard let engine = await hub.composer(for: partition) else { return nil }
        let key = ComposerKey(partition: partition, threadID: threadID)
        if let model = composers[key], model.engine === engine { return model }
        composers[key]?.stop()
        let model = ComposerModel(partition: partition, threadID: threadID, engine: engine)
        composers[key] = model
        await model.start()
        return model
    }

    /// The person is looking at the thread: reads through its newest committed message. botd
    /// only ever moves the marker forward, so a window behind another can't undo its read.
    public func markRead(_ threadID: String, on partition: Partition) async {
        guard let engine = await hub.composer(for: partition),
            let newest = mirrors[partition]?.messages[threadID]?.last,
            let seq = ProtocolCounter.value(newest.seq)
        else { return }
        await engine.markRead(threadID, messageID: newest.id, seq: seq)
    }

    // MARK: Internals

    private func follow(_ partition: Partition, sync: MirrorSync) async {
        guard followers[partition] == nil else { return }
        let mirrorUpdates = await hub.store.updates(for: partition)
        let phases = await sync.phases()
        followers[partition] = [
            Task { [weak self] in
                for await mirror in mirrorUpdates { self?.mirrors[partition] = mirror }
            },
            Task { [weak self] in
                for await phase in phases { self?.connections.show(phase, for: partition) }
            },
        ]
    }
}
