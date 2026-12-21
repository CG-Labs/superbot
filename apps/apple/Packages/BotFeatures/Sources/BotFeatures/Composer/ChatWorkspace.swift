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
    private var engineChanges: [Partition: Int] = [:]

    private struct ComposerKey: Hashable {
        let partition: Partition
        let threadID: String
    }

    @ObservationIgnored private var followers: [Partition: [Task<Void, Never>]] = [:]
    @ObservationIgnored private var windows: [UUID: Partition] = [:]
    @ObservationIgnored private var composers: [ComposerKey: ComposerModel] = [:]
    @ObservationIgnored private var requests: [UUID: (id: Int, partition: Partition?, task: Task<Void, Never>)] = [:]
    @ObservationIgnored private var requestCount = 0

    public init(hub: MirrorHub, connections: ConnectionBoard) {
        self.hub = hub
        self.connections = connections
    }

    // MARK: Windows

    /// Shows `partition` in `window`, or nothing.
    public func show(_ partition: Partition?, in window: UUID) async {
        await request(partition, in: window)
    }

    /// The window closed: it stops showing anything, and its partition stops syncing once no
    /// window shows it. What's unsynced stays stored.
    public func close(_ window: UUID) async {
        await request(nil, in: window)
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

    /// Changes whenever the partition's engine starts or stops. A composer is tied to the
    /// engine it was made from, so a view holding one asks for it again when this changes.
    public func engineGeneration(on partition: Partition) -> Int {
        engineChanges[partition, default: 0]
    }

    /// The thread's composer, shared by every window showing it. `nil` while no window shows
    /// the partition. With no engine yet, a window still switching to it is waited for: its
    /// cached threads can show, and a thread open, before the switch attaches.
    public func composer(for threadID: String, on partition: Partition) async -> ComposerModel? {
        var engine = await hub.composer(for: partition)
        if engine == nil {
            for pending in requests.values.filter({ $0.partition == partition }).map(\.task) {
                await pending.value
            }
            engine = await hub.composer(for: partition)
        }
        guard let engine else { return nil }
        let key = ComposerKey(partition: partition, threadID: threadID)
        if let model = composers[key], model.engine === engine { return model }
        composers[key]?.stop()
        let model = ComposerModel(partition: partition, threadID: threadID, engine: engine)
        composers[key] = model
        await model.start()
        return model
    }

    /// The thread's newest committed message, which a window showing it reads through. Watch
    /// this, not the transcript's length: a reply's message lands in the same commit that
    /// closes its preview, so the length stays the same.
    public func newestMessage(in threadID: String, on partition: Partition) -> Message? {
        mirrors[partition]?.messages[threadID]?.last
    }

    /// The person is looking at the thread: reads through its newest committed message. botd
    /// only ever moves the marker forward, so a window behind another can't undo its read.
    public func markRead(_ threadID: String, on partition: Partition) async {
        guard let engine = await hub.composer(for: partition),
            let newest = newestMessage(in: threadID, on: partition),
            let seq = ProtocolCounter.value(newest.seq)
        else { return }
        await engine.markRead(threadID, messageID: newest.id, seq: seq)
    }

    /// The scene showing the thread changed phase. Active, it reads. Inactive or in the
    /// background, it saves the thread's Draft now: backgrounding doesn't make the view
    /// disappear, and the app may be suspended before the debounce ends.
    public func sceneChanged(_ threadID: String, on partition: Partition, isActive: Bool) async {
        if isActive {
            await markRead(threadID, on: partition)
        } else {
            await composers[ComposerKey(partition: partition, threadID: threadID)]?.flush()
        }
    }

    // MARK: Internals

    /// A window's requests run one at a time, in order, and one that a newer request replaced
    /// stops at its next step. SwiftUI cancelling the task that asked doesn't stop a request,
    /// so without this one that waited on a save could finish after a newer one and attach
    /// the window to a partition it no longer selects.
    private func request(_ partition: Partition?, in window: UUID) async {
        requestCount += 1
        let id = requestCount
        let previous = requests[window]?.task
        let task = Task { [weak self] in
            await previous?.value
            guard let self, self.isLatest(id, in: window) else { return }
            await self.switchTo(partition, in: window, request: id)
        }
        requests[window] = (id, partition, task)
        await task.value
        if isLatest(id, in: window) { requests[window] = nil }
    }

    private func isLatest(_ request: Int, in window: UUID) -> Bool {
        requests[window]?.id == request
    }

    private func switchTo(_ partition: Partition?, in window: UUID, request: Int) async {
        let previous = windows[window]
        guard previous != partition else { return }
        if let previous { await flush(previous) }
        guard isLatest(request, in: window) else { return }
        if let partition {
            windows[window] = partition
            // Attaching moves the window off `previous`, whose engine stops if no window is left.
            let sync = await hub.attach(window, to: partition)
            if let previous { forgetIfHidden(previous) }
            await follow(partition, sync: sync)
        } else if let previous {
            windows[window] = nil
            await hub.detach(window)
            forgetIfHidden(previous)
        }
    }

    private func flush(_ partition: Partition) async {
        for model in composers.values where model.partition == partition { await model.flush() }
    }

    /// No window shows the partition, so the hub dropped its engine: stop following it, so the
    /// next window to show it follows the new engine. Its cached mirror goes too: without a
    /// follower, a sign-out's purge couldn't clear it.
    private func forgetIfHidden(_ partition: Partition) {
        guard !windows.values.contains(partition) else { return }
        for task in followers.removeValue(forKey: partition) ?? [] { task.cancel() }
        mirrors[partition] = nil
        engineChanges[partition, default: 0] += 1
        for (key, model) in composers where key.partition == partition {
            model.stop()
            composers[key] = nil
        }
    }

    private func follow(_ partition: Partition, sync: MirrorSync) async {
        guard followers[partition] == nil else { return }
        engineChanges[partition, default: 0] += 1
        let mirrorUpdates = await hub.store.updates(for: partition)
        let phases = await sync.phases()
        followers[partition] = [
            Task { [weak self] in
                for await mirror in mirrorUpdates {
                    guard !Task.isCancelled else { return }
                    self?.mirrors[partition] = mirror
                }
            },
            Task { [weak self] in
                for await phase in phases { self?.connections.show(phase, for: partition) }
            },
        ]
    }
}
