import BotAPI
import BotAuth
import BotStore
import BotSync
import Foundation
import Observation

/// One window's cards on one partition: what each shows and whether its buttons work, redrawn
/// whenever the mirror, this device's decisions, the stream or the lock changes. Every window
/// on the partition shares its ``ReviewDesk``, so they agree at once.
@MainActor @Observable
public final class ReviewModel {
    public let partition: Partition
    /// Open cards first, newest first, then closed ones.
    public private(set) var cards: [CardPresentation] = []
    /// Why the last decision from this window wasn't sent, until the next one.
    public private(set) var refusal: ReviewRefusal?

    private let desk: ReviewDesk
    private let now: @Sendable () -> Date
    private var mirror: SessionMirror?
    private var decisions: [String: ReviewDesk.Decision] = [:]
    private var phase: SyncPhase = .disconnected
    private var lock: LockState = .locked
    @ObservationIgnored private var tasks: [Task<Void, Never>] = []
    @ObservationIgnored private var expiry: Task<Void, Never>?

    public init(partition: Partition, desk: ReviewDesk, now: @escaping @Sendable () -> Date = { Date() }) {
        self.partition = partition
        self.desk = desk
        self.now = now
    }

    /// Follows the store, the partition's stream and the app lock until ``stop()``.
    public func follow(store: MirrorStore, sync: MirrorSync, lock manager: SessionManager) async {
        follow(
            mirrors: await store.updates(for: partition), phases: await sync.phases(),
            locks: await manager.lockStates())
    }

    public func follow(
        mirrors: AsyncStream<SessionMirror?>, phases: AsyncStream<SyncPhase>, locks: AsyncStream<LockState>
    ) {
        stop()
        let desk = desk
        tasks = [
            Task { [weak self] in
                for await mirror in mirrors { self?.update { $0.mirror = mirror } }
            },
            Task { [weak self] in
                for await phase in phases {
                    self?.update { $0.phase = phase }
                    if case .live = phase { await desk.confirmPending() }
                }
            },
            Task { [weak self] in
                for await lock in locks { self?.update { $0.lock = lock } }
            },
            Task { [weak self] in
                for await decisions in await desk.updates() { self?.update { $0.decisions = decisions } }
            },
        ]
    }

    public func stop() {
        for task in tasks { task.cancel() }
        tasks = []
        expiry?.cancel()
        expiry = nil
    }

    /// The card as it's drawn now.
    public func card(_ id: String) -> CardPresentation? {
        cards.first { $0.card.id == id }
    }

    /// Decides `card`, exactly as this window shows it.
    public func decide(_ optionID: String, on card: ReviewCard) async {
        refusal = nil
        do {
            try await desk.decide(optionID, on: card)
        } catch {
            refusal = error
        }
        decisions = await desk.current
        redraw()
    }

    /// Draws every card again, such as when one may have expired.
    public func redraw() {
        let now = now()
        let shown = (mirror?.cards.values).map(Array.init) ?? []
        cards = shown.map(ReviewCard.init)
            .sorted { lhs, rhs in
                if lhs.isOpen != rhs.isOpen { return lhs.isOpen }
                if lhs.createdAt != rhs.createdAt { return lhs.createdAt > rhs.createdAt }
                return lhs.id < rhs.id
            }
            .map { CardPresentation.present($0, decision: decisions[$0.id], phase: phase, lock: lock, now: now) }
        scheduleExpiry(after: now)
    }

    private func update(_ change: (ReviewModel) -> Void) {
        change(self)
        redraw()
    }

    /// Redraws when the next open card expires, so its buttons turn off on time.
    private func scheduleExpiry(after now: Date) {
        expiry?.cancel()
        let next = cards.lazy.map(\.card).filter { $0.isOpen && !$0.isExpired(at: now) }.map(\.expiresAt).min()
        guard let next else { return }
        let delay = Self.expiryDelay(from: now, until: next)
        expiry = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            self?.redraw()
        }
    }

    /// How long to wait for the next expiry: just past it, but never more than an hour, so a
    /// card that expires centuries ahead only means a redraw now and then.
    static func expiryDelay(from now: Date, until next: Date) -> Duration {
        let seconds = next.timeIntervalSince(now)
        guard seconds.isFinite else { return .seconds(3600) }
        return .milliseconds(1) + .seconds(min(max(0, seconds), 3600))
    }
}
