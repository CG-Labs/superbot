import BotAPI
import BotAuth
import BotStore
import Foundation

/// The app lock as review sees it. ``BotAuth/SessionManager`` is the real one.
public protocol SessionLock: Sendable {
    /// Which unlock this is; throws while locked. It changes every time the app locks.
    func currentUnlock() async throws(SignInError) -> Int
}

extension SessionManager: SessionLock {}

/// Why a decision wasn't even sent. Nothing reached botd and nothing is queued: once the
/// reason clears, the person decides again from what is shown then.
public enum ReviewRefusal: Error, Equatable, Sendable {
    /// The app is locked. Unlock, then review.
    case locked
    /// Not live: connecting, catching up, frozen or offline. Decisions are never queued.
    case offline
    /// The mirror holds no such card.
    case notShown
    /// The card changed since it was shown. Review the revision shown now.
    case changed
    /// The card is closed: decided, expired or cancelled.
    case closed
    /// Its time ran out.
    case expired
    /// This build can't decide it.
    case unsupported([ReviewBlock])
    /// The card has no such option.
    case unknownOption
    /// A decision on this card is already on its way.
    case inProgress
}

/// Why a decision that was started didn't land. Nothing was decided.
public enum ReviewFailure: Equatable, Sendable {
    /// The app locked during the review, so its challenge was discarded.
    case locked
    /// The connection failed, or went offline, before anything was decided.
    case offline
    /// botd refused the challenge (`challenge_invalid`): it expired or was already used.
    case challengeRejected
    /// The session ended. Sign in again.
    case signedOut
    /// The Protocol Versions differ (Q21).
    case updateRequired(UpdateRequired)
    /// This Account may not decide it.
    case forbidden(String)
    /// botd doesn't have the card for this Account.
    case gone
    /// botd refused it for a reason this build doesn't expect.
    case refused(String)

    /// Whether reviewing again could help.
    public var retryable: Bool {
        switch self {
        case .locked, .offline, .challengeRejected: true
        case .signedOut, .updateRequired, .forbidden, .gone, .refused: false
        }
    }
}

/// Q8 decisions on one partition's cards, shared by every window showing it (ADR 0389).
///
/// A decision is sent only from an unlocked device on a live stream, for a card exactly as the
/// window showed it: open, unexpired, reviewable by this build, at the revision and digest the
/// mirror holds. It asks botd for a fresh challenge for that revision, checks again that the app
/// didn't lock (even briefly), that the stream is still live and that the card hasn't moved, and
/// only then sends `card.decide` under a new command ID. Every answer is reconciled: a win waits
/// for the stream's `card.closed`; `already_resolved` shows who won at once; `stale_review`
/// waits for the new revision; a lost answer is looked up by command ID, again and again with
/// backoff until botd says, and never sent again.
public actor ReviewDesk {
    public typealias Connector = @Sendable () async throws -> BotClient
    /// Whether the partition's stream is live: open and caught up.
    public typealias Liveness = @Sendable () async -> Bool
    /// How long to wait before the next lookup of a lost answer, after `attempt` failed ones.
    public typealias Backoff = @Sendable (_ attempt: Int) -> Duration

    /// Where a decision on one card stands on this device. Each names the revision it was for.
    public enum Decision: Equatable, Sendable {
        /// Asking botd for a challenge.
        case challenging(option: String, rev: String)
        /// The decision is on its way.
        case deciding(option: String, rev: String, commandID: String)
        /// botd committed this device's decision; the stream's `card.closed` follows.
        case decided(option: String, rev: String, decisionID: String?)
        /// Another device, a timeout or botd closed it first (`already_resolved`).
        case superseded(Resolution, rev: String)
        /// The card changed since it was reviewed (`stale_review`): wait for this revision.
        case stale(rev: String, digest: String)
        /// The answer was lost after the decision went out. It is never sent again: botd is
        /// asked what happened to the command until it says.
        case unconfirmed(option: String, rev: String, commandID: String)
        /// Nothing was decided.
        case failed(ReviewFailure, rev: String)

        /// Whether the decision is still being sent or confirmed.
        public var isInFlight: Bool {
            switch self {
            case .challenging, .deciding, .unconfirmed: true
            case .decided, .superseded, .stale, .failed: false
            }
        }
    }

    public let partition: Partition
    private let store: MirrorStore
    private let lock: any SessionLock
    private let isLive: Liveness
    private let connector: Connector
    private let now: @Sendable () -> Date
    private let commandID: @Sendable () -> String
    private let backoff: Backoff
    private var decisions: [String: Decision] = [:]
    /// Cards a call is deciding right now, held from its first check so two windows tapping at
    /// once can't both pass the checks while the other is suspended.
    private var reviewing: Set<String> = []
    /// Bumped by ``forget()``: answers to calls started before it are dropped.
    private var epoch = 0
    /// The next lookup of each lost answer.
    private var lookups: [String: Task<Void, Never>] = [:]
    private var watchers: [UUID: AsyncStream<[String: Decision]>.Continuation] = [:]

    public init(
        partition: Partition,
        store: MirrorStore,
        lock: any SessionLock,
        isLive: @escaping Liveness,
        now: @escaping @Sendable () -> Date = { Date() },
        commandID: @escaping @Sendable () -> String = { "cmd_" + UUID().uuidString.lowercased() },
        backoff: @escaping Backoff = ReviewDesk.lookupBackoff,
        connector: @escaping Connector
    ) {
        self.partition = partition
        self.store = store
        self.lock = lock
        self.isLive = isLive
        self.now = now
        self.commandID = commandID
        self.backoff = backoff
        self.connector = connector
    }

    /// One second, doubling to at most 30 seconds between lookups.
    public static func lookupBackoff(_ attempt: Int) -> Duration {
        min(.seconds(1 << min(max(attempt, 0), 5)), .seconds(30))
    }

    /// Each card's decision on this device.
    public var current: [String: Decision] { decisions }

    /// The decisions now and after every change. Only the newest value is buffered.
    public func updates() -> AsyncStream<[String: Decision]> {
        let (stream, continuation) = AsyncStream<[String: Decision]>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let id = UUID()
        continuation.yield(decisions)
        watchers[id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { await self?.unwatch(id) }
        }
        return stream
    }

    // MARK: Deciding

    /// Decides `shown`, the card exactly as a window displayed it, with one of its options.
    /// Throws, having sent nothing, when the device is locked or offline, the card moved on, or
    /// this build can't decide it.
    @discardableResult
    public func decide(_ optionID: String, on shown: ReviewCard) async throws(ReviewRefusal) -> Decision {
        guard reviewing.insert(shown.id).inserted else { throw .inProgress }
        defer { reviewing.remove(shown.id) }
        if let held = decisions[shown.id] {
            if held.isInFlight { throw .inProgress }
            switch held {
            case .decided, .superseded: throw .closed
            case .stale(let rev, _) where Self.value(rev) > Self.value(shown.rev): throw .changed
            default: break
            }
        }
        let epoch = epoch
        let unlock: Int
        do { unlock = try await lock.currentUnlock() } catch { throw .locked }
        guard await isLive() else { throw .offline }
        try await checkShown(optionID, shown)

        let id = shown.id
        let rev = shown.rev
        guard epoch == self.epoch else { return .failed(.signedOut, rev: rev) }
        set(id, .challenging(option: optionID, rev: rev))
        let client: BotClient
        do {
            client = try await connector()
        } catch let error as BotAPIError {
            return settle(id, .failed(Self.failure(error), rev: rev), epoch)
        } catch {
            return settle(id, .failed(.offline, rev: rev), epoch)
        }

        let challenge: Challenge
        do {
            let request = ChallengeRequest(protocolVersion: client.version.description, rev: rev, digest: shown.digest)
            switch try await client.challenge(card: id, request) {
            case .issued(let issued): challenge = issued
            case .rejected(.alreadyResolved(let resolved)): return settle(id, superseded(resolved), epoch)
            case .rejected(.staleReview(let stale)): return settle(id, self.stale(stale, shown: shown), epoch)
            }
        } catch {
            return settle(id, .failed(Self.failure(error), rev: rev), epoch)
        }
        guard challenge.cardId == id, challenge.rev == rev, challenge.digest == shown.digest else {
            return settle(id, .failed(.refused("botd issued a challenge for another review"), rev: rev), epoch)
        }

        // The challenge is used at once or dropped: any lock since the review started discards
        // it, and so does leaving the live stream or the card moving on. The lock is checked
        // after every other wait, so nothing can lock and unlock unseen before it's sent, and
        // wins over the others, since locking also stops the stream.
        let live = await isLive()
        let unchanged: Bool
        do {
            try await checkShown(optionID, shown)
            unchanged = true
        } catch {
            unchanged = false
        }
        guard (try? await lock.currentUnlock()) == unlock else { return settle(id, .failed(.locked, rev: rev), epoch) }
        guard live else { return settle(id, .failed(.offline, rev: rev), epoch) }
        guard unchanged else { return settle(id, await overtaken(shown), epoch) }
        guard epoch == self.epoch else { return .failed(.signedOut, rev: rev) }

        let command = commandID()
        set(id, .deciding(option: optionID, rev: rev, commandID: command))
        let decide = CardDecideCommand(
            protocolVersion: client.version.description, commandId: command, kind: .card_decide, cardId: id, rev: rev,
            digest: shown.digest, optionId: optionID, challenge: challenge.challenge)
        do {
            switch try await client.send(.card_decide(decide)) {
            case .committed(let receipt):
                return settle(
                    id, .decided(option: optionID, rev: receipt.entity?.rev ?? rev, decisionID: receipt.decisionId), epoch)
            case .pending:
                guard epoch == self.epoch else { return .unconfirmed(option: optionID, rev: rev, commandID: command) }
                set(id, .unconfirmed(option: optionID, rev: rev, commandID: command))
                return await confirm(id, client: client)
            case .rejected(let rejection):
                return settle(id, reconcile(rejection, shown: shown), epoch)
            }
        } catch {
            switch error {
            case .transport, .malformedResponse, .unexpectedStatus, .cancelled:
                guard epoch == self.epoch else { return .unconfirmed(option: optionID, rev: rev, commandID: command) }
                set(id, .unconfirmed(option: optionID, rev: rev, commandID: command))
                return await confirm(id, client: client)
            default:
                return settle(id, .failed(Self.failure(error), rev: rev), epoch)
            }
        }
    }

    /// Asks botd what happened to every decision whose answer was lost, such as once the
    /// stream is live again. Nothing is sent again.
    public func confirmPending() async {
        let pending = decisions.filter { if case .unconfirmed = $0.value { true } else { false } }
        guard !pending.isEmpty else { return }
        let client: BotClient
        do { client = try await connector() } catch { return }
        for id in pending.keys.sorted() { _ = await confirm(id, client: client) }
    }

    /// Forgets every decision, such as when the Account signs out. Answers still on their way
    /// are dropped when they arrive, and nothing more is looked up.
    public func forget() {
        epoch += 1
        for lookup in lookups.values { lookup.cancel() }
        lookups = [:]
        decisions = [:]
        publish()
    }

    // MARK: Checks

    /// The card must be exactly as shown: open, at the same revision and digest, reviewable by
    /// this build, unexpired, with the option.
    private func checkShown(_ optionID: String, _ shown: ReviewCard) async throws(ReviewRefusal) {
        guard let mirror = await store.mirror(for: partition) else { throw .notShown }
        guard let card = mirror.cards[shown.id] else {
            throw mirror.closedCards[shown.id] == nil ? .notShown : .closed
        }
        let held = ReviewCard(card)
        guard held.isOpen else { throw .closed }
        guard held.rev == shown.rev, held.digest == shown.digest else { throw .changed }
        guard held.isReviewable else { throw .unsupported(held.blocks) }
        guard !held.isExpired(at: now()) else { throw .expired }
        guard held.options.contains(where: { $0.id == optionID }) else { throw .unknownOption }
    }

    /// What became of a review whose card moved on while its challenge was on its way.
    private func overtaken(_ shown: ReviewCard) async -> Decision {
        let mirror = await store.mirror(for: partition)
        if let card = mirror?.cards[shown.id] {
            if let resolution = card.resolution, card.state == .closed { return .superseded(resolution, rev: card.rev) }
            if card.rev != shown.rev { return .stale(rev: card.rev, digest: card.digest) }
            if ReviewCard(card).isExpired(at: now()) {
                return .failed(.refused("the card expired"), rev: shown.rev)
            }
        } else if let closure = mirror?.closedCards[shown.id] {
            return .superseded(closure.resolution, rev: closure.rev)
        }
        return .failed(.refused("the card changed during the review"), rev: shown.rev)
    }

    // MARK: Answers

    private func reconcile(_ rejection: CommandRejection, shown: ReviewCard) -> Decision {
        switch rejection {
        case .alreadyResolved(let resolved): superseded(resolved)
        case .staleReview(let stale): self.stale(stale, shown: shown)
        case .challengeInvalid: .failed(.challengeRejected, rev: shown.rev)
        case .commandIdReused(let reused): .failed(.refused(reused.error), rev: shown.rev)
        case .revisionConflict(let conflict): .failed(.refused(conflict.error), rev: shown.rev)
        }
    }

    private func superseded(_ resolved: AlreadyResolved) -> Decision {
        .superseded(resolved.resolution, rev: resolved.rev)
    }

    private func stale(_ stale: StaleReview, shown: ReviewCard) -> Decision {
        .stale(rev: stale.rev, digest: stale.digest)
    }

    /// Looks the lost command up. A stored answer settles it; no record means nothing was
    /// decided; anything else leaves it unconfirmed and looks again after a backoff.
    private func confirm(_ id: String, client: BotClient, attempt: Int = 0) async -> Decision {
        guard case .unconfirmed(let option, let rev, let command) = decisions[id] else {
            return decisions[id] ?? .failed(.offline, rev: "0")
        }
        let epoch = epoch
        let unconfirmed = Decision.unconfirmed(option: option, rev: rev, commandID: command)
        let receipt: Receipt
        do {
            receipt = try await client.command(command)
        } catch {
            guard epoch == self.epoch, decisions[id] == unconfirmed else { return decisions[id] ?? unconfirmed }
            if case .notFound = error { return set(id, .failed(.offline, rev: rev)) }
            retry(id, after: attempt)
            return unconfirmed
        }
        guard epoch == self.epoch, decisions[id] == unconfirmed else { return decisions[id] ?? unconfirmed }
        switch receipt.state {
        case .committed:
            return set(id, .decided(option: option, rev: receipt.entity?.rev ?? rev, decisionID: receipt.decisionId))
        case .rejected:
            guard let rejection = receipt.rejection else { return set(id, .failed(.refused("rejected"), rev: rev)) }
            switch rejection {
            case .alreadyResolved(let resolved): return set(id, superseded(resolved))
            case .staleReview(let stale): return set(id, .stale(rev: stale.rev, digest: stale.digest))
            case .challengeInvalid: return set(id, .failed(.challengeRejected, rev: rev))
            case .commandIdReused(let reused): return set(id, .failed(.refused(reused.error), rev: rev))
            case .revisionConflict(let conflict): return set(id, .failed(.refused(conflict.error), rev: rev))
            }
        case .pending:
            retry(id, after: attempt)
            return unconfirmed
        }
    }

    /// Looks the lost answer up again after a backoff, with a fresh client, until botd says what
    /// happened. One lookup per card waits at a time.
    private func retry(_ id: String, after attempt: Int) {
        guard lookups[id] == nil else { return }
        let delay = backoff(attempt)
        lookups[id] = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled else { return }
            await self?.lookUpAgain(id, attempt: attempt + 1)
        }
    }

    private func lookUpAgain(_ id: String, attempt: Int) async {
        lookups[id] = nil
        let epoch = epoch
        guard case .unconfirmed = decisions[id] else { return }
        do {
            let client = try await connector()
            guard epoch == self.epoch else { return }
            _ = await confirm(id, client: client, attempt: attempt)
        } catch {
            guard epoch == self.epoch else { return }
            retry(id, after: attempt)
        }
    }

    private static func failure(_ error: BotAPIError) -> ReviewFailure {
        switch error {
        case .locked: .locked
        case .unauthorized: .signedOut
        case .updateRequired(let update): .updateRequired(update)
        case .forbidden(message: let message): .forbidden(message)
        case .workflowDisabled(_, _, message: let message): .forbidden(message)
        case .notFound, .invalidTarget: .gone
        case .invalidRequest(message: let message): .refused(message)
        case .transport, .cancelled, .resnapshotRequired, .historyExpired, .rateLimited, .unexpectedStatus,
            .malformedResponse, .malformedStream, .invalidArgument, .source:
            .offline
        }
    }

    // MARK: Plumbing

    @discardableResult
    private func set(_ id: String, _ decision: Decision) -> Decision {
        decisions[id] = decision
        if case .unconfirmed = decision {} else { lookups.removeValue(forKey: id)?.cancel() }
        publish()
        return decision
    }

    /// Records the answer to a call started in `epoch`, unless ``forget()`` came since.
    private func settle(_ id: String, _ decision: Decision, _ epoch: Int) -> Decision {
        guard epoch == self.epoch else { return decision }
        return set(id, decision)
    }

    private func publish() {
        for continuation in watchers.values { continuation.yield(decisions) }
    }

    private func unwatch(_ id: UUID) {
        watchers[id] = nil
    }

    private static func value(_ counter: String) -> UInt64 {
        ProtocolCounter.value(counter) ?? 0
    }
}
