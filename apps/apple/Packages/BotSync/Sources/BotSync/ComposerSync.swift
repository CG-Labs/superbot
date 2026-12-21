import BotAPI
import BotStore

/// Sends one partition's composers to botd: debounced Draft autosaves, sends and read marks.
/// Every intent is stored in the ``OutboxStore`` with its command ID before its first request
/// and retried with the same ID and body, so botd answers a retry with the original receipt.
///
/// Saves and reads wait for a live connection (``MirrorSync/allowsActions``) and go as soon
/// as it is back; until then the text stays on this device. A send is never queued: it needs a
/// live connection when pressed. If its answer is lost, a lookup of its command ID settles it.
public actor ComposerSync {
    public typealias Connector = @Sendable () async throws -> BotClient

    public struct Policy: Sendable {
        /// How long typing must pause before the Draft is saved.
        public var debounce: Duration
        /// Backoff between retries of a save, read or lookup that failed in transit. Its
        /// `sleep` also times the debounce.
        public var retry: RetryPolicy
        /// Makes command IDs. Each intent gets one, kept for all its retries.
        public var makeID: @Sendable () -> String

        public init(
            debounce: Duration = .milliseconds(800), retry: RetryPolicy = .standard,
            makeID: @escaping @Sendable () -> String = CommandID.make
        ) {
            self.debounce = debounce
            self.retry = retry
            self.makeID = makeID
        }

        public static let standard = Policy()
    }

    /// What pressing Send did.
    public enum SendOutcome: Equatable, Sendable {
        /// Committed. The message is in the mirror or on its way.
        case accepted(messageID: String?)
        /// botd recorded it and will commit it; a lookup settles it.
        case pending
        /// The answer was lost; a lookup settles it once live.
        case unknown
        /// The Draft moved first. The text is back in the composer beside botd's version.
        case conflict
        /// Nothing was sent.
        case blocked(SendBlocker)
        /// botd refused it, or it never left. The text is back in the composer.
        case refused(BotAPIError)
    }

    public let partition: Partition
    private let mirrors: MirrorStore
    private let outbox: OutboxStore
    private let sync: MirrorSync
    private let connector: Connector
    private let policy: Policy
    private var lease: OutboxStore.Lease?
    private var leasing: Task<OutboxStore.Lease, Never>?
    private var live = false
    private var observers: [Task<Void, Never>] = []
    private var debounces: [String: Task<Void, Never>] = [:]
    /// Sends whose request is on its way.
    private var sending: Set<String> = []
    /// Threads whose save is due: typing paused, or the app relaunched with unsaved text.
    private var due: Set<String> = []
    /// Requests on their way, by key, so each goes once at a time.
    private var busy: Set<String> = []
    private var waiters: [String: [CheckedContinuation<Void, Never>]] = [:]
    private var retrying: [String: Task<Void, Never>] = [:]
    private var failures: [String: Int] = [:]
    /// Bumped by every reset, so a request from before a purge can't start retries after it.
    private var era = 0

    public init(
        partition: Partition, mirrors: MirrorStore, outbox: OutboxStore, sync: MirrorSync,
        policy: Policy = .standard, connector: @escaping Connector
    ) {
        self.partition = partition
        self.mirrors = mirrors
        self.outbox = outbox
        self.sync = sync
        self.policy = policy
        self.connector = connector
    }

    // MARK: Lifecycle

    /// Follows the mirror and the connection. Unsaved text from an earlier launch is saved once
    /// live.
    public func start() async {
        guard observers.isEmpty else { return }
        let phases = await sync.phases()
        let mirrorUpdates = await mirrors.updates(for: partition)
        observers = [
            Task { [weak self] in
                for await phase in phases { await self?.phaseChanged(phase) }
            },
            Task { [weak self] in
                for await mirror in mirrorUpdates { await self?.mirrorChanged(mirror) }
            },
        ]
        await markStoredDue()
    }

    /// Stops following and cancels pending retries. What's unsynced stays stored for next time.
    public func stop() {
        for task in observers { task.cancel() }
        observers = []
        live = false
        cancelTimers()
    }

    /// Forgets the purged Account: drops its lease and every timer, so nothing still on its way
    /// can write its text back or retry it.
    public func reset() {
        cancelTimers()
        era += 1
        lease = nil
        leasing = nil
        due = []
        failures = [:]
        for key in busy { release(key) }
    }

    /// The outbox now and after each change.
    public func updates() async -> AsyncStream<Outbox> {
        await outbox.updates(for: partition)
    }

    /// The outbox now.
    public func current() async -> Outbox {
        await outboxNow()
    }

    // MARK: Composing

    /// Starts the thread's composer from the mirror's Draft if there is none yet.
    public func open(_ threadID: String) async {
        let era = self.era
        let draft = await currentDraft(threadID)
        await change(since: era) { outbox in outbox.withComposer(threadID, server: draft) { _ in } }
    }

    /// The person typed `text`, having last seen the composer at `seen` (its `textEpoch`).
    /// Saved once typing pauses for the debounce. Returns the composer's `textEpoch` as the
    /// edit was stored, so the caller can tell which text changes came before it; `nil` when
    /// the edit couldn't be stored, so the caller keeps showing the text: only what is stored
    /// is ever sent.
    @discardableResult
    public func edit(_ threadID: String, text: String, seen: UInt64) async -> UInt64? {
        let era = self.era
        let draft = await currentDraft(threadID)
        let epoch = await change(since: era) { outbox -> UInt64 in
            outbox.withComposer(threadID, server: draft) { composer -> UInt64 in
                composer.edit(text, seen: seen)
                return composer.textEpoch
            }
        }
        guard let epoch else { return nil }
        debounce(threadID)
        return epoch
    }

    /// Saves now instead of waiting for the debounce, such as when the window closes.
    public func flush(_ threadID: String) async {
        debounces.removeValue(forKey: threadID)?.cancel()
        due.insert(threadID)
        await save(threadID)
    }

    /// Keeps this device's text over botd's newer Draft, and saves it.
    public func keepMine(_ threadID: String) async {
        await change { outbox in outbox.withExisting(threadID) { $0.keepMine() } }
        await flush(threadID)
    }

    /// Takes botd's newer Draft and drops this device's text.
    public func useTheirs(_ threadID: String) async {
        await change { outbox in outbox.withExisting(threadID) { $0.useTheirs() } }
        await flush(threadID)
    }

    /// Clears the composer and saves the empty Draft.
    public func discard(_ threadID: String) async {
        await change { outbox in outbox.withExisting(threadID) { $0.discard() } }
        await flush(threadID)
    }

    /// Sends the composer's text. A save on its way is settled first, so the send consumes the
    /// Draft revision this device holds.
    public func send(_ threadID: String) async -> SendOutcome {
        let era = self.era
        guard await sync.allowsActions else { return .blocked(.offline) }
        debounces.removeValue(forKey: threadID)?.cancel()
        due.remove(threadID)
        await settleSave(threadID)
        guard await sync.allowsActions else {
            debounce(threadID)
            return .blocked(.offline)
        }
        let id = policy.makeID()
        let draft = await currentDraft(threadID)
        let started = await change(since: era) { outbox in
            outbox.withComposer(threadID, server: draft) { composer -> Started in
                if let intent = composer.beginSend(id: id) { return .intent(intent) }
                return .blocked(composer.sendBlocker ?? .sending)
            }
        }
        switch started {
        case .intent(let intent)?:
            return await perform(intent)
        case .blocked(let blocker)?:
            debounce(threadID)
            return .blocked(blocker)
        case nil:
            return .blocked(.offline)
        }
    }

    /// The person saw the message at `seq`. Marks the thread read through it unless the
    /// marker is already there; never moves it back.
    public func markRead(_ threadID: String, messageID: String, seq: UInt64) async {
        let era = self.era
        let marker = await mirrors.mirror(for: partition)?.readMarkers[threadID].flatMap {
            ProtocolCounter.value($0.seq)
        }
        let id = policy.makeID()
        let queued = await change(since: era) { outbox in
            outbox.queueRead(threadID: threadID, messageID: messageID, seq: seq, marker: marker, id: id) != nil
        }
        if queued == true { await read(threadID) }
    }

    // MARK: Observing

    private func phaseChanged(_ phase: SyncPhase) async {
        let wasLive = live
        if case .live = phase { live = true } else { live = false }
        if live, !wasLive { await flushAll() }
    }

    private func mirrorChanged(_ mirror: SessionMirror?) async {
        guard let mirror else { return }
        await change { outbox in outbox.reconcile(with: mirror) }
        guard live else { return }
        for composer in await outboxNow().composers.values {
            guard let send = composer.unsettledSend, !isInFlight(send) else { continue }
            // The Draft shows the send's revision consumed: this send, or another, committed.
            if let sent = mirror.drafts[composer.threadID]?.sent, ProtocolCounter.value(sent.rev) == send.draftRev {
                await lookUp(send)
            }
        }
    }

    /// Reconciles with the mirror as it is now, for an answer that arrived after the commit
    /// it names: the message or marker may be in the mirror already.
    private func catchUp() async {
        guard let mirror = await mirrors.mirror(for: partition) else { return }
        await change { outbox in outbox.reconcile(with: mirror) }
    }

    private func flushAll() async {
        let current = await outboxNow()
        for composer in current.composers.values {
            if composer.saving != nil || due.contains(composer.threadID) { await save(composer.threadID) }
            if let send = composer.unsettledSend, !isInFlight(send) { await lookUp(send) }
        }
        for read in current.unsentReads { await self.read(read.threadID) }
    }

    /// A send whose request is on its way now. One stored as sending without a request is one
    /// whose answer couldn't be stored: it is looked up like a lost one.
    private func isInFlight(_ send: SendIntent) -> Bool {
        send.phase == .sending && sending.contains(send.commandID)
    }

    private func markStoredDue() async {
        for composer in await outboxNow().composers.values {
            if composer.hasUnsyncedEdits { due.insert(composer.threadID) }
            // Stored as sending, but no request is on its way: the app quit before the answer.
            if let send = composer.unsettledSend, send.phase == .sending, !sending.contains(send.commandID) {
                await change { $0.withExisting(composer.threadID) { $0.sendLost(send.commandID) } }
            }
        }
        if live { await flushAll() }
    }

    // MARK: Saving

    private func debounce(_ threadID: String) {
        debounces[threadID]?.cancel()
        let delay = policy.debounce
        let sleep = policy.retry.sleep
        debounces[threadID] = Task { [weak self] in
            do { try await sleep(delay) } catch { return }
            await self?.debounced(threadID)
        }
    }

    private func debounced(_ threadID: String) async {
        debounces[threadID] = nil
        due.insert(threadID)
        await save(threadID)
    }

    /// Performs the thread's save, if one is due and none is on its way. Returns when the save
    /// it performed is answered.
    private func save(_ threadID: String) async {
        let key = "save:\(threadID)"
        guard !busy.contains(key), await sync.allowsActions, busy.insert(key).inserted else { return }
        let era = self.era
        let id = policy.makeID()
        let next = await change(since: era) { outbox -> SaveIntent? in
            outbox.withExisting(threadID) { $0.nextSave(id: id) } ?? nil
        }
        guard era == self.era else { return }
        guard let next else {
            // The save couldn't be stored, and only a stored save is sent: try again later.
            release(key)
            retryLater(key) { [weak self] in await self?.save(threadID) }
            return
        }
        guard let intent = next else {
            release(key)
            due.remove(threadID)
            return
        }
        let outcome = await send(intent.command)
        guard era == self.era else { return }
        release(key)
        var retry = false
        // An answer that couldn't be stored leaves the save unanswered here, so it is asked
        // again with the same ID, after a backoff.
        var stored = true
        switch outcome {
        case .success(.committed(let receipt)):
            if let rev = receipt.entity.flatMap({ ProtocolCounter.value($0.rev) }) {
                stored = await store(since: era) { $0.withExisting(threadID) { $0.saveCommitted(intent.commandID, rev: rev) } }
            } else {
                retry = true
            }
        case .success(.pending):
            retry = true
        case .success(.rejected(let rejection)):
            if let conflict = rejection.revisionConflict {
                let current = conflict.currentDraft
                stored = await store(since: era) { $0.withExisting(threadID) { $0.saveRejected(intent.commandID, current: current) } }
            } else {
                let reason = "\(rejection)"
                stored = await store(since: era) { $0.withExisting(threadID) { $0.saveAbandoned(intent.commandID, reason: reason) } }
            }
        case .failure(let error):
            switch Self.disposition(of: error) {
            // A refused command doesn't always end the stream, so waiting for live again
            // could wait forever: back off instead, and a save finds the window not live.
            case .retry, .wait: retry = true
            case .give(let reason):
                stored = await store(since: era) { $0.withExisting(threadID) { $0.saveAbandoned(intent.commandID, reason: reason) } }
            }
        }
        guard era == self.era else { return }
        if retry || !stored {
            retryLater(key) { [weak self] in await self?.save(threadID) }
        } else {
            failures[key] = nil
            if due.contains(threadID) { await save(threadID) }
        }
    }

    /// A send settled: what was typed while it was unsettled couldn't be saved then, so it is
    /// saved now.
    private func resumeSaving(_ threadID: String) async {
        guard let composer = await outboxNow().composers[threadID], composer.unsettledSend == nil,
            composer.hasUnsyncedEdits
        else { return }
        debounce(threadID)
    }

    /// Waits for the thread's save on its way, then performs an unanswered one, so a send
    /// doesn't race its own Draft.
    private func settleSave(_ threadID: String) async {
        let key = "save:\(threadID)"
        while true {
            if busy.contains(key) {
                await withCheckedContinuation { waiters[key, default: []].append($0) }
                continue
            }
            guard await outboxNow().composers[threadID]?.saving != nil, await sync.allowsActions else { return }
            await save(threadID)
            // Still unanswered: it failed in transit and waits for a retry.
            if !busy.contains(key), await outboxNow().composers[threadID]?.saving != nil { return }
        }
    }

    // MARK: Sending

    private enum Started: Sendable {
        case intent(SendIntent)
        case blocked(SendBlocker)
    }

    private func perform(_ intent: SendIntent) async -> SendOutcome {
        let era = self.era
        sending.insert(intent.commandID)
        let outcome = await send(intent.command)
        guard era == self.era else {
            sending.remove(intent.commandID)
            return .refused(.cancelled)
        }
        let result = await settle(intent, outcome)
        sending.remove(intent.commandID)
        switch result {
        case .pending, .unknown: lookUpLater(intent)
        default: break
        }
        return result
    }

    private func settle(_ intent: SendIntent, _ outcome: Result<CommandOutcome, BotAPIError>) async -> SendOutcome {
        let id = intent.commandID
        let threadID = intent.threadID
        switch outcome {
        case .success(.committed(let receipt)):
            let messageID = receipt.entity.flatMap { $0.kind == .message ? $0.id : nil }
            await settled(intent) { $0.sendAccepted(id, messageID: messageID) }
            await catchUp()
            await resumeSaving(threadID)
            return .accepted(messageID: messageID)
        case .success(.pending):
            await settled(intent) { $0.sendPending(id) }
            return .pending
        case .success(.rejected(let rejection)):
            return await rejected(intent, rejection)
        case .failure(let error):
            switch Self.disposition(of: error) {
            case .retry:
                await settled(intent) { $0.sendLost(id) }
                return .unknown
            case .wait where Self.neverRecorded(error):
                await settled(intent) { $0.sendWithdrawn(id, reason: nil) }
                debounce(threadID)
                return .refused(error)
            case .wait:
                await settled(intent) { $0.sendLost(id) }
                return .unknown
            case .give(let reason):
                await settled(intent) { $0.sendWithdrawn(id, reason: reason) }
                debounce(threadID)
                return .refused(error)
            }
        }
    }

    private func rejected(_ intent: SendIntent, _ rejection: CommandRejection) async -> SendOutcome {
        let id = intent.commandID
        let threadID = intent.threadID
        if let conflict = rejection.revisionConflict {
            let current = conflict.currentDraft
            await settled(intent) { $0.sendRejected(id, current: current) }
            debounce(threadID)
            return .conflict
        }
        // The ID named another request, so botd never took this one.
        let reason = "\(rejection)"
        await settled(intent) { $0.sendWithdrawn(id, reason: reason) }
        debounce(threadID)
        return .refused(.invalidRequest(message: reason))
    }

    /// Stores what became of a send. Until that succeeds, botd is asked again, so a send is
    /// never left stored as on its way, blocking the next one.
    private func settled(_ intent: SendIntent, _ body: @escaping @Sendable (inout ThreadComposer) -> Void) async {
        let threadID = intent.threadID
        let stored = await change { outbox -> Bool in
            outbox.withExisting(threadID) { body(&$0) }
            return true
        }
        if stored != true { lookUpLater(intent) }
    }

    /// Whether the change was stored. `false` once the partition was purged since `era`, too.
    private func store(since era: Int, _ body: @escaping @Sendable (inout Outbox) -> Void) async -> Bool {
        await change(since: era) { outbox -> Bool in
            body(&outbox)
            return true
        } == true
    }

    private func lookUpLater(_ intent: SendIntent) {
        retryLater("lookup:\(intent.commandID)") { [weak self] in await self?.lookUp(intent) }
    }

    /// Asks botd what became of a send whose answer is pending or lost.
    private func lookUp(_ intent: SendIntent) async {
        let id = intent.commandID
        let key = "lookup:\(id)"
        guard !busy.contains(key), await sync.allowsActions, busy.insert(key).inserted else { return }
        let era = self.era
        let outcome: Result<Receipt, BotAPIError>
        do {
            outcome = .success(try await client().command(id))
        } catch {
            outcome = .failure(error)
        }
        guard era == self.era else { return }
        release(key)
        // Settled meanwhile, by the original answer or another lookup.
        guard await outboxNow().composers[intent.threadID]?.unsettledSend?.commandID == id else { return }
        switch outcome {
        case .success(let receipt):
            switch receipt.state {
            case .committed:
                failures[key] = nil
                _ = await settle(intent, .success(.committed(receipt)))
            case .pending:
                lookUpLater(intent)
            case .rejected:
                failures[key] = nil
                if let rejection = receipt.rejection {
                    _ = await rejected(intent, rejection)
                } else {
                    await settled(intent) { $0.sendWithdrawn(id, reason: nil) }
                }
            }
        case .failure(.notFound):
            failures[key] = nil
            await settled(intent) { $0.sendNotFound(id) }
            debounce(intent.threadID)
        case .failure(let error):
            switch Self.disposition(of: error) {
            // A session that can't act for a moment doesn't always end the stream, and the
            // mirror may already show the commit, so nothing else would ask again.
            case .retry, .wait: lookUpLater(intent)
            case .give: break
            }
        }
    }

    // MARK: Reading

    private func read(_ threadID: String) async {
        let key = "read:\(threadID)"
        guard !busy.contains(key), await sync.allowsActions, busy.insert(key).inserted else { return }
        let era = self.era
        guard let pending = await outboxNow().reads[threadID], !pending.committed else {
            if era == self.era { release(key) }
            return
        }
        let outcome = await send(pending.command)
        guard era == self.era else { return }
        release(key)
        var retry = false
        var stored = true
        switch outcome {
        case .success(.committed):
            stored = await store(since: era) { $0.readCommitted(pending.commandID) }
            await catchUp()
        case .success(.rejected):
            stored = await store(since: era) { $0.dropRead(pending.commandID) }
        case .success(.pending):
            retry = true
        case .failure(let error):
            switch Self.disposition(of: error) {
            // As with a save: the stream may stay live, so back off instead of waiting for it.
            case .retry, .wait: retry = true
            // A 422 leaves no record: no committed message at that seq. Drop the read.
            case .give: stored = await store(since: era) { $0.dropRead(pending.commandID) }
            }
        }
        guard era == self.era else { return }
        if retry || !stored {
            retryLater(key) { [weak self] in await self?.read(threadID) }
        } else {
            failures[key] = nil
            if let next = await outboxNow().reads[threadID], !next.committed, next.commandID != pending.commandID {
                await read(threadID)
            }
        }
    }

    // MARK: Internals

    private enum Disposition {
        /// Lost in transit or botd hiccuped: retry the same request after a backoff.
        case retry
        /// The session can't act now (locked, signed out, outdated). Saves, reads and lookups
        /// back off and retry: the stream doesn't always end, and once it does, a retry finds
        /// the window not live and waits for live again.
        case wait
        /// botd refused the request itself: retrying can't help.
        case give(String)
    }

    private static func disposition(of error: BotAPIError) -> Disposition {
        switch error {
        case .transport, .malformedResponse, .malformedStream, .unexpectedStatus, .rateLimited:
            .retry
        case .unauthorized, .locked, .updateRequired, .resnapshotRequired, .historyExpired, .cancelled:
            .wait
        // Only the Daily Briefing's source routes answer `.source`; for a command it's a refusal.
        case .forbidden, .workflowDisabled, .notFound, .invalidRequest, .invalidTarget, .invalidArgument, .source:
            .give("\(error)")
        }
    }

    /// Errors that mean botd recorded nothing: it answered before reading the command, or the
    /// request never left.
    private static func neverRecorded(_ error: BotAPIError) -> Bool {
        switch error {
        case .unauthorized, .locked, .updateRequired: true
        default: false
        }
    }

    private func client() async throws(BotAPIError) -> BotClient {
        do {
            return try await connector()
        } catch let error as BotAPIError {
            throw error
        } catch {
            throw .unauthorized(message: "no session: \(error)")
        }
    }

    private func send(_ command: Command) async -> Result<CommandOutcome, BotAPIError> {
        do {
            return .success(try await client().send(command))
        } catch {
            return .failure(error)
        }
    }

    private func release(_ key: String) {
        busy.remove(key)
        for waiter in waiters.removeValue(forKey: key) ?? [] { waiter.resume() }
    }

    private func retryLater(_ key: String, _ action: @escaping @Sendable () async -> Void) {
        guard retrying[key] == nil else { return }
        let attempt = (failures[key] ?? 0) + 1
        failures[key] = attempt
        let delay = policy.retry.delay(attempt: attempt)
        let sleep = policy.retry.sleep
        retrying[key] = Task { [weak self] in
            do { try await sleep(delay) } catch { return }
            await self?.retried(key)
            await action()
        }
    }

    private func retried(_ key: String) {
        retrying[key] = nil
    }

    private func cancelTimers() {
        for task in debounces.values { task.cancel() }
        for task in retrying.values { task.cancel() }
        debounces = [:]
        retrying = [:]
    }

    /// One takeover at a time: two would revoke each other, and the engine could keep the
    /// revoked lease.
    private func currentLease() async -> OutboxStore.Lease {
        if let lease { return lease }
        if let leasing { return await leasing.value }
        let era = self.era
        let outbox = self.outbox
        let partition = self.partition
        let task = Task { await outbox.takeOver(partition) }
        leasing = task
        let taken = await task.value
        if era == self.era {
            lease = taken
            leasing = nil
        }
        return taken
    }

    private func currentDraft(_ threadID: String) async -> Draft? {
        await mirrors.mirror(for: partition)?.drafts[threadID]
    }

    private func outboxNow() async -> Outbox {
        await outbox.outbox(for: partition)
    }

    /// Changes the outbox under this engine's lease. `nil` once the partition was purged (since
    /// `era`, when given: an action that paused before writing) or the write failed; nothing
    /// changed then.
    @discardableResult
    private func change<T: Sendable>(
        since era: Int? = nil, _ body: @escaping @Sendable (inout Outbox) -> T
    ) async -> T? {
        let era = era ?? self.era
        let lease = await currentLease()
        guard era == self.era else { return nil }
        return try? await outbox.update(lease, body)
    }
}
