import BotAPI
import BotStore
import BotSync
import Observation

/// What the composer tells the reader about its text.
public enum ComposerStatus: Equatable, Sendable {
    /// botd holds exactly this text.
    case saved
    /// Saving now, or about to once typing pauses.
    case saving
    /// Kept on this device until the connection is back.
    case waiting
    /// Another device changed the Draft first. Both versions are kept.
    case conflict
    /// A send hasn't settled.
    case sending
    /// A send never reached botd: its text is back for a fresh Send.
    case notSent
    /// botd refused the text. It stays here.
    case refused(String)
    /// This device couldn't store the text, so it isn't saved or sent yet. It stays on screen.
    case notStored
}

/// One thread's composer as every window on this device shows it. Typing shows at once and
/// goes to ``ComposerSync`` in order. Stored text replaces the field only when its text epoch
/// moves on (another device's Draft adopted, a send, a conflict choice) after every edit typed
/// here, or the composer is purged; never because an update or an edit's completion arrived
/// late. A change that edits still on their way will land on keeps the typing, as the store
/// does, so a window never undoes what's being typed or shows other text than it holds.
@MainActor @Observable
public final class ComposerModel {
    public let partition: Partition
    public let threadID: String
    /// The text as the person sees it.
    public private(set) var text = ""
    /// The composer as stored, `nil` until it loads or after a purge.
    public private(set) var state: ThreadComposer?
    /// What the last Send did, for the window to report.
    public private(set) var lastSend: ComposerSync.SendOutcome?
    /// The latest edit couldn't be stored on this device.
    public private(set) var notStored = false

    @ObservationIgnored let engine: ComposerSync
    @ObservationIgnored private var seen: UInt64 = 0
    @ObservationIgnored private var editing = 0
    @ObservationIgnored private var chain: Task<Void, Never>?
    @ObservationIgnored private var watcher: Task<Void, Never>?

    init(partition: Partition, threadID: String, engine: ComposerSync) {
        self.partition = partition
        self.threadID = threadID
        self.engine = engine
    }

    /// Loads the composer and follows it.
    func start() async {
        guard watcher == nil else { return }
        await engine.open(threadID)
        apply(await engine.current())
        let updates = await engine.updates()
        watcher = Task { [weak self] in
            for await outbox in updates {
                self?.apply(outbox)
            }
        }
    }

    func stop() {
        watcher?.cancel()
        watcher = nil
    }

    // MARK: Actions

    /// ``text`` for a text field: setting it types.
    public var input: String {
        get { text }
        set { type(newValue) }
    }

    /// The person typed.
    public func type(_ newText: String) {
        guard newText != text else { return }
        text = newText
        editing += 1
        let previous = chain
        let seen = self.seen
        let engine = self.engine
        let threadID = self.threadID
        chain = Task { [weak self] in
            await previous?.value
            let epoch = await engine.edit(threadID, text: newText, seen: seen)
            self?.edited(epoch: epoch)
        }
    }

    /// Sends the text, once every edit before it reached the composer.
    @discardableResult
    public func send() async -> ComposerSync.SendOutcome {
        await chain?.value
        guard !notStored else {
            lastSend = .blocked(.saving)
            return .blocked(.saving)
        }
        let outcome = await engine.send(threadID)
        lastSend = outcome
        return outcome
    }

    public func keepMine() async {
        await chain?.value
        await engine.keepMine(threadID)
    }

    public func useTheirs() async {
        await chain?.value
        await engine.useTheirs(threadID)
    }

    public func discard() async {
        await chain?.value
        await engine.discard(threadID)
    }

    /// Saves now, such as when the window closes or the app goes to the background.
    public func flush() async {
        await chain?.value
        await engine.flush(threadID)
    }

    // MARK: State

    /// botd's newer Draft while the two versions differ.
    public var conflict: Draft? { state?.conflict }

    /// Messages sent from here that the mirror doesn't show yet.
    public var outgoing: [SendIntent] { state?.sends ?? [] }

    public func status(allowsActions: Bool) -> ComposerStatus {
        if notStored { return .notStored }
        guard let state else { return .saved }
        if state.conflict != nil { return .conflict }
        switch state.notice {
        case .notSent?: return .notSent
        case .refused(let reason)?: return .refused(reason)
        case nil: break
        }
        if state.unsettledSend != nil { return .sending }
        if editing > 0 || state.hasUnsyncedEdits { return allowsActions ? .saving : .waiting }
        return .saved
    }

    /// Why Send is off, or `nil` when it may go.
    public func sendBlocker(allowsActions: Bool) -> SendBlocker? {
        guard allowsActions else { return .offline }
        if notStored { return .saving }
        if text.allSatisfy(\.isWhitespace) { return .empty }
        if !DraftText.fits(text) { return .tooLong }
        if let blocker = state?.sendBlocker, blocker != .saving, blocker != .empty { return blocker }
        return nil
    }

    // MARK: Internals

    /// Edits complete in order, so the last one to complete says whether the field is stored.
    /// `epoch` is the composer's text epoch as the edit was stored: changes up to it came
    /// before the edit, which replaced their text, so the field keeps the typing. A change
    /// after the last edit replaces it.
    private func edited(epoch: UInt64?) {
        editing -= 1
        notStored = epoch == nil
        if let epoch, epoch > seen { seen = epoch }
        if editing == 0, let state, state.textEpoch > seen {
            seen = state.textEpoch
            text = state.text
        }
    }

    func apply(_ outbox: Outbox) {
        let composer = outbox.composers[threadID]
        let previous = state
        state = composer
        guard let composer else {
            // Purged: nothing typed before it may come back.
            if previous != nil {
                text = ""
                seen = 0
                notStored = false
            }
            return
        }
        // While edits are on their way, which of them a change came before is only known as
        // each completes (`edited`).
        guard editing == 0 else { return }
        if (previous == nil && !notStored) || composer.textEpoch > seen {
            seen = composer.textEpoch
            text = composer.text
        }
    }
}
