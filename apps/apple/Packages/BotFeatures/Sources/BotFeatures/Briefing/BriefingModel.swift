import BotAPI
import BotAuth
import BotStore
import BotSync
import Foundation
import Observation

/// Where the briefing reads one partition's session token. ``SessionManager`` is the real one:
/// it hands out nothing while the app is locked.
public protocol BriefingSessionSource: Sendable {
    func token(for partition: Partition) async throws(BotAPIError) -> String
}

extension SessionManager: BriefingSessionSource {}

/// `daily_briefing_v1` for this Account's cohort, as the mirror and botd last said.
public enum BriefingFlag: Equatable, Sendable {
    /// Nothing heard yet: the briefing stays hidden.
    case unknown
    case off
    case on
}

/// The reader's Microsoft 365 connection, as this window knows it.
public enum BriefingSourceState: Equatable, Sendable {
    case unknown
    /// This Server has no Microsoft 365 source set up.
    case unconfigured
    case disconnected
    /// A consent link is open in the browser; held in memory only, until it expires or the app locks.
    case awaitingConsent(SourceConsent)
    case connected(BriefingSourceAccount)

    public var isConnected: Bool {
        if case .connected = self { return true }
        return false
    }
}

/// The one request this window has in flight.
public enum BriefingActivity: Equatable, Sendable {
    case refreshing
    case connecting
    case savingSchedule
    case pausing
    case resuming
    case disconnecting
    case openingSource(String)
}

/// What the reader can do here.
public enum BriefingAction: Hashable, Sendable, CaseIterable {
    case refresh
    case connect
    case saveSchedule
    case pause
    case resume
    case disconnect
    case openSource
}

/// Whether an action can run now, and if not, why, in words for the button's hint.
public enum BriefingAvailability: Equatable, Sendable {
    case enabled
    case disabled(String)

    public var isEnabled: Bool { self == .enabled }
}

/// A message for the reader. Never inbox text.
public struct BriefingNotice: Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case info
        case problem
    }

    public let kind: Kind
    public let text: String

    public init(_ kind: Kind, _ text: String) {
        self.kind = kind
        self.text = text
    }
}

/// Something VoiceOver should say once. The serial lets the same words be said again.
public struct BriefingAnnouncement: Equatable, Sendable {
    public let serial: Int
    public let text: String
}

/// Where setup stands.
public enum BriefingSetupStep: Equatable, Sendable {
    /// The workflow is off, unknown, or the Server has no source.
    case unavailable
    case connectInbox
    case waitingForConsent
    case chooseSchedule
    case complete
}

/// How opening a source ended.
public enum SourceOpenOutcome: Equatable, Sendable {
    case opened(URL)
    /// The original is gone, or botd has no safe link for it.
    case unavailable
    case refused(BriefingAvailability)
    /// botd couldn't be asked, or the system wouldn't open the link.
    case failed
}

/// How starting the inbox consent ended.
public enum ConsentOutcome: Equatable, Sendable {
    case opened(URL)
    case refused(BriefingAvailability)
    /// botd's link isn't Microsoft's consent page, so nothing was opened.
    case untrustedLink
    case failed
}

/// One window's Daily Briefing state for one partition. A value, so tests compare it whole.
public struct BriefingState: Equatable, Sendable {
    public var flag: BriefingFlag = .unknown
    /// The highest capabilities revision heard, so an older answer can't turn the flag back (ADR 0366 §5).
    public var flagRevision: UInt64 = 0
    public var lock: LockState
    /// Set while the Server speaks another Protocol Version: only pausing and disconnecting work.
    public var readOnly = false
    public var source: BriefingSourceState = .unknown
    public var routine: BriefingRoutine?
    public var occurrences: [BriefingOccurrence] = []
    public var digest: BriefingDigest?
    public var activity: BriefingActivity?
    public var notice: BriefingNotice?
    public var announcement: BriefingAnnouncement?
    /// botd has answered at least once since the last purge.
    public var loaded = false

    public init(lock: LockState = .locked) {
        self.lock = lock
    }

    /// Shown while the workflow is on, and while it's off but something is still connected or
    /// scheduled, so the reader can always stop it (ADR 0374 §3, ADR 0384 §10).
    public var isVisible: Bool {
        switch flag {
        case .on: true
        case .off: hasSomethingToStop
        case .unknown: false
        }
    }

    public var hasSomethingToStop: Bool {
        switch source {
        case .connected, .awaitingConsent: return true
        case .unknown, .unconfigured, .disconnected: return routine != nil
        }
    }

    public var schedule: BriefingSchedule? {
        routine.map { BriefingSchedule(routine: $0, occurrences: occurrences) }
    }

    public var setupStep: BriefingSetupStep {
        guard flag == .on else { return .unavailable }
        switch source {
        case .unknown, .unconfigured: return .unavailable
        case .disconnected: return .connectInbox
        case .awaitingConsent: return .waitingForConsent
        case .connected: return routine == nil ? .chooseSchedule : .complete
        }
    }

    /// Everything the reader should know about coverage and status, most important first.
    public var notices: [BriefingNotice] {
        var out: [BriefingNotice] = []
        if flag == .off {
            out.append(
                BriefingNotice(
                    .info, "The Daily Briefing is off for your cohort. You can still pause it or disconnect your inbox."))
        }
        if readOnly {
            out.append(
                BriefingNotice(.problem, "Update the app to change your briefing. You can still pause it or disconnect."))
        }
        if source == .unconfigured {
            out.append(BriefingNotice(.info, "This Server can't read Microsoft 365 inboxes yet. Ask its administrator."))
        }
        if let schedule, schedule.health != .ok, let last = schedule.lastRun {
            out.append(BriefingNotice(schedule.health == .problem ? .problem : .info, last))
        }
        if let digest {
            if let partial = digest.partialNotice { out.append(BriefingNotice(.info, partial)) }
            if let notShown = digest.notShownNotice { out.append(BriefingNotice(.info, notShown)) }
        }
        return out
    }

    public func availability(_ action: BriefingAction) -> BriefingAvailability {
        guard lock == .unlocked else { return .disabled("Unlock SuperBot first.") }
        if action == .refresh { return activity == nil ? .enabled : .disabled("Wait for the current change to finish.") }
        guard activity == nil else { return .disabled("Wait for the current change to finish.") }
        let flagOff = BriefingAvailability.disabled("The Daily Briefing is off for your cohort.")
        let update = BriefingAvailability.disabled("Update the app to change your briefing.")
        switch action {
        case .refresh:
            return .enabled
        case .connect:
            guard flag == .on else { return flagOff }
            guard !readOnly else { return update }
            switch source {
            case .disconnected, .awaitingConsent: return .enabled
            case .connected: return .disabled("Your inbox is already connected.")
            case .unconfigured: return .disabled("This Server can't read Microsoft 365 inboxes yet.")
            case .unknown: return .disabled("Loading your briefing.")
            }
        case .saveSchedule:
            guard flag == .on else { return flagOff }
            guard !readOnly else { return update }
            return source.isConnected ? .enabled : .disabled("Connect your inbox first.")
        case .pause:
            guard let routine else { return .disabled("There's no daily schedule to pause.") }
            return routine.paused ? .disabled("Your briefing is already paused.") : .enabled
        case .resume:
            guard let routine else { return .disabled("There's no daily schedule to resume.") }
            guard routine.paused else { return .disabled("Your briefing isn't paused.") }
            guard flag == .on else { return flagOff }
            return readOnly ? update : .enabled
        case .disconnect:
            return hasSomethingToStop ? .enabled : .disabled("Nothing is connected.")
        case .openSource:
            guard flag == .on else { return flagOff }
            guard !readOnly else { return update }
            return source.isConnected ? .enabled : .disabled("Connect your inbox to open originals.")
        }
    }
}

/// One partition's Daily Briefing for the windows showing it (ADR 0391): setup, coverage,
/// pause and resume, disconnect and source navigation, over botd's routes (ADR 0374, 0384) and
/// the Session Mirror (ADR 0382).
///
/// Every request carries the model's generation; a flag change, the app locking or a purge
/// bumps it, so an answer that arrives after any of them changes nothing.
@MainActor @Observable
public final class BriefingModel {
    public static let workflow = BriefingClient.workflow

    public let partition: Partition
    public private(set) var state: BriefingState

    @ObservationIgnored private let service: (any BriefingService)?
    @ObservationIgnored private let sessions: (any BriefingSessionSource)?
    @ObservationIgnored private let opener: SourceLinkOpener
    @ObservationIgnored private let now: @Sendable () -> Date
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var announcements = 0
    @ObservationIgnored private var refreshTask: Task<Void, Never>?

    public init(
        partition: Partition, service: (any BriefingService)? = nil, sessions: (any BriefingSessionSource)? = nil,
        opener: SourceLinkOpener = .none, lock: LockState = .locked, now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.partition = partition
        self.service = service
        self.sessions = sessions
        self.opener = opener
        self.now = now
        self.state = BriefingState(lock: lock)
    }

    /// The time and zone the schedule form starts with.
    public var suggestedTime: String { state.routine?.time ?? "07:30" }
    public var suggestedZone: String { state.routine?.timezone ?? TimeZone.current.identifier }

    // MARK: What the mirror and the app say

    /// The partition's mirror changed: its capabilities and its latest briefing.
    public func mirrorChanged(_ mirror: SessionMirror?) {
        guard let mirror, mirror.partition == partition else { return }
        capabilitiesChanged(mirror.capabilities)
        let digest = BriefingDigest(mirror: mirror)
        if digest != state.digest { state.digest = digest }
    }

    /// Capabilities from a snapshot, a `capabilities.changed` commit or `GET /api/v1/capabilities`.
    public func capabilitiesChanged(_ capabilities: Capabilities) {
        guard let revision = ProtocolCounter.value(capabilities.revision) else { return }
        let enabled = capabilities.workflows.last { $0.id == Self.workflow }?.enabled ?? false
        applyFlag(enabled: enabled, revision: revision)
    }

    public func phaseChanged(_ phase: SyncPhase) {
        let readOnly = if case .frozen(.updateRequired) = phase { true } else { false }
        guard readOnly != state.readOnly else { return }
        state.readOnly = readOnly
    }

    /// The app locked or unlocked. Locking drops the consent link and anything in flight;
    /// unlocking loads again.
    public func lockChanged(_ lock: LockState) {
        guard lock != state.lock else { return }
        state.lock = lock
        switch lock {
        case .locked:
            invalidate()
            if case .awaitingConsent = state.source { state.source = .disconnected }
            state.notice = nil
        case .unlocked:
            scheduleRefresh()
        }
    }

    /// Signed out, or the Account was removed: forget everything.
    public func purge() {
        invalidate()
        state = BriefingState(lock: state.lock)
    }

    /// Waits for a load the model started by itself, such as after a flag change.
    public func settled() async {
        while let task = refreshTask {
            await task.value
            if refreshTask == task { refreshTask = nil }
        }
    }

    // MARK: Reader actions

    /// Loads the source and the Routine from botd. Works whatever the flag says.
    public func refresh() async {
        guard state.flag != .unknown, state.availability(.refresh).isEnabled else { return }
        guard
            let (sources, status) = await performInSteps(
                .refreshing,
                { service, token, proceed throws(BotAPIError) in
                    let sources = try await service.sources(token: token)
                    try await proceed()
                    return (sources, try await service.routine(token: token))
                })
        else { return }
        apply(sources: sources)
        apply(status)
        state.loaded = true
    }

    /// Asks botd for a consent link, checks it's Microsoft's, and opens it in the browser.
    @discardableResult
    public func startConnecting() async -> ConsentOutcome {
        let availability = state.availability(.connect)
        guard availability.isEnabled else { return .refused(availability) }
        let started = generation
        guard let consent = await perform(.connecting, { service, token throws(BotAPIError) in
            try await service.connect(token: token)
        }) else { return .failed }
        guard let url = SourceLinkPolicy.consentURL(consent.authorizeUrl) else {
            state.notice = BriefingNotice(
                .problem, "The Server sent a sign-in link that isn't Microsoft's, so nothing was opened.")
            return .untrustedLink
        }
        guard started == generation, state.lock == .unlocked, !state.readOnly else {
            return .refused(state.availability(.connect))
        }
        state.source = .awaitingConsent(consent)
        state.notice = BriefingNotice(.info, "Finish connecting in your browser, then come back here.")
        guard await opener.open(url), started == generation else {
            if started == generation {
                state.notice = BriefingNotice(.problem, "Couldn't open your browser. Try again.")
            }
            return .failed
        }
        return .opened(url)
    }

    /// Sets the daily time and zone.
    public func saveSchedule(time: String, timezone: String) async {
        guard state.availability(.saveSchedule).isEnabled else { return }
        guard BriefingClient.isRoutineTime(time) else {
            state.notice = BriefingNotice(.problem, "Choose a time such as 07:30.")
            return
        }
        guard BriefingClient.isZoneName(timezone), TimeZone(identifier: timezone) != nil else {
            state.notice = BriefingNotice(.problem, "Choose a time zone from the list.")
            return
        }
        guard let status = await perform(.savingSchedule, { service, token throws(BotAPIError) in
            try await service.setRoutine(time: time, timezone: timezone, token: token)
        }) else { return }
        apply(status)
        state.notice = nil
        announce("Daily Briefing set for \(time), \(timezone).")
    }

    public func pause() async {
        guard state.availability(.pause).isEnabled else { return }
        guard let status = await perform(.pausing, { service, token throws(BotAPIError) in
            try await service.pauseRoutine(token: token)
        }) else { return }
        apply(status)
        announce("Daily Briefing paused.")
    }

    public func resume() async {
        guard state.availability(.resume).isEnabled else { return }
        guard let status = await perform(.resuming, { service, token throws(BotAPIError) in
            try await service.resumeRoutine(token: token)
        }) else { return }
        apply(status)
        announce("Daily Briefing resumed.")
    }

    /// Disconnects the inbox, then removes the daily schedule, and forgets both here. Works
    /// whatever the flag or the Protocol Version say.
    public func disconnect() async {
        guard state.availability(.disconnect).isEnabled else { return }
        let started = generation
        guard
            let removedRoutine = await performInSteps(
                .disconnecting,
                { service, token, proceed throws(BotAPIError) -> Bool in
                    _ = try await service.disconnect(token: token)
                    try await proceed()
                    do {
                        return try await service.removeRoutine(token: token)
                    } catch {
                        return false
                    }
                })
        else { return }
        guard started == generation else { return }
        state.source = state.source == .unconfigured ? .unconfigured : .disconnected
        state.routine = nil
        state.occurrences = []
        state.notice = nil
        announce(removedRoutine ? "Inbox disconnected and Daily Briefing turned off." : "Inbox disconnected.")
        scheduleRefresh()
    }

    /// Opens a citation's original outside the app, only through botd and only if botd's link is
    /// an exact Outlook on the web link. Refused while locked, and dropped if the app locks while
    /// botd answers.
    @discardableResult
    public func open(_ citation: BriefingCitation) async -> SourceOpenOutcome {
        let availability = state.availability(.openSource)
        guard availability.isEnabled else {
            state.notice = availability.problem
            return .refused(availability)
        }
        guard citation.available else {
            state.notice = BriefingNotice(.info, "The original of “\(citation.label)” isn't available.")
            return .unavailable
        }
        let started = generation
        guard let answer = await perform(.openingSource(citation.id), { service, token throws(BotAPIError) in
            try await service.resolve(citation.reference, token: token)
        }) else { return .failed }
        guard answer.state == .available, let link = answer.link, let url = SourceLinkPolicy.messageURL(link) else {
            state.notice = BriefingNotice(.info, "The original of “\(citation.label)” isn't available.")
            return .unavailable
        }
        guard started == generation, state.lock == .unlocked, !state.readOnly else {
            return .refused(state.availability(.openSource))
        }
        guard await opener.open(url) else {
            if started == generation { state.notice = BriefingNotice(.problem, "Couldn't open the original.") }
            return .failed
        }
        return .opened(url)
    }

    public func dismissNotice() {
        state.notice = nil
    }

    // MARK: Plumbing

    private func applyFlag(enabled: Bool, revision: UInt64) {
        guard state.flag == .unknown || revision >= state.flagRevision else { return }
        let flag: BriefingFlag = enabled ? .on : .off
        let was = state.flag
        state.flagRevision = revision
        guard flag != was else { return }
        state.flag = flag
        invalidate()
        switch flag {
        case .off:
            if case .awaitingConsent = state.source { state.source = .disconnected }
            if was == .on { announce("The Daily Briefing was turned off for your cohort.") }
        case .on:
            if was == .off { announce("The Daily Briefing is available.") }
        case .unknown:
            break
        }
        scheduleRefresh()
    }

    /// Drops whatever is in flight: its answer won't change anything.
    private func invalidate() {
        generation += 1
        state.activity = nil
        refreshTask?.cancel()
        refreshTask = nil
    }

    private func scheduleRefresh() {
        guard state.flag != .unknown, state.lock == .unlocked, service != nil else { return }
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            // A load replaced before it started would otherwise run as the current one.
            guard !Task.isCancelled else { return }
            await self?.refresh()
        }
    }

    private func announce(_ text: String) {
        announcements += 1
        state.announcement = BriefingAnnouncement(serial: announcements, text: text)
    }

    private func apply(sources: [BriefingSource]) {
        let was = state.source
        guard let source = sources.first(where: { $0.provider == BriefingClient.provider }), source.available else {
            state.source = .unconfigured
            return
        }
        if let account = source.account {
            state.source = .connected(account)
            if case .awaitingConsent = was {
                state.notice = nil
                announce("Inbox connected.")
            }
        } else if case .awaitingConsent(let consent) = was, consent.expiresAt > millisecondsNow {
            state.source = was
        } else {
            state.source = .disconnected
        }
    }

    private func apply(_ status: BriefingRoutineStatus) {
        state.routine = status.routine
        state.occurrences = status.occurrences
    }

    private var millisecondsNow: Int64 { Int64((now().timeIntervalSince1970 * 1000).rounded(.down)) }

    private func perform<Answer: Sendable>(
        _ activity: BriefingActivity,
        _ request: @escaping @Sendable (any BriefingService, String) async throws(BotAPIError) -> Answer
    ) async -> Answer? {
        await performInSteps(activity) { service, token, _ throws(BotAPIError) in try await request(service, token) }
    }

    /// Like `perform`, for requests that send more than once: `proceed` throws unless the model
    /// is still unlocked on the same generation, so a lock stops the next request from going out.
    private func performInSteps<Answer: Sendable>(
        _ activity: BriefingActivity,
        _ request:
            @escaping @Sendable (
                any BriefingService, String, _ proceed: @Sendable () async throws(BotAPIError) -> Void
            ) async throws(BotAPIError) -> Answer
    ) async -> Answer? {
        guard let service, let sessions else {
            state.notice = BriefingNotice(.problem, "This build doesn't connect to Servers yet.")
            return nil
        }
        let started = generation
        state.activity = activity
        defer { if started == generation { state.activity = nil } }
        let partition = self.partition
        let proceed: @Sendable () async throws(BotAPIError) -> Void = { [weak self] () async throws(BotAPIError) in
            guard await self?.isCurrent(started) == true else { throw .cancelled }
        }
        do throws(BotAPIError) {
            let token = try await sessions.token(for: partition)
            guard started == generation else { return nil }
            let answer = try await request(service, token, proceed)
            guard started == generation else { return nil }
            return answer
        } catch {
            if started == generation { handle(error) }
            return nil
        }
    }

    private func isCurrent(_ started: Int) -> Bool {
        started == generation && state.lock == .unlocked
    }

    private func handle(_ error: BotAPIError) {
        switch error {
        case .workflowDisabled(let workflow, let revision, _):
            guard workflow == Self.workflow, let value = ProtocolCounter.value(revision) else { break }
            applyFlag(enabled: false, revision: value)
            state.notice = BriefingNotice(.info, "The Daily Briefing is off for your cohort.")
        case .source(let problem, let retry, _):
            switch problem {
            case .notConnected:
                state.source = .disconnected
                state.notice = BriefingNotice(.info, "Connect your Microsoft 365 inbox first.")
            case .revoked:
                state.source = .disconnected
                state.notice = BriefingNotice(
                    .problem, "Microsoft no longer lets SuperBot read your inbox. Connect it again.")
            case .unreadable:
                state.notice = BriefingNotice(
                    .problem, "SuperBot can't open the saved connection. Disconnect and connect your inbox again.")
            case .unconfigured:
                state.source = .unconfigured
            case .busy:
                let wait = retry.map { " Try again in \($0) seconds." } ?? " Try again shortly."
                state.notice = BriefingNotice(.problem, "Microsoft 365 is busy.\(wait)")
            case .changed, .upstream:
                state.notice = BriefingNotice(.problem, "Microsoft 365 didn't answer as expected. Try again.")
            }
        case .locked:
            lockChanged(.locked)
            state.notice = BriefingNotice(.info, "Unlock SuperBot to continue.")
        case .unauthorized:
            state.notice = BriefingNotice(.problem, "You're signed out of this account. Sign in again.")
        case .updateRequired:
            state.readOnly = true
        case .notFound:
            state.notice = BriefingNotice(.info, "That's no longer there.")
            scheduleRefresh()
        case .transport:
            state.notice = BriefingNotice(.problem, "Can't reach the Server. Check your connection and try again.")
        case .cancelled:
            break
        default:
            state.notice = BriefingNotice(.problem, "Something went wrong. Try again.")
        }
    }
}

/// The schedule form's values, in botd's formats.
public enum BriefingForm {
    /// Every zone the system knows, with `zone` in the list even if it doesn't.
    public static func zones(including zone: String) -> [String] {
        var all = Set(TimeZone.knownTimeZoneIdentifiers)
        if BriefingClient.isZoneName(zone) { all.insert(zone) }
        return all.sorted()
    }

    /// `HH:MM`, or nil outside a day.
    public static func time(hour: Int, minute: Int) -> String? {
        guard (0..<24).contains(hour), (0..<60).contains(minute) else { return nil }
        let pad = { (value: Int) in value < 10 ? "0\(value)" : "\(value)" }
        return "\(pad(hour)):\(pad(minute))"
    }

    public static func components(of time: String) -> (hour: Int, minute: Int)? {
        guard BriefingClient.isRoutineTime(time) else { return nil }
        let parts = time.split(separator: ":")
        guard parts.count == 2, let hour = Int(parts[0]), let minute = Int(parts[1]) else { return nil }
        return (hour, minute)
    }
}

extension BriefingAvailability {
    var problem: BriefingNotice? {
        if case .disabled(let why) = self { return BriefingNotice(.info, why) }
        return nil
    }
}
