import BotAPI
import BotAuth
import Foundation

/// Reads one partition's session token. ``BotAuth/SessionManager`` is the real one: it refuses
/// while the app is locked and never hands out another partition's token.
public protocol AlertSessionSource: Sendable {
    func token(for partition: Partition) async throws(BotAPIError) -> String
}

extension SessionManager: AlertSessionSource {}

/// Where a tap goes: a destination inside exactly one signed-in, active Account.
public struct AlertRoute: Sendable, Equatable {
    public let partition: Partition
    public let destination: AlertDestination
    public let notificationID: String?

    public init(partition: Partition, destination: AlertDestination, notificationID: String? = nil) {
        self.partition = partition
        self.destination = destination
        self.notificationID = notificationID
    }
}

/// Why a tap went nowhere.
public enum AlertDiscard: Sendable, Equatable {
    /// The notice names no Server this device registered, or more than one matches.
    case unknownServer
    /// Its Account is signed in but not the one open: the person switched away.
    case notActive
    /// Its Account was signed out or its session ended.
    case signedOut
    /// It waited longer than the hold limit for an unlock.
    case expired
}

public enum AlertTapOutcome: Sendable, Equatable {
    case routed(AlertRoute)
    /// The app is locked: the tap waits for the unlock, then is checked again.
    case held
    case discarded(AlertDiscard)
}

/// Alerts on the native apps (ADR 0379): the APNs device token's registration with botd for the
/// Accounts open on this device, its rotation and removal, and where a tapped notice goes.
///
/// - Registration follows the open Account of each Server: ``activate(_:)`` registers the
///   current token on that Account's session (`PUT /api/v1/push/apns`); switching away or
///   ``deactivate(_:)`` removes it (`DELETE`). botd keeps one device per session and moves a token
///   to the last session that registers it, so at most one Account per Server gets alerts here.
/// - A new token from the system re-registers every open Account; botd treats it as a rotation
///   and drops the old token.
/// - Signing out removes the device on botd while the session still works (a
///   ``BotAuth/SessionManager/SignOutHook``), then forgets everything the purge covers.
/// - Nothing is sent while the app is locked; the work waits for the unlock.
/// - A tap is decoded from the opaque payload only, held while locked, and routed after the
///   unlock only when its Server maps to exactly one registered, signed-in, open Account.
public actor AlertCenter {
    public typealias Services = @Sendable (ServerEndpoint) -> any APNsRegistrationService
    /// The protocol's Server ID for an endpoint: what notifications name instead of an origin.
    public typealias ServerIdentity = @Sendable (ServerEndpoint) async throws(BotAPIError) -> String
    /// Takes notices for these Server IDs off the screen, once their Account stops getting alerts here.
    public typealias ClearDelivered = @Sendable (Set<String>) async -> Void

    private let sessions: any AlertSessionSource
    private let services: Services
    private let identify: ServerIdentity
    private let store: any AlertRegistrationStore
    private let platform: APNsPlatform
    private let holdLimit: TimeInterval
    private let removalTimeout: Duration
    private let now: @Sendable () -> Date
    private let clearDelivered: ClearDelivered

    private var book = AlertBook()
    private var loaded = false
    private var deviceToken: APNsDeviceToken?
    /// The token each Account's session was given during this launch.
    private var sent: [Partition: APNsDeviceToken] = [:]
    /// The open Account of each Server, most recently opened last.
    private var active: [Partition] = []
    private var lockState: LockState = .locked
    /// The latest tap, with the Account its Server mapped to when it was tapped.
    private var pending: (payload: AlertPayload, at: Date, partition: Partition)?
    /// Bumped whenever an Account is opened, switched away from or signed out, so a registration
    /// that was in flight then isn't recorded.
    private var generations: [Partition: Int] = [:]
    private var reconciling = false
    private var again = false
    private var observers: [UUID: AsyncStream<AlertRoute>.Continuation] = [:]
    private var follower: Task<Void, Never>?
    private var attached = false

    /// - Parameters:
    ///   - holdLimit: How long a tap waits for an unlock before it's dropped.
    ///   - removalTimeout: How long a sign-out waits for botd to remove the device.
    public init(
        sessions: any AlertSessionSource,
        store: any AlertRegistrationStore,
        platform: APNsPlatform = .current,
        services: @escaping Services = { APNsClient.live(endpoint: $0) },
        identify: @escaping ServerIdentity = { endpoint throws(BotAPIError) in
            try await BotClient.live(endpoint: endpoint).discover().serverID
        },
        holdLimit: TimeInterval = 30 * 60,
        removalTimeout: Duration = .seconds(5),
        now: @escaping @Sendable () -> Date = { Date() },
        clearDelivered: @escaping ClearDelivered = { _ in }
    ) {
        self.sessions = sessions
        self.store = store
        self.platform = platform
        self.services = services
        self.identify = identify
        self.holdLimit = holdLimit
        self.removalTimeout = removalTimeout
        self.now = now
        self.clearDelivered = clearDelivered
    }

    /// Wires this center to the app's sessions: sign-outs remove the device first and purges
    /// forget what they cover; lock changes are followed. Only the first call does anything.
    public func attach(to manager: SessionManager) async {
        guard !attached else { return }
        attached = true
        await manager.addSignOutHook { [weak self] partition, credential in
            await self?.signingOut(partition, credential: credential)
        }
        await manager.addPurgeHook { [weak self] scope in
            await self?.purge(scope)
        }
        let states = await manager.lockStates()
        follower = Task { [weak self] in
            for await state in states {
                guard let self else { return }
                await self.lockChanged(state)
            }
        }
    }

    // MARK: Device token

    /// The system's current APNs token, at every launch and whenever it changes.
    public func deviceTokenChanged(_ token: APNsDeviceToken) async {
        await ensureLoaded()
        guard token != deviceToken else { return }
        deviceToken = token
        await reconcile()
    }

    // MARK: Accounts

    /// A window opened `partition`: it gets alerts, in place of any other Account on its Server.
    /// Always registers again, so a session that replaced an earlier one gets the token too.
    public func activate(_ partition: Partition) async {
        await ensureLoaded()
        for other in active where other != partition && other.server == partition.server {
            leave(other)
        }
        // Its session may have been replaced: a registration still in flight was sent with the
        // old one and mustn't count for the new one.
        generations[partition, default: 0] += 1
        active.removeAll { $0.server == partition.server }
        active.append(partition)
        sent[partition] = nil
        await reconcile()
    }

    /// No window shows `partition` any more: it stops getting alerts here.
    public func deactivate(_ partition: Partition) async {
        await ensureLoaded()
        leave(partition)
        active.removeAll { $0 == partition }
        await reconcile()
    }

    /// A window moved from one Account or Server to another.
    public func switchAccount(from old: Partition?, to new: Partition) async {
        await ensureLoaded()
        if let old, old != new {
            leave(old)
            active.removeAll { $0 == old }
        }
        await activate(new)
    }

    /// `partition` stops being open: a registration in flight for it isn't recorded, and a tap
    /// held for it is dropped, so reopening it before the unlock can't bring the tap back.
    private func leave(_ partition: Partition) {
        generations[partition, default: 0] += 1
        if pending?.partition == partition { pending = nil }
    }

    /// What botd has been told, as this device last recorded it.
    public func registrations() async -> [AlertRegistration] {
        await ensureLoaded()
        return book.registrations
    }

    /// Accounts whose removal botd hasn't confirmed yet.
    public func retiring() async -> [Partition] {
        await ensureLoaded()
        return book.retiring
    }

    // MARK: Lock

    /// Follows the app lock. Unlocking releases a held tap, then sends what waited.
    @discardableResult
    public func lockChanged(_ state: LockState) async -> AlertRoute? {
        await ensureLoaded()
        lockState = state
        guard state == .unlocked else { return nil }
        var route: AlertRoute?
        if case .routed(let routed) = await release() { route = routed }
        await reconcile()
        return route
    }

    // MARK: Taps

    /// A notice was tapped. Its Server must map to exactly one registered Account now, and the
    /// tap only ever goes to that Account. Only the latest tap is kept.
    @discardableResult
    public func tapped(_ payload: AlertPayload) async -> AlertTapOutcome {
        await ensureLoaded()
        pending = nil
        guard let partition = owner(of: payload) else { return .discarded(.unknownServer) }
        pending = (payload, now(), partition)
        guard lockState == .unlocked else { return .held }
        return await release() ?? .held
    }

    private func owner(of payload: AlertPayload) -> Partition? {
        guard let server = payload.server else { return nil }
        let matches = book.registrations.filter { $0.serverID == server }
        guard matches.count == 1 else { return nil }
        return matches[0].partition
    }

    /// Every routed tap, for the scene that navigates.
    public func routes() -> AsyncStream<AlertRoute> {
        let (stream, continuation) = AsyncStream.makeStream(of: AlertRoute.self, bufferingPolicy: .bufferingNewest(4))
        let id = UUID()
        observers[id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { await self?.removeObserver(id) }
        }
        return stream
    }

    private func release() async -> AlertTapOutcome? {
        guard let held = pending else { return nil }
        pending = nil
        let age = now().timeIntervalSince(held.at)
        guard age >= 0, age <= holdLimit else { return .discarded(.expired) }
        let partition = held.partition
        guard owner(of: held.payload) == partition else { return .discarded(.notActive) }
        guard active.contains(partition) else { return .discarded(.notActive) }
        do throws(BotAPIError) {
            _ = try await sessions.token(for: partition)
        } catch .locked {
            if pending == nil { pending = held }
            return .held
        } catch {
            return .discarded(.signedOut)
        }
        guard lockState == .unlocked else {
            if pending == nil { pending = held }
            return .held
        }
        guard owner(of: held.payload) == partition else { return .discarded(.notActive) }
        guard active.contains(partition) else { return .discarded(.notActive) }
        let route = AlertRoute(
            partition: partition, destination: held.payload.destination, notificationID: held.payload.id)
        for continuation in observers.values { continuation.yield(route) }
        return .routed(route)
    }

    // MARK: Sign-out and purge

    /// Before botd ends `partition`'s session: remove its device with the session while it still
    /// works, waiting at most `removalTimeout`. botd also drops the device when the session ends;
    /// this covers a revocation that doesn't get through.
    public func signingOut(_ partition: Partition, credential: SessionCredential) async {
        await ensureLoaded()
        let known = book.registrations.contains { $0.partition == partition } || book.retiring.contains(partition)
            || sent[partition] != nil
        let dropped = forgetLocally { $0 == partition }
        await store.save(book)
        if !dropped.isEmpty { await clearDelivered(dropped) }
        guard known, let endpoint = try? ServerEndpoint(partition.server.origin) else { return }
        let service = services(endpoint)
        await within(removalTimeout) {
            _ = try? await service.remove(token: credential.reveal())
        }
    }

    /// A ``BotAuth/SessionManager/PurgeHook``: forgets every registration, removal and held tap
    /// the scope covers.
    public func purge(_ scope: PurgeScope) async {
        await ensureLoaded()
        let dropped = forgetLocally(scope.covers)
        await store.save(book)
        if !dropped.isEmpty { await clearDelivered(dropped) }
    }

    /// Forgets everything about the covered Accounts. Returns the Server IDs that no longer
    /// have an Account here.
    private func forgetLocally(_ covers: (Partition) -> Bool) -> Set<String> {
        let gone = Set(book.registrations.map(\.partition) + book.retiring + active + Array(sent.keys)).filter(covers)
        for partition in gone { generations[partition, default: 0] += 1 }
        if let held = pending, covers(held.partition) { pending = nil }
        let dropped = Set(book.registrations.filter { covers($0.partition) }.map(\.serverID))
        active.removeAll(where: covers)
        sent = sent.filter { !covers($0.key) }
        book.registrations.removeAll { covers($0.partition) }
        book.retiring.removeAll(where: covers)
        return dropped
    }

    // MARK: Reconciling with botd

    private func ensureLoaded() async {
        guard !loaded else { return }
        let stored = await store.load()
        guard !loaded else { return }
        loaded = true
        book = stored
        // Until a window says otherwise, the Accounts registered last time are the open ones,
        // so a tap that launched the app can still be routed after the unlock.
        for registration in stored.registrations where !active.contains(where: { $0.server == registration.partition.server }) {
            active.append(registration.partition)
        }
    }

    /// Removes the device from Accounts no longer open, then registers the current token on
    /// every open one. One pass at a time; a change during a pass runs another.
    private func reconcile() async {
        if reconciling {
            again = true
            return
        }
        reconciling = true
        defer { reconciling = false }
        repeat {
            again = false
            guard lockState == .unlocked else { return }
            await retireStale()
            await registerActive()
        } while again
    }

    private func retireStale() async {
        var changed = false
        for registration in book.registrations where !active.contains(registration.partition) {
            if !book.retiring.contains(registration.partition) { book.retiring.append(registration.partition) }
            changed = true
        }
        // Forgotten first, so taps for these Accounts are discarded from now on.
        let dropped = Set(book.registrations.filter { !active.contains($0.partition) }.map(\.serverID))
        book.registrations.removeAll { !active.contains($0.partition) }
        for partition in book.retiring { sent[partition] = nil }
        if changed {
            await store.save(book)
            await clearDelivered(dropped)
        }

        for partition in book.retiring {
            guard lockState == .unlocked else { return }
            if active.contains(partition) {
                book.retiring.removeAll { $0 == partition }
                await store.save(book)
                continue
            }
            if await remove(partition) {
                book.retiring.removeAll { $0 == partition }
                await store.save(book)
            }
        }
    }

    /// Whether `partition`'s session no longer has this device on botd.
    private func remove(_ partition: Partition) async -> Bool {
        guard let endpoint = try? ServerEndpoint(partition.server.origin) else { return true }
        do throws(BotAPIError) {
            let token = try await sessions.token(for: partition)
            _ = try await services(endpoint).remove(token: token)
            return true
        } catch .unauthorized {
            // The session is over, and botd dropped its device with it.
            return true
        } catch {
            return false
        }
    }

    private func registerActive() async {
        guard let device = deviceToken else { return }
        for partition in active {
            guard lockState == .unlocked, deviceToken == device else { return }
            let known = book.registrations.first { $0.partition == partition }
            if sent[partition] == device, known != nil { continue }
            guard let endpoint = try? ServerEndpoint(partition.server.origin) else { continue }
            let generation = generations[partition, default: 0]
            let serverID: String
            do throws(BotAPIError) {
                let token = try await sessions.token(for: partition)
                if let known {
                    serverID = known.serverID
                } else {
                    let discovered = try await identify(endpoint)
                    guard let valid = AlertPayload.opaque(discovered) else {
                        throw BotAPIError.malformedResponse("discovery named an unusable Server ID")
                    }
                    serverID = valid
                }
                // Discovery waited on the network: the app may have locked, or the Account
                // changed, meanwhile.
                guard lockState == .unlocked, deviceToken == device else { return }
                guard generation == generations[partition, default: 0], active.contains(partition) else {
                    again = true
                    continue
                }
                _ = try await services(endpoint).register(
                    device, platform: platform, approvals: nil, routines: nil, token: token)
            } catch .locked {
                return
            } catch {
                // Tried again at the next token, switch or unlock.
                continue
            }
            guard generation == generations[partition, default: 0], active.contains(partition) else {
                // Switched away or signed out while this was sent: take it back off botd if the
                // session still exists, or send it again if the Account was reopened meanwhile.
                if !active.contains(partition), !book.retiring.contains(partition) {
                    book.retiring.append(partition)
                }
                again = true
                continue
            }
            guard deviceToken == device else {
                again = true
                return
            }
            book.registrations.removeAll { $0.partition == partition || $0.serverID == serverID }
            book.registrations.append(AlertRegistration(partition: partition, serverID: serverID))
            book.retiring.removeAll { $0 == partition }
            sent[partition] = device
            await store.save(book)
        }
    }

    private func within(_ limit: Duration, _ work: @escaping @Sendable () async -> Void) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await work() }
            group.addTask { try? await Task.sleep(for: limit) }
            _ = await group.next()
            group.cancelAll()
        }
    }

    private func removeObserver(_ id: UUID) {
        observers[id] = nil
    }
}

extension APNsPlatform {
    /// The platform this build runs on.
    public static var current: APNsPlatform {
        #if os(macOS)
        .macos
        #else
        .ios
        #endif
    }
}
