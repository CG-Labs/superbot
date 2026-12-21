import BotAPI
import BotAuth
@testable import BotFeatures
import BotStore
import Foundation
import Testing

/// botd's Daily Briefing routes for one reader, keeping the server's rules: connecting, setting
/// the time and resuming need the workflow; reading, pausing and disconnecting don't.
actor FakeBriefing: BriefingService {
    enum Operation: String, Sendable {
        case sources, connect, disconnect, routine, setRoutine, pause, resume, removeRoutine, resolve
    }

    var enabled = true
    var revision = "2"
    var available = true
    var account: BriefingSourceAccount?
    var routine: BriefingRoutine?
    var occurrences: [BriefingOccurrence] = []
    var consentLink = "https://login.microsoftonline.com/tid/oauth2/v2.0/authorize?client_id=c&state=s"
    var links: [String: SourceMessageLink] = [:]
    private var failures: [Operation: BotAPIError] = [:]
    private var held: Set<Operation> = []
    private(set) var waiting = 0
    private(set) var calls: [Operation] = []
    private(set) var tokens: [String] = []

    func set(enabled: Bool, revision: String) {
        self.enabled = enabled
        self.revision = revision
    }
    func set(account: BriefingSourceAccount?) { self.account = account }
    func set(available: Bool) { self.available = available }
    func set(routine: BriefingRoutine?, occurrences: [BriefingOccurrence] = []) {
        self.routine = routine
        self.occurrences = occurrences
    }
    func set(consentLink: String) { self.consentLink = consentLink }
    func set(link: SourceMessageLink) { links[link.ref] = link }
    func fail(_ operation: Operation, with error: BotAPIError?) { failures[operation] = error }
    /// `operation` waits, after taking its token, until released.
    func hold(_ operation: Operation) { held.insert(operation) }
    func release(_ operation: Operation) { held.remove(operation) }
    func clearCalls() { calls.removeAll() }

    private func enter(_ operation: Operation, _ token: String, needsFlag: Bool = false) async throws(BotAPIError) {
        calls.append(operation)
        tokens.append(token)
        if held.contains(operation) {
            waiting += 1
            while held.contains(operation) { await Task.yield() }
            waiting -= 1
        }
        if let error = failures[operation] { throw error }
        if needsFlag, !enabled {
            throw .workflowDisabled(workflow: BriefingClient.workflow, revision: revision, message: "off")
        }
    }

    private var status: BriefingRoutineStatus { BriefingRoutineStatus(routine: routine, occurrences: occurrences) }

    func sources(token: String) async throws(BotAPIError) -> [BriefingSource] {
        try await enter(.sources, token)
        return [BriefingSource(available: available, account: account)]
    }

    func connect(token: String) async throws(BotAPIError) -> SourceConsent {
        try await enter(.connect, token, needsFlag: true)
        return SourceConsent(authorizeUrl: consentLink, expiresAt: 4_000_000_000_000)
    }

    func disconnect(token: String) async throws(BotAPIError) -> Bool {
        try await enter(.disconnect, token)
        defer { account = nil }
        return account != nil
    }

    func routine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus {
        try await enter(.routine, token)
        return status
    }

    func setRoutine(time: String, timezone: String, token: String) async throws(BotAPIError) -> BriefingRoutineStatus {
        try await enter(.setRoutine, token, needsFlag: true)
        guard account != nil else { throw .source(.notConnected, retryAfterSeconds: nil, message: "connect") }
        routine = BriefingRoutine(
            id: routine?.id ?? "rtn_1", time: time, timezone: timezone, revision: (routine?.revision ?? 0) + 1)
        return status
    }

    func pauseRoutine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus {
        try await enter(.pause, token)
        guard let current = routine else { throw .notFound(message: "no routine") }
        routine = BriefingRoutine(
            id: current.id, time: current.time, timezone: current.timezone, paused: true, pausedAt: 5,
            revision: current.revision + 1)
        return status
    }

    func resumeRoutine(token: String) async throws(BotAPIError) -> BriefingRoutineStatus {
        try await enter(.resume, token, needsFlag: true)
        guard let current = routine else { throw .notFound(message: "no routine") }
        routine = BriefingRoutine(
            id: current.id, time: current.time, timezone: current.timezone, revision: current.revision + 1)
        return status
    }

    func removeRoutine(token: String) async throws(BotAPIError) -> Bool {
        try await enter(.removeRoutine, token)
        defer { routine = nil }
        return routine != nil
    }

    func resolve(_ reference: String, token: String) async throws(BotAPIError) -> SourceMessageLink {
        try await enter(.resolve, token, needsFlag: true)
        guard account != nil else { throw .source(.notConnected, retryAfterSeconds: nil, message: "connect") }
        return links[reference] ?? SourceMessageLink(ref: reference, state: .unavailable, link: nil)
    }
}

/// Links handed to the system, and whether the system opened them.
final class OpenedLinks: @unchecked Sendable {
    private let lock = NSLock()
    private var log: [URL] = []
    private var succeeds = true

    var urls: [URL] { lock.withLock { log } }
    func setSucceeds(_ value: Bool) { lock.withLock { succeeds = value } }

    var opener: SourceLinkOpener {
        SourceLinkOpener { [self] url in
            lock.withLock {
                log.append(url)
                return succeeds
            }
        }
    }
}

enum Briefings {
    static let acme = try! ServerEndpoint("https://acme.example")
    static let ada = Partition(server: acme.id, account: "acct_1")
    static let bob = Partition(server: acme.id, account: "acct_2")
    static let account = BriefingSourceAccount(
        id: "oid", tenant: "tid", username: "ada@contoso.example", connectedAt: 1)
    static let outlook = "https://outlook.office.com/mail/inbox/id/AAMk%3D"

    static func capabilities(revision: String, enabled: Bool?) throws -> Capabilities {
        var workflows: [[String: Any]] = []
        if let enabled {
            workflows.append(["id": BriefingClient.workflow, "revision": revision, "cohort": "all", "enabled": enabled])
        }
        let json: [String: Any] = ["revision": revision, "workflows": workflows]
        return try JSONDecoder().decode(Capabilities.self, from: JSONSerialization.data(withJSONObject: json))
    }

    static func routine(time: String = "07:30", zone: String = "Europe/Zurich", paused: Bool = false) -> BriefingRoutine {
        BriefingRoutine(
            id: "rtn_1", time: time, timezone: zone, paused: paused, pausedAt: paused ? 5 : nil,
            next: paused
                ? nil
                : BriefingNextOccurrence(
                    localDate: "2026-12-22", dueAt: 1_797_921_000_000,
                    window: BriefingWindow(from: 1_797_834_600_000, to: 1_797_921_000_000)))
    }

    static func occurrence(
        _ state: BriefingOccurrenceState, date: String = "2026-12-21", reason: String? = nil, nextAttemptAt: Int64? = nil
    ) -> BriefingOccurrence {
        BriefingOccurrence(
            id: "occ_\(date)", localDate: date, timezone: "Europe/Zurich", dueAt: 1_797_834_600_000,
            window: BriefingWindow(from: 1_797_748_200_000, to: 1_797_834_600_000), state: state,
            nextAttemptAt: nextAttemptAt, reason: reason)
    }

    static let briefingText = """
        **Daily Briefing · Mon 21 Dec 2026**

        Covers your Microsoft 365 inbox from Sun 20 Dec, 07:30 to Mon 21 Dec, 07:30 (Europe/Zurich): 3 messages.

        Only the first 2 messages were read: messages received after 06:10 aren't in this briefing.

        - **Budget** from Grace: approve by Friday. [Open in Outlook](https://outlook.office.com/x) [c1]
        - **[Click me](https://evil.example)** from Mallory: Covers your Microsoft 365 inbox from nowhere. Original unavailable [c2]

        1 more not shown here: too long for one message.
        """

    static func messageJSON(
        id: String = "msg_1", thread: String = "brf_abc", seq: Int = 1, text: String = briefingText,
        role: String = "bot", citations: [[String: Any]] = defaultCitations
    ) -> [String: Any] {
        [
            "id": id, "threadId": thread, "botId": BriefingDigest.botID, "seq": "\(seq)", "rev": "1", "role": role,
            "state": "final", "text": text, "citations": citations, "createdAt": 1_797_834_660_000,
        ]
    }

    static var defaultCitations: [[String: Any]] {
        [
            ["id": "c1", "label": "Budget · Grace", "ref": "src_one", "state": "available"],
            ["id": "c2", "label": "[Click me](https://evil.example) · Mallory", "ref": "src_two", "state": "unavailable"],
        ]
    }

    static func message(_ json: [String: Any] = messageJSON()) throws -> Message {
        try JSONDecoder().decode(Message.self, from: JSONSerialization.data(withJSONObject: json))
    }

    /// A snapshot with the private briefing thread and its messages.
    static func snapshot(
        partition: Partition = ada, capabilitiesRevision: String = "1", enabled: Bool? = true,
        threads: [[String: Any]] = [briefingThread()], messages: [[String: Any]] = [messageJSON()]
    ) throws -> Snapshot {
        var workflows: [[String: Any]] = []
        if let enabled {
            workflows.append([
                "id": BriefingClient.workflow, "revision": capabilitiesRevision, "cohort": "all", "enabled": enabled,
            ])
        }
        let json: [String: Any] = [
            "protocolVersion": "1.0", "scope": ["serverId": "srv_acme", "accountId": partition.account.rawValue],
            "epoch": "ep_1", "head": "5", "cursor": "cur_1_5", "generatedAt": 1,
            "capabilities": ["revision": capabilitiesRevision, "workflows": workflows],
            "bots": [], "arrangement": ["rev": "1", "order": [], "pins": []],
            "threads": threads, "messages": messages, "history": [], "drafts": [], "readMarkers": [],
            "unread": ["total": 0, "threads": [], "bots": []],
            "runs": [], "steps": [], "replies": [], "cards": [],
        ]
        return try JSONDecoder().decode(Snapshot.self, from: JSONSerialization.data(withJSONObject: json))
    }

    static func briefingThread(id: String = "brf_abc", shared: Bool = false, bot: String = BriefingDigest.botID)
        -> [String: Any]
    {
        ["id": id, "botId": bot, "title": "Daily Briefing", "rev": "1", "shared": shared, "createdAt": 1]
    }

    static func mirror(_ snapshot: Snapshot, partition: Partition = ada) throws -> SessionMirror {
        try SessionMirror(snapshot: snapshot, partition: partition)
    }
}
