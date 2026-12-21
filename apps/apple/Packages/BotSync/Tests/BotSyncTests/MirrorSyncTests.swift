import BotAPI
import BotStore
@testable import BotSync
import Foundation
import Testing

/// A persistence that fails writes or deletes on demand.
final class FlakyPersistence: MirrorPersistence, @unchecked Sendable {
    struct WriteFailed: Error {}

    let inner = InMemoryMirrorPersistence()
    private let lock = NSLock()
    private var failing = false
    private var failingRemoves = false

    var failWrites: Bool {
        get { lock.withLock { failing } }
        set { lock.withLock { failing = newValue } }
    }

    var failRemoves: Bool {
        get { lock.withLock { failingRemoves } }
        set { lock.withLock { failingRemoves = newValue } }
    }

    func read(_ partition: Partition) throws -> Data? { try inner.read(partition) }

    func write(_ record: Data, for partition: Partition) throws {
        if failWrites { throw WriteFailed() }
        try inner.write(record, for: partition)
    }

    func remove(_ scope: MirrorScope) throws {
        if failRemoves { throw WriteFailed() }
        try inner.remove(scope)
    }
}

/// The M1 mid-stream join, driven end to end through ``MirrorSync`` against a scripted botd:
/// requests must go out exactly as the fixture shows, and every device must end on the same
/// mirror the fixture expects.
@Suite struct MirrorSyncTests {
    static let m1 = "m1-stream-mid-join.json"
    let partition = try! Fixtures.partition(server: "srv_home", account: "acct_ana")

    private func engine(_ botd: ScriptedBotd, store: MirrorStore) -> MirrorSync {
        let partition = self.partition
        return MirrorSync(partition: partition, store: store, serverID: "srv_home") {
            try BotClient.scripted(botd, partition: partition)
        }
    }

    /// What every M1 device ends on.
    private func expectFinalM1(_ mirror: SessionMirror?, _ device: String) throws {
        let mirror = try #require(mirror, "\(device) holds a mirror")
        #expect(mirror.epoch == "ep_1" && mirror.sequence == 44 && mirror.cursor == "cur_1_44", "\(device)")
        #expect(mirror.messages["th_1"]?.map(\.text) == [
            "Morning. Ask me about your day.", "What’s on today?", "You’ve got two meetings and a call. Lunch is free.",
        ], "\(device)")
        #expect(mirror.previews.isEmpty, "\(device): the final message replaced the preview")
        #expect(mirror.drafts["th_1"]?.rev == "3" && mirror.drafts["th_1"]?.text == "", "\(device)")
        #expect(mirror.readMarkers["th_1"]?.seq == "39", "\(device)")
        #expect(mirror.unread.total == 1, "\(device)")
        #expect(mirror.runs["run_1"]?.state.rawValue == "succeeded", "\(device)")
        #expect(mirror.steps["stp_1"]?.state.rawValue == "succeeded", "\(device)")
    }

    /// The iPhone streams the reply, drops offline mid-reply, relaunches from disk, and resumes
    /// from its stored cursor without a snapshot; the resumed commit lands the final message and
    /// fences the late delta.
    @Test func iPhoneResumesFromItsStoredCursorAfterARelaunch() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("sync-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let botd = ScriptedBotd(try ScriptedBotd.script(fixture: Self.m1, window: "iphone"), label: "iphone")

        let first = MirrorStore(persistence: FileMirrorPersistence(directory: root))
        let ending = await engine(botd, store: first).connect()
        guard case .interrupted(.transport) = ending else {
            Issue.record("going offline interrupts the stream, got \(ending)")
            return
        }
        let midway = try #require(await first.mirror(for: partition))
        #expect(midway.sequence == 42 && midway.cursor == "cur_1_42")
        #expect(midway.transcript(of: "th_1").map(\.text).last == "You’ve got two meetings and a call.")

        let relaunched = MirrorStore(persistence: FileMirrorPersistence(directory: root))
        let resumed = try #require(await relaunched.mirror(for: partition))
        #expect(resumed.sequence == 42, "the stored cursor matches the stored projection")
        #expect(resumed.previews["rpl_1"]?.text == "", "deltas after the last commit aren't stored; the stream resends them")

        let sync = engine(botd, store: relaunched)
        var phases = await sync.phases().makeAsyncIterator()
        #expect(await sync.connect() == .streamClosed)
        #expect(botd.sent.map(\.route) == ["/api/v1/snapshot", "/api/v1/events", "/api/v1/events"])
        #expect(botd.sent.map(\.cursor) == [nil, "cur_1_40", "cur_1_42"])
        #expect(botd.remaining == 0)
        try expectFinalM1(await relaunched.mirror(for: partition), "iphone")

        var seen: [SyncPhase] = []
        for _ in 0..<5 { if let phase = await phases.next() { seen.append(phase) } }
        let at = { (sequence: UInt64) in StreamCursor(partition: self.partition, sequence: sequence) }
        #expect(seen == [.disconnected, .replaying(at(42)), .replaying(at(43)), .replaying(at(44)), .live(at(44))])
    }

    /// The Mac joins mid-stream from a snapshot carrying the prefix, ignores a duplicate, refetches
    /// after a hole, and only then may act.
    @Test func macRepairsAHoleAndCatchesUp() async throws {
        let botd = ScriptedBotd(try ScriptedBotd.script(fixture: Self.m1, window: "mac"), label: "mac")
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let sync = engine(botd, store: store)
        let ending = await sync.run(policy: .immediate)
        #expect(ending == .unauthorized("signed out"), "the script ran out")
        #expect(botd.sent.prefix(3).map(\.route) == ["/api/v1/snapshot", "/api/v1/events", "/api/v1/replies/rpl_1"])
        #expect(botd.sent.dropFirst(3).first?.cursor == "cur_1_44", "after the Server closed, it resumed from the head")
        try expectFinalM1(await store.mirror(for: partition), "mac")
    }

    /// The web device's stored mirror is from an old epoch: botd refuses its cursor, so it
    /// rebuilds; a reordered commit then breaks the stream, so it rebuilds again and catches up.
    @Test func webRebuildsAfterAnEpochChangeAndAGap() async throws {
        let botd = ScriptedBotd(try ScriptedBotd.script(fixture: Self.m1, window: "web"), label: "web")
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let old = try Fixtures.decode(Snapshot.self, try Wire.snapshot(epoch: "ep_0", head: "17", cursor: "cur_0_17"))
        try await store.rebuild(await store.lease(partition), from: old)

        let ending = await engine(botd, store: store).run(policy: .immediate)
        #expect(ending == .unauthorized("signed out"))
        #expect(botd.sent.map(\.route).prefix(6) == [
            "/api/v1/events", "/api/v1/snapshot", "/api/v1/events", "/api/v1/snapshot", "/api/v1/events", "/api/v1/events",
        ])
        #expect(botd.sent.map(\.cursor).prefix(6) == ["cur_0_17", nil, "cur_1_40", nil, "cur_1_44", "cur_1_44"])
        try expectFinalM1(await store.mirror(for: partition), "web")
    }

    @Test func everyDeviceShowsTheSameThread() async throws {
        var transcripts: [[TranscriptItem]] = []
        for device in ["mac", "web"] {
            let botd = ScriptedBotd(try ScriptedBotd.script(fixture: Self.m1, window: device), label: device)
            let store = MirrorStore(persistence: InMemoryMirrorPersistence())
            if device == "web" {
                let old = try Fixtures.decode(Snapshot.self, try Wire.snapshot(epoch: "ep_0", head: "17", cursor: "cur_0_17"))
                try await store.rebuild(await store.lease(partition), from: old)
            }
            _ = await engine(botd, store: store).run(policy: .immediate)
            transcripts.append(try #require(await store.mirror(for: partition)).transcript(of: "th_1"))
        }
        #expect(transcripts[0] == transcripts[1])
    }

    /// A commit that can't be stored leaves the stored cursor where it was, so the next connect
    /// resumes before it and botd sends it again.
    @Test func aCommitThatCantBeStoredIsReplayedOnResume() async throws {
        let persistence = FlakyPersistence()
        let store = MirrorStore(persistence: persistence)
        let message: [String: Any] = [
            "kind": "message.created",
            "message": [
                "id": "m11", "threadId": "th_1", "botId": "bot_1", "seq": "11", "rev": "1", "role": "bot",
                "state": "final", "text": "Hi", "createdAt": 1,
            ] as [String: Any],
        ]
        let records = try Fixtures.sse([Wire.commit(seq: 11, changes: [message]), Wire.caughtUp(seq: 11)])
        let snapshot = try Fixtures.json(try Wire.snapshot())
        let botd = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: snapshot) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") {
                persistence.failWrites = true
                return ScriptedBotd.stream(records)
            },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") {
                persistence.failWrites = false
                return ScriptedBotd.stream(records)
            },
        ])
        let sync = engine(botd, store: store)
        guard case .storage = await sync.connect() else {
            Issue.record("a failed write ends the connection")
            return
        }
        #expect(await store.mirror(for: partition)?.sequence == 10)
        #expect(await sync.connect() == .streamClosed)
        let mirror = try #require(await store.mirror(for: partition))
        #expect(mirror.sequence == 11 && mirror.messages["th_1"]?.map(\.id) == ["m11"])
    }

    @Test func aResetRebuildsFromAFreshSnapshot() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let first = try Fixtures.json(try Wire.snapshot(head: "10"))
        let second = try Fixtures.json(try Wire.snapshot(epoch: "ep_2", head: "1"))
        let reset = try Fixtures.sse([["event": "reset", "data": ["code": "resnapshot_required", "reason": "access_changed", "error": "access changed"]]])
        let botd = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: first) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") { ScriptedBotd.stream(reset) },
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: second) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_2_1") {
                ScriptedBotd.stream(try Fixtures.sse([Wire.caughtUp(epoch: "ep_2", seq: 1)]))
            },
        ])
        let sync = engine(botd, store: store)
        #expect(await sync.connect() == .resnapshot(.accessChanged))
        #expect(await store.isStale(partition))
        #expect(await sync.connect() == .streamClosed)
        #expect(await store.mirror(for: partition)?.epoch == "ep_2")
        #expect(await !store.isStale(partition))
    }

    @Test func caughtUpForAnotherEpochRebuilds() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let snapshot = try Fixtures.json(try Wire.snapshot())
        let botd = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: snapshot) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") {
                ScriptedBotd.stream(try Fixtures.sse([Wire.caughtUp(epoch: "ep_9", seq: 10)]))
            },
        ])
        #expect(await engine(botd, store: store).connect() == .resnapshot(.epochChanged))
    }

    @Test func aMalformedRecordFreezesAndRebuilds() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let snapshot = try Fixtures.json(try Wire.snapshot())
        let botd = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: snapshot) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") {
                ScriptedBotd.stream("event: commit\nid: cur_ep_1_11\ndata: {\"nope\":1}\n\n")
            },
        ])
        let sync = engine(botd, store: store)
        guard case .resnapshot(.malformed) = await sync.connect() else {
            Issue.record("a malformed record asks for a rebuild")
            return
        }
        guard case .frozen(.malformed) = await sync.phase else {
            Issue.record("the window stays frozen until a fresh snapshot")
            return
        }
    }

    @Test func aRequiredUpdateStopsTheRunLoop() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let body = #"{"code":"update_required","error":"update","serverVersion":"1.1","clientVersion":"1.0","direction":"client_older","action":"update_client","readOnlyFormats":[]}"#
        let botd = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 426, json: body) },
        ])
        guard case .updateRequired = await engine(botd, store: store).run(policy: .immediate) else {
            Issue.record("a required update stops syncing")
            return
        }
        #expect(botd.sent.count == 1)
    }

    /// An update-required ending, from a `426` or a stream record, keeps the phase so windows
    /// keep saying what to update; only the next connect clears it.
    @Test func aRequiredUpdateKeepsItsGuidanceUntilAReconnect() async throws {
        let body = #"{"code":"update_required","error":"update","serverVersion":"1.1","clientVersion":"1.0","direction":"client_older","action":"update_client","readOnlyFormats":[]}"#
        let record = try #require(try JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any])
        let snapshot = try Fixtures.json(try Wire.snapshot())
        let stream = try Fixtures.sse([Wire.caughtUp(seq: 10), ["event": "update_required", "data": record]])
        let scripts: [[ScriptedBotd.Exchange]] = [
            [.init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 426, json: body) }],
            [
                .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: snapshot) },
                .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_10") { ScriptedBotd.openStream(stream) },
            ],
        ]
        for script in scripts {
            let sync = engine(ScriptedBotd(script), store: MirrorStore(persistence: InMemoryMirrorPersistence()))
            guard case .updateRequired = await sync.run(policy: .immediate),
                case .frozen(.updateRequired) = await sync.phase
            else {
                Issue.record("windows keep saying what to update")
                continue
            }
            guard case .unauthorized = await sync.connect() else {
                Issue.record("the reconnect reached botd")
                continue
            }
            #expect(await sync.phase == .disconnected)
        }
    }

    /// An engine that was replaced while its snapshot was on its way can't overwrite what its
    /// replacement wrote.
    @Test func aReplacedEngineCantOverwriteItsReplacement() async throws {
        let persistence = InMemoryMirrorPersistence()
        let store = MirrorStore(persistence: persistence)
        let latch = Latch()
        let stale = try Fixtures.json(try Wire.snapshot())
        let fresh = try Fixtures.json(try Wire.snapshot(head: "20"))
        let caughtUp = try Fixtures.sse([Wire.caughtUp(seq: 20)])
        let oldBotd = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) {
                await latch.wait()
                return ScriptedBotd.response(status: 200, json: stale)
            },
        ], label: "old")
        let newBotd = ScriptedBotd([
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { ScriptedBotd.response(status: 200, json: fresh) },
            .init(method: "GET", route: "/api/v1/events", cursor: "cur_ep_1_20") { ScriptedBotd.openStream(caughtUp) },
        ], label: "new")

        let old = engine(oldBotd, store: store)
        let oldRun = Task { await old.connect() }
        await eventually("the old snapshot was requested") { oldBotd.sent.count == 1 }
        let replacement = engine(newBotd, store: store)
        let newRun = Task { await replacement.connect() }
        await eventually("the replacement is live") { await replacement.allowsActions }

        await latch.release()
        #expect(await oldRun.value == .purged)
        #expect(await store.mirror(for: partition)?.sequence == 20)
        #expect(await MirrorStore(persistence: persistence).mirror(for: partition)?.sequence == 20)
        #expect(await replacement.allowsActions)
        newRun.cancel()
    }

    @Test func aLockedAppStopsWithoutARequest() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let sync = MirrorSync(partition: partition, store: store) { throw BotAPIError.locked }
        #expect(await sync.run(policy: .immediate) == .locked)
    }

    @Test func transportFailuresBackOff() async throws {
        let store = MirrorStore(persistence: InMemoryMirrorPersistence())
        let delays = DelayLog()
        let policy = RetryPolicy(base: .seconds(1), maximum: .seconds(8), jitter: 1...1) { await delays.add($0) }
        let botd = ScriptedBotd((0..<5).map { _ in
            .init(method: "GET", route: "/api/v1/snapshot", cursor: nil) { throw TransportFailure() }
        })
        _ = await engine(botd, store: store).run(policy: policy)
        #expect(await delays.all == [.seconds(1), .seconds(2), .seconds(4), .seconds(8), .seconds(8)])
    }

    @Test func theRetryHintIsAFloor() {
        let policy = RetryPolicy(base: .milliseconds(100), maximum: .seconds(30), jitter: 1...1)
        #expect(policy.delay(attempt: 1, hint: .seconds(3)) == .seconds(3))
        #expect(policy.delay(attempt: 1) == .milliseconds(100))
        #expect(policy.delay(attempt: 0) == .zero)
    }
}

actor DelayLog {
    private(set) var all: [Duration] = []
    func add(_ delay: Duration) { all.append(delay) }
}
