import BotAPI
@testable import BotStore
import Foundation
import Testing

/// Replays the canonical fixtures through ``MirrorStore`` and checks each window's mirror
/// against the fixture's `expect`: the projection, not just the cursor.
@Suite struct MirrorReplayTests {
    @Test(arguments: Fixtures.names)
    func replay(fixture name: String) async throws {
        var replay = try await StoreReplay(name: name)
        try await replay.run()
        try await replay.checkExpectations()
    }

    /// M5 again, with every Account on every Server in one store: partitions must not see each
    /// other, and signing Alice out of one Server leaves her other Server and Bob alone.
    @Test func isolationHoldsInOneSharedStore() async throws {
        var replay = try await StoreReplay(name: "m5-isolation.json", shared: true)
        try await replay.run()
        try await replay.checkExpectations()

        let persistence = try #require(replay.windows["bob-mac"]?.persistence)
        let bob = try Fixtures.partition(server: "srv_alpha", account: "acct_bob")
        let aliceBeta = try Fixtures.partition(server: "srv_beta", account: "acct_alice")
        #expect(persistence.partitions == [bob, aliceBeta], "signing out removed only Alice on alpha from disk")
        let bobMirror = try #require(await replay.windows["bob-mac"]?.store.mirror(for: bob))
        #expect(bobMirror.threads.keys.sorted() == ["th_bob"], "Bob never holds the team thread after access changed")
    }

    /// M1 on the iPhone: deltas build the preview mid-stream, going offline keeps it, the resumed
    /// commit replaces it with the final message, and the late delta is fenced.
    @Test func iPhoneReconstructsTheReplyAcrossAReconnect() async throws {
        var replay = try await StoreReplay(name: "m1-stream-mid-join.json")
        try await replay.run()
        let iphone = try #require(replay.windows["iphone"])
        #expect(iphone.deltas == [.appended, .appended, .appended, .ignored(.noPreview)])
        let shown = try #require(replay.transcripts["iphone"])
        let previews = shown.compactMap { $0["th_1"]?.last }.compactMap { item -> String? in
            if case .preview(let preview) = item { return preview.text }
            return nil
        }
        #expect(previews.contains("You’ve got two meetings"))
        #expect(previews.contains("You’ve got two meetings and a call."))
        #expect(shown.last?["th_1"]?.map(\.text).last == "You’ve got two meetings and a call. Lunch is free.")
    }

    /// M1 on the Mac: the snapshot carries the streaming prefix, a duplicate is ignored, a hole
    /// asks for a refetch and the refetch repairs the preview before the final message lands.
    @Test func macJoinsMidStreamAndRepairsAHole() async throws {
        var replay = try await StoreReplay(name: "m1-stream-mid-join.json")
        try await replay.run()
        let mac = try #require(replay.windows["mac"])
        #expect(mac.deltas == [.ignored(.exactRepeat), .refetch(replyID: "rpl_1")])
        let shown = try #require(replay.transcripts["mac"])
        guard case .preview(let joined) = try #require(shown.first?["th_1"]?.last) else {
            Issue.record("the snapshot's streaming reply is the thread's last row")
            return
        }
        #expect(joined.text == "You’ve got two meetings" && joined.nextOffset == 25 && joined.openedAt == 42)
        let repaired = shown.compactMap { $0["th_1"]?.last }.contains {
            if case .preview(let preview) = $0 { return preview.text.utf8.count == 52 && !preview.needsRefetch }
            return false
        }
        #expect(repaired, "the refetch repaired the preview")
    }

    /// Both devices end on the same transcript, row for row.
    @Test func iPhoneAndMacShowTheSameThread() async throws {
        var replay = try await StoreReplay(name: "m1-stream-mid-join.json")
        try await replay.run()
        let iphone = try #require(replay.transcripts["iphone"]?.last?["th_1"])
        let mac = try #require(replay.transcripts["mac"]?.last?["th_1"])
        #expect(iphone == mac)
        #expect(iphone.map(\.id) == ["message:msg_1", "message:msg_2", "message:msg_3"])
    }

    /// The web window's gap (a reordered commit) applies nothing past the hole and asks for a
    /// fresh snapshot; it ends from that snapshot, not from the reordered records.
    @Test func aReorderedCommitAppliesNothing() async throws {
        var replay = try await StoreReplay(name: "m1-stream-mid-join.json")
        try await replay.run()
        let web = try #require(replay.windows["web"])
        #expect(web.commits == [.resnapshot(.gap(applied: 40, prev: 41))])
    }
}
