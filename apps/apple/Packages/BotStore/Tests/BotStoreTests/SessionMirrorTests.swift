import BotAPI
@testable import BotStore
import Foundation
import Testing

@Suite struct SessionMirrorTests {
    private func mirror(
        messages: [[String: Any]] = [], replies: [[String: Any]] = [], history: [[String: Any]] = []
    ) throws -> SessionMirror {
        try SessionMirror(
            snapshot: try Wire.snapshot(messages: messages, replies: replies, history: history),
            partition: try Wire.partition(), serverID: "srv_home")
    }

    @Test func refusesAnotherAccountsOrServersSnapshot() throws {
        let partition = try Wire.partition()
        #expect(throws: MirrorError.foreignSnapshot("the snapshot is for another Account")) {
            try SessionMirror(snapshot: try Wire.snapshot(account: "acct_bob"), partition: partition)
        }
        #expect(throws: MirrorError.foreignSnapshot("the snapshot is for another Server")) {
            try SessionMirror(snapshot: try Wire.snapshot(server: "srv_beta"), partition: partition, serverID: "srv_home")
        }
    }

    @Test func aCommitMovesProjectionAndCursorTogether() throws {
        var mirror = try mirror()
        let (envelope, cursor) = try Wire.envelope(seq: 11, [["kind": "message.created", "message": Wire.message("m1", seq: "11", text: "Hi")]])
        #expect(try mirror.apply(commit: envelope, cursor: cursor) == .applied(sequence: 11))
        #expect(mirror.sequence == 11 && mirror.cursor == "cur_ep_1_11")
        #expect(mirror.messages["th_1"]?.map(\.id) == ["m1"])
        #expect(try mirror.apply(commit: envelope, cursor: cursor) == .skipped, "a replay is ignored")
    }

    /// A change that breaks the contract halfway through an envelope leaves the earlier changes
    /// and the cursor where they were.
    @Test func aBrokenEnvelopeAppliesNothing() throws {
        var mirror = try mirror()
        let before = mirror
        let (envelope, cursor) = try Wire.envelope(seq: 11, [
            ["kind": "message.created", "message": Wire.message("m1", seq: "11", text: "Hi")],
            ["kind": "message.created", "message": Wire.message("m2", seq: "011", text: "Bad counter")],
        ])
        #expect(throws: MirrorError.self) { try mirror.apply(commit: envelope, cursor: cursor) }
        #expect(mirror == before)
    }

    @Test func aGapOrAnotherEpochAsksForASnapshot() throws {
        var mirror = try mirror()
        let before = mirror
        let (gap, gapCursor) = try Wire.envelope(seq: 13, [])
        #expect(try mirror.apply(commit: gap, cursor: gapCursor) == .resnapshot(.gap(applied: 10, prev: 12)))
        let (other, otherCursor) = try Wire.envelope(epoch: "ep_2", seq: 11, [])
        #expect(try mirror.apply(commit: other, cursor: otherCursor) == .resnapshot(.epochChanged("ep_2")))
        #expect(mirror == before)
    }

    @Test func deletionsWinOverOlderCopies() throws {
        var mirror = try mirror(messages: [Wire.message("m1", seq: "5", text: "Old")])
        let (delete, c1) = try Wire.envelope(seq: 11, [["kind": "message.deleted", "id": "m1", "threadId": "th_1", "rev": "2"]])
        _ = try mirror.apply(commit: delete, cursor: c1)
        let (stale, c2) = try Wire.envelope(seq: 12, [["kind": "message.updated", "message": Wire.message("m1", seq: "5", rev: "2", text: "Back?")]])
        _ = try mirror.apply(commit: stale, cursor: c2)
        #expect(mirror.messages["th_1"] == [])
        let (newer, c3) = try Wire.envelope(seq: 13, [["kind": "message.updated", "message": Wire.message("m1", seq: "5", rev: "3", text: "Restored")]])
        _ = try mirror.apply(commit: newer, cursor: c3)
        #expect(mirror.messages["th_1"]?.map(\.text) == ["Restored"])
    }

    @Test func messagesStayInSequenceOrder() throws {
        var mirror = try mirror(messages: [Wire.message("m3", seq: "9", text: "c")])
        let (envelope, cursor) = try Wire.envelope(seq: 11, [
            ["kind": "message.created", "message": Wire.message("m4", seq: "11", text: "d")],
            ["kind": "message.updated", "message": Wire.message("m1", seq: "2", rev: "2", text: "a")],
        ])
        _ = try mirror.apply(commit: envelope, cursor: cursor)
        #expect(mirror.messages["th_1"]?.map(\.id) == ["m1", "m3", "m4"])
    }

    // MARK: Deltas

    @Test func deltasAppendByUTF8ByteOffset() throws {
        var mirror = try mirror(replies: [Wire.reply("rpl_1", text: "Caf\u{e9} ")])
        #expect(mirror.previews["rpl_1"]?.nextOffset == 6, "é is two bytes")
        #expect(mirror.apply(delta: try Wire.delta(offset: 6, "\u{1F600}!")) == .appended)
        #expect(mirror.previews["rpl_1"]?.text == "Caf\u{e9} \u{1F600}!")
        #expect(mirror.apply(delta: try Wire.delta(offset: 3, "\u{e9} ")) == .ignored(.exactRepeat))
        #expect(mirror.apply(delta: try Wire.delta(offset: 0, "Caf\u{e9}")) == .ignored(.exactRepeat))
    }

    @Test func aHoleOrDisagreementWaitsForARefetch() throws {
        var mirror = try mirror(replies: [Wire.reply("rpl_1", text: "abc")])
        #expect(mirror.apply(delta: try Wire.delta(offset: 5, "f")) == .refetch(replyID: "rpl_1"))
        #expect(mirror.apply(delta: try Wire.delta(offset: 3, "d")) == .refetch(replyID: "rpl_1"), "nothing appends while broken")
        #expect(mirror.previews["rpl_1"]?.text == "abc")
        let repaired = mirror.repair(with: try Wire.replyState(text: "abcdef"))
        #expect(repaired)
        #expect(mirror.previews["rpl_1"]?.needsRefetch == false)
        #expect(mirror.apply(delta: try Wire.delta(offset: 6, "g")) == .appended)

        var disagreeing = try self.mirror(replies: [Wire.reply("rpl_1", text: "abc")])
        #expect(disagreeing.apply(delta: try Wire.delta(offset: 1, "X")) == .refetch(replyID: "rpl_1"))
    }

    /// An offset no preview can reach asks for a refetch instead of overflowing.
    @Test func anOutOfRangeOffsetRefetchesWithoutOverflowing() throws {
        for offset in [Int.max, Int.max - 1, Int.min] {
            var mirror = try mirror(replies: [Wire.reply("rpl_1", text: "abc")])
            #expect(mirror.apply(delta: try Wire.delta(offset: offset, "d")) == .refetch(replyID: "rpl_1"), "offset \(offset)")
            #expect(mirror.previews["rpl_1"]?.text == "abc")
        }
    }

    @Test func deltasOfOtherGenerationsOrUnknownRepliesAreIgnored() throws {
        var mirror = try mirror(replies: [Wire.reply("rpl_1", text: "abc", generation: 2)])
        #expect(mirror.apply(delta: try Wire.delta(offset: 3, "d", generation: 1)) == .ignored(.otherGeneration))
        #expect(mirror.apply(delta: try Wire.delta("rpl_9", offset: 0, "x")) == .ignored(.noPreview))
    }

    @Test func aClosedReplyFencesLateDeltasOpensAndRefetches() throws {
        var mirror = try mirror(replies: [Wire.reply("rpl_1", text: "Hello")])
        let (close, c1) = try Wire.envelope(seq: 11, [
            ["kind": "message.created", "message": Wire.message("m1", seq: "11", text: "Hello there")],
            ["kind": "reply.closed", "replyId": "rpl_1", "generation": 1, "outcome": "final", "messageId": "m1"],
        ])
        _ = try mirror.apply(commit: close, cursor: c1)
        #expect(mirror.previews.isEmpty)
        #expect(mirror.apply(delta: try Wire.delta(offset: 5, " there")) == .ignored(.noPreview))
        let revived = mirror.repair(with: try Wire.replyState(text: "Hello there"))
        #expect(!revived, "a late refetch can't bring it back")
        let (reopen, c2) = try Wire.envelope(seq: 12, [["kind": "reply.opened", "replyId": "rpl_1", "runId": "run_1", "threadId": "th_1", "generation": 1]])
        _ = try mirror.apply(commit: reopen, cursor: c2)
        #expect(mirror.previews.isEmpty, "a closed generation never reopens")
        #expect(mirror.transcript(of: "th_1").map(\.text) == ["Hello there"])
    }

    @Test func aRefetchThatSaysClosedDropsThePreview() throws {
        var mirror = try mirror(replies: [Wire.reply("rpl_1", text: "Hel")])
        let repaired = mirror.repair(with: try Wire.replyState(text: "Hello", state: "closed"))
        #expect(repaired)
        #expect(mirror.previews.isEmpty)
    }

    @Test func aRefetchThatContradictsItselfIsRefused() throws {
        var mirror = try mirror(replies: [Wire.reply("rpl_1", text: "Hel")])
        var state = try Wire.replyState(text: "Hello")
        state.nextOffset = 4
        let repaired = mirror.repair(with: state)
        #expect(!repaired)
        #expect(mirror.previews["rpl_1"]?.text == "Hel")
    }

    @Test func streamingPreviewsFollowCommittedMessages() throws {
        var mirror = try mirror(messages: [Wire.message("m1", seq: "4", text: "Question")])
        let (open, cursor) = try Wire.envelope(seq: 11, [["kind": "reply.opened", "replyId": "rpl_2", "runId": "run_1", "threadId": "th_1", "generation": 1]])
        _ = try mirror.apply(commit: open, cursor: cursor)
        _ = mirror.apply(delta: try Wire.delta("rpl_2", offset: 0, "Thinking"))
        #expect(mirror.transcript(of: "th_1").map(\.id) == ["message:m1", "preview:rpl_2"])
    }

    /// Replies keep the order they opened in, whether a window saw them open or joined from a
    /// snapshot, which lists them in that order.
    @Test func previewsKeepTheirOpeningOrderAcrossJoins() throws {
        func opened(_ reply: String) -> [String: Any] {
            ["kind": "reply.opened", "replyId": reply, "runId": "run_1", "threadId": "th_1", "generation": 1]
        }
        var watched = try mirror()
        let (first, firstCursor) = try Wire.envelope(seq: 11, [opened("rpl_z")])
        let (both, bothCursor) = try Wire.envelope(seq: 12, [opened("rpl_m"), opened("rpl_a")])
        _ = try watched.apply(commit: first, cursor: firstCursor)
        _ = try watched.apply(commit: both, cursor: bothCursor)
        let expected = ["preview:rpl_z", "preview:rpl_m", "preview:rpl_a"]
        #expect(watched.transcript(of: "th_1").map(\.id) == expected)

        var joined = try mirror(replies: [Wire.reply("rpl_z", text: ""), Wire.reply("rpl_m", text: ""), Wire.reply("rpl_a", text: "")])
        #expect(joined.transcript(of: "th_1").map(\.id) == expected)
        let (later, laterCursor) = try Wire.envelope(seq: 11, [opened("rpl_b")])
        _ = try joined.apply(commit: later, cursor: laterCursor)
        #expect(joined.transcript(of: "th_1").map(\.id) == expected + ["preview:rpl_b"])
    }

    // MARK: History

    @Test func historyMergesOnlyTheHeldTokensPage() throws {
        var mirror = try mirror(
            messages: [Wire.message("m5", seq: "9", rev: "2", text: "Edited")],
            history: [["threadId": "th_1", "token": "hist_1"]])
        let page = try Fixtures.decode(HistoryPage.self, [
            "threadId": "th_1", "next": "hist_2",
            "messages": [Wire.message("m4", seq: "3", text: "Older"), Wire.message("m5", seq: "9", text: "Original")],
        ] as [String: Any])
        let foreign = try mirror.merge(page: page, token: "hist_other")
        #expect(!foreign)
        let merged = try mirror.merge(page: page, token: "hist_1")
        #expect(merged)
        #expect(mirror.messages["th_1"]?.map(\.text) == ["Older", "Edited"], "the newer revision wins")
        #expect(mirror.historyTokens["th_1"] == "hist_2")
        let again = try mirror.merge(page: page, token: "hist_1")
        #expect(!again, "a token is used once")
    }

    // MARK: Cards

    @Test func aClosureOfAnUnheldCardHoldsAgainstOlderUpserts() throws {
        var mirror = try mirror()
        let (close, c1) = try Wire.envelope(seq: 11, [[
            "kind": "card.closed", "cardId": "card_1", "rev": "4",
            "resolution": ["outcome": "denied", "decisionId": "dec_1", "decidedAt": 1, "by": "account"],
        ]])
        _ = try mirror.apply(commit: close, cursor: c1)
        #expect(mirror.closedCards["card_1"]?.rev == "4")
    }

    @Test func roundTripsThroughCodable() throws {
        var mirror = try mirror(replies: [Wire.reply("rpl_1", text: "abc")])
        let (close, c1) = try Wire.envelope(seq: 11, [["kind": "reply.closed", "replyId": "rpl_1", "generation": 1, "outcome": "final"]])
        _ = try mirror.apply(commit: close, cursor: c1)
        let decoded = try JSONDecoder().decode(SessionMirror.self, from: JSONEncoder().encode(mirror))
        #expect(decoded == mirror, "fences and tombstones survive a relaunch too")
    }
}
