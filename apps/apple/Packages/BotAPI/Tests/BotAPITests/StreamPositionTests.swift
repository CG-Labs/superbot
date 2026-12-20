import BotAPI
import Foundation
import Testing

/// An envelope with no changes. Counters are decoded as plain strings, so bad ones get through
/// to ``StreamPosition`` the way a broken Server would send them.
func envelope(_ prev: String, _ seq: String, epoch: String = "ep_1") throws -> Envelope {
    try Fixtures.decode(
        Envelope.self,
        ["epoch": epoch, "prev": prev, "seq": seq, "at": 1_797_724_900_000, "changes": []] as [String: Any])
}

@Suite struct StreamPositionTests {
    @Test func appliesTheNextCommitAndMovesTheCursor() throws {
        var position = try StreamPosition(epoch: "ep_1", sequence: 40, cursor: "cur_40")
        #expect(try position.accept(cursor: "cur_41", envelope: envelope("40", "41")) == .apply)
        #expect(position.sequence == 41)
        #expect(position.cursor == "cur_41")
    }

    @Test func skipsDuplicatesAndReplays() throws {
        var position = try StreamPosition(epoch: "ep_1", sequence: 41, cursor: "cur_41")
        #expect(try position.accept(cursor: "cur_41", envelope: envelope("40", "41")) == .skip)
        #expect(try position.accept(cursor: "cur_39", envelope: envelope("38", "39")) == .skip)
        #expect(position.cursor == "cur_41")
    }

    @Test func aGapAsksForASnapshotAndKeepsThePosition() throws {
        var position = try StreamPosition(epoch: "ep_1", sequence: 40, cursor: "cur_40")
        #expect(try position.accept(cursor: "cur_42", envelope: envelope("41", "42")) == .resnapshot(.gap(applied: 40, prev: 41)))
        #expect(position.sequence == 40)
        #expect(position.cursor == "cur_40")
    }

    @Test func anotherEpochAsksForASnapshot() throws {
        var position = try StreamPosition(epoch: "ep_1", sequence: 40, cursor: "cur_40")
        #expect(try position.accept(cursor: "cur_b_1", envelope: envelope("0", "1", epoch: "ep_2")) == .resnapshot(.epochChanged("ep_2")))
        #expect(position.epoch == "ep_1")
    }

    @Test(arguments: [("40", "42"), ("41", "41"), ("41", "40"), ("040", "41"), ("40", "x"), ("", "1"), ("40", "18446744073709551616")])
    func refusesCommitsThatAreNotOneStep(prev: String, seq: String) throws {
        var position = try StreamPosition(epoch: "ep_1", sequence: 40, cursor: "cur_40")
        #expect(throws: BotAPIError.self) { try position.accept(cursor: "cur_x", envelope: envelope(prev, seq)) }
        #expect(position.sequence == 40)
    }

    @Test func handlesTheLargestCounter() throws {
        let largest: UInt64 = 9_999_999_999_999_999_999
        var position = try StreamPosition(epoch: "ep_1", sequence: largest - 1, cursor: "cur_max")
        #expect(try position.accept(cursor: "cur_top", envelope: envelope(String(largest - 1), String(largest))) == .apply)
        #expect(position.sequence == largest)
    }

    @Test func refusesACursorOutsideTheContract() throws {
        #expect(throws: BotAPIError.invalidArgument("not a cursor")) {
            try StreamPosition(epoch: "ep_1", sequence: 1, cursor: "cur 1")
        }
        var position = try StreamPosition(epoch: "ep_1", sequence: 40, cursor: "cur_40")
        #expect(throws: BotAPIError.self) { try position.accept(cursor: "cur\r\n41", envelope: envelope("40", "41")) }
    }
}
