import BotAPI
import Foundation
import Testing

@Suite struct CommandsTests {
    @Test func freshIDsFitTheContractAndDiffer() {
        let ids = (0..<100).map { _ in CommandID.make() }
        #expect(ids.allSatisfy(CommandID.isValid))
        #expect(Set(ids).count == ids.count)
        #expect(!CommandID.isValid("short"))
        #expect(!CommandID.isValid("-cmd_0000000000"))
    }

    @Test func countersGoOnTheWireAsStrings() throws {
        let commands: [(Command, [String: String])] = [
            (.draftSave(id: "cmd_00000001", threadID: "th_1", baseRev: 7, text: "Hi"), ["kind": "draft.save", "baseRev": "7"]),
            (.messageSend(id: "cmd_00000002", threadID: "th_1", draftRev: 8, text: "Hi"), ["kind": "message.send", "draftRev": "8"]),
            (
                .readAdvance(id: "cmd_00000003", threadID: "th_1", messageID: "msg_1", seq: UInt64.max),
                ["kind": "read.advance", "seq": "18446744073709551615", "messageId": "msg_1"]
            ),
        ]
        for (command, fields) in commands {
            let json = try #require(
                try JSONSerialization.jsonObject(with: JSONEncoder().encode(command)) as? [String: Any])
            for (key, value) in fields { #expect(json[key] as? String == value, "\(key)") }
            #expect(json["protocolVersion"] as? String == ProtocolVersion.current.rawValue)
            #expect(json["threadId"] as? String == "th_1")
        }
    }

    @Test func textLimitCountsUnicodeScalarsLikeBotd() {
        #expect(DraftText.fits(String(repeating: "a", count: DraftText.maximumLength)))
        #expect(!DraftText.fits(String(repeating: "a", count: DraftText.maximumLength + 1)))
        // One grapheme, two scalars: botd counts two.
        let flag = "\u{1F1E8}\u{1F1ED}"
        #expect(!DraftText.fits(String(repeating: flag, count: DraftText.maximumLength / 2 + 1)))
        #expect(DraftText.fits(String(repeating: flag, count: DraftText.maximumLength / 2)))
    }
}
