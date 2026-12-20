import BotAPI
import Foundation
import Testing

@Suite struct PartitionTests {
    @Test func theSameAccountIDOnTwoServersIsTwoPartitions() throws {
        let a = Partition(server: try ServerEndpoint("https://a.example").id, account: "acct_1")
        let b = Partition(server: try ServerEndpoint("https://b.example").id, account: "acct_1")
        #expect(a != b)
        #expect(Set([a, b]).count == 2)
    }

    @Test func identifiersEncodeAsBareStrings() throws {
        let data = try JSONEncoder().encode(["bot": BotID("bot_7")])
        #expect(try JSONDecoder().decode([String: String].self, from: data) == ["bot": "bot_7"])
        #expect(try JSONDecoder().decode([String: BotID].self, from: data) == ["bot": "bot_7"])
    }
}
