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

@Suite struct ProtocolVersionTests {
    @Test func anExactMatchIsCompatible() {
        let v = ProtocolVersion(revision: 3)
        #expect(v.compatibility(withServer: ProtocolVersion(revision: 3)) == .compatible)
    }

    @Test func aNewerServerAsksForAnAppUpdate() {
        let client = ProtocolVersion(revision: 3)
        let server = ProtocolVersion(revision: 4)
        #expect(
            client.compatibility(withServer: server)
                == .updateRequired(UpdateRequired(required: server, client: client, remedy: .updateApp))
        )
    }

    @Test func anOlderServerAsksForAServerUpdate() {
        let client = ProtocolVersion(revision: 3)
        let server = ProtocolVersion(revision: 2)
        guard case .updateRequired(let update) = client.compatibility(withServer: server) else {
            Issue.record("expected an update")
            return
        }
        #expect(update.remedy == .updateServer)
        #expect(update.required == server)
    }

    @Test func theScaffoldSpeaksNoRealProtocol() {
        #expect(ProtocolVersion.current.revision == 0)
        #expect(ProtocolVersion.current.compatibility(withServer: ProtocolVersion(revision: 1)) != .compatible)
    }
}
