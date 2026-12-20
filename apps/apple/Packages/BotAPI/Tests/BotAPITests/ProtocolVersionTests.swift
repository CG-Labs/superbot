import BotAPI
import Foundation
import SuperBotProtocol
import Testing

@Suite struct ProtocolVersionTests {
    @Test func speaksThePinnedContractsVersion() {
        #expect(ProtocolVersion.current.rawValue == superBotProtocolVersion)
        #expect(ProtocolVersion.current == ProtocolVersion(major: 1, minor: 0))
    }

    @Test(arguments: ["1.0", "0.9", "1.1", "10.20", "9999.9999", "0.0"])
    func parsesTheContractsSpelling(text: String) throws {
        #expect(try #require(ProtocolVersion(text)).rawValue == text)
    }

    @Test(arguments: ["", "1", "1.", ".1", "01.0", "1.00", "1.0.0", "v1.0", "1.0 ", " 1.0", "12345.0", "1.٣", "-1.0", "+1.0"])
    func refusesAnythingElse(text: String) {
        #expect(ProtocolVersion(text) == nil)
    }

    @Test func anExactMatchIsCompatible() throws {
        let v = try #require(ProtocolVersion("1.0"))
        #expect(v.compatibility(withServer: v) == .compatible)
    }

    @Test func aNewerServerAsksTheUserToUpdateTheApp() throws {
        let client = try #require(ProtocolVersion("0.9"))
        let server = try #require(ProtocolVersion("1.0"))
        guard case .updateRequired(let update) = client.compatibility(withServer: server) else {
            Issue.record("expected an update")
            return
        }
        #expect(update.direction == .clientOlder)
        #expect(update.route == .updateClient)
        #expect(update.serverVersion == server)
        #expect(update.clientVersion == client)
        #expect(update.origin == .discovery)
    }

    @Test func anOlderServerAsksForItsAdmin() throws {
        let client = try #require(ProtocolVersion("1.1"))
        let server = try #require(ProtocolVersion("1.0"))
        guard case .updateRequired(let update) = client.compatibility(withServer: server) else {
            Issue.record("expected an update")
            return
        }
        #expect(update.direction == .clientNewer)
        #expect(update.route == .contactServerAdmin)
    }

    @Test func minorVersionsDifferToo() throws {
        let a = try #require(ProtocolVersion("1.2"))
        let b = try #require(ProtocolVersion("1.10"))
        #expect(a < b)
        #expect(a.compatibility(withServer: b) != .compatible)
    }

    @Test func encodesAsItsString() throws {
        let data = try JSONEncoder().encode(["v": ProtocolVersion.current])
        #expect(String(decoding: data, as: UTF8.self) == #"{"v":"1.0"}"#)
        #expect(try JSONDecoder().decode([String: ProtocolVersion].self, from: data) == ["v": .current])
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode([String: ProtocolVersion].self, from: Data(#"{"v":"1"}"#.utf8))
        }
    }
}
