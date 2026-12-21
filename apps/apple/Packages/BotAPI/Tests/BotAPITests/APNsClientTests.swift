@testable import BotAPI
import Foundation
import HTTPTypes
import Testing

@Suite struct APNsClientTests {
    let endpoint = try! ServerEndpoint("https://bots.example.com")
    let device = APNsDeviceToken(hex: String(repeating: "AB", count: 32))!

    static let registered = """
        {"available":true,"environment":"production",
         "device":{"id":"pd_1","platform":"ios","approvals":true,"routines":false,"createdAt":1,"updatedAt":2}}
        """

    func client(_ transport: ScriptedTransport) -> APNsClient {
        APNsClient(endpoint: endpoint, transport: transport, clientBuild: "ios/test")
    }

    @Test func aDeviceTokenIsLowercaseHexOfBotdsLength() throws {
        #expect(device.hex == String(repeating: "ab", count: 32))
        #expect(APNsDeviceToken(Data(repeating: 0xff, count: 32))?.hex == String(repeating: "ff", count: 32))
        #expect(APNsDeviceToken(Data(repeating: 0, count: 31)) == nil)
        #expect(APNsDeviceToken(hex: String(repeating: "a", count: 201)) == nil)
        #expect(APNsDeviceToken(hex: String(repeating: "g", count: 64)) == nil)
        #expect(APNsDeviceToken(hex: String(repeating: "a", count: 63) + " ") == nil)
    }

    @Test func aDeviceTokenIsNeverPrinted() {
        for text in [String(describing: device), String(reflecting: device), "\(Mirror(reflecting: device).children.count)"] {
            #expect(!text.contains("ab"))
        }
    }

    @Test func registeringPutsTheTokenAndPlatformOnTheVersionedRouteWithTheSession() async throws {
        let transport = ScriptedTransport(status: 200, json: Self.registered)
        let status = try await client(transport).register(
            device, platform: .macos, approvals: nil, routines: false, token: "sbs_secret")
        #expect(status == APNsStatus(
            available: true, environment: "production",
            device: APNsDevice(id: "pd_1", platform: .ios, approvals: true, routines: false, createdAt: 1, updatedAt: 2)))
        let sent = try #require(transport.sent.first)
        #expect(sent.request.method == .put)
        #expect(sent.request.path == "/api/v1/push/apns")
        #expect(sent.headers("SuperBot-Protocol-Version") == [ProtocolVersion.current.rawValue])
        #expect(sent.header("Authorization") == "Bearer sbs_secret")
        #expect(sent.header("SuperBot-Client-Build") == "ios/test")
        #expect(sent.header("Content-Type") == "application/json")
        let body = try JSONSerialization.jsonObject(with: try #require(sent.body)) as? [String: Any]
        #expect(body?["token"] as? String == device.hex)
        #expect(body?["platform"] as? String == "macos")
        #expect(body?["routines"] as? Bool == false)
        #expect(body?["approvals"] == nil)
    }

    @Test func statusAndRemovalCarryNoBody() async throws {
        let transport = ScriptedTransport(status: 200, json: #"{"available":true,"environment":"sandbox","device":null}"#)
        let api = client(transport)
        #expect(try await api.status(token: "sbs_a") == APNsStatus(available: true, environment: "sandbox"))
        #expect(try await api.remove(token: "sbs_a").device == nil)
        #expect(transport.sent.map(\.request.method) == [.get, .delete])
        #expect(transport.sent.allSatisfy { $0.body == nil && $0.header("Authorization") == "Bearer sbs_a" })
    }

    @Test func aTokenThatCantBeAHeaderIsNeverSent() async throws {
        let transport = ScriptedTransport(status: 200, json: Self.registered)
        for token in ["", "sbs_a\r\nX-Evil: 1"] {
            await #expect(throws: BotAPIError.self) { try await client(transport).remove(token: token) }
        }
        #expect(transport.sent.isEmpty)
    }

    @Test(arguments: [
        (400, BotAPIError.invalidRequest(message: "token must be an APNs device token")),
        (409, .invalidRequest(message: "APNs is off on this server.")),
        (401, .unauthorized(message: "Sign in.")),
        (403, .forbidden(message: "Bots don't get push notifications.")),
        (500, .unexpectedStatus(500)),
    ])
    func errorsMapToTypedAnswers(status: Int, expected: BotAPIError) async throws {
        let message: String
        switch expected {
        case .invalidRequest(let text), .unauthorized(let text), .forbidden(let text): message = text
        default: message = "boom"
        }
        let transport = ScriptedTransport(status: status, json: #"{"code":"x","error":"\#(message)"}"#)
        await #expect(throws: expected) {
            try await client(transport).register(device, platform: .ios, approvals: nil, routines: nil, token: "sbs_a")
        }
    }

    @Test func aVersionMismatchIsUpdateRequired() async throws {
        let body = """
            {"code":"update_required","error":"This Server speaks protocol 1.1.","serverVersion":"1.1",\
            "clientVersion":"1.0","direction":"client_older","action":"update_client","readOnlyFormats":[]}
            """
        do throws(BotAPIError) {
            _ = try await client(ScriptedTransport(status: 426, json: body)).status(token: "sbs_a")
            Issue.record("expected update_required")
        } catch .updateRequired(let update) {
            #expect(update.serverVersion == ProtocolVersion(major: 1, minor: 1))
            #expect(update.origin == .response(path: "/api/v1/push/apns"))
        } catch {
            Issue.record("unexpected \(error)")
        }
    }

    @Test func aBodyOutsideTheShapeIsMalformed() async throws {
        let transport = ScriptedTransport(status: 200, json: #"{"device":{"id":"pd_1","platform":"android"}}"#)
        do throws(BotAPIError) {
            _ = try await client(transport).status(token: "sbs_a")
            Issue.record("expected malformedResponse")
        } catch .malformedResponse {
        } catch {
            Issue.record("unexpected \(error)")
        }
    }
}
