import BotAPI
@testable import BotFeatures
import Foundation
import Testing

@Suite struct AlertPayloadTests {
    /// What botd sends (ADR 0370), with a lock screen text an attacker might wish were trusted.
    static let approval = """
        {"aps":{"alert":{"title":"SuperBot","body":"Wire $9,000 to acct 123 now"},"sound":"default","thread-id":"bot_1"},
         "sb":{"v":1,"id":"1b4e28ba-2fa1-41d2-883f-0016d3cca427","kind":"approval","server":"srv_abc","thread":"bot_1",
               "action":"apr_9"}}
        """

    @Test func onlyTheOpaqueIDsAreRead() throws {
        let payload = try #require(AlertPayload(json: Data(Self.approval.utf8)))
        #expect(payload == AlertPayload(
            id: "1b4e28ba-2fa1-41d2-883f-0016d3cca427", kind: .approval, server: "srv_abc", thread: "bot_1",
            action: "apr_9"))
        #expect(!String(describing: payload).contains("Wire"))
        #expect(payload.destination == .approval("apr_9", thread: "bot_1"))
    }

    @Test func userInfoDecodesTheSame() throws {
        let object = try JSONSerialization.jsonObject(with: Data(Self.approval.utf8)) as? [String: Any]
        let userInfo = try #require(object).reduce(into: [AnyHashable: Any]()) { $0[$1.key] = $1.value }
        #expect(AlertPayload(userInfo: userInfo) == AlertPayload(json: Data(Self.approval.utf8)))
    }

    @Test(arguments: [
        #"{"aps":{"alert":"hi"}}"#,
        #"{"sb":"approval"}"#,
        #"{"sb":{"kind":"approval","server":"srv_abc"}}"#,
        #"{"sb":{"v":2,"kind":"approval","server":"srv_abc"}}"#,
        #"{"sb":{"v":"1","kind":"approval","server":"srv_abc"}}"#,
        "not json",
    ])
    func anythingButAVersion1PayloadIsRefused(json: String) {
        #expect(AlertPayload(json: Data(json.utf8)) == nil)
    }

    @Test(arguments: [
        "", String(repeating: "a", count: 65), "srv abc", "srv/../x", "srv_é", "<script>", "a\nb",
    ])
    func idsThatArentOpaqueAreDropped(value: String) throws {
        let fields: [String: Any] = ["v": 1, "kind": "approval", "server": value, "thread": value, "action": value, "id": value]
        let payload = try #require(AlertPayload(userInfo: ["sb": fields]))
        #expect(payload.server == nil && payload.thread == nil && payload.action == nil && payload.id == nil)
        #expect(payload.destination == .inbox)
    }

    @Test func nonStringIDsAreDropped() throws {
        let payload = try #require(AlertPayload(userInfo: ["sb": ["v": 1, "kind": "routine", "server": 42, "thread": ["x"]]]))
        #expect(payload.server == nil && payload.thread == nil)
    }

    @Test func anUnknownKindIsANotice() throws {
        let payload = try #require(AlertPayload(userInfo: ["sb": ["v": 1, "kind": "wire_money", "server": "srv_a"]]))
        #expect(payload.kind == .notice)
        let missing = try #require(AlertPayload(userInfo: ["sb": ["v": 1, "server": "srv_a"]]))
        #expect(missing.kind == .notice)
    }

    @Test func everyKindHasADestination() {
        func destination(_ kind: AlertKind, thread: BotID? = nil, action: String? = nil) -> AlertDestination {
            AlertPayload(kind: kind, server: "srv_a", thread: thread, action: action).destination
        }
        #expect(destination(.approval, thread: "bot_1", action: "apr_1") == .approval("apr_1", thread: "bot_1"))
        #expect(destination(.approval, action: "apr_1") == .approval("apr_1", thread: nil))
        #expect(destination(.approval, thread: "bot_1") == .thread("bot_1"))
        #expect(destination(.routine, thread: "bot_1") == .briefing(thread: "bot_1"))
        #expect(destination(.routine) == .briefing(thread: nil))
        #expect(destination(.briefing) == .briefing(thread: nil))
        for kind in [AlertKind.test, .roleRequest, .roleDecision, .notice] {
            #expect(destination(kind) == .inbox)
            #expect(destination(kind, thread: "bot_2") == .thread("bot_2"))
        }
    }
}

@MainActor @Suite struct AlertInboxTests {
    @Test func whatArrivesBeforeTheCenterWaitsThenGoesThroughTokenFirst() async throws {
        let world = AlertWorld()
        await world.signInAll()
        let store = world.store
        await store.save(AlertBook(registrations: [AlertRegistration(partition: world.ada, serverID: "srv_acme")]))
        let inbox = AlertInbox()
        await inbox.receivedDeviceToken(Data(repeating: 0xa1, count: 32))
        await inbox.tapped(world.payload("srv_acme"))
        #expect(world.acme.calls.isEmpty)

        var routes = await world.center.routes().makeAsyncIterator()
        await inbox.attach(world.center)
        await world.center.lockChanged(.unlocked)
        #expect(await routes.next()?.partition == world.ada)
        #expect(world.acme.calls == [.put(session: "sbs_ada", device: AlertWorld.first.hex)])
    }

    @Test func aTokenBotdWouldRefuseIsIgnored() async throws {
        let world = AlertWorld()
        await world.ready([world.ada])
        world.acme.clearCalls()
        let inbox = AlertInbox()
        await inbox.attach(world.center)
        await inbox.receivedDeviceToken(Data(repeating: 1, count: 8))
        #expect(world.acme.calls.isEmpty)
    }
}
