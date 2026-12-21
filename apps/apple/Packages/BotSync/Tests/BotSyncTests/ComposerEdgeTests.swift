import BotAPI
import BotStore
import BotSync
import Foundation
import Testing

/// Records that can't be written, as on a full disk.
private final class UnwritablePersistence: MirrorPersistence, @unchecked Sendable {
    struct Full: Error {}

    func read(_ partition: Partition) throws -> Data? { nil }
    func write(_ record: Data, for partition: Partition) throws { throw Full() }
    func remove(_ scope: MirrorScope) throws {}
}

/// A mirror record whose first read waits for the test, holding the reader mid-way.
private final class GatedPersistence: MirrorPersistence, @unchecked Sendable {
    private let lock = NSLock()
    private var reading = false
    private let gate = DispatchSemaphore(value: 0)

    var isReading: Bool { lock.withLock { reading } }

    func open() { gate.signal() }

    func read(_ partition: Partition) throws -> Data? {
        lock.withLock { reading = true }
        _ = gate.wait(timeout: .now() + 5)
        return nil
    }

    func write(_ record: Data, for partition: Partition) throws {}
    func remove(_ scope: MirrorScope) throws {}
}

/// Records that fail to write while `failing`, as when a disk fills up for a moment.
private final class SwitchablePersistence: MirrorPersistence, @unchecked Sendable {
    struct Full: Error {}

    private let inner = InMemoryMirrorPersistence()
    private let lock = NSLock()
    private var isFailing = false

    var failing: Bool {
        get { lock.withLock { isFailing } }
        set { lock.withLock { isFailing = newValue } }
    }

    func read(_ partition: Partition) throws -> Data? { try inner.read(partition) }

    func write(_ record: Data, for partition: Partition) throws {
        if failing { throw Full() }
        try inner.write(record, for: partition)
    }

    func remove(_ scope: MirrorScope) throws {
        if failing { throw Full() }
        try inner.remove(scope)
    }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    var isSet: Bool { lock.withLock { value } }
    func set() { lock.withLock { value = true } }
}

@Suite("Composer sync: edge cases")
struct ComposerEdgeTests {
    @Test("typing while a send is pending is saved once the send is accepted")
    func editsDuringPendingSendSave() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await phone.edit("First")
        botd.holdSends(true)
        #expect(await sync.send("th_2") == .pending)

        await phone.edit("Second thought")
        try await Task.sleep(for: .milliseconds(120))
        #expect(botd.commands("iphone", kind: "draft.save").isEmpty, "a save waits for the pending send")

        botd.commitHeldSends()
        await eventually("the edit typed during the send is saved") { botd.draft()?.text == "Second thought" }
        #expect(botd.messages().map(\.text) == ["First"])
        #expect(botd.strings("iphone", kind: "draft.save", "baseRev") == ["1"])
        await eventually("nothing is left unsynced") { await phone.composer()?.isClean == true }
    }

    @Test("a save refused while the stream stays up backs off, and a send waiting on it returns")
    func refusedSaveBacksOff() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        botd.refuseCommands("iphone", true)
        await phone.edit("Hello")
        try await Task.sleep(for: .milliseconds(200))
        #expect(botd.commands("iphone", kind: "draft.save").count < 15, "retries back off")

        let sent = Flag()
        Task {
            _ = await sync.send("th_2")
            sent.set()
        }
        await eventually("the send returns") { sent.isSet }

        botd.refuseCommands("iphone", false)
        await eventually("the save lands once botd takes commands again") { botd.draft()?.text == "Hello" }
    }

    @Test("a send botd committed whose answer couldn't be stored is looked up until it is, and the next send goes")
    func acceptedSendNotStored() async throws {
        let botd = FakeBotd()
        let disk = SwitchablePersistence()
        let phone = try Device("iphone", botd: botd, outbox: OutboxStore(persistence: disk))
        let sync = await phone.open()
        await phone.edit("First")
        botd.onSendCommitted { disk.failing = true }
        #expect(await sync.send("th_2") == .accepted(messageID: "msg_1"))
        botd.onSendCommitted(nil)
        #expect(await phone.composer()?.unsettledSend?.phase == .sending, "the answer couldn't be stored")

        disk.failing = false
        await eventually("the send settles") { await phone.composer()?.unsettledSend == nil }
        await phone.edit("Second")
        #expect(await sync.send("th_2") == .accepted(messageID: "msg_2"))
        #expect(botd.messages().map(\.text) == ["First", "Second"])
    }

    @Test("an edit that can't be stored says so, and nothing is saved")
    func unstoredEdit() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd, outbox: OutboxStore(persistence: UnwritablePersistence()))
        let sync = await phone.open()
        #expect(await sync.edit("th_2", text: "Lost to a full disk?", seen: 0) == nil)
        try await Task.sleep(for: .milliseconds(80))
        #expect(botd.commands("iphone", kind: "draft.save").isEmpty)
    }

    @Test("an edit paused across a sign-out doesn't bring the purged draft back")
    func editPausedAcrossPurge() async throws {
        let partition = try Fixtures.partition(server: "srv_home", account: "acct_ana")
        let gated = GatedPersistence()
        let mirrors = MirrorStore(persistence: gated)
        let outbox = OutboxStore(persistence: InMemoryMirrorPersistence())
        let connector: ComposerSync.Connector = { throw BotAPIError.locked }
        let sync = ComposerSync(
            partition: partition, mirrors: mirrors, outbox: outbox,
            sync: MirrorSync(partition: partition, store: mirrors, connector: connector), connector: connector)

        let edit = Task { await sync.edit("th_2", text: "Private words", seen: 0) }
        await eventually("the edit is reading the mirror") { gated.isReading }
        await sync.reset()
        try await outbox.purge(.partition(partition))
        gated.open()

        #expect(await edit.value == nil)
        #expect(await outbox.outbox(for: partition).isEmpty, "the signed-out draft stays deleted")
    }
}
