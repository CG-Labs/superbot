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

    @Test("a save botd committed whose answer couldn't be stored is retried with backoff, not at once")
    func committedSaveNotStored() async throws {
        let botd = FakeBotd()
        let disk = SwitchablePersistence()
        let phone = try Device("iphone", botd: botd, outbox: OutboxStore(persistence: disk))
        _ = await phone.open()
        botd.onSaveCommitted { disk.failing = true }
        await phone.edit("Hello")
        await eventually("botd commits the save") { botd.draft()?.text == "Hello" }
        botd.onSaveCommitted(nil)
        try await Task.sleep(for: .milliseconds(200))
        #expect(botd.commands("iphone", kind: "draft.save").count < 15, "retries back off")
        #expect(await phone.composer()?.saving != nil, "the answer couldn't be stored")

        disk.failing = false
        await eventually("the save settles") { await phone.composer()?.isClean == true }
        #expect(Set(botd.strings("iphone", kind: "draft.save", "commandId")).count == 1, "every retry reused the ID")
    }

    @Test("a save that couldn't be stored before it went is retried with backoff, not dropped")
    func saveNotStoredBeforeSending() async throws {
        let botd = FakeBotd()
        let disk = SwitchablePersistence()
        let phone = try Device("iphone", botd: botd, outbox: OutboxStore(persistence: disk), debounce: .seconds(3600))
        let sync = await phone.open()
        await phone.edit("Hello")
        #expect(await phone.composer()?.text == "Hello", "the edit is stored")

        disk.failing = true
        await sync.flush("th_2")
        #expect(await phone.composer()?.saving == nil, "the save couldn't be stored, so it didn't go")
        #expect(botd.commands("iphone", kind: "draft.save").isEmpty)

        disk.failing = false
        await eventually("the save goes once it can be stored") { botd.draft()?.text == "Hello" }
        await eventually("nothing is left unsynced") { await phone.composer()?.isClean == true }
    }

    @Test("a lookup refused while the stream stays up is retried, so the send settles and the next goes")
    func refusedLookupRetries() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await phone.edit("First")
        await eventually("the Draft is saved") { await phone.composer()?.isClean == true }
        botd.refuseLookups("iphone", true)
        botd.loseAnswers("iphone")
        #expect(await sync.send("th_2") == .unknown)
        await eventually("the mirror shows the commit") { await phone.draftInMirror()?.sent != nil }
        await eventually("a lookup was refused") { !botd.lookups("iphone").isEmpty }
        try await Task.sleep(for: .milliseconds(50))

        botd.refuseLookups("iphone", false)
        await eventually("the send settles") { await phone.composer()?.unsettledSend == nil }
        await phone.edit("Second")
        #expect(await sync.send("th_2") == .accepted(messageID: "msg_2"))
        #expect(botd.messages().map(\.text) == ["First", "Second"])
    }

    @Test("a read refused while the stream stays up is retried until botd takes it")
    func refusedReadRetries() async throws {
        let botd = FakeBotd()
        let message = botd.botSays("Hello")
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        botd.refuseCommands("iphone", true)
        await sync.markRead("th_2", messageID: message.id, seq: message.seq)
        #expect(!botd.commands("iphone", kind: "read.advance").isEmpty)
        try await Task.sleep(for: .milliseconds(50))

        botd.refuseCommands("iphone", false)
        await eventually("the read reaches botd") { botd.marker() == message.seq }
        await eventually("the read is settled") { await phone.hub.outbox.outbox(for: phone.partition).reads.isEmpty }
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
