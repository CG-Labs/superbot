import BotAPI
import BotStore
@testable import BotSync
import Foundation
import Testing

/// Numbered command IDs per device, so tests can tell retries from new intents.
final class CommandIDs: @unchecked Sendable {
    private let lock = NSLock()
    private let prefix: String
    private var next = 0

    init(_ prefix: String) { self.prefix = prefix }

    func make() -> String {
        lock.withLock {
            next += 1
            return "cmd_\(prefix)_\(String(format: "%04d", next))"
        }
    }
}

/// One device (or one app with several windows) on the fake botd: its own mirror and outbox.
struct Device {
    static let retry = RetryPolicy(base: .milliseconds(5), maximum: .milliseconds(40), jitter: 1...1)

    let name: String
    let partition: Partition
    let hub: MirrorHub
    let window = UUID()

    init(
        _ name: String, botd: FakeBotd, outbox: OutboxStore = OutboxStore(persistence: InMemoryMirrorPersistence()),
        debounce: Duration = .milliseconds(30)
    ) throws {
        let partition = try Fixtures.partition(server: "srv_home", account: "acct_ana")
        self.name = name
        self.partition = partition
        let ids = CommandIDs(name)
        hub = MirrorHub(
            store: MirrorStore(persistence: InMemoryMirrorPersistence()), outbox: outbox, policy: Self.retry,
            composerPolicy: .init(debounce: debounce, retry: Self.retry, makeID: ids.make)
        ) { partition in try botd.client(for: name, partition: partition) }
    }

    /// Attaches the device's window and waits until it may act.
    func open(window: UUID? = nil) async -> ComposerSync {
        await hub.attach(window ?? self.window, to: partition)
        await live()
        return await hub.composer(for: partition)!
    }

    func live() async {
        await eventually("\(name) is live") { await hub.sync(for: partition)?.allowsActions == true }
    }

    func offlineSeen() async {
        await eventually("\(name) sees it is offline") { await hub.sync(for: partition)?.allowsActions == false }
    }

    func mirror() async -> SessionMirror? {
        await hub.store.mirror(for: partition)
    }

    func composer(_ threadID: String = "th_2") async -> ThreadComposer? {
        await hub.outbox.outbox(for: partition).composers[threadID]
    }

    func edit(_ text: String, in threadID: String = "th_2") async {
        let sync = await hub.composer(for: partition)!
        await sync.open(threadID)
        let seen = await composer(threadID)?.textEpoch ?? 0
        await sync.edit(threadID, text: text, seen: seen)
    }

    func draftInMirror(_ threadID: String = "th_2") async -> Draft? {
        await mirror()?.drafts[threadID]
    }

    func unread(_ threadID: String = "th_2") async -> Int? {
        guard let mirror = await mirror() else { return nil }
        return mirror.unread.threads.first { $0.threadId == threadID }?.count ?? 0
    }

    func marker(_ threadID: String = "th_2") async -> UInt64? {
        await mirror()?.readMarkers[threadID].flatMap { ProtocolCounter.value($0.seq) }
    }
}

extension FakeBotd {
    func strings(_ device: String, kind: String, _ field: String) -> [String] {
        commands(device, kind: kind).compactMap { $0[field] as? String }
    }
}

@Suite("Composer sync: Drafts (M2)")
struct ComposerDraftTests {
    @Test("typing is saved once it pauses, one save per pause, each over the revision it saw")
    func debouncedAutosave() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd, debounce: .milliseconds(60))
        _ = await phone.open()
        for text in ["B", "Bo", "Boo", "Book"] { await phone.edit(text) }
        await eventually("the Draft is saved") { botd.draft()?.text == "Book" }
        #expect(botd.strings("iphone", kind: "draft.save", "text") == ["Book"])
        #expect(botd.strings("iphone", kind: "draft.save", "baseRev") == ["0"])

        await phone.edit("Book it")
        await eventually("the second save lands") { botd.draft()?.rev == 2 }
        #expect(botd.strings("iphone", kind: "draft.save", "baseRev") == ["0", "1"])
        await eventually("the composer is clean") { await phone.composer()?.isClean == true }
        #expect(await phone.composer()?.base == 2)
        await eventually("the mirror has revision 2") { await phone.draftInMirror()?.rev == "2" }
    }

    @Test("concurrent first writes share one lease, so none is lost")
    func concurrentFirstWrites() async throws {
        for _ in 0..<20 {
            let phone = try Device("iphone", botd: FakeBotd(threads: (1...8).map { "th_\($0)" }))
            await phone.hub.attach(phone.window, to: phone.partition)
            let sync = try #require(await phone.hub.composer(for: phone.partition))
            await withTaskGroup(of: Void.self) { group in
                for thread in 1...8 {
                    group.addTask { await sync.edit("th_\(thread)", text: "Note \(thread)", seen: 0) }
                }
            }
            let composers = await phone.hub.outbox.outbox(for: phone.partition).composers
            #expect(composers.count == 8)
            await phone.hub.detach(phone.window)
        }
    }

    @Test("a save lost in transit is retried with the same command ID and text")
    func retriedSaveKeepsItsID() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        _ = await phone.open()
        botd.dropCommands("iphone", count: 2)
        await phone.edit("Book the venue")
        await eventually("the Draft is saved") { botd.draft()?.text == "Book the venue" }
        let ids = botd.strings("iphone", kind: "draft.save", "commandId")
        #expect(ids.count == 3)
        #expect(Set(ids).count == 1)
        #expect(botd.draft()?.rev == 1)
    }

    @Test("edits made offline stay on the device and are saved once it reconnects")
    func offlineEditsSurvive() async throws {
        let botd = FakeBotd()
        botd.saveElsewhere("Book the")
        let phone = try Device("iphone", botd: botd)
        _ = await phone.open()
        botd.setOffline("iphone", true)
        await phone.offlineSeen()
        await phone.edit("Book the venue")
        try await Task.sleep(for: .milliseconds(120))
        #expect(botd.strings("iphone", kind: "draft.save", "text").isEmpty, "nothing reaches botd offline")
        #expect(await phone.composer()?.text == "Book the venue")
        #expect(await phone.composer()?.hasUnsyncedEdits == true)

        botd.setOffline("iphone", false)
        await eventually("the offline edit is saved") { botd.draft()?.text == "Book the venue" }
        #expect(botd.draft()?.rev == 2)
        await eventually("the composer is clean") { await phone.composer()?.isClean == true }
    }

    @Test("unsynced edits survive a relaunch and are saved by the next session")
    func relaunchKeepsEdits() async throws {
        let botd = FakeBotd()
        let disk = InMemoryMirrorPersistence()
        let first = try Device("iphone", botd: botd, outbox: OutboxStore(persistence: disk))
        _ = await first.open()
        botd.setOffline("iphone", true)
        await first.offlineSeen()
        await first.edit("Written on the train")
        await eventually("the edit is stored") { disk.partitions == [first.partition] }
        await first.hub.detach(first.window)

        botd.setOffline("iphone", false)
        let relaunched = try Device("iphone", botd: botd, outbox: OutboxStore(persistence: disk))
        _ = await relaunched.open()
        await eventually("the stored edit is saved") { botd.draft()?.text == "Written on the train" }
        await eventually("nothing is left unsynced") { disk.partitions.isEmpty }
    }

    @Test("pausing for a lock holds saves; unlocking sends them")
    func lockHoldsSaves() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        _ = await phone.open()
        await phone.hub.pause()
        await phone.edit("Private thought")
        try await Task.sleep(for: .milliseconds(120))
        #expect(botd.draft() == nil)
        #expect(await phone.composer()?.text == "Private thought")
        await phone.hub.resume()
        await eventually("the edit is saved after unlock") { botd.draft()?.text == "Private thought" }
    }

    /// m2-draft-sync-conflict on two devices: the iPhone edits offline while the PC saves and
    /// sends. Back online, the iPhone keeps both versions, and the person keeps theirs.
    @Test("a Draft changed elsewhere while offline is never clobbered; keeping mine saves over it")
    func offlineConflictKeepMine() async throws {
        let botd = FakeBotd()
        botd.saveElsewhere("Book the")
        let phone = try Device("iphone", botd: botd)
        let pc = try Device("windows", botd: botd)
        let phoneSync = await phone.open()
        let pcSync = await pc.open()
        await pcSync.open("th_2")

        await phone.edit("Book the venue")
        await eventually("revision 2 reaches the PC's composer") { await pc.composer()?.text == "Book the venue" }

        botd.setOffline("iphone", true)
        await phone.offlineSeen()
        await phone.edit("Book the venue, and catering")

        await pc.edit("Book the venue for Friday")
        await eventually("the PC saved revision 3") { botd.draft()?.rev == 3 }
        await eventually("the PC's composer settled") { await pc.composer()?.saving == nil }
        botd.holdSends(true)
        #expect(await pcSync.send("th_2") == .pending)
        #expect(await pc.composer()?.unsettledSend?.phase == .pending)
        botd.commitHeldSends()
        await eventually("the PC's pending send settles") { await pc.composer()?.sends.isEmpty == true }
        #expect(botd.messages().map(\.text) == ["Book the venue for Friday"])
        #expect(botd.draft()?.rev == 4)
        #expect(botd.draft()?.text == "")

        botd.setOffline("iphone", false)
        await phone.live()
        await eventually("the iPhone holds both versions") { await phone.composer()?.conflict != nil }
        let conflicted = try #require(await phone.composer())
        #expect(conflicted.text == "Book the venue, and catering")
        #expect(conflicted.conflict?.rev == "4")
        #expect(conflicted.conflict?.sent?.rev == "3")
        #expect(botd.draft()?.rev == 4, "botd's Draft was not overwritten")

        await phoneSync.keepMine("th_2")
        await eventually("the iPhone's text is saved over revision 4") { botd.draft()?.rev == 5 }
        #expect(botd.draft()?.text == "Book the venue, and catering")
        await eventually("the PC follows revision 5") { await pc.composer()?.text == "Book the venue, and catering" }
        await eventually("both mirrors agree") {
            let phoneSeq = await phone.mirror()?.sequence
            let pcSeq = await pc.mirror()?.sequence
            return phoneSeq == botd.sequence && pcSeq == botd.sequence
        }
        #expect(await phone.mirror()?.messages["th_2"]?.map(\.text) == ["Book the venue for Friday"])
        #expect(await pc.mirror()?.messages["th_2"]?.map(\.text) == ["Book the venue for Friday"])
    }

    @Test("a stale save botd refuses keeps both versions; using theirs drops mine")
    func refusedSaveUseTheirs() async throws {
        let botd = FakeBotd()
        botd.saveElsewhere("Book the")
        let phone = try Device("iphone", botd: botd)
        let phoneSync = await phone.open()

        // The iPhone's save keeps failing in transit, so its intent stays stored over revision 1.
        botd.dropCommands("iphone", count: 1_000)
        await phone.edit("Book the venue")
        await eventually("the save is stored and retrying") { await phone.composer()?.saving != nil }
        botd.saveElsewhere("Book the hall")
        await eventually("the iPhone sees revision 2") { await phone.draftInMirror()?.rev == "2" }
        #expect(await phone.composer()?.conflict == nil, "an unanswered save is settled by botd first")

        botd.dropCommands("iphone", count: 0)
        await eventually("botd refuses the stale save") { await phone.composer()?.conflict != nil }
        let ids = botd.strings("iphone", kind: "draft.save", "commandId")
        #expect(Set(ids).count == 1, "every retry reused the command ID")
        #expect(botd.strings("iphone", kind: "draft.save", "baseRev").allSatisfy { $0 == "1" })
        #expect(await phone.composer()?.text == "Book the venue")
        #expect(botd.draft()?.text == "Book the hall")

        await phoneSync.useTheirs("th_2")
        #expect(await phone.composer()?.text == "Book the hall")
        #expect(await phone.composer()?.isClean == true)
        try await Task.sleep(for: .milliseconds(80))
        #expect(botd.draft()?.rev == 2, "taking theirs saves nothing")
    }

    @Test("windows on one Mac share one composer per thread")
    func windowsShareComposer() async throws {
        let botd = FakeBotd()
        let mac = try Device("mac", botd: botd)
        let first = await mac.open()
        let second = await mac.open(window: UUID())
        #expect(first === second)
        await mac.edit("From the first window")
        await eventually("saved once") { botd.draft()?.text == "From the first window" }
        #expect(botd.commands("mac", kind: "draft.save").count == 1)
    }

    @Test("discarding clears the composer and the Draft")
    func discard() async throws {
        let botd = FakeBotd()
        botd.saveElsewhere("Old idea")
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await sync.open("th_2")
        #expect(await phone.composer()?.text == "Old idea")
        await sync.discard("th_2")
        await eventually("the Draft is cleared") { botd.draft()?.text == "" }
        #expect(botd.draft()?.rev == 2)
        await eventually("the composer is clean") { await phone.composer()?.isClean == true }
    }

    @Test("signing out purges unsynced drafts and nothing written before is sent after")
    func purgeDropsUnsynced() async throws {
        let botd = FakeBotd()
        let disk = InMemoryMirrorPersistence()
        let phone = try Device("iphone", botd: botd, outbox: OutboxStore(persistence: disk))
        _ = await phone.open()
        botd.setOffline("iphone", true)
        await phone.offlineSeen()
        await phone.edit("Secret plan")
        await eventually("stored") { disk.partitions == [phone.partition] }

        try await phone.hub.purge(.partition(phone.partition))
        #expect(disk.partitions.isEmpty)
        #expect(await phone.composer() == nil)
        botd.setOffline("iphone", false)
        await phone.hub.resume()
        await phone.live()
        try await Task.sleep(for: .milliseconds(120))
        #expect(botd.commands("iphone", kind: "draft.save").isEmpty)
        #expect(botd.draft() == nil)
    }
}

@Suite("Composer sync: sends (M3)")
struct ComposerSendTests {
    @Test("Send consumes the Draft revision, clears the Draft and lands once")
    func sendOnce() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd, debounce: .seconds(5))
        let sync = await phone.open()
        await phone.edit("Hello")
        let outcome = await sync.send("th_2")
        guard case .accepted(let messageID?) = outcome else {
            Issue.record("expected accepted, got \(outcome)")
            return
        }
        #expect(botd.messages().map(\.id) == [messageID])
        #expect(botd.draft()?.text == "")
        #expect(botd.draft()?.sentMessage == messageID)
        await eventually("the message lands in the mirror") { await phone.composer()?.sends.isEmpty == true }
        #expect(await phone.composer()?.isClean == true)
        #expect(botd.strings("iphone", kind: "message.send", "draftRev") == ["0"])
        #expect(botd.commands("iphone", kind: "draft.save").isEmpty, "the send carried the text itself")
    }

    @Test("a send whose answer was lost is looked up by its ID, never posted twice")
    func lostAnswerLookedUp() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await phone.edit("Only once")
        botd.loseAnswers("iphone")
        #expect(await sync.send("th_2") == .unknown)
        #expect(await sync.send("th_2") == .blocked(.sending), "a second press can't send again")
        await eventually("the lookup settles it") { await phone.composer()?.sends.isEmpty == true }
        let sendIDs = botd.strings("iphone", kind: "message.send", "commandId")
        #expect(sendIDs.count == 1)
        #expect(botd.lookups("iphone").contains(sendIDs[0]))
        #expect(botd.messages().map(\.text) == ["Only once"])
        #expect(await phone.composer()?.text == "")
    }

    @Test("a lost answer is settled after a reconnect without a duplicate message")
    func lostAnswerAcrossReconnect() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await phone.edit("Through the tunnel")
        botd.loseAnswers("iphone", disconnecting: true)
        #expect(await sync.send("th_2") == .unknown)
        await phone.offlineSeen()
        try await Task.sleep(for: .milliseconds(60))
        #expect(await phone.composer()?.unsettledSend?.phase == .unknown)
        botd.setOffline("iphone", false)
        await phone.live()
        await eventually("settled after reconnecting") { await phone.composer()?.sends.isEmpty == true }
        #expect(botd.messages().map(\.text) == ["Through the tunnel"])
        #expect(botd.commands("iphone", kind: "message.send").count == 1)
    }

    @Test("a send botd never received comes back for a fresh Send; the fresh one lands once")
    func neverReceived() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await phone.edit("Did it go?")
        botd.dropCommands("iphone")
        #expect(await sync.send("th_2") == .unknown)
        await eventually("the text comes back") { await phone.composer()?.notice == .notSent }
        #expect(await phone.composer()?.text == "Did it go?")
        #expect(botd.messages().isEmpty)

        guard case .accepted = await sync.send("th_2") else {
            Issue.record("the fresh Send should land")
            return
        }
        #expect(botd.messages().map(\.text) == ["Did it go?"])
        let ids = botd.strings("iphone", kind: "message.send", "commandId")
        #expect(ids.count == 2 && ids[0] != ids[1], "a fresh Send is a new intent")
    }

    @Test(
        "a send stored when the app quit before its answer is looked up after relaunch",
        arguments: [true, false])
    func quitMidSend(reachedBotd: Bool) async throws {
        let botd = FakeBotd()
        let disk = InMemoryMirrorPersistence()
        let outbox = OutboxStore(persistence: disk)
        let partition = try Fixtures.partition(server: "srv_home", account: "acct_ana")
        let lease = await outbox.takeOver(partition)
        let intent = try #require(
            try await outbox.update(lease) { outbox in
                outbox.withComposer("th_2", server: nil) { composer -> SendIntent? in
                    composer.edit("Sent as the app quit", seen: 0)
                    return composer.beginSend(id: "cmd_quit_00000001")
                }
            })
        #expect(intent.phase == .sending)
        if reachedBotd {
            _ = try await botd.client(for: "iphone", partition: partition).send(intent.command)
        }

        let relaunched = try Device("iphone", botd: botd, outbox: OutboxStore(persistence: disk))
        _ = await relaunched.open()
        await eventually("the send is settled") { await relaunched.composer()?.unsettledSend == nil }
        #expect(botd.lookups("iphone").contains(intent.commandID))
        if reachedBotd {
            await eventually("it lands once") { await relaunched.composer()?.sends.isEmpty == true }
            #expect(botd.messages().map(\.text) == ["Sent as the app quit"])
            #expect(await relaunched.composer()?.text == "")
        } else {
            #expect(botd.messages().isEmpty)
            #expect(await relaunched.composer()?.notice == .notSent)
            #expect(await relaunched.composer()?.text == "Sent as the app quit")
        }
        #expect(botd.commands("iphone", kind: "message.send").count == (reachedBotd ? 1 : 0))
    }

    @Test("a pending send shows as pending until botd commits it, then reconciles with the mirror")
    func pendingReconciles() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await phone.edit("Later")
        botd.holdSends(true)
        #expect(await sync.send("th_2") == .pending)
        #expect(await phone.composer()?.unsettledSend?.text == "Later")
        #expect(await phone.composer()?.text == "")
        botd.commitHeldSends()
        await eventually("accepted and landed") { await phone.composer()?.sends.isEmpty == true }
        #expect(botd.messages().map(\.text) == ["Later"])
        #expect(await phone.mirror()?.messages["th_2"]?.map(\.text) == ["Later"])
    }

    @Test("Send needs a live connection and is never queued")
    func neverQueuedOffline() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await phone.edit("Not yet")
        botd.setOffline("iphone", true)
        await phone.offlineSeen()
        #expect(await sync.send("th_2") == .blocked(.offline))
        #expect(await phone.composer()?.text == "Not yet")
        botd.setOffline("iphone", false)
        await phone.live()
        try await Task.sleep(for: .milliseconds(120))
        #expect(botd.commands("iphone", kind: "message.send").isEmpty)
        #expect(botd.messages().isEmpty)
        #expect(botd.draft()?.text == "Not yet", "the text was saved as a Draft, not sent")
    }

    @Test("a send waits for the save on its way, so it consumes the newest revision")
    func sendAfterSave() async throws {
        let botd = FakeBotd()
        let phone = try Device("iphone", botd: botd, debounce: .milliseconds(1))
        let sync = await phone.open()
        await phone.edit("First")
        await eventually("saving") { botd.commands("iphone", kind: "draft.save").count == 1 }
        guard case .accepted = await sync.send("th_2") else {
            Issue.record("expected the send to land")
            return
        }
        #expect(botd.messages().map(\.text) == ["First"])
        #expect(botd.draft()?.rev == 2)
    }
}

@Suite("Composer sync: read markers (M3)")
struct ComposerReadTests {
    @Test("reads only move forward and unread counts converge on every device and window")
    func readsConverge() async throws {
        let botd = FakeBotd()
        let first = botd.botSays("Markets opened flat.")
        let second = botd.botSays("Rates unchanged.")
        let phone = try Device("iphone", botd: botd)
        let mac = try Device("mac", botd: botd)
        let phoneSync = await phone.open()
        let macWindowA = await mac.open()
        let macWindowB = await mac.open(window: UUID())
        #expect(await phone.unread() == 2)
        #expect(await mac.unread() == 2)

        await macWindowA.markRead("th_2", messageID: second.id, seq: second.seq)
        await macWindowB.markRead("th_2", messageID: first.id, seq: first.seq)
        await eventually("botd's marker is at the second message") { botd.marker() == second.seq }
        await eventually("the Mac's unread clears") { await mac.unread() == 0 }
        await eventually("the iPhone's unread clears") { await phone.unread() == 0 }

        // A late read of the older message on the iPhone never moves the marker back.
        await phoneSync.markRead("th_2", messageID: first.id, seq: first.seq)
        #expect(botd.commands("iphone", kind: "read.advance").isEmpty)
        #expect(botd.marker() == second.seq)

        let third = botd.botSays("Rain this afternoon.")
        await eventually("one unread on both") {
            let phoneUnread = await phone.unread()
            let macUnread = await mac.unread()
            return phoneUnread == 1 && macUnread == 1
        }
        await phoneSync.markRead("th_2", messageID: third.id, seq: third.seq)
        await eventually("both clear again") {
            let phoneUnread = await phone.unread()
            let macUnread = await mac.unread()
            return phoneUnread == 0 && macUnread == 0
        }
        #expect(await mac.marker() == third.seq)
        let macSeqs = botd.strings("mac", kind: "read.advance", "seq").compactMap { UInt64($0) }
        #expect(macSeqs == macSeqs.sorted(), "each device only ever asks to move forward")
    }

    @Test("reads made offline are sent on reconnect")
    func offlineReads() async throws {
        let botd = FakeBotd()
        let message = botd.botSays("Hello")
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        botd.setOffline("iphone", true)
        await phone.offlineSeen()
        await sync.markRead("th_2", messageID: message.id, seq: message.seq)
        #expect(await phone.hub.outbox.outbox(for: phone.partition).reads["th_2"]?.seq == message.seq)
        #expect(botd.marker() == nil)
        botd.setOffline("iphone", false)
        await eventually("the read reaches botd") { botd.marker() == message.seq }
        await eventually("unread clears") { await phone.unread() == 0 }
        await eventually("the read is settled") { await phone.hub.outbox.outbox(for: phone.partition).reads.isEmpty }
    }

    @Test("a read botd refuses (wrong sequence) is dropped and moves nothing")
    func refusedRead() async throws {
        let botd = FakeBotd()
        let message = botd.botSays("Hello")
        let phone = try Device("iphone", botd: botd)
        let sync = await phone.open()
        await sync.markRead("th_2", messageID: message.id, seq: message.seq + 5)
        await eventually("dropped") { await phone.hub.outbox.outbox(for: phone.partition).reads.isEmpty }
        #expect(botd.marker() == nil)
        #expect(await phone.unread() == 1)
    }
}
