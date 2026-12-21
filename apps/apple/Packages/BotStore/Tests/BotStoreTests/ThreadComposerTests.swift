import BotAPI
@testable import BotStore
import Foundation
import Testing

func draft(_ rev: UInt64, _ text: String, thread: String = "th_2", sent: (UInt64, String)? = nil) -> Draft {
    Draft(
        threadId: thread, rev: String(rev), text: text,
        sent: sent.map { DraftSent(rev: String($0.0), messageId: $0.1) })
}

@Suite("Thread composer (M2–M3)")
struct ThreadComposerTests {
    @Test("starts from botd's Draft and saves edits over its revision, one stored intent at a time")
    func autosave() throws {
        var composer = ThreadComposer(threadID: "th_2", server: draft(2, "Book the"))
        #expect(composer.text == "Book the")
        #expect(composer.base == 2)
        #expect(composer.isClean)

        composer.edit("Book the venue", seen: composer.textEpoch)
        #expect(composer.hasUnsyncedEdits)
        let saveResult = composer.nextSave(id: "cmd_save_0001")
        let save = try #require(saveResult)
        #expect(save.baseRev == 2)
        #expect(save.text == "Book the venue")
        // Unanswered: every retry repeats the same ID and body.
        let result1 = composer.nextSave(id: "cmd_save_0002")
        #expect(result1 == save)

        composer.edit("Book the venue, and", seen: composer.textEpoch)
        let result2 = composer.nextSave(id: "cmd_save_0003")
        #expect(result2 == save)
        composer.saveCommitted(save.commandID, rev: 3)
        #expect(composer.base == 3)
        #expect(composer.savedText == "Book the venue")
        let nextResult = composer.nextSave(id: "cmd_save_0004")
        let next = try #require(nextResult)
        #expect(next.baseRev == 3)
        #expect(next.text == "Book the venue, and")
        composer.saveCommitted(next.commandID, rev: 4)
        #expect(composer.isClean)
        let result3 = composer.nextSave(id: "cmd_save_0005")
        #expect(result3 == nil)
    }

    @Test("a newer Draft from another device replaces the composer only when nothing local is lost")
    func followsCleanDrafts() {
        var composer = ThreadComposer(threadID: "th_2", server: draft(2, "Book the"))
        let epoch = composer.textEpoch
        composer.observe(draft(3, "Book the venue"))
        #expect(composer.text == "Book the venue")
        #expect(composer.base == 3)
        #expect(composer.textEpoch > epoch)
        #expect(composer.conflict == nil)

        // An older revision arriving late never moves it back.
        composer.observe(draft(2, "Book the"))
        #expect(composer.text == "Book the venue")
        #expect(composer.base == 3)
    }

    @Test("a newer Draft over unsaved text keeps both versions until the person picks one")
    func conflictKeepsBoth() throws {
        var composer = ThreadComposer(threadID: "th_2", server: draft(3, "Book the"))
        composer.edit("Book the venue", seen: composer.textEpoch)
        composer.observe(draft(4, "Book the hall"))
        #expect(composer.text == "Book the venue")
        #expect(composer.conflict?.text == "Book the hall")
        let result4 = composer.nextSave(id: "cmd_save_0001")
        #expect(result4 == nil)
        #expect(composer.sendBlocker == .conflict)

        var mine = composer
        mine.keepMine()
        #expect(mine.conflict == nil)
        let saveResult = mine.nextSave(id: "cmd_save_0002")
        let save = try #require(saveResult)
        #expect(save.baseRev == 4)
        #expect(save.text == "Book the venue")

        var theirs = composer
        theirs.useTheirs()
        #expect(theirs.text == "Book the hall")
        #expect(theirs.base == 4)
        #expect(theirs.isClean)
    }

    @Test("typing the other device's text by hand settles the conflict")
    func conflictConverges() {
        var composer = ThreadComposer(threadID: "th_2", server: draft(3, "Book"))
        composer.edit("Book it", seen: composer.textEpoch)
        composer.observe(draft(4, "Book the hall"))
        composer.edit("Book the hall", seen: composer.textEpoch)
        #expect(composer.conflict == nil)
        #expect(composer.base == 4)
        #expect(composer.isClean)

        // The same text arriving from another device is no conflict either.
        composer.edit("Book the hall now", seen: composer.textEpoch)
        composer.observe(draft(5, "Book the hall now"))
        #expect(composer.conflict == nil)
        #expect(composer.isClean)
    }

    @Test("typing over a Draft that arrived unseen keeps both versions instead of clobbering it")
    func staleEditIsAConflict() {
        var composer = ThreadComposer(threadID: "th_2", server: draft(3, "Book"))
        let seen = composer.textEpoch
        composer.observe(draft(4, "Book the hall"))
        #expect(composer.text == "Book the hall")
        composer.edit("Book it", seen: seen)
        #expect(composer.text == "Book it")
        #expect(composer.conflict?.text == "Book the hall")
    }

    @Test("m2-draft-sync-conflict: the iPhone's stale save is refused and kept, then saved over rev 5")
    func fixtureConflict() throws {
        var iPhone = ThreadComposer(threadID: "th_2", server: draft(2, "Book the"))
        iPhone.edit("Book the venue", seen: iPhone.textEpoch)
        let firstResult = iPhone.nextSave(id: "cmd_draft_iphone_1")
        let first = try #require(firstResult)
        iPhone.saveCommitted(first.commandID, rev: 3)

        // Offline: the edit waits, stored with its intent.
        iPhone.edit("Book the venue, and catering", seen: iPhone.textEpoch)
        let staleResult = iPhone.nextSave(id: "cmd_draft_iphone_2")
        let stale = try #require(staleResult)
        #expect(stale.baseRev == 3)

        // Meanwhile the PC saved rev 4 and sent it: botd answers with rev 5, consumed.
        iPhone.saveRejected(stale.commandID, current: draft(5, "", sent: (4, "msg_20")))
        #expect(iPhone.text == "Book the venue, and catering")
        #expect(iPhone.conflict?.rev == "5")
        #expect(iPhone.conflict?.sent?.messageId == "msg_20")

        iPhone.keepMine()
        let resaveResult = iPhone.nextSave(id: "cmd_draft_iphone_3")
        let resave = try #require(resaveResult)
        #expect(resave.baseRev == 5)
        #expect(resave.text == "Book the venue, and catering")
        iPhone.saveCommitted(resave.commandID, rev: 6)
        #expect(iPhone.base == 6)
        #expect(iPhone.isClean)
    }

    @Test("Send consumes the held revision, clears the composer and stays pending until the message lands")
    func sendLifecycle() throws {
        var composer = ThreadComposer(threadID: "th_2", server: draft(4, "Book it"))
        let sendResult = composer.beginSend(id: "cmd_send_0001")
        let send = try #require(sendResult)
        #expect(send.draftRev == 4)
        #expect(send.text == "Book it")
        #expect(composer.text == "")
        #expect(composer.unsettledSend == send)
        #expect(composer.sendBlocker == .sending)
        let result5 = composer.beginSend(id: "cmd_send_0002")
        #expect(result5 == nil)

        // Typing during the send waits: no save may race the revision the send consumes.
        composer.edit("next", seen: composer.textEpoch)
        let result6 = composer.nextSave(id: "cmd_save_0001")
        #expect(result6 == nil)

        composer.sendPending(send.commandID)
        #expect(composer.unsettledSend?.phase == .pending)
        composer.sendAccepted(send.commandID, messageID: "msg_20")
        #expect(composer.unsettledSend == nil)
        #expect(composer.sends.map(\.messageID) == ["msg_20"])
        #expect(composer.base == 5)
        #expect(composer.savedText == "")

        let saveResult = composer.nextSave(id: "cmd_save_0002")
        let save = try #require(saveResult)
        #expect(save.baseRev == 5)
        #expect(save.text == "next")

        // botd's consumed revision arriving is no conflict.
        composer.observe(draft(5, "", sent: (4, "msg_20")))
        #expect(composer.conflict == nil)
        composer.prune(landed: ["msg_20"])
        #expect(composer.sends.isEmpty)
    }

    @Test("an accepted send without a message ID learns it from the consumed Draft")
    func acceptedLearnsMessageID() throws {
        var composer = ThreadComposer(threadID: "th_2", server: draft(4, "Book it"))
        let sendResult = composer.beginSend(id: "cmd_send_0001")
        let send = try #require(sendResult)
        composer.sendAccepted(send.commandID, messageID: nil)
        composer.observe(draft(5, "", sent: (4, "msg_20")))
        #expect(composer.sends.first?.messageID == "msg_20")
        composer.prune(landed: ["msg_20"])
        #expect(composer.isClean)
    }

    @Test("Send is refused while empty, too long, saving or in conflict")
    func sendBlockers() throws {
        var composer = ThreadComposer(threadID: "th_2")
        #expect(composer.sendBlocker == .empty)
        composer.edit("  \n", seen: composer.textEpoch)
        #expect(composer.sendBlocker == .empty)
        composer.edit(String(repeating: "a", count: DraftText.maximumLength + 1), seen: composer.textEpoch)
        #expect(composer.sendBlocker == .tooLong)
        // Too long to save, too: it stays here.
        let result7 = composer.nextSave(id: "cmd_save_0001")
        #expect(result7 == nil)
        composer.edit("hello", seen: composer.textEpoch)
        let saving = composer.nextSave(id: "cmd_save_0002")
        #expect(saving != nil)
        #expect(composer.sendBlocker == .saving)
        let result8 = composer.beginSend(id: "cmd_send_0001")
        #expect(result8 == nil)
        #expect(composer.text == "hello")
    }

    @Test("a send botd never recorded comes back for a fresh Send, ahead of anything typed since")
    func sendNotFound() throws {
        var composer = ThreadComposer(threadID: "th_2", server: draft(4, "Book it"))
        let sendResult = composer.beginSend(id: "cmd_send_0001")
        let send = try #require(sendResult)
        composer.sendLost(send.commandID)
        #expect(composer.unsettledSend?.phase == .unknown)
        composer.edit("also", seen: composer.textEpoch)
        composer.sendNotFound(send.commandID)
        #expect(composer.text == "Book it\nalso")
        #expect(composer.notice == .notSent)
        #expect(composer.sends.isEmpty)
        #expect(composer.base == 4)
        // A fresh Send consumes the same revision, so a late original can't also post.
        composer.edit("Book it, also", seen: composer.textEpoch)
        #expect(composer.notice == nil)
        let result9 = composer.beginSend(id: "cmd_send_0002")
        #expect(result9?.draftRev == 4)
    }

    @Test("a send refused because the Draft moved comes back beside botd's version")
    func sendRejected() throws {
        var composer = ThreadComposer(threadID: "th_2", server: draft(4, "Book it"))
        let sendResult = composer.beginSend(id: "cmd_send_0001")
        let send = try #require(sendResult)
        composer.sendRejected(send.commandID, current: draft(6, "Book the hall"))
        #expect(composer.text == "Book it")
        #expect(composer.conflict?.rev == "6")
        #expect(composer.sends.isEmpty)
    }

    @Test("discard clears the composer and saves the empty Draft")
    func discard() throws {
        var composer = ThreadComposer(threadID: "th_2", server: draft(4, "Book it"))
        composer.discard()
        #expect(composer.text == "")
        let saveResult = composer.nextSave(id: "cmd_save_0001")
        let save = try #require(saveResult)
        #expect(save.text == "")
        #expect(save.baseRev == 4)
        composer.saveCommitted(save.commandID, rev: 5)
        #expect(composer.isClean)
    }

    @Test("a save botd refuses outright stays here until edited")
    func abandonedSave() throws {
        var composer = ThreadComposer(threadID: "th_2")
        composer.edit("hello", seen: composer.textEpoch)
        let saveResult = composer.nextSave(id: "cmd_save_0001")
        let save = try #require(saveResult)
        composer.saveAbandoned(save.commandID, reason: "invalid target")
        #expect(composer.text == "hello")
        #expect(composer.notice == .refused("invalid target"))
        let result10 = composer.nextSave(id: "cmd_save_0002")
        #expect(result10 == nil)
        composer.edit("hello!", seen: composer.textEpoch)
        let result11 = composer.nextSave(id: "cmd_save_0003")
        #expect(result11?.text == "hello!")
    }

    @Test("composers round-trip through storage with their intents")
    func codable() throws {
        var composer = ThreadComposer(threadID: "th_2", server: draft(4, "Book it"))
        composer.edit("Book it now", seen: composer.textEpoch)
        #expect(composer.nextSave(id: "cmd_save_0001") != nil)
        let decoded = try JSONDecoder().decode(ThreadComposer.self, from: JSONEncoder().encode(composer))
        #expect(decoded == composer)
    }
}

@Suite("Outbox reads (M3)")
struct OutboxReadTests {
    let partition = Partition(server: try! ServerEndpoint("https://srv-home.example").id, account: AccountID(rawValue: "acct_ada"))

    @Test("reads only move forward: covered or older reads are never queued")
    func forwardOnly() throws {
        var outbox = Outbox(partition: partition)
        let result12 = outbox.queueRead(threadID: "th_b", messageID: "msg_b1", seq: 76, marker: 76, id: "cmd_read_0001")
        #expect(result12 == nil)
        let queued = outbox.queueRead(threadID: "th_b", messageID: "msg_b2", seq: 80, marker: 76, id: "cmd_read_0002")
        let read = try #require(queued)
        #expect(read.seq == 80)
        let result13 = outbox.queueRead(threadID: "th_b", messageID: "msg_b1", seq: 76, marker: 76, id: "cmd_read_0003")
        #expect(result13 == nil)
        #expect(outbox.reads["th_b"] == read)
        let queuedNewer = outbox.queueRead(threadID: "th_b", messageID: "msg_b3", seq: 82, marker: 76, id: "cmd_read_0004")
        let newer = try #require(queuedNewer)
        #expect(outbox.reads["th_b"] == newer)
        outbox.dropRead(read.commandID)
        #expect(outbox.reads["th_b"] == newer)

        // Committed, it still covers older reads until the marker shows it.
        outbox.readCommitted(newer.commandID)
        #expect(outbox.unsentReads.isEmpty)
        let late = outbox.queueRead(threadID: "th_b", messageID: "msg_b2", seq: 80, marker: 76, id: "cmd_read_0005")
        #expect(late == nil)
        outbox.dropRead(newer.commandID)
        #expect(outbox.reads.isEmpty)
    }

    @Test("only composers with something botd lacks are stored")
    func storedProjection() {
        var outbox = Outbox(partition: partition)
        outbox.withComposer("th_1", server: draft(1, "a", thread: "th_1")) { _ in }
        outbox.withComposer("th_2", server: nil) { $0.edit("b", seen: $0.textEpoch) }
        #expect(Set(outbox.composers.keys) == ["th_1", "th_2"])
        #expect(Set(outbox.stored.composers.keys) == ["th_2"])
    }
}
