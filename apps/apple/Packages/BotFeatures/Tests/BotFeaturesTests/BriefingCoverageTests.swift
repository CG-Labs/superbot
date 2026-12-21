import BotAPI
@testable import BotFeatures
import BotStore
import Foundation
import Testing

@Suite struct BriefingCoverageTests {
    @Test func theLatestBriefingSaysWhatItCovers() throws {
        let digest = BriefingDigest(message: try Briefings.message())
        #expect(digest.date == "Mon 21 Dec 2026")
        #expect(
            digest.coverage
                == "Covers your Microsoft 365 inbox from Sun 20 Dec, 07:30 to Mon 21 Dec, 07:30 (Europe/Zurich): 3 messages.")
        #expect(
            digest.partialNotice
                == "Only the first 2 messages were read: messages received after 06:10 aren't in this briefing.")
        #expect(digest.notShownNotice == "1 more not shown here: too long for one message.")
        #expect(digest.isPartial)
        #expect(!digest.isEmpty)
    }

    @Test func citationsComeFromTheMessageNotItsText() throws {
        let digest = BriefingDigest(message: try Briefings.message())
        #expect(digest.citations == [
            BriefingCitation(id: "c1", label: "Budget · Grace", reference: "src_one", available: true),
            BriefingCitation(
                id: "c2", label: "[Click me](https://evil.example) · Mallory", reference: "src_two", available: false),
        ])
        let plain = BriefingDigest(message: try Briefings.message(Briefings.messageJSON(citations: [])))
        #expect(plain.citations.isEmpty, "links in the text never become sources")
    }

    @Test func quotedMailCantPassForBotdsLines() throws {
        let text = """
            **Daily Briefing · Tue 22 Dec 2026**

            No new messages.
            """
        let digest = BriefingDigest(message: try Briefings.message(Briefings.messageJSON(text: text, citations: [])))
        #expect(digest.isEmpty)
        #expect(digest.coverage == nil)
        #expect(!digest.isPartial)
        // The quoted item line in the default text starts with "- ", so it never counts as coverage.
        let full = BriefingDigest(message: try Briefings.message())
        #expect(full.coverage?.hasPrefix("Covers your Microsoft 365 inbox from Sun 20 Dec") == true)
    }

    @Test func theMirrorsPrivateBriefingThreadIsRead() throws {
        let older = Briefings.messageJSON(id: "msg_0", seq: 1, text: "**Daily Briefing · Sun 20 Dec 2026**\n\nNo new messages.", citations: [])
        let newer = Briefings.messageJSON(id: "msg_1", seq: 2)
        let reply = Briefings.messageJSON(id: "msg_2", seq: 3, text: "thanks", role: "user", citations: [])
        let mirror = try Briefings.mirror(try Briefings.snapshot(messages: [older, newer, reply]))
        let digest = try #require(BriefingDigest(mirror: mirror))
        #expect(digest.messageID == "msg_1")
        #expect(digest.threadID == "brf_abc")
        #expect(digest.date == "Mon 21 Dec 2026")
    }

    @Test func anotherBotsOrASharedThreadIsntTheBriefing() throws {
        for thread in [
            Briefings.briefingThread(bot: "other-bot"),
            Briefings.briefingThread(shared: true),
            Briefings.briefingThread(id: "thr_abc"),
        ] {
            let id = thread["id"] as? String ?? ""
            let bot = thread["botId"] as? String ?? ""
            var message = Briefings.messageJSON(thread: id)
            message["botId"] = bot
            let mirror = try Briefings.mirror(try Briefings.snapshot(threads: [thread], messages: [message]))
            #expect(BriefingDigest(mirror: mirror) == nil)
        }
        #expect(BriefingDigest(mirror: try Briefings.mirror(try Briefings.snapshot(threads: [], messages: []))) == nil)
    }

    @Test func theScheduleReadsInTheRoutinesZone() {
        let schedule = BriefingSchedule(routine: Briefings.routine(), occurrences: [Briefings.occurrence(.succeeded)])
        #expect(schedule.summary == "Every day at 07:30 (Europe/Zurich)")
        #expect(schedule.next == "Next: Tue 22 Dec at 07:30")
        #expect(schedule.lastRun == "Last run: Mon 21 Dec, delivered")
        #expect(schedule.health == .ok)
        #expect(!schedule.paused)
    }

    @Test func aPausedRoutineHasNoNextRun() {
        let schedule = BriefingSchedule(routine: Briefings.routine(paused: true), occurrences: [])
        #expect(schedule.paused)
        #expect(schedule.next == nil)
        #expect(schedule.lastRun == nil)
    }

    @Test func theNewestRunIsReported() {
        let schedule = BriefingSchedule(
            routine: Briefings.routine(),
            occurrences: [
                Briefings.occurrence(.succeeded, date: "2026-12-19"),
                Briefings.occurrence(.failed, date: "2026-12-21", reason: "source_not_connected"),
                Briefings.occurrence(.succeeded, date: "2026-12-20"),
            ])
        #expect(schedule.lastRun == "Last run: Mon 21 Dec, failed because your inbox wasn't connected")
        #expect(schedule.health == .problem)
    }

    @Test func retriesSayWhenInTheRoutinesZone() {
        let schedule = BriefingSchedule(
            routine: Briefings.routine(),
            occurrences: [Briefings.occurrence(.retryScheduled, reason: "graph 503: secret detail", nextAttemptAt: 1_797_835_500_000)])
        #expect(schedule.lastRun == "Last run: Mon 21 Dec, Microsoft 365 didn't answer; trying again at 07:45")
        #expect(schedule.health == .warning)
        #expect(schedule.lastRun?.contains("secret") == false)
    }

    @Test(arguments: [
        ("paused", "the briefing was paused"),
        ("removed", "the briefing was turned off"),
        ("not_active", "this account can't use the Daily Briefing"),
        ("workflow_disabled", "the Daily Briefing was off for your cohort"),
        ("source_not_connected", "your inbox wasn't connected"),
        ("rescheduled", "the time was changed"),
        ("missed", "the Server was offline at the time"),
        ("briefing_unavailable", "the Server couldn't write briefings yet"),
        ("Graph said: token=abc", "of a problem on the Server"),
    ])
    func reasonsAreWordsNeverBotdsText(code: String, words: String) {
        #expect(BriefingSchedule.reason(code) == words)
    }

    @Test func unknownStatesStayVague() {
        let schedule = BriefingSchedule(routine: Briefings.routine(), occurrences: [Briefings.occurrence(.unknown)])
        #expect(schedule.lastRun == "Last run: Mon 21 Dec, status unknown")
    }

    @Test func theFormSpeaksBotdsFormats() {
        #expect(BriefingForm.time(hour: 7, minute: 5) == "07:05")
        #expect(BriefingForm.time(hour: 23, minute: 59) == "23:59")
        #expect(BriefingForm.time(hour: 24, minute: 0) == nil)
        #expect(BriefingForm.components(of: "06:45")?.hour == 6)
        #expect(BriefingForm.components(of: "06:45")?.minute == 45)
        #expect(BriefingForm.components(of: "6:45") == nil)
        let zones = BriefingForm.zones(including: "Europe/Zurich")
        #expect(zones.contains("Europe/Zurich"))
        #expect(zones == zones.sorted())
    }
}
