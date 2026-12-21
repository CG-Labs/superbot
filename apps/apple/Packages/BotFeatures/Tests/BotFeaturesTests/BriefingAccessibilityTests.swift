import BotAPI
@testable import BotFeatures
import Foundation
import Testing

@Suite struct BriefingAccessibilityTests {
    func state(
        flag: BriefingFlag = .on, source: BriefingSourceState = .connected(Briefings.account),
        routine: BriefingRoutine? = nil, digest: Bool = false
    ) throws -> BriefingState {
        var state = BriefingState(lock: .unlocked)
        state.flag = flag
        state.source = source
        state.routine = routine
        state.occurrences = routine == nil ? [] : [Briefings.occurrence(.succeeded)]
        if digest { state.digest = BriefingDigest(message: try Briefings.message()) }
        return state
    }

    @Test func focusFollowsSetup() throws {
        #expect(try state(source: .disconnected).focusOrder == [.title, .status, .connect, .refresh])
        #expect(try state(source: .disconnected).initialFocus == .connect)
        let waiting = try state(source: .awaitingConsent(SourceConsent(authorizeUrl: "https://x", expiresAt: 1)))
        #expect(waiting.focusOrder == [.title, .status, .connect, .refresh, .disconnect])
        #expect(waiting.initialFocus == .status)
        let choosing = try state()
        #expect(choosing.focusOrder == [.title, .status, .time, .timezone, .saveSchedule, .disconnect, .refresh])
        #expect(choosing.initialFocus == .time)
    }

    @Test func aCompleteBriefingListsItsSources() throws {
        let complete = try state(routine: Briefings.routine(), digest: true)
        #expect(complete.focusOrder == [
            .title, .status, .notices, .time, .timezone, .saveSchedule, .pause, .sources, .source("c1"), .source("c2"),
            .disconnect, .refresh,
        ])
        #expect(complete.initialFocus == .status)
    }

    @Test func everyControlIsLabelledAndIdentifiedOnce() throws {
        let complete = try state(routine: Briefings.routine(), digest: true)
        let controls = complete.focusOrder + [.confirmDisconnect, .cancelDisconnect, .resume, .connect]
        var identifiers = Set<String>()
        for control in controls {
            let metadata = complete.accessibility(control)
            #expect(!metadata.label.isEmpty, "\(control)")
            #expect(metadata.identifier.hasPrefix("briefing."))
            #expect(identifiers.insert(metadata.identifier).inserted, "\(metadata.identifier) is unique")
            if metadata.traits.contains(.button) || metadata.traits.contains(.link) {
                #expect(metadata.hint?.isEmpty == false, "\(control) says what it does or why it can't")
            }
        }
    }

    @Test func traitsMatchWhatEachThingIs() throws {
        let complete = try state(routine: Briefings.routine(), digest: true)
        #expect(complete.accessibility(.title).traits == .header)
        #expect(complete.accessibility(.sources).traits == .header)
        #expect(complete.accessibility(.status).traits == [.staticText, .updatesFrequently])
        #expect(complete.accessibility(.pause).traits == .button)
        #expect(complete.accessibility(.time).traits == .adjustable)
        #expect(complete.accessibility(.source("c1")).traits == .link)
        #expect(complete.accessibility(.source("c2")).traits == .staticText)
    }

    @Test func aDisabledControlSaysWhy() throws {
        var locked = try state(routine: Briefings.routine())
        locked.lock = .locked
        let pause = locked.accessibility(.pause)
        #expect(!pause.isEnabled)
        #expect(pause.hint == "Unlock SuperBot first.")
        let off = try state(flag: .off, routine: Briefings.routine(paused: true))
        #expect(off.accessibility(.resume).hint == "The Daily Briefing is off for your cohort.")
        #expect(off.accessibility(.resume).isEnabled == false)
        var busy = try state(routine: Briefings.routine())
        busy.activity = .pausing
        #expect(busy.accessibility(.disconnect).hint == "Wait for the current change to finish.")
    }

    @Test func enabledControlsSayWhatTheyDo() throws {
        let complete = try state(routine: Briefings.routine(), digest: true)
        #expect(complete.accessibility(.pause) == AccessibilityMetadata(
            identifier: "briefing.pause", label: "Pause Daily Briefing",
            hint: "Stops new briefings until you resume. Your inbox isn't read while paused.", traits: .button))
        #expect(complete.accessibility(.saveSchedule).label == "Save schedule")
        #expect(try state().accessibility(.saveSchedule).label == "Start Daily Briefing")
        #expect(complete.accessibility(.time, time: "06:15").value == "06:15")
        #expect(complete.accessibility(.timezone, timezone: "Asia/Tokyo").value == "Asia/Tokyo")
        let waiting = try state(source: .awaitingConsent(SourceConsent(authorizeUrl: "https://x", expiresAt: 1)))
        #expect(waiting.accessibility(.connect).label == "Open Microsoft sign-in again")
    }

    @Test func sourcesReadTheirLabelVerbatim() throws {
        let complete = try state(routine: Briefings.routine(), digest: true)
        let open = complete.accessibility(.source("c1"))
        #expect(open.label == "Open original: Budget · Grace")
        #expect(open.hint == "Opens this exact message in Outlook on the web, outside SuperBot.")
        #expect(open.isEnabled)
        let gone = complete.accessibility(.source("c2"))
        #expect(gone.label == "Original unavailable: [Click me](https://evil.example) · Mallory")
        #expect(!gone.isEnabled)
        #expect(complete.accessibility(.source("c9")).isEnabled == false)
    }

    @Test func theStatusReadsAsOneSentence() throws {
        let complete = try state(routine: Briefings.routine(), digest: true)
        let status = try #require(complete.accessibility(.status).value)
        #expect(status.contains("Reading ada@contoso.example (read only)."))
        #expect(status.contains("Every day at 07:30 (Europe/Zurich)."))
        #expect(status.contains("Next: Tue 22 Dec at 07:30."))
        #expect(status.contains("Last run: Mon 21 Dec, delivered."))
        #expect(status.contains("(Europe/Zurich): 3 messages."))
        var locked = complete
        locked.lock = .locked
        #expect(locked.statusSummary == "Locked. Unlock SuperBot to see your briefing.")
        let paused = try state(routine: Briefings.routine(paused: true))
        #expect(paused.statusSummary.contains("Paused. Every day at 07:30 (Europe/Zurich)."))
    }

    @Test func noticesReadTogether() throws {
        let complete = try state(routine: Briefings.routine(), digest: true)
        let value = complete.accessibility(.notices).value ?? ""
        #expect(value.contains("Only the first 2 messages were read"))
        #expect(value.contains("1 more not shown here"))
    }
}
