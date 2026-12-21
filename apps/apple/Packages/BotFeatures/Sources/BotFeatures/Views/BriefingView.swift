#if canImport(SwiftUI)
import BotDesign
import SwiftUI

/// One partition's Daily Briefing (ADR 0391): setup, coverage, pause and resume, sources and
/// disconnect. Shows exactly ``BriefingState/focusOrder``; every text from botd or the inbox is
/// shown verbatim, never as Markdown or a link.
struct BriefingView: View {
    let model: BriefingModel
    @State private var time = Date()
    @State private var zone = TimeZone.current.identifier
    @State private var confirmingDisconnect = false
    @FocusState private var focus: BriefingControl?
    @AccessibilityFocusState private var accessibilityFocus: BriefingControl?

    var body: some View {
        let state = model.state
        Group {
            if state.lock == .locked {
                ContentUnavailableView(
                    "Locked", systemImage: "lock",
                    description: Text("Unlock SuperBot to see your Daily Briefing."))
            } else if !state.isVisible {
                ContentUnavailableView(
                    "No Daily Briefing", systemImage: "sun.horizon",
                    description: Text("The Daily Briefing isn't available for this account."))
            } else {
                form(state)
            }
        }
        .navigationTitle("Daily Briefing")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                if state.activity != nil {
                    ProgressView()
                        .accessibilityLabel("Working")
                }
            }
        }
        .task { if !model.state.loaded { await model.refresh() } }
        .onAppear(perform: resetForm)
        .onChange(of: model.state.routine) { _, _ in resetForm() }
        .onChange(of: model.state.announcement) { _, announcement in
            guard let announcement else { return }
            AccessibilityNotification.Announcement(announcement.text).post()
        }
    }

    private func form(_ state: BriefingState) -> some View {
        let order = state.focusOrder
        return Form {
            if let notice = state.notice {
                Section {
                    noticeRow(notice)
                }
            }
            Section {
                statusRows(state)
                    .briefingAccessibility(state.accessibility(.status))
                    .accessibilityFocused($accessibilityFocus, equals: .status)
            } header: {
                Text("Daily Briefing")
                    .briefingAccessibility(state.accessibility(.title))
            }
            if order.contains(.notices) {
                Section("Coverage") {
                    VStack(alignment: .leading, spacing: Tokens.Space.sm) {
                        ForEach(Array(state.notices.enumerated()), id: \.offset) { _, notice in
                            Label {
                                Text(verbatim: notice.text)
                            } icon: {
                                Image(systemName: notice.kind == .problem ? "exclamationmark.triangle" : "info.circle")
                                    .foregroundStyle(notice.kind == .problem ? Color.botWarning : Color.botTextMuted)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityElement(children: .ignore)
                    .briefingAccessibility(state.accessibility(.notices))
                }
            }
            if order.contains(.connect) {
                Section {
                    control(.connect, state, title: state.setupStep == .waitingForConsent
                        ? "Open Microsoft sign-in again" : "Connect Microsoft 365 inbox",
                        systemImage: "envelope.badge") {
                        Task { await model.startConnecting() }
                    }
                } footer: {
                    Text("SuperBot asks Microsoft only to read your inbox. It never sends, moves or deletes mail.")
                }
            }
            if order.contains(.time) {
                Section {
                    let timeMetadata = state.accessibility(.time, time: pickedTime, timezone: zone)
                    let zoneMetadata = state.accessibility(.timezone, time: pickedTime, timezone: zone)
                    DatePicker("Briefing time", selection: $time, displayedComponents: .hourAndMinute)
                        .focused($focus, equals: .time)
                        .accessibilityFocused($accessibilityFocus, equals: .time)
                        .disabled(!timeMetadata.isEnabled)
                        .briefingAccessibility(timeMetadata)
                    Picker("Time zone", selection: $zone) {
                        ForEach(BriefingForm.zones(including: zone), id: \.self) { name in
                            Text(verbatim: name).tag(name)
                        }
                    }
                    .focused($focus, equals: .timezone)
                    .disabled(!zoneMetadata.isEnabled)
                    .briefingAccessibility(zoneMetadata)
                    control(.saveSchedule, state, title: state.routine == nil ? "Start Daily Briefing" : "Save schedule",
                        systemImage: "clock") {
                        guard let picked = pickedTime else { return }
                        Task { await model.saveSchedule(time: picked, timezone: zone) }
                    }
                } header: {
                    Text("Schedule")
                } footer: {
                    Text("Each briefing covers mail received since the one before, up to a day.")
                }
            }
            if order.contains(.pause) || order.contains(.resume) {
                Section {
                    if order.contains(.pause) {
                        control(.pause, state, title: "Pause Daily Briefing", systemImage: "pause.circle") {
                            Task { await model.pause() }
                        }
                    }
                    if order.contains(.resume) {
                        control(.resume, state, title: "Resume Daily Briefing", systemImage: "play.circle") {
                            Task { await model.resume() }
                        }
                    }
                }
            }
            if order.contains(.sources), let digest = state.digest {
                Section {
                    ForEach(digest.citations) { citation in
                        sourceRow(citation, state)
                    }
                } header: {
                    Text("Sources in the latest briefing")
                        .briefingAccessibility(state.accessibility(.sources))
                } footer: {
                    Text("Originals open in Outlook on the web, outside SuperBot.")
                }
            }
            Section {
                if order.contains(.disconnect) {
                    Button(role: .destructive) {
                        confirmingDisconnect = true
                    } label: {
                        Label("Disconnect inbox", systemImage: "xmark.circle")
                    }
                    .focused($focus, equals: .disconnect)
                    .disabled(!state.availability(.disconnect).isEnabled)
                    .briefingAccessibility(state.accessibility(.disconnect))
                }
                control(.refresh, state, title: "Refresh", systemImage: "arrow.clockwise") {
                    Task { await model.refresh() }
                }
                .keyboardShortcut("r", modifiers: .command)
            }
        }
        .formStyle(.grouped)
        .refreshable { await model.refresh() }
        .confirmationDialog(
            "Disconnect your inbox?", isPresented: $confirmingDisconnect, titleVisibility: .visible
        ) {
            Button("Disconnect", role: .destructive) {
                Task { await model.disconnect() }
            }
            .briefingAccessibility(state.accessibility(.confirmDisconnect))
            Button("Cancel", role: .cancel) {}
                .briefingAccessibility(state.accessibility(.cancelDisconnect))
        } message: {
            Text("SuperBot stops reading your Microsoft 365 inbox and stops the daily briefing. Briefings already sent stay in your thread.")
        }
        .onAppear {
            accessibilityFocus = state.initialFocus
            if state.initialFocus != .status { focus = state.initialFocus }
        }
        .onChange(of: state.setupStep) { _, _ in
            accessibilityFocus = model.state.initialFocus
        }
    }

    private func statusRows(_ state: BriefingState) -> some View {
        VStack(alignment: .leading, spacing: Tokens.Space.xs) {
            Text(verbatim: inboxLine(state))
                .font(.headline)
            if let schedule = state.schedule {
                Text(verbatim: schedule.paused ? "Paused · \(schedule.summary)" : schedule.summary)
                if let next = schedule.next {
                    Text(verbatim: next).foregroundStyle(Color.botTextMuted)
                }
                if let last = schedule.lastRun {
                    Text(verbatim: last).foregroundStyle(Color.botTextMuted)
                }
            }
            if let coverage = state.digest?.coverage {
                Text(verbatim: coverage)
                    .font(.subheadline)
                    .foregroundStyle(Color.botTextMuted)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .ignore)
    }

    private func inboxLine(_ state: BriefingState) -> String {
        switch state.source {
        case .unknown: "Loading…"
        case .unconfigured: "Microsoft 365 isn't set up on this Server"
        case .disconnected: "Inbox not connected"
        case .awaitingConsent: "Finish connecting in your browser"
        case .connected(let account): account.username.map { "Reading \($0)" } ?? "Inbox connected"
        }
    }

    private func noticeRow(_ notice: BriefingNotice) -> some View {
        HStack(alignment: .top, spacing: Tokens.Space.md) {
            Image(systemName: notice.kind == .problem ? "exclamationmark.triangle" : "info.circle")
                .foregroundStyle(notice.kind == .problem ? Color.botWarning : Color.botTextMuted)
                .accessibilityHidden(true)
            Text(verbatim: notice.text)
            Spacer(minLength: 0)
            Button("Dismiss", systemImage: "xmark") { model.dismissNotice() }
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                .accessibilityLabel("Dismiss notice")
        }
    }

    @ViewBuilder
    private func sourceRow(_ citation: BriefingCitation, _ state: BriefingState) -> some View {
        let control = BriefingControl.source(citation.id)
        let metadata = state.accessibility(control)
        if citation.available {
            Button {
                Task { await model.open(citation) }
            } label: {
                Label {
                    Text(verbatim: citation.label)
                } icon: {
                    Image(systemName: "arrow.up.right.square")
                }
            }
            .focused($focus, equals: control)
            .disabled(!metadata.isEnabled)
            .briefingAccessibility(metadata)
        } else {
            VStack(alignment: .leading, spacing: Tokens.Space.xxs) {
                Text(verbatim: citation.label)
                Text("Original unavailable")
                    .font(.caption)
                    .foregroundStyle(Color.botTextMuted)
            }
            .accessibilityElement(children: .ignore)
            .briefingAccessibility(metadata)
        }
    }

    private func control(
        _ control: BriefingControl, _ state: BriefingState, title: String, systemImage: String,
        action: @escaping () -> Void
    ) -> some View {
        let metadata = state.accessibility(control, time: pickedTime, timezone: zone)
        return Button(action: action) {
            Label(title, systemImage: systemImage)
        }
        .focused($focus, equals: control)
        .accessibilityFocused($accessibilityFocus, equals: control)
        .disabled(!metadata.isEnabled)
        .briefingAccessibility(metadata)
    }

    private var pickedTime: String? {
        let parts = Calendar.current.dateComponents([.hour, .minute], from: time)
        return BriefingForm.time(hour: parts.hour ?? -1, minute: parts.minute ?? -1)
    }

    private func resetForm() {
        let parts = BriefingForm.components(of: model.suggestedTime) ?? (hour: 7, minute: 30)
        time = Calendar.current.date(bySettingHour: parts.hour, minute: parts.minute, second: 0, of: Date()) ?? Date()
        zone = model.suggestedZone
    }
}

extension View {
    /// Applies a control's ``AccessibilityMetadata``: identifier, label, hint, value and traits.
    func briefingAccessibility(_ metadata: AccessibilityMetadata) -> some View {
        accessibilityIdentifier(metadata.identifier)
            .accessibilityLabel(Text(verbatim: metadata.label))
            .accessibilityHint(Text(verbatim: metadata.hint ?? ""))
            .accessibilityValue(Text(verbatim: metadata.value ?? ""))
            .accessibilityAddTraits(metadata.traits.swiftUI)
    }
}

extension BriefingTraits {
    var swiftUI: AccessibilityTraits {
        var traits: AccessibilityTraits = []
        if contains(.button) { traits.insert(.isButton) }
        if contains(.header) { traits.insert(.isHeader) }
        if contains(.staticText) { traits.insert(.isStaticText) }
        if contains(.link) { traits.insert(.isLink) }
        if contains(.updatesFrequently) { traits.insert(.updatesFrequently) }
        return traits
    }
}
#endif
