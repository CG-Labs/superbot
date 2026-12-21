#if canImport(SwiftUI)
import BotAPI
import BotDesign
import BotStore
import BotSync
import SwiftUI

/// One partition's threads from its mirror, with botd's unread counts.
struct ThreadList: View {
    let entry: AccountEntry
    let workspace: ChatWorkspace
    @Binding var selection: String?
    @Environment(\.updateChannel) private var updateChannel

    var body: some View {
        let threads = workspace.threads(on: entry.partition)
        VStack(spacing: 0) {
            if let notice = ConnectionNotice.for(workspace.connections.phase(for: entry.partition), channel: updateChannel) {
                Group {
                    if let update = notice.update {
                        UpdateGuidanceView(update)
                    } else {
                        NoticeBanner(notice.title, message: notice.message, systemImage: "wifi.slash")
                    }
                }
                .padding(Tokens.Space.lg)
            }
            if threads.isEmpty {
                ContentUnavailableView {
                    Label("No threads yet", systemImage: "bubble.left.and.bubble.right")
                } description: {
                    Text("Your threads with Bots on \(entry.serverName) appear here, the same on every device.")
                }
                .frame(maxHeight: .infinity, alignment: .top)
            } else {
                List(threads, selection: $selection) { thread in
                    ThreadRow(thread: thread)
                }
            }
        }
        .navigationTitle(entry.serverName)
    }
}

struct ThreadRow: View {
    let thread: ThreadSummary

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Tokens.Space.sm) {
            VStack(alignment: .leading, spacing: Tokens.Space.xxs) {
                Text(thread.title)
                    .font(.headline)
                    .lineLimit(1)
                if let last = thread.lastMessage {
                    Text(last)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            Spacer(minLength: 0)
            if thread.unread > 0 {
                Text("\(thread.unread)")
                    .font(.caption.bold())
                    .monospacedDigit()
                    .padding(.horizontal, Tokens.Space.sm)
                    .padding(.vertical, Tokens.Space.xxs)
                    .background(Capsule().fill(Color.botAccent))
                    .foregroundStyle(.white)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityValue(Text(unreadLabel))
    }

    private var unreadLabel: String {
        thread.unread > 0 ? "\(thread.unread) unread" : ""
    }
}

struct ThreadKey: Hashable {
    let partition: Partition
    let threadID: String
}

/// The thread's composer is asked for again when its engine changes: a switch can replace the
/// engine after the view got its composer, and the old one is stopped.
private struct ComposerSlot: Hashable {
    let threadID: String
    let engine: Int
}

/// One thread: its transcript, then the composer. While the scene is active and the thread
/// shown, it reads through the newest message; once the scene isn't, the Draft is saved.
struct ThreadView: View {
    let partition: Partition
    let threadID: String
    let workspace: ChatWorkspace
    @State private var composer: ComposerModel?
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        let items = workspace.transcript(of: threadID, on: partition)
        ScrollView {
            LazyVStack(alignment: .leading, spacing: Tokens.Space.md) {
                ForEach(items) { item in
                    TranscriptRow(item: item)
                }
                ForEach(composer?.outgoing ?? [], id: \.commandID) { send in
                    OutgoingRow(send: send)
                }
            }
            .padding(Tokens.Space.lg)
        }
        .defaultScrollAnchor(.bottom)
        .safeAreaInset(edge: .bottom) {
            if let composer {
                ComposerBar(model: composer, allowsActions: workspace.allowsActions(on: partition))
            }
        }
        .navigationTitle(workspace.mirrors[partition]?.threads[threadID]?.title ?? "Thread")
        .task(id: ComposerSlot(threadID: threadID, engine: workspace.engineGeneration(on: partition))) {
            composer = await workspace.composer(for: threadID, on: partition)
            await markRead()
        }
        .onChange(of: workspace.newestMessage(in: threadID, on: partition)?.id) { _, _ in
            Task { await markRead() }
        }
        .onChange(of: scenePhase) { _, phase in
            Task { await workspace.sceneChanged(threadID, on: partition, isActive: phase == .active) }
        }
        .onChange(of: workspace.allowsActions(on: partition)) { _, _ in Task { await markRead() } }
        .onDisappear { Task { await composer?.flush() } }
    }

    private func markRead() async {
        guard scenePhase == .active else { return }
        await workspace.markRead(threadID, on: partition)
    }
}

struct TranscriptRow: View {
    let item: TranscriptItem

    var body: some View {
        switch item {
        case .message(let message):
            Bubble(text: message.text, fromMe: message.role == .user)
        case .preview(let preview):
            Bubble(text: preview.text, fromMe: false)
                .opacity(0.7)
                .accessibilityHint("Still being written")
        }
    }
}

/// A message sent from this device that the mirror doesn't show yet.
struct OutgoingRow: View {
    let send: SendIntent

    var body: some View {
        VStack(alignment: .trailing, spacing: Tokens.Space.xxs) {
            Bubble(text: send.text, fromMe: true)
                .opacity(0.6)
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .trailing)
    }

    private var label: String {
        switch send.phase {
        case .sending: "Sending…"
        case .pending: "Waiting for the Server…"
        case .unknown: "Checking whether it was sent…"
        case .accepted: "Sent"
        }
    }
}

struct Bubble: View {
    let text: String
    let fromMe: Bool

    var body: some View {
        Text(text)
            .textSelection(.enabled)
            .padding(Tokens.Space.md)
            .background(
                RoundedRectangle(cornerRadius: 12)
                    .fill(fromMe ? Color.botAccent.opacity(0.18) : Color.secondary.opacity(0.12)))
            .frame(maxWidth: .infinity, alignment: fromMe ? .trailing : .leading)
    }
}

/// The text field, Send, and whatever the Draft needs the person to decide.
struct ComposerBar: View {
    @Bindable var model: ComposerModel
    let allowsActions: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Tokens.Space.sm) {
            if let theirs = model.conflict {
                ConflictBanner(theirs: theirs, model: model)
            }
            if let line = statusLine {
                Text(line)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            HStack(alignment: .bottom, spacing: Tokens.Space.sm) {
                TextField("Message", text: $model.input, axis: .vertical)
                    .lineLimit(1...8)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { send() }
                Button("Send", systemImage: "arrow.up.circle.fill") { send() }
                    .labelStyle(.iconOnly)
                    .font(.title2)
                    .disabled(model.sendBlocker(allowsActions: allowsActions) != nil)
                    .keyboardShortcut(.return, modifiers: .command)
                    .help(blockerHelp ?? "Send")
            }
        }
        .padding(Tokens.Space.md)
        .background(.bar)
    }

    private func send() {
        Task { await model.send() }
    }

    private var statusLine: String? {
        switch model.status(allowsActions: allowsActions) {
        case .saved, .saving, .sending: nil
        case .waiting: "Saved on this device. It syncs when you're back online."
        case .conflict: nil
        case .notSent: "That message didn't reach the Server. It's back here to send again."
        case .refused(let reason): "The Server didn't take this draft: \(reason)"
        case .notStored: "This device couldn't store your draft, so it isn't saved yet. Keep this window open."
        }
    }

    private var blockerHelp: String? {
        switch model.sendBlocker(allowsActions: allowsActions) {
        case .offline?: "Waiting for the connection"
        case .conflict?: "Choose which draft to keep first"
        case .saving?, .sending?: "Wait a moment"
        case .empty?: nil
        case .tooLong?: "This message is too long"
        case nil: nil
        }
    }
}

/// Another device changed the Draft first. Nothing is replaced until the person picks.
struct ConflictBanner: View {
    let theirs: Draft
    let model: ComposerModel

    var body: some View {
        VStack(alignment: .leading, spacing: Tokens.Space.sm) {
            Label(title, systemImage: "exclamationmark.triangle")
                .font(.subheadline.bold())
            if !theirs.text.isEmpty {
                Text(theirs.text)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(4)
            }
            HStack {
                Button("Keep mine") { Task { await model.keepMine() } }
                Button(theirs.text.isEmpty ? "Clear mine" : "Use theirs") { Task { await model.useTheirs() } }
            }
            .buttonStyle(.bordered)
        }
        .padding(Tokens.Space.md)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.orange.opacity(0.12)))
    }

    private var title: String {
        if theirs.sent != nil { return "This draft was sent from another device" }
        if theirs.text.isEmpty { return "This draft was cleared on another device" }
        return "This draft changed on another device"
    }
}
#endif
