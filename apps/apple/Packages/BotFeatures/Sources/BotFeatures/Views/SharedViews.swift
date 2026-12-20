#if canImport(SwiftUI)
import BotAPI
import BotDesign
import BotSync
import SwiftUI

/// One partition's threads. Empty until the mirror lands (A4); actions stay off until the
/// partition is live.
struct ThreadsPlaceholder: View {
    let entry: AccountEntry
    let gate: SyncGate
    @Environment(\.updateChannel) private var updateChannel

    var body: some View {
        VStack(spacing: Tokens.Space.lg) {
            if let notice = ConnectionNotice.for(gate.phase, channel: updateChannel) {
                if let update = notice.update {
                    UpdateGuidanceView(update)
                } else {
                    NoticeBanner(notice.title, message: notice.message, systemImage: "wifi.slash")
                }
            }
            ContentUnavailableView {
                Label("No threads yet", systemImage: "bubble.left.and.bubble.right")
            } description: {
                Text("Your threads with Bots on \(entry.serverName) appear here, the same on every device.")
            }
        }
        .padding(Tokens.Space.lg)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .navigationTitle(entry.serverName)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("New chat", systemImage: "square.and.pencil") {}
                    .disabled(!gate.allowsActions)
            }
        }
    }
}

struct BotsPlaceholder: View {
    let entry: AccountEntry?

    var body: some View {
        ContentUnavailableView {
            Label("No Bots yet", systemImage: "cpu")
        } description: {
            if let entry {
                Text("Bots you can use on \(entry.serverName) appear here.")
            } else {
                Text("Add a Server to see its Bots.")
            }
        }
        .navigationTitle("Bots")
    }
}

struct NoServersView: View {
    var body: some View {
        ContentUnavailableView {
            Label("No Servers yet", systemImage: "server.rack")
        } description: {
            Text("Signing in to a Server isn't available in this preview build yet.")
        }
    }
}

/// Switches this window between Accounts. Other windows stay where they are.
struct AccountSwitcher: View {
    let directory: AccountDirectory
    @Bindable var window: WindowState

    var body: some View {
        Menu {
            Picker("Account", selection: $window.selection) {
                ForEach(directory.servers) { group in
                    Section(group.name) {
                        ForEach(group.accounts) { entry in
                            Text(entry.accountLabel).tag(Optional(entry.partition))
                        }
                    }
                }
            }
        } label: {
            Label(currentLabel, systemImage: "person.crop.circle")
        }
        .accessibilityLabel("Switch account, current: \(currentLabel)")
    }

    private var currentLabel: String {
        window.current.flatMap { directory.entry(for: $0)?.accountLabel } ?? "No account"
    }
}

/// Servers and Accounts on this device, grouped by Server.
struct AccountsList: View {
    let directory: AccountDirectory
    let window: WindowState

    var body: some View {
        List {
            ForEach(directory.servers) { group in
                Section {
                    ForEach(group.accounts) { entry in
                        row(entry)
                    }
                } header: {
                    Text(group.name)
                }
            }
            Section {
                Button("Add a Server", systemImage: "plus") {}
                    .disabled(true)
            } footer: {
                Text("Signing in to a Server isn't available in this preview build yet.")
            }
        }
        .navigationTitle("Settings")
    }

    private func row(_ entry: AccountEntry) -> some View {
        let isCurrent = window.current == entry.partition
        return Button {
            window.select(entry.partition)
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: Tokens.Space.xxs) {
                    Text(entry.accountLabel)
                    Text(entry.endpoint.id.origin)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if isCurrent {
                    Image(systemName: "checkmark")
                        .foregroundStyle(Color.botAccent)
                        .accessibilityHidden(true)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isCurrent ? .isSelected : [])
    }
}
#endif
