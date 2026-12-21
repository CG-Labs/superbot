#if canImport(SwiftUI)
import SwiftUI

/// The Mac window: Servers and Accounts in the sidebar, threads, then the open thread or the
/// Daily Briefing. Each window keeps its own selection.
public struct MacRootView: View {
    private let directory: AccountDirectory
    private let connections: ConnectionBoard
    private let briefings: BriefingBoard
    private let workspace: ChatWorkspace?
    @State private var window = WindowState()
    @State private var windowID = UUID()
    @State private var thread: String?

    /// - Parameter workspace: The signed-in chats. Without one the window shows placeholders.
    public init(
        directory: AccountDirectory, connections: ConnectionBoard, briefings: BriefingBoard,
        workspace: ChatWorkspace? = nil
    ) {
        self.directory = directory
        self.connections = connections
        self.briefings = briefings
        self.workspace = workspace
    }

    public var body: some View {
        let briefing = currentEntry.map { briefings.model(for: $0.partition) }
        let briefingVisible = briefing?.state.isVisible ?? false
        NavigationSplitView {
            List(selection: $window.selection) {
                ForEach(directory.servers) { group in
                    Section(group.name) {
                        ForEach(group.accounts) { entry in
                            Label(entry.accountLabel, systemImage: "person.crop.circle")
                                .help(entry.endpoint.id.origin)
                                .tag(entry.partition)
                        }
                    }
                }
            }
            .navigationTitle("SuperBot")
            .navigationSplitViewColumnWidth(min: 200, ideal: 240)
        } content: {
            Group {
                if let entry = currentEntry, let workspace {
                    ThreadList(entry: entry, workspace: workspace, selection: $thread)
                } else if let entry = currentEntry {
                    ThreadsPlaceholder(entry: entry, gate: connections.gate(for: entry.partition))
                } else if directory.entries.isEmpty {
                    NoServersView()
                } else {
                    ContentUnavailableView("Choose an account", systemImage: "sidebar.left")
                }
            }
            .navigationSplitViewColumnWidth(min: 280, ideal: 340)
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    if briefingVisible {
                        Toggle(isOn: $window.presentation.showsBriefing) {
                            Label("Daily Briefing", systemImage: "sun.horizon")
                        }
                        .accessibilityIdentifier("briefing.show")
                        .accessibilityHint("Shows the Daily Briefing next to your threads.")
                        .help("Daily Briefing")
                    }
                }
            }
        } detail: {
            if let briefing, window.showsBriefing(briefingVisible: briefingVisible) {
                NavigationStack { BriefingView(model: briefing) }
                    .id(briefing.partition)
            } else if let partition = window.current, let thread, let workspace {
                ThreadView(partition: partition, threadID: thread, workspace: workspace)
                    .id(ThreadKey(partition: partition, threadID: thread))
            } else {
                ContentUnavailableView(
                    "No thread selected",
                    systemImage: "text.bubble",
                    description: Text("Pick a thread to read it here."))
            }
        }
        .onAppear { window.reconcile(with: directory.entries) }
        .onChange(of: directory.entries) { _, entries in window.reconcile(with: entries) }
        .onChange(of: briefingVisible) { _, visible in
            if let partition = window.current { window.briefingVisibility(visible, for: partition) }
        }
        .onChange(of: window.current) { _, _ in thread = nil }
        .task(id: window.current) { await workspace?.show(window.current, in: windowID) }
        .onDisappear { Task { await workspace?.close(windowID) } }
    }

    private var currentEntry: AccountEntry? {
        window.current.flatMap { directory.entry(for: $0) }
    }
}

/// The Mac app's Settings window.
public struct ServersSettingsView: View {
    private let directory: AccountDirectory

    public init(directory: AccountDirectory) {
        self.directory = directory
    }

    public var body: some View {
        Form {
            if directory.entries.isEmpty {
                Text("Signing in to a Server isn't available in this preview build yet.")
                    .foregroundStyle(.secondary)
            }
            ForEach(directory.servers) { group in
                Section(group.name) {
                    ForEach(group.accounts) { entry in
                        LabeledContent(entry.accountLabel, value: entry.endpoint.id.origin)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 420, minHeight: 240)
    }
}

#Preview("Demo accounts") {
    MacRootView(directory: .demo(), connections: ConnectionBoard(), briefings: BriefingBoard())
        .frame(width: 960, height: 600)
}
#endif
