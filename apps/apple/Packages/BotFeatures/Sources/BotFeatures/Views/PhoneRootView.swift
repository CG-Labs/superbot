#if canImport(SwiftUI)
import SwiftUI

/// The iPhone and iPad scene: tabs, each with its own navigation stack. The Daily Briefing tab
/// shows only while the open Account's briefing is visible.
public struct PhoneRootView: View {
    private let directory: AccountDirectory
    private let connections: ConnectionBoard
    private let briefings: BriefingBoard
    private let workspace: ChatWorkspace?
    @State private var window = WindowState()
    @State private var windowID = UUID()
    @State private var thread: String?

    /// - Parameter workspace: The signed-in chats. Without one the scene shows placeholders.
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
        let tab = Binding(
            get: { window.visibleTab(briefingVisible: briefingVisible) },
            set: { window.selectedTab = $0 })
        TabView(selection: tab) {
            NavigationStack { chats }
                .tabItem { Label("Chats", systemImage: "bubble.left.and.bubble.right") }
                .tag(PhoneTab.chats)
            if let briefing, briefingVisible {
                NavigationStack { BriefingView(model: briefing) }
                    .id(briefing.partition)
                    .tabItem { Label("Briefing", systemImage: "sun.horizon") }
                    .tag(PhoneTab.briefing)
            }
            NavigationStack { BotsPlaceholder(entry: currentEntry) }
                .tabItem { Label("Bots", systemImage: "cpu") }
                .tag(PhoneTab.bots)
            NavigationStack { AccountsList(directory: directory, window: window) }
                .tabItem { Label("Settings", systemImage: "gearshape") }
                .tag(PhoneTab.settings)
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

    @ViewBuilder private var chats: some View {
        if let entry = currentEntry, let workspace {
            ThreadList(entry: entry, workspace: workspace, selection: $thread)
                .navigationDestination(item: $thread) { threadID in
                    ThreadView(partition: entry.partition, threadID: threadID, workspace: workspace)
                }
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        AccountSwitcher(directory: directory, window: window)
                    }
                }
        } else if let entry = currentEntry {
            ThreadsPlaceholder(entry: entry, gate: connections.gate(for: entry.partition))
                .toolbar {
                    ToolbarItem(placement: .navigation) {
                        AccountSwitcher(directory: directory, window: window)
                    }
                }
        } else {
            NoServersView()
        }
    }

    private var currentEntry: AccountEntry? {
        window.current.flatMap { directory.entry(for: $0) }
    }
}

#Preview("Demo accounts") {
    PhoneRootView(directory: .demo(), connections: ConnectionBoard(), briefings: BriefingBoard())
}

#Preview("No accounts") {
    PhoneRootView(directory: AccountDirectory(), connections: ConnectionBoard(), briefings: BriefingBoard())
}
#endif
