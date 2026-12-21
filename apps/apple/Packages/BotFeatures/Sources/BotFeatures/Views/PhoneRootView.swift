#if canImport(SwiftUI)
import SwiftUI

/// The iPhone and iPad scene: tabs, each with its own navigation stack. The Daily Briefing tab
/// shows only while the open Account's briefing is visible.
public struct PhoneRootView: View {
    private let directory: AccountDirectory
    private let connections: ConnectionBoard
    private let briefings: BriefingBoard
    @State private var window = WindowState()

    public init(directory: AccountDirectory, connections: ConnectionBoard, briefings: BriefingBoard) {
        self.directory = directory
        self.connections = connections
        self.briefings = briefings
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
    }

    @ViewBuilder private var chats: some View {
        if let entry = currentEntry {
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
