#if canImport(SwiftUI)
import SwiftUI

/// The iPhone and iPad scene: tabs, each with its own navigation stack.
public struct PhoneRootView: View {
    private let directory: AccountDirectory
    private let connections: ConnectionBoard
    @State private var window = WindowState()

    public init(directory: AccountDirectory, connections: ConnectionBoard) {
        self.directory = directory
        self.connections = connections
    }

    public var body: some View {
        TabView(selection: $window.selectedTab) {
            NavigationStack { chats }
                .tabItem { Label("Chats", systemImage: "bubble.left.and.bubble.right") }
                .tag(PhoneTab.chats)
            NavigationStack { BotsPlaceholder(entry: currentEntry) }
                .tabItem { Label("Bots", systemImage: "cpu") }
                .tag(PhoneTab.bots)
            NavigationStack { AccountsList(directory: directory, window: window) }
                .tabItem { Label("Settings", systemImage: "gearshape") }
                .tag(PhoneTab.settings)
        }
        .onAppear { window.reconcile(with: directory.entries) }
        .onChange(of: directory.entries) { _, entries in window.reconcile(with: entries) }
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
    PhoneRootView(directory: .demo(), connections: ConnectionBoard())
}

#Preview("No accounts") {
    PhoneRootView(directory: AccountDirectory(), connections: ConnectionBoard())
}
#endif
