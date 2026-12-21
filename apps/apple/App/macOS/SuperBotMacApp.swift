import BotFeatures
import SwiftUI

@main
struct SuperBotMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var directory = AccountDirectory.launch()
    @State private var connections = ConnectionBoard()

    var body: some Scene {
        WindowGroup("SuperBot") {
            MacRootView(directory: directory, connections: connections)
                .frame(minWidth: 760, minHeight: 480)
        }
        Settings {
            ServersSettingsView(directory: directory)
        }
    }
}
