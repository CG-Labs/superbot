import BotFeatures
import SwiftUI

@main
struct SuperBotApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var directory = AccountDirectory.launch()
    @State private var connections = ConnectionBoard()

    var body: some Scene {
        WindowGroup {
            PhoneRootView(directory: directory, connections: connections)
        }
    }
}
