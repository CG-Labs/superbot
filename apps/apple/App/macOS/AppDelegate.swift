import AppKit
import BotFeatures
import UserNotifications

/// Hands the APNs token and notification taps to ``AlertInbox`` (ADR 0379). Asking for
/// permission to show alerts happens after sign-in, not here.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var notifications: AlertNotificationDelegate?

    func applicationWillFinishLaunching(_ notification: Notification) {
        let delegate = AlertNotificationDelegate(inbox: .shared)
        notifications = delegate
        UNUserNotificationCenter.current().delegate = delegate
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApplication.shared.registerForRemoteNotifications()
    }

    func application(_ application: NSApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { await AlertInbox.shared.receivedDeviceToken(deviceToken) }
    }
}
