import BotFeatures
import UIKit
import UserNotifications

/// Hands the APNs token and notification taps to ``AlertInbox`` (ADR 0379). Asking for
/// permission to show alerts happens after sign-in, not here.
@MainActor
final class AppDelegate: NSObject, UIApplicationDelegate {
    private var notifications: AlertNotificationDelegate?

    func application(
        _ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        let delegate = AlertNotificationDelegate(inbox: .shared)
        notifications = delegate
        UNUserNotificationCenter.current().delegate = delegate
        application.registerForRemoteNotifications()
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { await AlertInbox.shared.receivedDeviceToken(deviceToken) }
    }
}
