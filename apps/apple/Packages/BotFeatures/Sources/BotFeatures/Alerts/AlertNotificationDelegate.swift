#if canImport(UserNotifications)
import Foundation
import UserNotifications

/// The notification center's delegate: a tap's opaque payload goes to an ``AlertInbox``; the
/// notice's own text is never read. Set it as `UNUserNotificationCenter.current().delegate`
/// before launching finishes, and keep a strong reference: the center holds it weakly.
public final class AlertNotificationDelegate: NSObject, UNUserNotificationCenterDelegate, Sendable {
    private let inbox: AlertInbox

    public init(inbox: AlertInbox) {
        self.inbox = inbox
    }

    /// Asks once whether SuperBot may show alerts. The lock screen only ever shows botd's fixed
    /// sentences (ADR 0370).
    public static func requestAuthorization() async -> Bool {
        (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
    }

    /// An ``AlertCenter/ClearDelivered``: takes notices for these Servers out of Notification
    /// Center, so one sent to an Account that was switched away from or signed out can't be tapped.
    public static func removeDelivered(forServers servers: Set<String>) async {
        let center = UNUserNotificationCenter.current()
        let stale = await center.deliveredNotifications().filter { notification in
            AlertPayload(userInfo: notification.request.content.userInfo)?.server.map { servers.contains($0) } ?? false
        }.map(\.request.identifier)
        if !stale.isEmpty { center.removeDeliveredNotifications(withIdentifiers: stale) }
    }

    public nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }

    public nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
    ) async {
        guard response.actionIdentifier == UNNotificationDefaultActionIdentifier,
            let payload = AlertPayload(userInfo: response.notification.request.content.userInfo)
        else { return }
        await inbox.tapped(payload)
    }
}
#endif
