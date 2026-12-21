import BotAPI
import Foundation

/// Where the app delegate hands the system's APNs token and notification taps. They can arrive
/// before the app has its sessions (a tap can launch it), so the latest of each waits here until
/// an ``AlertCenter`` is attached, then goes straight through.
@MainActor
public final class AlertInbox {
    public static let shared = AlertInbox()

    private var center: AlertCenter?
    private var token: APNsDeviceToken?
    private var tap: AlertPayload?

    public init() {}

    /// From `didRegisterForRemoteNotificationsWithDeviceToken`. A token botd wouldn't accept is ignored.
    public func receivedDeviceToken(_ data: Data) async {
        guard let token = APNsDeviceToken(data) else { return }
        guard let center else {
            self.token = token
            return
        }
        await center.deviceTokenChanged(token)
    }

    /// A tapped notice. Only the latest waits.
    public func tapped(_ payload: AlertPayload) async {
        guard let center else {
            tap = payload
            return
        }
        await center.tapped(payload)
    }

    /// Hands over what waited, token first so a tap is matched against current registrations.
    public func attach(_ center: AlertCenter) async {
        self.center = center
        if let token {
            self.token = nil
            await center.deviceTokenChanged(token)
        }
        if let tap {
            self.tap = nil
            await center.tapped(tap)
        }
    }
}
