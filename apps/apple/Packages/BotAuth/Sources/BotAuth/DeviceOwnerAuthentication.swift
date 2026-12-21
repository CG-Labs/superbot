/// What the device said when asked to confirm its owner.
public enum DeviceOwnerVerdict: Sendable, Equatable {
    case authenticated
    case denied
    /// No passcode, Face ID or Touch ID is set up, so there is nothing to ask. The lock then
    /// opens: without a device passcode the platform protects nothing more either.
    case unavailable
}

/// Asks the device owner to authenticate before the app unlocks. ``LocalDeviceOwnerAuthenticator``
/// uses LocalAuthentication; tests script it.
public protocol DeviceOwnerAuthenticating: Sendable {
    func authenticate(reason: String) async -> DeviceOwnerVerdict
}

#if canImport(LocalAuthentication)
import Foundation
import LocalAuthentication

/// Face ID, Touch ID or the device passcode (`deviceOwnerAuthentication`).
public struct LocalDeviceOwnerAuthenticator: DeviceOwnerAuthenticating {
    public init() {}

    public func authenticate(reason: String) async -> DeviceOwnerVerdict {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            return (error as? LAError)?.code == .passcodeNotSet ? .unavailable : .denied
        }
        do {
            return try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
                ? .authenticated : .denied
        } catch {
            return .denied
        }
    }
}
#endif
