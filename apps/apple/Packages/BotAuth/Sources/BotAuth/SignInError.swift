import BotAPI

/// Every way signing in, unlocking or reading a session can fail. Branch on the case; messages
/// are for logs only.
public enum SignInError: Error, Equatable, Sendable {
    /// The app's sign-in settings are wrong, such as a redirect URI botd would refuse.
    case configuration(String)
    /// The app is locked. Unlock first.
    case locked
    /// Another sign-in is already showing.
    case inProgress
    /// The person closed the sheet, or the app locked or cancelled it.
    case cancelled
    /// The system couldn't show the sign-in sheet.
    case presentationFailed(String)
    /// The callback wasn't for this sign-in. The code, if any, was never sent.
    case callbackRejected(CallbackRejection)
    /// botd or the identity provider refused, such as `sso_unavailable`.
    case identityProvider(String)
    /// botd refused the exchange, or couldn't be reached.
    case exchange(BotAPIError)
    /// The Keychain refused to keep or read the session.
    case vault(String)
    /// The device owner didn't authenticate.
    case unlockDenied
    /// This Account on this Server has no session on this device.
    case notSignedIn
}
