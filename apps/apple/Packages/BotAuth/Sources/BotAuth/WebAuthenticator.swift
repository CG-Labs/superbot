import Foundation

/// One trip through the system's web sign-in sheet.
public struct WebAuthenticationRequest: Sendable, Equatable {
    /// botd's `/api/auth/session/start` URL for this attempt.
    public let url: URL
    public let callback: SignInRedirect.Callback
    /// No cookies shared with Safari, and none kept afterwards. On by default, so signing out
    /// leaves no identity provider session behind and switching Accounts never reuses one.
    public let ephemeral: Bool
}

/// Shows the sign-in sheet and returns the URL it was sent back to. The system one is
/// `ASWebAuthenticationSession` (``SystemWebAuthenticator``); tests script their own.
public protocol WebAuthenticator: Sendable {
    /// Throws ``SignInError/cancelled`` when the person closes the sheet or the task is cancelled.
    func authenticate(_ request: WebAuthenticationRequest) async throws(SignInError) -> URL
}
