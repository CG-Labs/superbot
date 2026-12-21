import Crypto

/// An RFC 7636 code verifier and its `S256` challenge. The verifier is 32 random bytes as
/// base64url (43 characters), wiped when the sign-in ends, and never printed.
public struct PKCE: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let challenge: String
    let verifier: SensitiveBytes

    public static let method = "S256"

    public init(random: any SecureRandom = SystemSecureRandom()) {
        let raw = random.bytes(32)
        precondition(raw.count == 32, "a PKCE verifier needs 32 random bytes")
        let verifier = Base64URL.encode(raw)
        self.verifier = SensitiveBytes(Array(verifier.utf8))
        self.challenge = Self.challenge(for: verifier)
    }

    /// `BASE64URL(SHA256(ASCII(verifier)))`.
    public static func challenge(for verifier: String) -> String {
        Base64URL.encode(SHA256.hash(data: Array(verifier.utf8)))
    }

    /// Whether a verifier is RFC 7636's 43 to 128 unreserved characters, as botd checks first.
    public static func isValidVerifier(_ verifier: String) -> Bool {
        (43...128).contains(verifier.utf8.count) && isUnreserved(verifier)
    }

    /// Whether a challenge is base64url SHA-256, as botd requires of a Window Client.
    public static func isValidChallenge(_ challenge: String) -> Bool {
        challenge.utf8.count == 43 && Base64URL.decode(challenge)?.count == 32
    }

    public var description: String { "PKCE(challenge: \(challenge), verifier: redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["challenge": challenge]) }
}

/// The client's own `state`: 32 random bytes as base64url, well over botd's 128-bit minimum.
public struct SignInState: Sendable, Equatable, CustomStringConvertible {
    public let value: String

    public init(random: any SecureRandom = SystemSecureRandom()) {
        let raw = random.bytes(32)
        precondition(raw.count == 32, "a sign-in state needs 32 random bytes")
        value = Base64URL.encode(raw)
    }

    /// botd's rule for a Window Client: 22 to 128 unreserved characters.
    public static func isValid(_ value: String) -> Bool {
        (22...128).contains(value.utf8.count) && isUnreserved(value)
    }

    /// Constant-time, so a forged callback can't probe it.
    public func matches(_ other: String) -> Bool { constantTimeEquals(value, other) }

    public var description: String { "SignInState(redacted)" }
}
