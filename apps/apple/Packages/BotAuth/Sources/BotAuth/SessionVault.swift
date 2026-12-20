import BotAPI

/// A botd session token. Never printed, logged or encoded: the only way to read it is ``reveal()``,
/// at the moment a request is signed.
public struct SessionCredential: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible,
    CustomReflectable
{
    private let token: String

    public init(token: String) {
        self.token = token
    }

    public func reveal() -> String { token }

    public var description: String { "SessionCredential(redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

/// Where sessions live, one per ``Partition``. Sessions are never copied between Servers or
/// Accounts; a replaced device signs in again. The Keychain-backed vault arrives with sign-in (A3).
public protocol SessionVault: Sendable {
    func credential(for partition: Partition) async throws -> SessionCredential?
    func store(_ credential: SessionCredential, for partition: Partition) async throws
    func remove(_ partition: Partition) async throws
    /// Signs every Account out of one Server, leaving other Servers untouched.
    func removeAll(on server: ServerID) async throws
}

/// A vault that forgets everything when the app quits. For tests, previews and the scaffold.
public actor InMemorySessionVault: SessionVault {
    private var sessions: [Partition: SessionCredential] = [:]

    public init() {}

    public func credential(for partition: Partition) -> SessionCredential? {
        sessions[partition]
    }

    public func store(_ credential: SessionCredential, for partition: Partition) {
        sessions[partition] = credential
    }

    public func remove(_ partition: Partition) {
        sessions[partition] = nil
    }

    public func removeAll(on server: ServerID) {
        sessions = sessions.filter { $0.key.server != server }
    }
}
