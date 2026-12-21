import Foundation

/// Secret bytes held in memory, such as a cached session token or a PKCE verifier. ``wipe()``
/// overwrites them with zeros and they are wiped on deinit. Best effort: a `String` made by
/// ``reveal()`` to sign a request is the platform's to free.
public final class SensitiveBytes: @unchecked Sendable, CustomStringConvertible, CustomDebugStringConvertible,
    CustomReflectable
{
    private let lock = NSLock()
    private var storage: [UInt8]

    public init(_ bytes: [UInt8]) {
        storage = bytes
    }

    public convenience init(_ text: String) {
        self.init(Array(text.utf8))
    }

    deinit { zero() }

    /// The bytes as UTF-8, or nil once wiped.
    public func reveal() -> String? {
        lock.withLock { storage.isEmpty ? nil : String(decoding: storage, as: UTF8.self) }
    }

    public var isWiped: Bool { lock.withLock { storage.isEmpty } }

    public func wipe() {
        lock.withLock { zero() }
    }

    private func zero() {
        storage.withUnsafeMutableBufferPointer { buffer in
            for index in buffer.indices { buffer[index] = 0 }
        }
        storage.removeAll()
    }

    public var description: String { "SensitiveBytes(redacted)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}
