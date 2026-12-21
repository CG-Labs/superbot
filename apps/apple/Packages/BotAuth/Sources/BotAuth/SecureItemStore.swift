import Foundation

/// When a Keychain item can be read. Every option is `ThisDeviceOnly`: never synced through iCloud
/// Keychain and never restored from a backup onto another device.
public enum KeychainAccessibility: String, Sendable, CaseIterable {
    /// From the first unlock after a restart, so background refresh and push (A7) still work.
    case afterFirstUnlockThisDeviceOnly
    /// Only while the device is unlocked.
    case whenUnlockedThisDeviceOnly
    /// Only while unlocked, and only while the device has a passcode; removing it deletes the item.
    case whenPasscodeSetThisDeviceOnly
}

public enum SecureStoreError: Error, Equatable, Sendable {
    /// The Keychain answered with this `OSStatus`.
    case status(Int32)
    /// An item that isn't one of ours.
    case corrupt
}

/// The generic-password slice of the Keychain the vault needs: one item per service and account
/// name. ``SystemKeychain`` is the real one on Apple platforms; ``InMemorySecureItemStore``
/// stands in on Linux and in tests, with the same semantics.
public protocol SecureItemStore: Sendable {
    /// Adds the item, or replaces its data and accessibility. Never synchronizable.
    func write(_ data: Data, service: String, account: String, accessibility: KeychainAccessibility)
        throws(SecureStoreError)
    func read(service: String, account: String) throws(SecureStoreError) -> Data?
    /// Removing an item that isn't there succeeds.
    func delete(service: String, account: String) throws(SecureStoreError)
    /// The account names of every item under `service`.
    func accounts(service: String) throws(SecureStoreError) -> [String]
    /// Removes every item under `service`.
    func deleteAll(service: String) throws(SecureStoreError)
}

/// A Keychain in memory, for Linux and tests. It records each item's accessibility and can be
/// told to fail, so every vault path is tested deterministically.
public final class InMemorySecureItemStore: SecureItemStore, @unchecked Sendable {
    public struct Item: Equatable, Sendable {
        public var data: Data
        public var accessibility: KeychainAccessibility
        public var synchronizable: Bool
    }

    public struct Key: Hashable, Sendable {
        public var service: String
        public var account: String
    }

    private let lock = NSLock()
    private var storage: [Key: Item] = [:]
    private var failure: SecureStoreError?

    public init() {}

    public var items: [Key: Item] { lock.withLock { storage } }

    /// Makes every call fail with `error` until cleared with nil.
    public func failEverything(with error: SecureStoreError?) {
        lock.withLock { failure = error }
    }

    public func write(_ data: Data, service: String, account: String, accessibility: KeychainAccessibility)
        throws(SecureStoreError)
    {
        try guarded {
            storage[Key(service: service, account: account)] = Item(
                data: data, accessibility: accessibility, synchronizable: false)
        }
    }

    public func read(service: String, account: String) throws(SecureStoreError) -> Data? {
        try guarded {
            return storage[Key(service: service, account: account)]?.data
        }
    }

    public func delete(service: String, account: String) throws(SecureStoreError) {
        try guarded {
            storage[Key(service: service, account: account)] = nil
        }
    }

    public func accounts(service: String) throws(SecureStoreError) -> [String] {
        try guarded {
            return storage.keys.filter { $0.service == service }.map(\.account).sorted()
        }
    }

    public func deleteAll(service: String) throws(SecureStoreError) {
        try guarded {
            storage = storage.filter { $0.key.service != service }
        }
    }

    private func guarded<T>(_ body: () -> T) throws(SecureStoreError) -> T {
        lock.lock()
        defer { lock.unlock() }
        if let failure { throw failure }
        return body()
    }
}
