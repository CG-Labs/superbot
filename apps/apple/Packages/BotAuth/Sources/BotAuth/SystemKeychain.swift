#if canImport(Security)
import Foundation
import Security

/// The Keychain's generic passwords. On the Mac it uses the data protection Keychain, as on
/// iPhone, so accessibility applies there too; that needs a signed app (a development team in
/// `Config/Local.xcconfig`). Items are never synchronizable.
public struct SystemKeychain: SecureItemStore {
    public init() {}

    public func write(_ data: Data, service: String, account: String, accessibility: KeychainAccessibility)
        throws(SecureStoreError)
    {
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: Self.constant(accessibility),
        ]
        let updated = SecItemUpdate(Self.query(service: service, account: account) as CFDictionary, attributes as CFDictionary)
        switch updated {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            var item = Self.query(service: service, account: account)
            item.merge(attributes) { _, new in new }
            item[kSecAttrLabel as String] = "SuperBot session"
            let added = SecItemAdd(item as CFDictionary, nil)
            guard added == errSecSuccess else { throw .status(added) }
        default:
            throw .status(updated)
        }
    }

    public func read(service: String, account: String) throws(SecureStoreError) -> Data? {
        var query = Self.query(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else { throw .corrupt }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw .status(status)
        }
    }

    public func delete(service: String, account: String) throws(SecureStoreError) {
        let status = SecItemDelete(Self.query(service: service, account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw .status(status) }
    }

    public func accounts(service: String) throws(SecureStoreError) -> [String] {
        var query = Self.query(service: service, account: nil)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let items = result as? [[String: Any]] else { throw .corrupt }
            return items.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
        case errSecItemNotFound:
            return []
        default:
            throw .status(status)
        }
    }

    public func deleteAll(service: String) throws(SecureStoreError) {
        let status = SecItemDelete(Self.query(service: service, account: nil) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw .status(status) }
    }

    private static func query(service: String, account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false,
        ]
        if let account { query[kSecAttrAccount as String] = account }
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        return query
    }

    private static func constant(_ accessibility: KeychainAccessibility) -> CFString {
        switch accessibility {
        case .afterFirstUnlockThisDeviceOnly: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case .whenUnlockedThisDeviceOnly: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        case .whenPasscodeSetThisDeviceOnly: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        }
    }
}
#endif
