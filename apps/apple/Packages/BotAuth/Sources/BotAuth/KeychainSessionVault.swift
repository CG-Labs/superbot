import BotAPI
import Foundation

/// Sessions in the Keychain: one generic-password item per partition under one service, named
/// `v1.<base64url origin>.<base64url account>` so no two Servers or Accounts can share or guess
/// each other's item. Items are `ThisDeviceOnly` (``KeychainAccessibility``) and never
/// synchronizable. Items under the service with any other name are never read as sessions, and
/// ``removeEverything()`` deletes them too.
public actor KeychainSessionVault: SessionVault {
    public static let defaultService = "superbot.session.v1"

    private let store: any SecureItemStore
    private let service: String
    private let accessibility: KeychainAccessibility

    public init(
        store: any SecureItemStore,
        service: String = KeychainSessionVault.defaultService,
        accessibility: KeychainAccessibility = .afterFirstUnlockThisDeviceOnly
    ) {
        self.store = store
        self.service = service
        self.accessibility = accessibility
    }

    public func credential(for partition: Partition) throws(SecureStoreError) -> SessionCredential? {
        guard let data = try store.read(service: service, account: Self.itemName(partition)) else { return nil }
        guard let token = String(data: data, encoding: .utf8), !token.isEmpty else { throw .corrupt }
        return SessionCredential(token: token)
    }

    public func store(_ credential: SessionCredential, for partition: Partition) throws(SecureStoreError) {
        try store.write(
            Data(credential.reveal().utf8), service: service, account: Self.itemName(partition),
            accessibility: accessibility)
    }

    public func remove(_ partition: Partition) throws(SecureStoreError) {
        try store.delete(service: service, account: Self.itemName(partition))
    }

    public func removeAll(on server: ServerID) throws(SecureStoreError) {
        for name in try store.accounts(service: service) where Self.partition(named: name)?.server == server {
            try store.delete(service: service, account: name)
        }
    }

    public func partitions() throws(SecureStoreError) -> [Partition] {
        try store.accounts(service: service).compactMap(Self.partition(named:))
            .sorted { ($0.server.origin, $0.account.rawValue) < ($1.server.origin, $1.account.rawValue) }
    }

    public func removeEverything() throws(SecureStoreError) {
        try store.deleteAll(service: service)
    }

    static func itemName(_ partition: Partition) -> String {
        "v1.\(Base64URL.encode(partition.server.origin.utf8)).\(Base64URL.encode(partition.account.rawValue.utf8))"
    }

    /// The partition an item name encodes, or nil for anything that isn't exactly one of ours,
    /// including an origin ``ServerEndpoint`` wouldn't accept.
    static func partition(named name: String) -> Partition? {
        let parts = name.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == "v1",
            let originBytes = Base64URL.decode(String(parts[1])), let accountBytes = Base64URL.decode(String(parts[2])),
            let origin = String(bytes: originBytes, encoding: .utf8),
            let account = String(bytes: accountBytes, encoding: .utf8), !account.isEmpty,
            let endpoint = try? ServerEndpoint(origin), endpoint.id.origin == origin
        else { return nil }
        let partition = Partition(server: endpoint.id, account: AccountID(rawValue: account))
        return itemName(partition) == name ? partition : nil
    }
}
