import BotAPI
@testable import BotAuth
import Foundation
import Testing

@Suite struct KeychainSessionVaultTests {
    let serverA = try! ServerEndpoint("https://a.example").id
    let serverB = try! ServerEndpoint("http://localhost:8080").id

    @Test func eachPartitionHasItsOwnItem() async throws {
        let keychain = InMemorySecureItemStore()
        let vault = KeychainSessionVault(store: keychain)
        let a1 = Partition(server: serverA, account: "acct_1")
        let a2 = Partition(server: serverA, account: "acct_2")
        let b1 = Partition(server: serverB, account: "acct_1")
        try await vault.store(SessionCredential(token: "token-a1"), for: a1)
        try await vault.store(SessionCredential(token: "token-b1"), for: b1)

        #expect(try await vault.credential(for: a1)?.reveal() == "token-a1")
        #expect(try await vault.credential(for: b1)?.reveal() == "token-b1")
        #expect(try await vault.credential(for: a2) == nil)
        #expect(keychain.items.count == 2)
        #expect(try await vault.partitions() == [b1, a1])
    }

    @Test func itemsStayOnThisDeviceAndNeverSync() async throws {
        let keychain = InMemorySecureItemStore()
        let partition = Partition(server: serverA, account: "acct_1")
        try await KeychainSessionVault(store: keychain).store(SessionCredential(token: "t"), for: partition)
        let item = try #require(keychain.items.values.first)
        #expect(item.accessibility == .afterFirstUnlockThisDeviceOnly)
        #expect(!item.synchronizable)
        #expect(keychain.items.keys.first?.service == KeychainSessionVault.defaultService)

        let strict = InMemorySecureItemStore()
        try await KeychainSessionVault(store: strict, accessibility: .whenUnlockedThisDeviceOnly)
            .store(SessionCredential(token: "t"), for: partition)
        #expect(strict.items.values.first?.accessibility == .whenUnlockedThisDeviceOnly)
        #expect(KeychainAccessibility.allCases.allSatisfy { $0.rawValue.hasSuffix("ThisDeviceOnly") })
    }

    @Test func storingAgainReplacesTheSession() async throws {
        let keychain = InMemorySecureItemStore()
        let vault = KeychainSessionVault(store: keychain)
        let partition = Partition(server: serverA, account: "acct_1")
        try await vault.store(SessionCredential(token: "old"), for: partition)
        try await vault.store(SessionCredential(token: "new"), for: partition)
        #expect(try await vault.credential(for: partition)?.reveal() == "new")
        #expect(keychain.items.count == 1)
    }

    @Test func itemNamesRoundTripAnyAccountID() {
        for account in ["acct_1", "a.b.c", "ü/ñ", "v1.x.y", String(repeating: "z", count: 300)] {
            let partition = Partition(server: serverB, account: AccountID(rawValue: account))
            let name = KeychainSessionVault.itemName(partition)
            #expect(name.split(separator: ".").count == 3)
            #expect(KeychainSessionVault.partition(named: name) == partition)
        }
    }

    @Test func itemsThatArentExactlyOursAreIgnored() async throws {
        let keychain = InMemorySecureItemStore()
        let vault = KeychainSessionVault(store: keychain)
        let service = KeychainSessionVault.defaultService
        let insecure = "v1.\(Base64URL.encode("http://evil.example".utf8)).\(Base64URL.encode("acct".utf8))"
        let unnormalised = "v1.\(Base64URL.encode("HTTPS://A.example:443".utf8)).\(Base64URL.encode("acct".utf8))"
        for name in ["plain", "v2.a.b", "v1..", "v1.!!.aa", insecure, unnormalised] {
            try keychain.write(Data("x".utf8), service: service, account: name, accessibility: .afterFirstUnlockThisDeviceOnly)
        }
        #expect(try await vault.partitions().isEmpty)
        try await vault.removeAll(on: serverA)
        #expect(keychain.items.count == 6)
        try await vault.removeEverything()
        #expect(keychain.items.isEmpty)
    }

    @Test func signingOutOfOneServerKeepsTheOthers() async throws {
        let keychain = InMemorySecureItemStore()
        let vault = KeychainSessionVault(store: keychain)
        let a1 = Partition(server: serverA, account: "acct_1")
        let a2 = Partition(server: serverA, account: "acct_2")
        let b1 = Partition(server: serverB, account: "acct_1")
        for partition in [a1, a2, b1] {
            try await vault.store(SessionCredential(token: partition.description), for: partition)
        }
        try keychain.write(Data("other".utf8), service: "someone.else", account: "x", accessibility: .whenUnlockedThisDeviceOnly)

        try await vault.removeAll(on: serverA)
        #expect(try await vault.partitions() == [b1])

        try await vault.remove(b1)
        #expect(try await vault.partitions().isEmpty)
        #expect(keychain.items.count == 1)

        try await vault.store(SessionCredential(token: "again"), for: a1)
        try await vault.removeEverything()
        #expect(try await vault.credential(for: a1) == nil)
        #expect(keychain.items.keys.map(\.service) == ["someone.else"])
    }

    @Test func keychainFailuresPropagate() async throws {
        let keychain = InMemorySecureItemStore()
        let vault = KeychainSessionVault(store: keychain)
        let partition = Partition(server: serverA, account: "acct_1")
        keychain.failEverything(with: .status(-25308))
        await #expect(throws: SecureStoreError.status(-25308)) {
            try await vault.store(SessionCredential(token: "t"), for: partition)
        }
        await #expect(throws: SecureStoreError.status(-25308)) { try await vault.credential(for: partition) }
        await #expect(throws: SecureStoreError.status(-25308)) { try await vault.removeEverything() }
        keychain.failEverything(with: nil)
        #expect(try await vault.credential(for: partition) == nil)
    }

    @Test func anEmptyOrNonUTF8ItemIsCorrupt() async throws {
        let keychain = InMemorySecureItemStore()
        let vault = KeychainSessionVault(store: keychain)
        let partition = Partition(server: serverA, account: "acct_1")
        let name = KeychainSessionVault.itemName(partition)
        for data in [Data(), Data([0xFF, 0xFE])] {
            try keychain.write(data, service: KeychainSessionVault.defaultService, account: name, accessibility: .afterFirstUnlockThisDeviceOnly)
            await #expect(throws: SecureStoreError.corrupt) { try await vault.credential(for: partition) }
        }
    }
}
