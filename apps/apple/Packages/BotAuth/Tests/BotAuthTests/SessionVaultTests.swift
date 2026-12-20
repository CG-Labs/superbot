import BotAPI
import BotAuth
import Testing

@Suite struct SessionVaultTests {
    let serverA = try! ServerEndpoint("https://a.example").id
    let serverB = try! ServerEndpoint("https://b.example").id

    @Test func sessionsAreKeptPerPartition() async throws {
        let vault: any SessionVault = InMemorySessionVault()
        let onA = Partition(server: serverA, account: "acct_1")
        let onB = Partition(server: serverB, account: "acct_1")
        try await vault.store(SessionCredential(token: "token-a"), for: onA)

        #expect(try await vault.credential(for: onA)?.reveal() == "token-a")
        #expect(try await vault.credential(for: onB) == nil)
    }

    @Test func signingOutOfOneServerKeepsTheOthers() async throws {
        let vault: any SessionVault = InMemorySessionVault()
        let a1 = Partition(server: serverA, account: "acct_1")
        let a2 = Partition(server: serverA, account: "acct_2")
        let b1 = Partition(server: serverB, account: "acct_1")
        for partition in [a1, a2, b1] {
            try await vault.store(SessionCredential(token: partition.description), for: partition)
        }

        try await vault.removeAll(on: serverA)

        #expect(try await vault.credential(for: a1) == nil)
        #expect(try await vault.credential(for: a2) == nil)
        #expect(try await vault.credential(for: b1) != nil)
    }

    @Test func removingOneAccountKeepsItsNeighbour() async throws {
        let vault: any SessionVault = InMemorySessionVault()
        let a1 = Partition(server: serverA, account: "acct_1")
        let a2 = Partition(server: serverA, account: "acct_2")
        try await vault.store(SessionCredential(token: "1"), for: a1)
        try await vault.store(SessionCredential(token: "2"), for: a2)

        try await vault.remove(a1)

        #expect(try await vault.credential(for: a1) == nil)
        #expect(try await vault.credential(for: a2)?.reveal() == "2")
    }

    @Test func credentialsNeverPrintTheirToken() {
        let credential = SessionCredential(token: "sbs_secret")
        #expect(!String(describing: credential).contains("sbs_secret"))
        #expect(!String(reflecting: credential).contains("sbs_secret"))
        #expect(!"\(credential)".contains("sbs_secret"))
        var dumped = ""
        dump(credential, to: &dumped)
        #expect(!dumped.contains("sbs_secret"))
    }
}
