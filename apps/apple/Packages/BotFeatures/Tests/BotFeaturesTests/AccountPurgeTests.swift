import BotAPI
import BotAuth
import BotFeatures
import Testing

@MainActor @Suite struct AccountPurgeTests {
    let directory = AccountDirectory.demo()
    let acme = try! ServerEndpoint("https://acme.example").id
    let lab = try! ServerEndpoint("http://localhost:8080").id

    @Test func signingOutOfOneAccountRemovesOnlyIt() {
        let ada = Partition(server: acme, account: "acct_1")
        directory.purge(.partition(ada))
        #expect(directory.entry(for: ada) == nil)
        #expect(directory.entries.count == 2)
        #expect(directory.entry(for: Partition(server: lab, account: "acct_1")) != nil)
    }

    @Test func signingOutOfAServerKeepsTheOtherServersSameAccountID() {
        directory.purge(.server(acme))
        #expect(directory.entries.map(\.partition) == [Partition(server: lab, account: "acct_1")])
    }

    @Test func signingOutEverywhereEmptiesTheListAndMovesWindowsOff() {
        let window = WindowState(current: Partition(server: acme, account: "acct_2"))
        directory.purge(.everything)
        window.reconcile(with: directory.entries)
        #expect(directory.entries.isEmpty)
        #expect(window.current == nil)
    }

    @Test func aSignInIsListedUnderItsServerWithoutItsToken() throws {
        let endpoint = try ServerEndpoint("https://bots.example.com")
        let result = SignInResult(
            endpoint: endpoint, partition: Partition(server: endpoint.id, account: "u_ada"),
            user: SessionUser(id: "u_ada", email: "ada@example.com", name: "Ada"), session: SessionSummary(id: "s_1"),
            credential: SessionCredential(token: "sbs_secret"))
        let entry = AccountEntry(signedIn: result)
        #expect(entry.partition == result.partition)
        #expect(entry.serverName == "bots.example.com")
        #expect(entry.accountLabel == "ada@example.com")
        #expect(!String(describing: entry).contains("sbs_secret"))
    }
}
